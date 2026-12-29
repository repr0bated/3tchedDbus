//! Durable requestor-to-executor bindings for the fresh runtime.

use std::{collections::BTreeSet, sync::Arc};

use op_agents::recipes::{ExecutorDelegationRole, IntentSpec, OperationBinding, RunBudget};
use op_cozo_store::ExecutionDelegationRecord;
use op_execution_tracker::{DelegationAttribution, ExecutionStatus};
use op_plugins::state_plugins::execution_delegation::{
    BindExecutorInput, BindExecutorOutput, CanonicalExecutorRole, DelegationOwnerProof,
    ExecutionDelegationBinding, ListExecutorsInput, ListExecutorsOutput, MANAGE_CAPABILITY,
    PLUGIN_NAME, ResolveExecutorInput, ResolveExecutorOutput, RevokeExecutorInput,
    RevokeExecutorOutput,
};
use op_plugins::state_plugins::identity_sled::{
    ExecuteInOwnedContainerInput, ExecuteInOwnedContainerOutput,
};
use op_state_store::method_receipt::MethodExecutionReceipt;
use serde::de::DeserializeOwned;
use serde_json::{Value, json};
use uuid::Uuid;

use crate::{
    core::{BackendStateUpdate, BridgeCore, StateScope},
    runtime::{
        BackendContext, BackendOutcome, CallCheckpoint, CallClass, CheckpointEvidenceOwner,
        CheckpointPolicy, CheckpointStage, CheckpointTarget, GroundedOutcome, Runtime,
        RuntimeError, VerifiedCaller,
    },
};

const METHODS: &[&str] = &[
    "bind_executor",
    "revoke_executor",
    "list_executors",
    "resolve_executor",
];
const EXEC_PLUGIN: &str = "identity_sled";
const EXEC_METHOD: &str = "execute_in_owned_container";
pub(crate) const SDK_PROJECT_ID: &str = "sdk-runtime";
pub(crate) const COGNITIVE_PROJECT_ID: &str = "cognitive-runtime";
const MAX_DELEGATED_OUTPUT_BYTES: u64 = 120 * 1024;

pub(crate) fn supports(plugin: &str, method: &str) -> bool {
    plugin == PLUGIN_NAME && METHODS.contains(&method)
}

fn refused(message: impl Into<String>) -> RuntimeError {
    RuntimeError::before_effect(anyhow::anyhow!(message.into()))
}

fn parse<T: DeserializeOwned>(args: &Value) -> Result<T, RuntimeError> {
    serde_json::from_value(args.clone()).map_err(|error| RuntimeError::before_effect(error.into()))
}

fn validate_text(value: &str, field: &str) -> Result<(), RuntimeError> {
    if value.is_empty() || value.len() > 512 || value.chars().any(char::is_control) {
        return Err(refused(format!("invalid execution delegation {field}")));
    }
    Ok(())
}

fn validate_operation(runtime: &Runtime, operation: &OperationBinding) -> Result<(), RuntimeError> {
    operation.validate().map_err(RuntimeError::before_effect)?;
    let (pinned, declaration) = runtime.pinned_method(&operation.plugin_id, &operation.method)?;
    if pinned.schema_hash != operation.schema_hash
        || declaration.required_capability.as_deref()
            != Some(operation.required_capability.as_str())
    {
        return Err(refused(
            "execution delegation operation differs from its sealed method pin",
        ));
    }
    Ok(())
}

/// An operation must be both allowed for this role and pinned to the live
/// catalog. An agent label or a broader grant on the worker cannot add one.
fn validate_role_operations(
    kind: CanonicalExecutorRole,
    role: &ExecutorDelegationRole,
    now: i64,
) -> Result<(), RuntimeError> {
    role.validate(now).map_err(RuntimeError::before_effect)?;
    if !(1..=256).contains(&role.resource_prefixes.len())
        || !(1..=64).contains(&role.operations.len())
    {
        return Err(refused("executor needs a bounded resource and operation allowlist"));
    }
    if kind == CanonicalExecutorRole::Builder
        && (role.resource_prefixes.iter().any(|prefix| prefix == "/")
            || role.expires_unix_ms.saturating_sub(now) > 90 * 86_400_000)
    {
        return Err(refused("builder must be limited to a clone and at most 90 days"));
    }
    let mut seen = BTreeSet::new();
    for op in &role.operations {
        let pair = (op.plugin_id.as_str(), op.method.as_str());
        if !seen.insert(pair) {
            return Err(refused("duplicate delegated operation"));
        }
        let allowed = match pair {
            (EXEC_PLUGIN, EXEC_METHOD) => kind != CanonicalExecutorRole::Researcher && !role.read_only,
            ("cognitive", "code_search" | "code_context" | "search_blob_vectors" | "schema_read")
            | ("json_render", "list_components" | "get_component_schema" | "get_generator_context"
                | "validate_spec" | "list_catalog" | "get_catalog_entry") => {
                kind == CanonicalExecutorRole::Builder
            }
            ("agents", "search_step") => kind == CanonicalExecutorRole::Builder
                && op.required_capability == "cap.software.agents.search@v1",
            ("dnsresolver", "resolve_hostname" | "resolve_address" | "resolve_record" | "resolve_service") => {
                kind == CanonicalExecutorRole::Researcher
            }
            ("ai_sdk", "generateText") => role.inference.as_ref().is_some_and(|p| &p.operation == op),
            ("jev", "judge") => role.judgment.as_ref().is_some_and(|p| &p.operation == op),
            _ => false,
        };
        if !allowed {
            return Err(refused("sealed operation is outside the executor role"));
        }
    }
    if kind == CanonicalExecutorRole::SdkExecutor && !seen.contains(&(EXEC_PLUGIN, EXEC_METHOD)) {
        return Err(refused("SDK executor requires sealed container execution"));
    }
    if let (Some(provider), Some(judge)) = (&role.inference, &role.judgment) {
        if kind == CanonicalExecutorRole::Builder
            && (provider.profile.provider_reference != "xai.grok_47" || provider.profile.model != "grok-4.7")
        {
            return Err(refused("builder inference requires the approved Grok subscription route"));
        }
        if kind == CanonicalExecutorRole::SdkExecutor
            || !role.operations.contains(&provider.operation)
            || !role.operations.contains(&judge.operation)
            || (provider.operation.plugin_id.as_str(), provider.operation.method.as_str())
                != ("ai_sdk", "generateText")
            || (judge.operation.plugin_id.as_str(), judge.operation.method.as_str())
                != ("jev", "judge")
        {
            return Err(refused("provider and judgment must match their exact allowed operations"));
        }
    }
    Ok(())
}

fn binding(record: &ExecutionDelegationRecord) -> Result<ExecutionDelegationBinding, RuntimeError> {
    if CanonicalExecutorRole::parse(&record.role_id).is_none() {
        return Err(refused("retired or unknown executor role; bind builder explicitly for language tools"));
    }
    let role: ExecutorDelegationRole = serde_json::from_str(&record.role_json)
        .map_err(|_| refused("stored executor role is invalid"))?;
    let allowlist: Vec<OperationBinding> = serde_json::from_str(&record.intent_allowlist_json)
        .map_err(|_| refused("stored executor allowlist is invalid"))?;
    if role.role_id != record.role_id
        || role.version != record.revision
        || role.enabled != record.active
        || role.requestor_principal_id != record.requestor_principal_id
        || role.approved_by != record.requestor_principal_id
        || role.executor_principal_id != record.executor_principal_id
        || role.container_id != record.container_id
        || role.operations != allowlist
    {
        return Err(refused(
            "stored executor role differs from its exact identity binding",
        ));
    }
    Ok(ExecutionDelegationBinding {
        revision: record.revision,
        active: record.active,
        requestor_principal_id: record.requestor_principal_id.clone(),
        requestor_session_id: record.requestor_session_id.clone(),
        requestor_session_genesis: record.requestor_session_genesis.clone(),
        executor_principal_id: record.executor_principal_id.clone(),
        executor_session_id: record.executor_session_id.clone(),
        executor_session_genesis: record.executor_session_genesis.clone(),
        container_id: record.container_id.clone(),
        role,
        intent_allowlist: allowlist,
        owner: DelegationOwnerProof {
            operation_id: record.owner_operation_id.clone(),
            method: record.owner_method.clone(),
            event_id: record.owner_event_id,
            event_hash: record.owner_event_hash.clone(),
        },
    })
}

fn verify_requestor(
    caller: &VerifiedCaller,
    record: &ExecutionDelegationRecord,
) -> Result<(), RuntimeError> {
    if record.requestor_principal_id != caller.principal_id
        || record.requestor_session_id != caller.session_id
        || record.requestor_session_genesis != caller.session_genesis
    {
        return Err(refused("execution delegation requestor scope changed"));
    }
    Ok(())
}

/// Join the stored management-attempt proof to its core-owned terminal proof.
/// A row written by an operation that never completed is not delegation authority.
fn verify_owner_receipt(
    runtime: &Runtime,
    record: &ExecutionDelegationRecord,
) -> Result<(), RuntimeError> {
    let scope = StateScope::Private {
        principal_id: record.requestor_principal_id.clone(),
        session_id: record.requestor_session_id.clone(),
    };
    let events = runtime
        .core()
        .journal_events(&scope, record.owner_event_id, record.owner_event_id)
        .map_err(RuntimeError::before_effect)?;
    let Some(event) = events.first().filter(|_| events.len() == 1) else {
        return Err(refused(
            "execution delegation owner event is absent or ambiguous",
        ));
    };
    let target = format!(
        "/org/opdbus/v1/plugins/{PLUGIN_NAME}:{}",
        record.owner_method
    );
    if event.event_hash != record.owner_event_hash
        || event.actor_id != record.requestor_principal_id
        || event.plugin_id != PLUGIN_NAME
        || event.capability_id != MANAGE_CAPABILITY
        || event.target != target
    {
        return Err(refused("execution delegation owner event changed"));
    }
    let control = runtime
        .core()
        .execution_control_latest(&scope, &record.owner_operation_id)
        .map_err(RuntimeError::before_effect)?
        .ok_or_else(|| refused("execution delegation owner receipt is absent"))?;
    let proof = control
        .proof
        .as_ref()
        .ok_or_else(|| refused("execution delegation owner proof is absent"))?;
    proof
        .validate(&record.owner_operation_id)
        .map_err(RuntimeError::before_effect)?;
    if control.status != ExecutionStatus::Completed
        || control.context.tool_name != format!("{PLUGIN_NAME}.{}", record.owner_method)
        || control.context.executor_principal_id.as_deref()
            != Some(record.requestor_principal_id.as_str())
        || control.context.executor_session_id.as_deref()
            != Some(record.requestor_session_id.as_str())
        || proof.attempt.event_id != record.owner_event_id
        || proof.attempt.event_hash != record.owner_event_hash
        || proof.terminal.is_none()
    {
        return Err(refused(
            "execution delegation owner receipt is not a completed exact match",
        ));
    }
    Ok(())
}

async fn records(
    runtime: &Runtime,
    caller: &VerifiedCaller,
) -> Result<Vec<ExecutionDelegationRecord>, RuntimeError> {
    let store = runtime.identity_store().clone();
    let principal = caller.principal_id.clone();
    let session = caller.session_id.clone();
    let rows = tokio::task::spawn_blocking(move || {
        store.list_execution_delegations(&principal, &session, None, 256)
    })
    .await??;
    for row in &rows {
        verify_requestor(caller, row)?;
    }
    Ok(rows)
}

fn state(total: usize, active: usize) -> BackendStateUpdate {
    BackendStateUpdate::Fields(json!({
        "status": "active",
        "binding_count": total as u64,
        "active_count": active as u64,
    }))
}

fn outcome(caller: &VerifiedCaller, result: Value, update: BackendStateUpdate) -> BackendOutcome {
    BackendOutcome {
        result,
        state: update,
        scope: caller.private_scope(),
        additional: Vec::new(),
        guard: None,
    }
}

async fn authorize_executor(
    runtime: &Runtime,
    executor: &VerifiedCaller,
    operations: &[OperationBinding],
) -> Result<(), RuntimeError> {
    for operation in operations {
        validate_operation(runtime, operation)?;
        runtime
            .authorize_nested(executor, &operation.plugin_id, &operation.method)
            .await?;
    }
    Ok(())
}

async fn bind_executor(
    ctx: &BackendContext<'_>,
    args: &Value,
) -> Result<BackendOutcome, RuntimeError> {
    let input: BindExecutorInput = parse(args)?;
    validate_text(&input.project_id, "project")?;
    let now = chrono::Utc::now().timestamp_millis();
    if input.executor_principal_id == ctx.caller.principal_id
        || input.executor_session_id == ctx.caller.session_id
    {
        return Err(refused("requestor cannot bind itself as an executor"));
    }
    let executor = ctx
        .runtime
        .resolve_executor(
            ctx.caller,
            &input.executor_principal_id,
            &input.container_id,
        )
        .await?;
    if executor.session_id != input.executor_session_id {
        return Err(refused(
            "executor session differs from the committed container identity",
        ));
    }
    // Include a coupled provider pair in the exact intent pins. Neither
    // operation may be requested separately with different authority.
    let mut operations = input.operations;
    for pin in input.inference.as_ref().map(|p| &p.operation)
        .into_iter().chain(input.judgment.as_ref().map(|p| &p.operation))
    {
        if !operations.contains(pin) {
            operations.push(pin.clone());
        }
    }

    let previous = records(ctx.runtime, ctx.caller).await?;
    let existing = previous
        .iter()
        .find(|row| row.role_id == input.role.as_str());
    if previous.iter().any(|row| {
        row.active
            && row.role_id != input.role.as_str()
            && (row.executor_principal_id == executor.principal_id
                || row.executor_session_id == executor.session_id
                || row.container_id == input.container_id)
    }) {
        return Err(refused(
            "each canonical executor role requires a distinct committed identity",
        ));
    }
    if let Some(row) = existing {
        verify_owner_receipt(ctx.runtime, row)?;
    }
    let revision = input
        .expected_revision
        .checked_add(1)
        .ok_or_else(|| refused("execution delegation revision exhausted"))?;
    let role = ExecutorDelegationRole {
        role_id: input.role.as_str().into(),
        version: revision,
        enabled: true,
        executor_principal_id: executor.principal_id.clone(),
        container_id: input.container_id,
        requestor_principal_id: ctx.caller.principal_id.clone(),
        project_id: input.project_id,
        resource_prefixes: input.resource_prefixes,
        read_only: input.read_only,
        operations,
        inference: input.inference,
        judgment: input.judgment,
        expires_unix_ms: input.expires_unix_ms,
        budget: input.budget,
        disclose_result: input.disclose_result,
        approved_by: ctx.caller.principal_id.clone(),
    };
    validate_role_operations(input.role, &role, now)?;
    authorize_executor(ctx.runtime, &executor, &role.operations).await?;
    revalidate_authority(ctx.caller, &executor, &role).await?;
    let row = ExecutionDelegationRecord {
        requestor_principal_id: ctx.caller.principal_id.clone(),
        requestor_session_id: ctx.caller.session_id.clone(),
        role_id: role.role_id.clone(),
        revision,
        requestor_session_genesis: ctx.caller.session_genesis.clone(),
        executor_principal_id: executor.principal_id.clone(),
        executor_session_id: executor.session_id.clone(),
        executor_session_genesis: executor.session_genesis.clone(),
        container_id: role.container_id.clone(),
        role_json: serde_json::to_string(&role)?,
        intent_allowlist_json: serde_json::to_string(&role.operations)?,
        active: true,
        owner_operation_id: ctx.operation_id.to_string(),
        owner_method: "bind_executor".into(),
        owner_event_id: ctx.request_event_id,
        owner_event_hash: ctx.request_event_hash.clone(),
        updated_at: now,
    };
    let store = ctx.runtime.identity_store().clone();
    let expected = input.expected_revision;
    let committed =
        tokio::task::spawn_blocking(move || store.put_execution_delegation(&row, expected))
            .await??;
    let binding = binding(&committed)?;
    let total = previous.len() + if existing.is_none() { 1 } else { 0 };
    let active = previous.iter().filter(|row| row.active).count()
        + if existing.is_none_or(|row| !row.active) {
            1
        } else {
            0
        };
    Ok(outcome(
        ctx.caller,
        serde_json::to_value(BindExecutorOutput { binding })?,
        state(total, active),
    ))
}

async fn revoke_executor(
    ctx: &BackendContext<'_>,
    args: &Value,
) -> Result<BackendOutcome, RuntimeError> {
    let input: RevokeExecutorInput = parse(args)?;
    let previous = records(ctx.runtime, ctx.caller).await?;
    let mut row = previous
        .iter()
        .find(|row| row.role_id == input.role.as_str())
        .cloned()
        .ok_or_else(|| refused("no execution delegation is bound for the requested role"))?;
    verify_owner_receipt(ctx.runtime, &row)?;
    if !row.active || row.revision != input.expected_revision {
        return Err(refused(
            "execution delegation revision conflict or already revoked",
        ));
    }
    let mut role: ExecutorDelegationRole = serde_json::from_str(&row.role_json)
        .map_err(|_| refused("stored executor role is invalid"))?;
    row.revision = row
        .revision
        .checked_add(1)
        .ok_or_else(|| refused("execution delegation revision exhausted"))?;
    row.active = false;
    role.version = row.revision;
    role.enabled = false;
    row.role_json = serde_json::to_string(&role)?;
    row.owner_operation_id = ctx.operation_id.to_string();
    row.owner_method = "revoke_executor".into();
    row.owner_event_id = ctx.request_event_id;
    row.owner_event_hash = ctx.request_event_hash.clone();
    row.updated_at = chrono::Utc::now().timestamp_millis();
    let store = ctx.runtime.identity_store().clone();
    let expected = input.expected_revision;
    let committed =
        tokio::task::spawn_blocking(move || store.put_execution_delegation(&row, expected))
            .await??;
    let binding = binding(&committed)?;
    let active = previous.iter().filter(|row| row.active).count() - 1;
    Ok(outcome(
        ctx.caller,
        serde_json::to_value(RevokeExecutorOutput { binding })?,
        state(previous.len(), active),
    ))
}

async fn list_executors(
    ctx: &BackendContext<'_>,
    args: &Value,
) -> Result<BackendOutcome, RuntimeError> {
    let input: ListExecutorsInput = parse(args)?;
    if input.limit == 0 || input.limit > 256 {
        return Err(refused("execution delegation page limit must be 1..=256"));
    }
    let store = ctx.runtime.identity_store().clone();
    let principal = ctx.caller.principal_id.clone();
    let session = ctx.caller.session_id.clone();
    let after = input.after_role.map(|role| role.as_str().to_owned());
    let limit = usize::from(input.limit);
    let fetch = limit.saturating_add(1).min(256);
    let mut rows = tokio::task::spawn_blocking(move || {
        store.list_execution_delegations(&principal, &session, after.as_deref(), fetch)
    })
    .await??;
    let truncated = rows.len() > limit;
    rows.truncate(limit);
    let mut bindings = Vec::with_capacity(rows.len());
    for row in &rows {
        verify_requestor(ctx.caller, row)?;
        verify_owner_receipt(ctx.runtime, row)?;
        bindings.push(binding(row)?);
    }
    Ok(outcome(
        ctx.caller,
        serde_json::to_value(ListExecutorsOutput {
            bindings,
            truncated,
        })?,
        BackendStateUpdate::Unchanged,
    ))
}

async fn read_role(
    runtime: &Runtime,
    caller: &VerifiedCaller,
    role: CanonicalExecutorRole,
) -> Result<ExecutionDelegationRecord, RuntimeError> {
    let store = runtime.identity_store().clone();
    let principal = caller.principal_id.clone();
    let session = caller.session_id.clone();
    let role_id = role.as_str().to_owned();
    let row = tokio::task::spawn_blocking(move || {
        store.read_execution_delegation(&principal, &session, &role_id)
    })
    .await??
    .ok_or_else(|| refused("no execution delegation is bound for the requested role"))?;
    verify_requestor(caller, &row)?;
    Ok(row)
}

/// Recheck after potentially slow grant lookups, both on submission and on
/// each effect/disclosure checkpoint. An old receipt alone is not authority.
async fn revalidate_authority(
    requestor: &VerifiedCaller,
    executor: &VerifiedCaller,
    role: &ExecutorDelegationRole,
) -> Result<(), RuntimeError> {
    executor.authority.revalidate().await?;
    requestor.authority.revalidate().await?;
    role.validate(chrono::Utc::now().timestamp_millis())
        .map_err(RuntimeError::before_effect)
}

async fn current_binding(
    runtime: &Runtime,
    requestor: &VerifiedCaller,
    kind: CanonicalExecutorRole,
) -> Result<(ExecutionDelegationBinding, VerifiedCaller), RuntimeError> {
    requestor.authority.revalidate().await
        .map_err(|_| refused("execution delegation requestor authority expired"))?;
    let row = read_role(runtime, requestor, kind).await?;
    verify_owner_receipt(runtime, &row)?;
    let binding = binding(&row)?;
    if !binding.active || row.owner_method != "bind_executor" || binding.role.role_id != kind.as_str() {
        return Err(refused("execution delegation is revoked or differs from the requested role"));
    }
    validate_role_operations(kind, &binding.role, chrono::Utc::now().timestamp_millis())?;
    let executor = runtime.resolve_executor(
        requestor, &binding.executor_principal_id, &binding.container_id,
    ).await?;
    if executor.session_id != binding.executor_session_id
        || executor.session_genesis != binding.executor_session_genesis
    {
        return Err(refused("committed executor session or genesis changed"));
    }
    Ok((binding, executor))
}

#[allow(dead_code)]
pub(crate) struct ResolvedExecutionDelegation {
    pub binding: ExecutionDelegationBinding,
    pub executor: VerifiedCaller,
    pub operation: OperationBinding,
}

/// Resolve one exact allowlisted intent and re-prove the executor's current
/// committed container identity and grant immediately before use.
#[allow(dead_code)]
pub(crate) async fn resolve_binding(
    runtime: &Runtime,
    requestor: &VerifiedCaller,
    input: &ResolveExecutorInput,
) -> Result<ResolvedExecutionDelegation, RuntimeError> {
    // A numeric search or model call must not invent a repository access.
    if input.resources.is_empty() && matches!(
        (input.plugin_id.as_str(), input.method.as_str()),
        (EXEC_PLUGIN, EXEC_METHOD) | ("cognitive", "code_search" | "code_context")
    ) {
        return Err(refused("repository execution requires an explicit resource"));
    }
    if input.read_only && input.plugin_id == EXEC_PLUGIN && input.method == EXEC_METHOD {
        return Err(refused("a container command is never a read-only delegation"));
    }
    let (binding, executor) = current_binding(runtime, requestor, input.role).await?;
    let operation = binding.intent_allowlist.iter()
        .find(|op| op.plugin_id == input.plugin_id && op.method == input.method)
        .ok_or_else(|| refused("requested execution intent is not allowlisted"))?
        .clone();
    validate_operation(runtime, &operation)?;
    let intent = IntentSpec {
        goal: format!("{}.{}", input.plugin_id, input.method),
        desired_output_contract: Value::Null,
        success_evidence: vec![operation.schema_hash.clone()],
        project_id: input.project_id.clone(),
        resources: input.resources.clone(),
        read_only: input.read_only,
        constraints: Vec::new(),
        dependencies: Vec::new(),
        budget: input.budget.clone(),
        source_refs: Vec::new(),
    };
    binding
        .role
        .permits_intent(
            &requestor.principal_id,
            &intent,
            chrono::Utc::now().timestamp_millis(),
        )
        .map_err(RuntimeError::before_effect)?;
    runtime
        .authorize_nested(&executor, &operation.plugin_id, &operation.method)
        .await?;
    revalidate_authority(requestor, &executor, &binding.role).await?;
    Ok(ResolvedExecutionDelegation {
        binding,
        executor,
        operation,
    })
}

/// Resolve the current owner-proven role binding without selecting an intent.
pub(crate) async fn resolve_role_binding(
    runtime: &Runtime,
    requestor: &VerifiedCaller,
    role: CanonicalExecutorRole,
) -> Result<ExecutionDelegationBinding, RuntimeError> {
    let (binding, executor) = current_binding(runtime, requestor, role).await?;
    // Metadata alone is not permission. resolve_binding checks the selected
    // sealed pin and live grant; a reasoning-only request needs no shell.
    revalidate_authority(requestor, &executor, &binding.role).await?;
    Ok(binding)
}

fn delegated_budget(timeout_secs: u64) -> Result<RunBudget, RuntimeError> {
    if !(1..=3600).contains(&timeout_secs) {
        return Err(refused("delegated execution timeout must be 1..=3600 seconds"));
    }
    let duration_ms = timeout_secs
        .checked_add(30)
        .and_then(|seconds| seconds.checked_mul(1000))
        .and_then(|millis| i64::try_from(millis).ok())
        .ok_or_else(|| refused("delegated execution deadline overflow"))?;
    let deadline_unix_ms = chrono::Utc::now()
        .timestamp_millis()
        .checked_add(duration_ms)
        .ok_or_else(|| refused("delegated execution deadline overflow"))?;
    Ok(RunBudget {
        max_context_bytes: 128 * 1024,
        reserved_output_bytes: MAX_DELEGATED_OUTPUT_BYTES,
        reserved_tool_bytes: 4 * 1024,
        max_output_tokens: 32_768,
        max_cost_microunits: 1,
        max_tool_calls: 1,
        max_transitions: 1,
        deadline_unix_ms,
    })
}

pub(crate) fn bounded_child_command(
    command: Vec<String>,
    working_directory: Option<&str>,
    timeout_secs: u64,
) -> Result<Vec<String>, RuntimeError> {
    if !(1..=3600).contains(&timeout_secs) {
        return Err(refused("delegated execution timeout must be 1..=3600 seconds"));
    }
    if command.first().is_none_or(|program| program.is_empty() || program.starts_with('-') || program.contains('=')) {
        return Err(refused("delegated execution requires an unambiguous command"));
    }
    let mut child = vec![
        "/usr/bin/timeout".to_owned(),
        "--signal=KILL".to_owned(),
        "--kill-after=5s".to_owned(),
        format!("{timeout_secs}s"),
    ];
    if let Some(directory) = working_directory {
        op_agents::recipes::validate_resource_selector(directory)
            .map_err(RuntimeError::before_effect)?;
        child.push("/usr/bin/env".to_owned());
        child.push(format!("--chdir={directory}"));
    }
    child.extend(command);
    if child.len() > 128
        || child.iter().any(|argument| {
            argument.is_empty() || argument.len() > 16_384 || argument.contains('\0')
        })
        || serde_json::to_vec(&child)?.len() > 60_000
    {
        return Err(refused(
            "delegated execution argv exceeds the sealed identity contract",
        ));
    }
    Ok(child)
}

fn binding_digest(binding: &ExecutionDelegationBinding) -> Result<String, RuntimeError> {
    BridgeCore::method_value_digest(&serde_json::to_value(binding)?)
        .map_err(RuntimeError::before_effect)
}

#[derive(Clone)]
struct DelegatedExecutionCheckpoint {
    requestor: VerifiedCaller,
    intent: ResolveExecutorInput,
    binding_digest: String,
    operation: OperationBinding,
    child_operation_id: Uuid,
    arguments_digest: String,
    executor_principal_id: String,
    executor_session_id: String,
    executor_session_genesis: String,
    attribution: DelegationAttribution,
    max_output_bytes: u64,
}

impl DelegatedExecutionCheckpoint {
    fn validate_output(
        &self,
        target: &CheckpointTarget,
        result: &Value,
        receipt: &MethodExecutionReceipt,
    ) -> Result<ExecuteInOwnedContainerOutput, RuntimeError> {
        receipt
            .validate_attribution(EXEC_PLUGIN, EXEC_METHOD)
            .map_err(RuntimeError::unknown)?;
        if receipt.operation_id != self.child_operation_id.to_string()
            || receipt.result != *result
            || target.operation_id != self.child_operation_id
            || target.plugin_id != EXEC_PLUGIN
            || target.method != EXEC_METHOD
            || target.schema_hash != self.operation.schema_hash
            || target.arguments_digest != self.arguments_digest
            || target.attribution.as_ref() != Some(&self.attribution)
        {
            return Err(RuntimeError::unknown(anyhow::anyhow!(
                "delegated execution receipt, target, or attribution changed"
            )));
        }
        self.validate_completed(result, receipt)
    }

    fn validate_completed(
        &self,
        result: &Value,
        receipt: &MethodExecutionReceipt,
    ) -> Result<ExecuteInOwnedContainerOutput, RuntimeError> {
        receipt
            .validate_attribution(EXEC_PLUGIN, EXEC_METHOD)
            .map_err(RuntimeError::unknown)?;
        if receipt.operation_id != self.child_operation_id.to_string()
            || receipt.result != *result
        {
            return Err(RuntimeError::unknown(anyhow::anyhow!(
                "delegated execution receipt changed"
            )));
        }
        let output: ExecuteInOwnedContainerOutput = serde_json::from_value(result.clone())
            .map_err(|error| RuntimeError::unknown(error.into()))?;
        let output_bytes = output
            .stdout_bytes
            .checked_add(output.stderr_bytes)
            .ok_or_else(|| {
                RuntimeError::unknown(anyhow::anyhow!("delegated output byte count overflow"))
            })?;
        if output.operation_id != self.child_operation_id.to_string()
            || output.session_id != self.executor_session_id
            || Uuid::parse_str(&output.native_uuid)
                .map(|uuid| uuid.to_string())
                .ok()
                .as_deref()
                != Some(output.native_uuid.as_str())
            || output.replayed
            || output.stdout_truncated
            || output.stderr_truncated
            || output.stdout_bytes != output.stdout.len() as u64
            || output.stderr_bytes != output.stderr.len() as u64
            || output_bytes > self.max_output_bytes
        {
            return Err(RuntimeError::unknown(anyhow::anyhow!(
                "delegated execution result identity or output bound changed"
            )));
        }
        Ok(output)
    }
}

#[async_trait::async_trait]
impl CheckpointEvidenceOwner for DelegatedExecutionCheckpoint {
    async fn revalidate_binding(
        &self,
        runtime: &Runtime,
        caller: &VerifiedCaller,
        target: &CheckpointTarget,
        _stage: CheckpointStage,
    ) -> Result<(), RuntimeError> {
        if caller.principal_id != self.executor_principal_id
            || caller.session_id != self.executor_session_id
            || caller.session_genesis != self.executor_session_genesis
            || target.operation_id != self.child_operation_id
            || target.plugin_id != EXEC_PLUGIN
            || target.method != EXEC_METHOD
            || target.schema_hash != self.operation.schema_hash
            || target.arguments_digest != self.arguments_digest
            || target.attribution.as_ref() != Some(&self.attribution)
        {
            return Err(RuntimeError::denied(
                "delegated execution checkpoint differs from its exact executor binding",
            ));
        }
        let resolved = resolve_binding(runtime, &self.requestor, &self.intent).await?;
        if resolved.operation != self.operation
            || resolved.executor.principal_id != self.executor_principal_id
            || resolved.executor.session_id != self.executor_session_id
            || resolved.executor.session_genesis != self.executor_session_genesis
            || !resolved.binding.role.disclose_result
            || binding_digest(&resolved.binding)? != self.binding_digest
        {
            return Err(RuntimeError::denied(
                "delegated execution binding changed before result disclosure",
            ));
        }
        Ok(())
    }

    async fn revalidate_provider_binding(
        &self,
        _runtime: &Runtime,
        _caller: &VerifiedCaller,
        _target: &CheckpointTarget,
        _profile: &op_agents::inference::NativeProviderProfile,
    ) -> Result<(), RuntimeError> {
        Err(RuntimeError::denied(
            "delegated process execution cannot select a model provider",
        ))
    }

    async fn capture_completed(
        &self,
        _runtime: &Runtime,
        _caller: &VerifiedCaller,
        target: &CheckpointTarget,
        result: &Value,
        receipt: &MethodExecutionReceipt,
    ) -> Result<(), RuntimeError> {
        self.validate_output(target, result, receipt).map(|_| ())
    }

    async fn validate_committed_judgment(
        &self,
        _runtime: &Runtime,
        _caller: &VerifiedCaller,
        _target: &CheckpointTarget,
        _stage: CheckpointStage,
    ) -> Result<(), RuntimeError> {
        Err(RuntimeError::denied(
            "delegated process execution uses deterministic receipt grounding",
        ))
    }

    async fn ground_response(
        &self,
        _runtime: &Runtime,
        _caller: &VerifiedCaller,
        target: &CheckpointTarget,
        result: &Value,
        receipt: &MethodExecutionReceipt,
    ) -> Result<GroundedOutcome, RuntimeError> {
        let output = self.validate_output(target, result, receipt)?;
        Ok(if output.exit_code == 0 {
            GroundedOutcome::Succeeded
        } else {
            GroundedOutcome::DomainFailed
        })
    }
}

pub(crate) struct DelegatedProcessOutput {
    pub output: ExecuteInOwnedContainerOutput,
    pub receipt: MethodExecutionReceipt,
    pub attribution: DelegationAttribution,
}

/// Execute one bounded argv only through the exact committed executor identity's
/// own mounted namespace. The requestor root is released one-way immediately
/// before the child call; no execution gate or caller credentials cross it.
/// `agent_id` only labels the ledger entry; a call without one keeps the label
/// of the delegated operation it runs under.
pub(crate) async fn execute_command(
    ctx: &BackendContext<'_>,
    role: CanonicalExecutorRole,
    agent_id: Option<&str>,
    project_id: &str,
    resource: &str,
    read_only: bool,
    command: Vec<String>,
    working_directory: Option<&str>,
    timeout_secs: u64,
) -> Result<DelegatedProcessOutput, RuntimeError> {
    validate_text(project_id, "project")?;
    op_agents::recipes::validate_resource_selector(resource)
        .map_err(RuntimeError::before_effect)?;
    let budget = delegated_budget(timeout_secs)?;
    let mut resources = vec![resource.to_owned()];
    if let Some(directory) = working_directory.filter(|directory| *directory != resource) {
        resources.push(directory.to_owned());
    }
    let intent = ResolveExecutorInput {
        role,
        plugin_id: EXEC_PLUGIN.to_owned(),
        method: EXEC_METHOD.to_owned(),
        project_id: project_id.to_owned(),
        resources,
        read_only,
        budget: budget.clone(),
    };
    let resolved = resolve_binding(ctx.runtime, ctx.caller, &intent).await?;
    if !resolved.binding.role.disclose_result {
        return Err(RuntimeError::denied(
            "delegated executor binding does not permit result disclosure",
        ));
    }

    let child_operation_id = Uuid::new_v4();
    let command = bounded_child_command(command, working_directory, timeout_secs)?;
    let input = ExecuteInOwnedContainerInput {
        operation_id: child_operation_id.to_string(),
        session_id: resolved.executor.session_id.clone(),
        command,
    };
    let arguments = serde_json::to_value(&input)?;
    let arguments_digest = BridgeCore::method_value_digest(&arguments)
        .map_err(RuntimeError::before_effect)?;
    let attribution = DelegationAttribution {
        requestor_principal_id: ctx.caller.principal_id.clone(),
        requestor_session_id: ctx.caller.session_id.clone(),
        requestor_session_genesis: ctx.caller.session_genesis.clone(),
        executor_principal_id: resolved.executor.principal_id.clone(),
        executor_session_id: resolved.executor.session_id.clone(),
        executor_session_genesis: resolved.executor.session_genesis.clone(),
        policy_id: format!("execution-delegation:{}", role.as_str()),
        policy_revision: resolved.binding.revision,
        run_id: ctx.operation_id.to_string(),
        task_id: format!(
            "{}.{}",
            ctx.checkpoint_target.plugin_id, ctx.checkpoint_target.method
        ),
        attempt_id: child_operation_id.to_string(),
        root_id: ctx
            .checkpoint_target
            .attribution
            .as_ref()
            .map(|attribution| attribution.root_id.clone())
            .unwrap_or_else(|| ctx.operation_id.to_string()),
        agent_id: agent_id.map(str::to_owned).or_else(|| {
            ctx.checkpoint_target
                .attribution
                .as_ref()
                .and_then(|attribution| attribution.agent_id.clone())
        }),
    };
    let owner = DelegatedExecutionCheckpoint {
        requestor: ctx.caller.for_background(),
        intent,
        binding_digest: binding_digest(&resolved.binding)?,
        operation: resolved.operation,
        child_operation_id,
        arguments_digest,
        executor_principal_id: resolved.executor.principal_id.clone(),
        executor_session_id: resolved.executor.session_id.clone(),
        executor_session_genesis: resolved.executor.session_genesis.clone(),
        attribution: attribution.clone(),
        max_output_bytes: budget.reserved_output_bytes,
    };
    let checkpoint = CallCheckpoint {
        policy: CheckpointPolicy::DeterministicOnly,
        class: CallClass::AgentFinal,
        native_agent_alias: None,
        attribution: attribution.clone(),
        owner: Arc::new(owner.clone()),
    };
    let mut executor = resolved.executor;
    executor.set_parent_operation_id(ctx.operation_id);

    // This is the irreversible cutover: every check above is pre-effect. From
    // here the requestor can no longer dispatch a native effect in its root.
    let _released = ctx
        .runtime
        .release_ancestor_root_for_delegation(ctx.caller, child_operation_id)?;
    let completed = ctx
        .runtime
        .invoke_fuse_with_checkpoint(
            &executor,
            EXEC_PLUGIN,
            EXEC_METHOD,
            arguments,
            child_operation_id,
            checkpoint,
        )
        .await?;
    let grounded = ctx.runtime.grounded_outcome(&completed).await?;
    let output = owner.validate_completed(&completed.result, &completed.receipt)?;
    let expected = if output.exit_code == 0 {
        GroundedOutcome::Succeeded
    } else {
        GroundedOutcome::DomainFailed
    };
    if grounded != expected {
        return Err(RuntimeError::unknown(anyhow::anyhow!(
            "delegated execution process status differs from its grounded receipt"
        )));
    }
    Ok(DelegatedProcessOutput {
        output,
        receipt: completed.receipt,
        attribution,
    })
}

async fn resolve_executor(
    ctx: &BackendContext<'_>,
    args: &Value,
) -> Result<BackendOutcome, RuntimeError> {
    let input: ResolveExecutorInput = parse(args)?;
    let resolved = resolve_binding(ctx.runtime, ctx.caller, &input).await?;
    Ok(outcome(
        ctx.caller,
        serde_json::to_value(ResolveExecutorOutput {
            binding: resolved.binding,
        })?,
        BackendStateUpdate::Unchanged,
    ))
}

pub(crate) async fn dispatch(
    ctx: &BackendContext<'_>,
    method: &str,
    args: &Value,
) -> Result<BackendOutcome, RuntimeError> {
    ctx.caller
        .authority
        .revalidate()
        .await
        .map_err(|_| refused("execution delegation requestor authority expired"))?;
    match method {
        "bind_executor" => bind_executor(ctx, args).await,
        "revoke_executor" => revoke_executor(ctx, args).await,
        "list_executors" => list_executors(ctx, args).await,
        "resolve_executor" => resolve_executor(ctx, args).await,
        _ => Err(RuntimeError::unsupported_before_effect(
            "execution delegation method is not retained",
        )),
    }
}
