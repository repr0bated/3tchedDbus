//! Scoped Cozo materialization for workflow object graphs, runs, checkpoints,
//! workflow activity and agent activity. BridgeCore remains the sole effect and
//! acceptance authority; these relations are a durable, queryable projection
//! that can be rebuilt from authoritative core orchestration records.
use super::*;
use schemars::JsonSchema;
use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;

pub const ORCHESTRATION_MAX_PAGE: usize = 256;
pub const ORCHESTRATION_MAX_RECORD_BYTES: usize = 128 * 1024;
pub const ORCHESTRATION_MAX_DETAIL_BYTES: usize = 16 * 1024;
pub const ORCHESTRATION_MAX_ID_BYTES: usize = 512;

#[derive(Debug, Clone, Serialize, Deserialize, JsonSchema, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct OrchestrationScope {
    pub principal_id: String,
    pub session_id: String,
    pub session_genesis: String,
}

#[derive(Debug, Clone, Serialize, Deserialize, JsonSchema, PartialEq)]
#[serde(deny_unknown_fields)]
pub struct AgentActivityRow {
    pub scope: OrchestrationScope,
    pub agent_id: String,
    pub sequence: u64,
    pub kind: String,
    pub workstack_id: Option<String>,
    pub run_id: Option<String>,
    pub task_id: Option<String>,
    pub message_id: Option<String>,
    pub operation_id: Option<String>,
    pub step_digest: Option<String>,
    pub input_digest: Option<String>,
    pub status: String,
    pub detail: Value,
    pub created_at: String,
}

#[derive(Debug, Clone, Serialize, Deserialize, JsonSchema, PartialEq)]
#[serde(deny_unknown_fields)]
pub struct ObjectGraphNodeRow {
    pub scope: OrchestrationScope,
    pub workflow_id: String,
    pub version: u64,
    pub node_id: String,
    pub plugin_id: String,
    pub object_path: String,
    pub schema_hash: String,
    pub schema_version: String,
    pub policy_revision: u64,
    pub binding_kind: String,
    pub binding_json: String,
    pub input_ports_json: String,
    pub output_ports_json: String,
    pub arguments_json: String,
    pub condition_json: Option<String>,
    pub checkpoint_json: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize, JsonSchema, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct ObjectGraphEdgeRow {
    pub scope: OrchestrationScope,
    pub workflow_id: String,
    pub version: u64,
    pub from_node: String,
    pub from_port: String,
    pub to_node: String,
    pub to_port: String,
    pub expected_contract_digest: String,
}

#[derive(Debug, Clone, Serialize, Deserialize, JsonSchema, PartialEq)]
#[serde(deny_unknown_fields)]
pub struct StoredObjectWorkflow {
    pub scope: OrchestrationScope,
    pub workflow_id: String,
    pub version: u64,
    pub name: String,
    pub description: String,
    pub status: String,
    pub content_digest: String,
    pub lead_agent_json: String,
    pub component: String,
    pub catalog_revision: String,
    pub policy_revision: u64,
    pub body_json: String,
    pub revision: u64,
    pub updated_at: String,
}

#[derive(Debug, Clone, Serialize, Deserialize, JsonSchema, PartialEq)]
#[serde(deny_unknown_fields)]
pub struct StoredWorkflowRun {
    pub scope: OrchestrationScope,
    pub run_id: String,
    pub workflow_id: String,
    pub workflow_version: u64,
    pub content_digest: String,
    pub status: String,
    pub revision: u64,
    pub lead_agent_json: String,
    pub body_json: String,
    pub owner_epoch: String,
    pub accepted_at: String,
    pub updated_at: String,
}

#[derive(Debug, Clone, Serialize, Deserialize, JsonSchema, PartialEq)]
#[serde(deny_unknown_fields)]
pub struct StoredPendingCheckpoint {
    pub scope: OrchestrationScope,
    pub checkpoint_id: String,
    pub run_id: String,
    pub workflow_id: String,
    pub node_id: String,
    pub status: String,
    pub revision: u64,
    pub body_json: String,
    pub created_at: String,
    pub updated_at: String,
}

#[derive(Debug, Clone, Serialize, Deserialize, JsonSchema, PartialEq)]
#[serde(deny_unknown_fields)]
pub struct WorkflowActivityRow {
    pub scope: OrchestrationScope,
    pub workflow_id: String,
    pub run_id: String,
    pub task_id: Option<String>,
    pub node_id: Option<String>,
    pub sequence: u64,
    pub kind: String,
    pub status: String,
    pub operation_id: Option<String>,
    pub receipt_ref_json: Option<String>,
    pub detail_json: String,
    pub created_at: String,
}

/// One unit reservation against a root request's shared 64-unit budget.
#[derive(Debug, Clone, Serialize, Deserialize, JsonSchema, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct RootBudgetReservation {
    pub reservation_id: String,
    pub root_id: String,
    pub domain: String,
    pub asks: u32,
    pub tasks: u32,
    pub nodes: u32,
    pub total_after: u32,
    pub remaining: u32,
    pub created_at: String,
}

#[derive(Debug, Clone, Serialize, Deserialize, JsonSchema, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct RootBudgetDomainUsage {
    pub domain: String,
    pub asks: u32,
    pub tasks: u32,
    pub nodes: u32,
    /// Units durably committed/dispatched for this domain.
    pub committed: u32,
    /// Units currently reserved but not yet committed or released.
    pub reserved: u32,
}

#[derive(Debug, Clone, Serialize, Deserialize, JsonSchema, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct RootBudgetView {
    pub root_id: String,
    pub total_asks_tasks_nodes: u32,
    pub reserved_asks_tasks_nodes: u32,
    pub remaining: u32,
    pub per_domain: BTreeMap<String, RootBudgetDomainUsage>,
}

/// One of the 64 global working-agent leases, held through model calls.
#[derive(Debug, Clone, Serialize, Deserialize, JsonSchema, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct SlotLease {
    pub lease_id: String,
    pub kind: String,
    pub owner_id: String,
    pub acquired_at: String,
    pub expires_at: String,
    pub ttl_seconds: u64,
}

pub const ORCHESTRATION_ROOT_BUDGET_MAX: u32 = 64;
pub const ORCHESTRATION_AGENT_SLOT_MAX: u32 = 64;
const SLOT_SCOPE_KEY: &str = "global";
const MAX_SLOT_TTL_SECONDS: u64 = 86_400;

static SLOT_LEASE_COUNTER: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);

fn err(message: impl Into<String>) -> CozoError {
    CozoError::Other(message.into())
}

fn validate_text(field: &str, value: &str, max: usize) -> Result<(), CozoError> {
    if value.is_empty()
        || value.len() > max
        || value.trim() != value
        || value.chars().any(char::is_control)
    {
        return Err(err(format!("invalid orchestration {field}")));
    }
    Ok(())
}

fn validate_optional_id(field: &str, value: &Option<String>) -> Result<(), CozoError> {
    if let Some(value) = value {
        validate_text(field, value, ORCHESTRATION_MAX_ID_BYTES)?;
    }
    Ok(())
}

fn validate_digest(field: &str, value: &Option<String>) -> Result<(), CozoError> {
    if let Some(value) = value {
        if value.len() != 64
            || !value.bytes().all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
        {
            return Err(err(format!("invalid orchestration {field} digest")));
        }
    }
    Ok(())
}

fn validate_timestamp(field: &str, value: &str) -> Result<(), CozoError> {
    if chrono::DateTime::parse_from_rfc3339(value).is_err() {
        return Err(err(format!("invalid orchestration {field} timestamp")));
    }
    Ok(())
}

fn validate_scope(scope: &OrchestrationScope) -> Result<(), CozoError> {
    validate_text("principal", &scope.principal_id, 512)?;
    validate_text("session", &scope.session_id, 256)?;
    validate_text("session genesis", &scope.session_genesis, 512)
}

fn validate_json_bytes(field: &str, value: &str, max: usize) -> Result<(), CozoError> {
    if value.is_empty() || value.len() > max {
        return Err(err(format!("invalid orchestration {field} size")));
    }
    serde_json::from_str::<Value>(value)
        .map_err(|_| err(format!("invalid orchestration {field} JSON")))?;
    Ok(())
}

fn validate_optional_json_bytes(
    field: &str,
    value: &Option<String>,
    max: usize,
) -> Result<(), CozoError> {
    if let Some(value) = value {
        validate_json_bytes(field, value, max)?;
    }
    Ok(())
}

fn validate_agent_activity(row: &AgentActivityRow) -> Result<(), CozoError> {
    validate_scope(&row.scope)?;
    validate_text("agent id", &row.agent_id, 256)?;
    if row.sequence == 0 || row.sequence > i64::MAX as u64 {
        return Err(err("invalid orchestration agent activity sequence"));
    }
    validate_text("activity kind", &row.kind, 64)?;
    validate_text("activity status", &row.status, 64)?;
    for (field, value) in [
        ("workstack id", &row.workstack_id),
        ("run id", &row.run_id),
        ("task id", &row.task_id),
        ("message id", &row.message_id),
        ("operation id", &row.operation_id),
    ] {
        validate_optional_id(field, value)?;
    }
    validate_digest("step", &row.step_digest)?;
    validate_digest("input", &row.input_digest)?;
    if !row.detail.is_object()
        || serde_json::to_vec(&row.detail)?.len() > ORCHESTRATION_MAX_DETAIL_BYTES
    {
        return Err(err("invalid orchestration agent activity detail"));
    }
    validate_timestamp("agent activity created_at", &row.created_at)
}

fn validate_node(row: &ObjectGraphNodeRow) -> Result<(), CozoError> {
    validate_scope(&row.scope)?;
    validate_text("workflow id", &row.workflow_id, 256)?;
    if row.version == 0 || row.version > i64::MAX as u64 || row.policy_revision == 0 {
        return Err(err("invalid orchestration object node version or policy"));
    }
    validate_text("node id", &row.node_id, 512)?;
    validate_text("plugin id", &row.plugin_id, 256)?;
    validate_text("object path", &row.object_path, 512)?;
    validate_text("schema hash", &row.schema_hash, 128)?;
    validate_text("schema version", &row.schema_version, 128)?;
    validate_text("binding kind", &row.binding_kind, 64)?;
    validate_json_bytes("binding", &row.binding_json, ORCHESTRATION_MAX_RECORD_BYTES)?;
    validate_json_bytes(
        "input ports",
        &row.input_ports_json,
        ORCHESTRATION_MAX_RECORD_BYTES,
    )?;
    validate_json_bytes(
        "output ports",
        &row.output_ports_json,
        ORCHESTRATION_MAX_RECORD_BYTES,
    )?;
    validate_json_bytes(
        "arguments",
        &row.arguments_json,
        ORCHESTRATION_MAX_RECORD_BYTES,
    )?;
    validate_optional_json_bytes(
        "condition",
        &row.condition_json,
        ORCHESTRATION_MAX_DETAIL_BYTES,
    )?;
    validate_optional_json_bytes(
        "checkpoint",
        &row.checkpoint_json,
        ORCHESTRATION_MAX_DETAIL_BYTES,
    )
}

fn validate_edge(row: &ObjectGraphEdgeRow) -> Result<(), CozoError> {
    validate_scope(&row.scope)?;
    validate_text("workflow id", &row.workflow_id, 256)?;
    if row.version == 0 || row.version > i64::MAX as u64 {
        return Err(err("invalid orchestration edge version"));
    }
    validate_text("edge source node", &row.from_node, 512)?;
    validate_text("edge source port", &row.from_port, 256)?;
    validate_text("edge target node", &row.to_node, 512)?;
    validate_text("edge target port", &row.to_port, 256)?;
    validate_text("edge contract digest", &row.expected_contract_digest, 128)
}

fn validate_workflow(row: &StoredObjectWorkflow) -> Result<(), CozoError> {
    validate_scope(&row.scope)?;
    validate_text("workflow id", &row.workflow_id, 256)?;
    if row.version == 0
        || row.version > i64::MAX as u64
        || row.revision == 0
        || row.revision > i64::MAX as u64
        || row.policy_revision == 0
    {
        return Err(err("invalid orchestration workflow version or revision"));
    }
    validate_text("workflow name", &row.name, 256)?;
    if row.description.len() > 4096 {
        return Err(err("invalid orchestration workflow description"));
    }
    validate_text("workflow status", &row.status, 32)?;
    validate_text("workflow content digest", &row.content_digest, 128)?;
    validate_json_bytes(
        "workflow lead agent",
        &row.lead_agent_json,
        ORCHESTRATION_MAX_DETAIL_BYTES,
    )?;
    if row.component.len() > 512 {
        return Err(err("invalid orchestration workflow component"));
    }
    validate_text("workflow catalog revision", &row.catalog_revision, 256)?;
    validate_json_bytes("workflow body", &row.body_json, ORCHESTRATION_MAX_RECORD_BYTES)?;
    validate_timestamp("workflow updated_at", &row.updated_at)
}

fn validate_run(row: &StoredWorkflowRun) -> Result<(), CozoError> {
    validate_scope(&row.scope)?;
    validate_text("run id", &row.run_id, 512)?;
    validate_text("workflow id", &row.workflow_id, 256)?;
    if row.workflow_version == 0
        || row.workflow_version > i64::MAX as u64
        || row.revision == 0
        || row.revision > i64::MAX as u64
    {
        return Err(err("invalid orchestration run version or revision"));
    }
    validate_text("run content digest", &row.content_digest, 128)?;
    validate_text("run status", &row.status, 32)?;
    validate_json_bytes(
        "run lead agent",
        &row.lead_agent_json,
        ORCHESTRATION_MAX_DETAIL_BYTES,
    )?;
    validate_json_bytes("run body", &row.body_json, ORCHESTRATION_MAX_RECORD_BYTES)?;
    validate_text("run owner epoch", &row.owner_epoch, 256)?;
    validate_timestamp("run accepted_at", &row.accepted_at)?;
    validate_timestamp("run updated_at", &row.updated_at)
}

fn validate_checkpoint(row: &StoredPendingCheckpoint) -> Result<(), CozoError> {
    validate_scope(&row.scope)?;
    validate_text("checkpoint id", &row.checkpoint_id, 512)?;
    validate_text("checkpoint run id", &row.run_id, 512)?;
    validate_text("checkpoint workflow id", &row.workflow_id, 256)?;
    validate_text("checkpoint node id", &row.node_id, 512)?;
    validate_text("checkpoint status", &row.status, 32)?;
    if row.revision == 0 || row.revision > i64::MAX as u64 {
        return Err(err("invalid orchestration checkpoint revision"));
    }
    validate_json_bytes(
        "checkpoint body",
        &row.body_json,
        ORCHESTRATION_MAX_RECORD_BYTES,
    )?;
    validate_timestamp("checkpoint created_at", &row.created_at)?;
    validate_timestamp("checkpoint updated_at", &row.updated_at)
}

fn validate_workflow_activity(row: &WorkflowActivityRow) -> Result<(), CozoError> {
    validate_scope(&row.scope)?;
    validate_text("activity workflow id", &row.workflow_id, 256)?;
    validate_text("activity run id", &row.run_id, 512)?;
    validate_optional_id("activity task id", &row.task_id)?;
    validate_optional_id("activity node id", &row.node_id)?;
    if row.sequence == 0 || row.sequence > i64::MAX as u64 {
        return Err(err("invalid orchestration workflow activity sequence"));
    }
    validate_text("activity kind", &row.kind, 64)?;
    validate_text("activity status", &row.status, 64)?;
    validate_optional_id("activity operation id", &row.operation_id)?;
    validate_optional_json_bytes(
        "activity receipt",
        &row.receipt_ref_json,
        ORCHESTRATION_MAX_DETAIL_BYTES,
    )?;
    validate_json_bytes(
        "activity detail",
        &row.detail_json,
        ORCHESTRATION_MAX_DETAIL_BYTES,
    )?;
    validate_timestamp("workflow activity created_at", &row.created_at)
}

fn page_limit(limit: usize) -> Result<usize, CozoError> {
    if limit == 0 || limit > ORCHESTRATION_MAX_PAGE {
        return Err(err("orchestration page limit must be 1..=256"));
    }
    Ok(limit)
}

fn scope_params(scope: &OrchestrationScope) -> Value {
    serde_json::json!({
        "principal": scope.principal_id,
        "session": scope.session_id,
        "genesis": scope.session_genesis,
    })
}

fn rows(result: Value) -> Result<Vec<Value>, CozoError> {
    result
        .as_array()
        .cloned()
        .ok_or_else(|| err("invalid orchestration query rows"))
}

fn text(row: &Value, field: &str) -> Result<String, CozoError> {
    row.get(field)
        .and_then(Value::as_str)
        .map(str::to_owned)
        .ok_or_else(|| err(format!("invalid orchestration column {field}")))
}

fn optional_text(row: &Value, field: &str) -> Result<Option<String>, CozoError> {
    match row.get(field) {
        None | Some(Value::Null) => Ok(None),
        Some(Value::String(value)) => Ok(Some(value.clone())),
        Some(_) => Err(err(format!("invalid orchestration column {field}"))),
    }
}

fn integer(row: &Value, field: &str) -> Result<u64, CozoError> {
    row.get(field)
        .and_then(Value::as_u64)
        .ok_or_else(|| err(format!("invalid orchestration column {field}")))
}

fn from_node_row(scope: &OrchestrationScope, row: &Value) -> Result<ObjectGraphNodeRow, CozoError> {
    let node = ObjectGraphNodeRow {
        scope: scope.clone(),
        workflow_id: text(row, "workflow_id")?,
        version: integer(row, "version")?,
        node_id: text(row, "node_id")?,
        plugin_id: text(row, "plugin_id")?,
        object_path: text(row, "object_path")?,
        schema_hash: text(row, "schema_hash")?,
        schema_version: text(row, "schema_version")?,
        policy_revision: integer(row, "policy_revision")?,
        binding_kind: text(row, "binding_kind")?,
        binding_json: text(row, "binding_json")?,
        input_ports_json: text(row, "input_ports_json")?,
        output_ports_json: text(row, "output_ports_json")?,
        arguments_json: text(row, "arguments_json")?,
        condition_json: optional_text(row, "condition_json")?,
        checkpoint_json: optional_text(row, "checkpoint_json")?,
    };
    validate_node(&node)?;
    Ok(node)
}

fn from_edge_row(scope: &OrchestrationScope, row: &Value) -> Result<ObjectGraphEdgeRow, CozoError> {
    let edge = ObjectGraphEdgeRow {
        scope: scope.clone(),
        workflow_id: text(row, "workflow_id")?,
        version: integer(row, "version")?,
        from_node: text(row, "from_node")?,
        from_port: text(row, "from_port")?,
        to_node: text(row, "to_node")?,
        to_port: text(row, "to_port")?,
        expected_contract_digest: text(row, "expected_contract_digest")?,
    };
    validate_edge(&edge)?;
    Ok(edge)
}

fn from_workflow_row(
    scope: &OrchestrationScope,
    row: &Value,
) -> Result<StoredObjectWorkflow, CozoError> {
    let workflow = StoredObjectWorkflow {
        scope: scope.clone(),
        workflow_id: text(row, "workflow_id")?,
        version: integer(row, "version")?,
        name: text(row, "name")?,
        description: text(row, "description")?,
        status: text(row, "status")?,
        content_digest: text(row, "content_digest")?,
        lead_agent_json: text(row, "lead_agent_json")?,
        component: text(row, "component")?,
        catalog_revision: text(row, "catalog_revision")?,
        policy_revision: integer(row, "policy_revision")?,
        body_json: text(row, "body_json")?,
        revision: integer(row, "revision")?,
        updated_at: text(row, "updated_at")?,
    };
    validate_workflow(&workflow)?;
    Ok(workflow)
}

fn from_run_row(scope: &OrchestrationScope, row: &Value) -> Result<StoredWorkflowRun, CozoError> {
    let run = StoredWorkflowRun {
        scope: scope.clone(),
        run_id: text(row, "run_id")?,
        workflow_id: text(row, "workflow_id")?,
        workflow_version: integer(row, "workflow_version")?,
        content_digest: text(row, "content_digest")?,
        status: text(row, "status")?,
        revision: integer(row, "revision")?,
        lead_agent_json: text(row, "lead_agent_json")?,
        body_json: text(row, "body_json")?,
        owner_epoch: text(row, "owner_epoch")?,
        accepted_at: text(row, "accepted_at")?,
        updated_at: text(row, "updated_at")?,
    };
    validate_run(&run)?;
    Ok(run)
}

fn from_checkpoint_row(
    scope: &OrchestrationScope,
    row: &Value,
) -> Result<StoredPendingCheckpoint, CozoError> {
    let checkpoint = StoredPendingCheckpoint {
        scope: scope.clone(),
        checkpoint_id: text(row, "checkpoint_id")?,
        run_id: text(row, "run_id")?,
        workflow_id: text(row, "workflow_id")?,
        node_id: text(row, "node_id")?,
        status: text(row, "status")?,
        revision: integer(row, "revision")?,
        body_json: text(row, "body_json")?,
        created_at: text(row, "created_at")?,
        updated_at: text(row, "updated_at")?,
    };
    validate_checkpoint(&checkpoint)?;
    Ok(checkpoint)
}

fn from_activity_row(scope: &OrchestrationScope, row: &Value) -> Result<WorkflowActivityRow, CozoError> {
    let activity = WorkflowActivityRow {
        scope: scope.clone(),
        workflow_id: text(row, "workflow_id")?,
        run_id: text(row, "run_id")?,
        task_id: optional_text(row, "task_id")?,
        node_id: optional_text(row, "node_id")?,
        sequence: integer(row, "sequence")?,
        kind: text(row, "kind")?,
        status: text(row, "status")?,
        operation_id: optional_text(row, "operation_id")?,
        receipt_ref_json: optional_text(row, "receipt_ref_json")?,
        detail_json: text(row, "detail_json")?,
        created_at: text(row, "created_at")?,
    };
    validate_workflow_activity(&activity)?;
    Ok(activity)
}

impl CozoGraphShuttle {
    /// Create every orchestration relation idempotently on this handle.
    pub fn initialize_orchestration_store(&self) -> Result<(), CozoError> {
        let _guard = self
            .runtime_document_transaction
            .lock()
            .map_err(|_| err("orchestration owner poisoned"))?;
        self.runtime_document_preflight()?;
        for statement in [
            r#":create orchestration_agent_activity {
                principal_id: String, session_id: String, session_genesis: String,
                agent_id: String, sequence: Int
                =>
                kind: String, workstack_id: String?, run_id: String?, task_id: String?,
                message_id: String?, operation_id: String?, step_digest: String?,
                input_digest: String?, status: String, detail: String, created_at: String
            }"#,
            r#":create object_workflow_heads {
                principal_id: String, session_id: String, session_genesis: String,
                workflow_id: String
                =>
                version: Int, name: String, description: String, status: String,
                content_digest: String, lead_agent_json: String, component: String,
                catalog_revision: String, policy_revision: Int, body_json: String,
                revision: Int, updated_at: String
            }"#,
            r#":create object_workflow_versions {
                principal_id: String, session_id: String, session_genesis: String,
                workflow_id: String, version: Int
                =>
                name: String, description: String, status: String,
                content_digest: String, lead_agent_json: String, component: String,
                catalog_revision: String, policy_revision: Int, body_json: String,
                revision: Int, updated_at: String
            }"#,
            r#":create object_graph_nodes {
                principal_id: String, session_id: String, session_genesis: String,
                workflow_id: String, version: Int, node_id: String
                =>
                plugin_id: String, object_path: String, schema_hash: String,
                schema_version: String, policy_revision: Int, binding_kind: String,
                binding_json: String, input_ports_json: String, output_ports_json: String,
                arguments_json: String, condition_json: String?, checkpoint_json: String?
            }"#,
            r#":create object_graph_edges {
                principal_id: String, session_id: String, session_genesis: String,
                workflow_id: String, version: Int, from_node: String, from_port: String,
                to_node: String, to_port: String
                =>
                expected_contract_digest: String
            }"#,
            r#":create workflow_runs {
                principal_id: String, session_id: String, session_genesis: String,
                run_id: String
                =>
                workflow_id: String, workflow_version: Int, content_digest: String,
                status: String, revision: Int, lead_agent_json: String, body_json: String,
                owner_epoch: String, accepted_at: String, updated_at: String
            }"#,
            r#":create pending_checkpoints {
                principal_id: String, session_id: String, session_genesis: String,
                checkpoint_id: String
                =>
                run_id: String, workflow_id: String, node_id: String, status: String,
                revision: Int, body_json: String, created_at: String, updated_at: String
            }"#,
            r#":create workflow_activity {
                principal_id: String, session_id: String, session_genesis: String,
                run_id: String, sequence: Int
                =>
                workflow_id: String, task_id: String?, node_id: String?,
                kind: String, status: String, operation_id: String?,
                receipt_ref_json: String?, detail_json: String, created_at: String
            }"#,
            r#":create orchestration_budget_roots {
                principal_id: String, session_id: String, session_genesis: String,
                root_id: String
                =>
                committed: Int, reserved: Int, created_at: String, updated_at: String
            }"#,
            r#":create orchestration_budget_domains {
                principal_id: String, session_id: String, session_genesis: String,
                root_id: String, domain: String
                =>
                asks: Int, tasks: Int, nodes: Int, committed: Int, reserved: Int
            }"#,
            r#":create orchestration_budget_reservations {
                principal_id: String, session_id: String, session_genesis: String,
                root_id: String, reservation_id: String
                =>
                domain: String, asks: Int, tasks: Int, nodes: Int, status: String,
                created_at: String, updated_at: String
            }"#,
            r#":create orchestration_slot_leases {
                scope_key: String, kind: String, owner_id: String
                =>
                lease_id: String, acquired_at: String, expires_at_ms: Int,
                ttl_seconds: Int
            }"#,
        ] {
            if let Err(error) =
                self.db
                    .run_script(statement, BTreeMap::new(), ScriptMutability::Mutable)
            {
                let message = error.to_string();
                if !message.contains("already exists")
                    && !message.contains("AlreadyExists")
                    && !message.contains("conflicts with an existing")
                {
                    return Err(err(format!(
                        "orchestration relation initialization failed: {message}"
                    )));
                }
            }
        }
        for probe in [
            "?[agent_id, sequence] := *orchestration_agent_activity{principal_id, session_id, session_genesis, agent_id, sequence} :limit 0",
            "?[workflow_id, version, revision] := *object_workflow_heads{principal_id, session_id, session_genesis, workflow_id, version, revision} :limit 0",
            "?[workflow_id, version] := *object_workflow_versions{principal_id, session_id, session_genesis, workflow_id, version} :limit 0",
            "?[workflow_id, version, node_id] := *object_graph_nodes{principal_id, session_id, session_genesis, workflow_id, version, node_id} :limit 0",
            "?[workflow_id, version, from_node] := *object_graph_edges{principal_id, session_id, session_genesis, workflow_id, version, from_node} :limit 0",
            "?[run_id, revision] := *workflow_runs{principal_id, session_id, session_genesis, run_id, revision} :limit 0",
            "?[checkpoint_id, revision] := *pending_checkpoints{principal_id, session_id, session_genesis, checkpoint_id, revision} :limit 0",
            "?[run_id, sequence] := *workflow_activity{principal_id, session_id, session_genesis, run_id, sequence} :limit 0",
            "?[root_id, committed, reserved] := *orchestration_budget_roots{principal_id, session_id, session_genesis, root_id, committed, reserved} :limit 0",
            "?[root_id, domain] := *orchestration_budget_domains{principal_id, session_id, session_genesis, root_id, domain} :limit 0",
            "?[root_id, reservation_id] := *orchestration_budget_reservations{principal_id, session_id, session_genesis, root_id, reservation_id} :limit 0",
            "?[scope_key, kind, owner_id] := *orchestration_slot_leases{scope_key, kind, owner_id} :limit 0",
        ] {
            self.db
                .run_script(probe, BTreeMap::new(), ScriptMutability::Immutable)
                .map_err(|error| err(format!("orchestration relation probe failed: {error}")))?;
        }
        Ok(())
    }

    // ── Agent activity ─────────────────────────────────────────────────────

    /// Append one monotonic agent activity row. Duplicate and out-of-order
    /// sequences are refused; activity is never rewritten or removed.
    pub fn append_agent_activity(&self, row: &AgentActivityRow) -> Result<(), CozoError> {
        validate_agent_activity(row)?;
        let _guard = self
            .runtime_document_transaction
            .lock()
            .map_err(|_| err("orchestration owner poisoned"))?;
        self.runtime_document_preflight()?;
        let mut p = scope_params(&row.scope);
        p["agent"] = serde_json::json!(row.agent_id);
        let latest = rows(self.run_query(
            "?[sequence] := *orchestration_agent_activity{principal_id, session_id, session_genesis, agent_id, sequence}, principal_id = $principal, session_id = $session, session_genesis = $genesis, agent_id = $agent :order -sequence :limit 1",
            Some(p.clone()),
        )?)?;
        let next = match latest.first() {
            Some(existing) => integer(existing, "sequence")?
                .checked_add(1)
                .ok_or_else(|| err("agent activity sequence exhausted"))?,
            None => 1,
        };
        if row.sequence != next {
            return Err(err("agent activity sequence is duplicate or out of order"));
        }
        p["sequence"] = serde_json::json!(row.sequence);
        p["kind"] = serde_json::json!(row.kind);
        p["workstack"] = serde_json::json!(row.workstack_id);
        p["run"] = serde_json::json!(row.run_id);
        p["task"] = serde_json::json!(row.task_id);
        p["message"] = serde_json::json!(row.message_id);
        p["operation"] = serde_json::json!(row.operation_id);
        p["step_digest"] = serde_json::json!(row.step_digest);
        p["input_digest"] = serde_json::json!(row.input_digest);
        p["status"] = serde_json::json!(row.status);
        p["detail"] = serde_json::json!(serde_json::to_string(&row.detail)?);
        p["created_at"] = serde_json::json!(row.created_at);
        self.run_query(
            "?[principal_id, session_id, session_genesis, agent_id, sequence, kind, workstack_id, run_id, task_id, message_id, operation_id, step_digest, input_digest, status, detail, created_at] <- [[$principal, $session, $genesis, $agent, $sequence, $kind, $workstack, $run, $task, $message, $operation, $step_digest, $input_digest, $status, $detail, $created_at]] :put orchestration_agent_activity {principal_id, session_id, session_genesis, agent_id, sequence => kind, workstack_id, run_id, task_id, message_id, operation_id, step_digest, input_digest, status, detail, created_at}",
            Some(p),
        )?;
        self.sync_runtime_document_store()?;
        Ok(())
    }

    pub fn list_agent_activity(
        &self,
        scope: &OrchestrationScope,
        agent_id: &str,
        after_sequence: Option<u64>,
        limit: usize,
    ) -> Result<Vec<AgentActivityRow>, CozoError> {
        validate_scope(scope)?;
        validate_text("agent id", agent_id, 256)?;
        let limit = page_limit(limit)?;
        let _guard = self
            .runtime_document_transaction
            .lock()
            .map_err(|_| err("orchestration owner poisoned"))?;
        self.runtime_document_preflight()?;
        let mut p = scope_params(scope);
        p["agent"] = serde_json::json!(agent_id);
        p["after"] = serde_json::json!(after_sequence.unwrap_or(0));
        let result = self.run_query(
            &format!(
                "?[agent_id, sequence, kind, workstack_id, run_id, task_id, message_id, operation_id, step_digest, input_digest, status, detail, created_at] := *orchestration_agent_activity{{principal_id, session_id, session_genesis, agent_id, sequence, kind, workstack_id, run_id, task_id, message_id, operation_id, step_digest, input_digest, status, detail, created_at}}, principal_id = $principal, session_id = $session, session_genesis = $genesis, agent_id = $agent, sequence > $after :order sequence :limit {limit}"
            ),
            Some(p),
        )?;
        rows(result)?
            .iter()
            .map(|row| {
                let record = AgentActivityRow {
                    scope: scope.clone(),
                    agent_id: text(row, "agent_id")?,
                    sequence: integer(row, "sequence")?,
                    kind: text(row, "kind")?,
                    workstack_id: optional_text(row, "workstack_id")?,
                    run_id: optional_text(row, "run_id")?,
                    task_id: optional_text(row, "task_id")?,
                    message_id: optional_text(row, "message_id")?,
                    operation_id: optional_text(row, "operation_id")?,
                    step_digest: optional_text(row, "step_digest")?,
                    input_digest: optional_text(row, "input_digest")?,
                    status: text(row, "status")?,
                    detail: serde_json::from_str(&text(row, "detail")?)?,
                    created_at: text(row, "created_at")?,
                };
                validate_agent_activity(&record)?;
                Ok(record)
            })
            .collect()
    }

    pub fn get_agent_activity(
        &self,
        scope: &OrchestrationScope,
        agent_id: &str,
        sequence: u64,
    ) -> Result<Option<AgentActivityRow>, CozoError> {
        validate_scope(scope)?;
        validate_text("agent id", agent_id, 256)?;
        if sequence == 0 {
            return Err(err("invalid orchestrator agent activity sequence"));
        }
        let _guard = self
            .runtime_document_transaction
            .lock()
            .map_err(|_| err("orchestration owner poisoned"))?;
        self.runtime_document_preflight()?;
        let mut p = scope_params(scope);
        p["agent"] = serde_json::json!(agent_id);
        p["sequence"] = serde_json::json!(sequence);
        let result = self.run_query(
            "?[agent_id, sequence, kind, workstack_id, run_id, task_id, message_id, operation_id, step_digest, input_digest, status, detail, created_at] := *orchestration_agent_activity{principal_id, session_id, session_genesis, agent_id, sequence, kind, workstack_id, run_id, task_id, message_id, operation_id, step_digest, input_digest, status, detail, created_at}, principal_id = $principal, session_id = $session, session_genesis = $genesis, agent_id = $agent, sequence = $sequence :limit 1",
            Some(p),
        )?;
        let mut found = rows(result)?;
        let Some(row) = found.pop() else {
            return Ok(None);
        };
        let record = AgentActivityRow {
            scope: scope.clone(),
            agent_id: text(&row, "agent_id")?,
            sequence: integer(&row, "sequence")?,
            kind: text(&row, "kind")?,
            workstack_id: optional_text(&row, "workstack_id")?,
            run_id: optional_text(&row, "run_id")?,
            task_id: optional_text(&row, "task_id")?,
            message_id: optional_text(&row, "message_id")?,
            operation_id: optional_text(&row, "operation_id")?,
            step_digest: optional_text(&row, "step_digest")?,
            input_digest: optional_text(&row, "input_digest")?,
            status: text(&row, "status")?,
            detail: serde_json::from_str(&text(&row, "detail")?)?,
            created_at: text(&row, "created_at")?,
        };
        validate_agent_activity(&record)?;
        Ok(Some(record))
    }

    /// Atomically create/update the visible workflow head and its immutable
    /// version body, nodes and edges. Versions are never overwritten.
    pub fn put_object_workflow(
        &self,
        workflow: &StoredObjectWorkflow,
        nodes: &[ObjectGraphNodeRow],
        edges: &[ObjectGraphEdgeRow],
        expected_revision: Option<u64>,
    ) -> Result<(), CozoError> {
        validate_workflow(workflow)?;
        if nodes.len() > 1024 || edges.len() > 16_384 {
            return Err(err("orchestration object graph exceeds capacity"));
        }
        for node in nodes {
            validate_node(node)?;
            if node.scope != workflow.scope
                || node.workflow_id != workflow.workflow_id
                || node.version != workflow.version
            {
                return Err(err("orchestration node pins differ from workflow version"));
            }
        }
        for edge in edges {
            validate_edge(edge)?;
            if edge.scope != workflow.scope
                || edge.workflow_id != workflow.workflow_id
                || edge.version != workflow.version
            {
                return Err(err("orchestration edge pins differ from workflow version"));
            }
        }
        if workflow.revision == 0 {
            return Err(err("orchestration workflow revision is incomplete"));
        }
        let _guard = self
            .runtime_document_transaction
            .lock()
            .map_err(|_| err("orchestration owner poisoned"))?;
        self.runtime_document_preflight()?;
        let mut p = scope_params(&workflow.scope);
        p["workflow"] = serde_json::json!(workflow.workflow_id);
        p["version"] = serde_json::json!(workflow.version);
        let head = rows(self.run_query(
            "?[version, revision] := *object_workflow_heads{principal_id, session_id, session_genesis, workflow_id, version, revision}, principal_id = $principal, session_id = $session, session_genesis = $genesis, workflow_id = $workflow :limit 1",
            Some(p.clone()),
        )?)?;
        let version_exists = !rows(self.run_query(
            "?[version] := *object_workflow_versions{principal_id, session_id, session_genesis, workflow_id, version}, principal_id = $principal, session_id = $session, session_genesis = $genesis, workflow_id = $workflow, version = $version :limit 1",
            Some(p.clone()),
        )?)?
        .is_empty();
        let mut backfill = false;
        let mut repair_only = false;
        match (expected_revision, head.first()) {
            (None, None) => {
                if version_exists {
                    return Err(err("orchestration workflow version body is orphaned"));
                }
                if workflow.version == 0 || workflow.revision == 0 {
                    return Err(err("new orchestration workflow identity is incomplete"));
                }
            }
            (None, Some(old)) => {
                let old_version = integer(old, "version")?;
                if workflow.version > old_version {
                    return Err(err("orchestration workflow head revision conflict"));
                }
                backfill = true;
                repair_only = version_exists;
            }
            (Some(expected), Some(old)) => {
                if version_exists {
                    return Err(err("orchestration workflow version is immutable and already exists"));
                }
                let old_version = integer(old, "version")?;
                let old_revision = integer(old, "revision")?;
                if old_revision != expected
                    || workflow.version != old_version.saturating_add(1)
                    || workflow.revision != expected.saturating_add(1)
                {
                    return Err(err("orchestration workflow revision/version conflict"));
                }
            }
            _ => return Err(err("orchestration workflow head revision conflict")),
        }
        if !backfill && workflow.status == "disabled" {
            return Err(err("new orchestration workflow version must be enabled"));
        }
        p["name"] = serde_json::json!(workflow.name);
        p["description"] = serde_json::json!(workflow.description);
        p["status"] = serde_json::json!(workflow.status);
        p["digest"] = serde_json::json!(workflow.content_digest);
        p["lead"] = serde_json::json!(workflow.lead_agent_json);
        p["component"] = serde_json::json!(workflow.component);
        p["catalog"] = serde_json::json!(workflow.catalog_revision);
        p["policy"] = serde_json::json!(workflow.policy_revision);
        p["body"] = serde_json::json!(workflow.body_json);
        p["revision"] = serde_json::json!(workflow.revision);
        p["updated"] = serde_json::json!(workflow.updated_at);
        // Validate all node/edge payloads before the first write.
        let mut inserted_nodes = Vec::with_capacity(nodes.len());
        for node in nodes {
            let mut np = p.clone();
            np["node_id"] = serde_json::json!(node.node_id);
            np["plugin_id"] = serde_json::json!(node.plugin_id);
            np["object_path"] = serde_json::json!(node.object_path);
            np["schema_hash"] = serde_json::json!(node.schema_hash);
            np["schema_version"] = serde_json::json!(node.schema_version);
            np["node_policy"] = serde_json::json!(node.policy_revision);
            np["binding_kind"] = serde_json::json!(node.binding_kind);
            np["binding_json"] = serde_json::json!(node.binding_json);
            np["input_ports_json"] = serde_json::json!(node.input_ports_json);
            np["output_ports_json"] = serde_json::json!(node.output_ports_json);
            np["arguments_json"] = serde_json::json!(node.arguments_json);
            np["condition_json"] = serde_json::json!(node.condition_json);
            np["checkpoint_json"] = serde_json::json!(node.checkpoint_json);
            inserted_nodes.push(np);
        }
        let mut inserted_edges = Vec::with_capacity(edges.len());
        for edge in edges {
            let mut ep = p.clone();
            ep["from_node"] = serde_json::json!(edge.from_node);
            ep["from_port"] = serde_json::json!(edge.from_port);
            ep["to_node"] = serde_json::json!(edge.to_node);
            ep["to_port"] = serde_json::json!(edge.to_port);
            ep["contract_digest"] = serde_json::json!(edge.expected_contract_digest);
            inserted_edges.push(ep);
        }
        let mut result: Result<(), CozoError> = Ok(());
        for node_params in &inserted_nodes {
            if let Err(error) = self.run_query(
                "?[principal_id, session_id, session_genesis, workflow_id, version, node_id, plugin_id, object_path, schema_hash, schema_version, policy_revision, binding_kind, binding_json, input_ports_json, output_ports_json, arguments_json, condition_json, checkpoint_json] <- [[$principal, $session, $genesis, $workflow, $version, $node_id, $plugin_id, $object_path, $schema_hash, $schema_version, $node_policy, $binding_kind, $binding_json, $input_ports_json, $output_ports_json, $arguments_json, $condition_json, $checkpoint_json]] :put object_graph_nodes {principal_id, session_id, session_genesis, workflow_id, version, node_id => plugin_id, object_path, schema_hash, schema_version, policy_revision, binding_kind, binding_json, input_ports_json, output_ports_json, arguments_json, condition_json, checkpoint_json}",
                Some(node_params.clone()),
            ) {
                result = Err(error);
                break;
            }
        }
        if result.is_ok() {
            for edge_params in &inserted_edges {
                if let Err(error) = self.run_query(
                    "?[principal_id, session_id, session_genesis, workflow_id, version, from_node, from_port, to_node, to_port, expected_contract_digest] <- [[$principal, $session, $genesis, $workflow, $version, $from_node, $from_port, $to_node, $to_port, $contract_digest]] :put object_graph_edges {principal_id, session_id, session_genesis, workflow_id, version, from_node, from_port, to_node, to_port => expected_contract_digest}",
                    Some(edge_params.clone()),
                ) {
                    result = Err(error);
                    break;
                }
            }
        }
        if result.is_ok() && !repair_only {
            result = self.run_query(
                "?[principal_id, session_id, session_genesis, workflow_id, version, name, description, status, content_digest, lead_agent_json, component, catalog_revision, policy_revision, body_json, revision, updated_at] <- [[$principal, $session, $genesis, $workflow, $version, $name, $description, $status, $digest, $lead, $component, $catalog, $policy, $body, $revision, $updated]] :put object_workflow_versions {principal_id, session_id, session_genesis, workflow_id, version => name, description, status, content_digest, lead_agent_json, component, catalog_revision, policy_revision, body_json, revision, updated_at}",
                Some(p.clone()),
            ).map(|_| ());
        }
        if result.is_ok() && !backfill {
            result = self.run_query(
                "?[principal_id, session_id, session_genesis, workflow_id, version, name, description, status, content_digest, lead_agent_json, component, catalog_revision, policy_revision, body_json, revision, updated_at] <- [[$principal, $session, $genesis, $workflow, $version, $name, $description, $status, $digest, $lead, $component, $catalog, $policy, $body, $revision, $updated]] :put object_workflow_heads {principal_id, session_id, session_genesis, workflow_id => version, name, description, status, content_digest, lead_agent_json, component, catalog_revision, policy_revision, body_json, revision, updated_at}",
                Some(p.clone()),
            ).map(|_| ());
        }
        if let Err(error) = result {
            // Best-effort rollback of partial unversioned graph rows.
            let mut cleanup = p.clone();
            cleanup["version"] = serde_json::json!(workflow.version);
            let _ = self.run_query(
                "?[principal_id, session_id, session_genesis, workflow_id, version, node_id] := *object_graph_nodes{principal_id, session_id, session_genesis, workflow_id, version, node_id}, principal_id = $principal, session_id = $session, session_genesis = $genesis, workflow_id = $workflow, version = $version :rm object_graph_nodes {principal_id, session_id, session_genesis, workflow_id, version, node_id}",
                Some(cleanup.clone()),
            );
            let _ = self.run_query(
                "?[principal_id, session_id, session_genesis, workflow_id, version, from_node, from_port, to_node, to_port] := *object_graph_edges{principal_id, session_id, session_genesis, workflow_id, version, from_node, from_port, to_node, to_port}, principal_id = $principal, session_id = $session, session_genesis = $genesis, workflow_id = $workflow, version = $version :rm object_graph_edges {principal_id, session_id, session_genesis, workflow_id, version, from_node, from_port, to_node, to_port}",
                Some(cleanup.clone()),
            );
            if !repair_only {
                let _ = self.run_query(
                    "?[principal_id, session_id, session_genesis, workflow_id, version] := *object_workflow_versions{principal_id, session_id, session_genesis, workflow_id, version}, principal_id = $principal, session_id = $session, session_genesis = $genesis, workflow_id = $workflow, version = $version :rm object_workflow_versions {principal_id, session_id, session_genesis, workflow_id, version}",
                    Some(cleanup.clone()),
                );
            }
            if expected_revision.is_none() && !backfill {
                let _ = self.run_query(
                    "?[principal_id, session_id, session_genesis, workflow_id] := *object_workflow_heads{principal_id, session_id, session_genesis, workflow_id}, principal_id = $principal, session_id = $session, session_genesis = $genesis, workflow_id = $workflow :rm object_workflow_heads {principal_id, session_id, session_genesis, workflow_id}",
                    Some(cleanup),
                );
            }
            return Err(error);
        }
        self.sync_runtime_document_store()?;
        Ok(())
    }

    pub fn get_object_workflow(
        &self,
        scope: &OrchestrationScope,
        workflow_id: &str,
        version: Option<u64>,
    ) -> Result<Option<StoredObjectWorkflow>, CozoError> {
        validate_scope(scope)?;
        validate_text("workflow id", workflow_id, 256)?;
        let _guard = self
            .runtime_document_transaction
            .lock()
            .map_err(|_| err("orchestration owner poisoned"))?;
        self.runtime_document_preflight()?;
        let mut p = scope_params(scope);
        p["workflow"] = serde_json::json!(workflow_id);
        let row = if let Some(version) = version {
            p["version"] = serde_json::json!(version);
            let rows = rows(self.run_query(
                "?[workflow_id, version, name, description, status, content_digest, lead_agent_json, component, catalog_revision, policy_revision, body_json, revision, updated_at] := *object_workflow_versions{principal_id, session_id, session_genesis, workflow_id, version, name, description, status, content_digest, lead_agent_json, component, catalog_revision, policy_revision, body_json, revision, updated_at}, principal_id = $principal, session_id = $session, session_genesis = $genesis, workflow_id = $workflow, version = $version :limit 1",
                Some(p),
            )?)?;
            rows.into_iter().next()
        } else {
            let rows = rows(self.run_query(
                "?[workflow_id, version, name, description, status, content_digest, lead_agent_json, component, catalog_revision, policy_revision, body_json, revision, updated_at] := *object_workflow_heads{principal_id, session_id, session_genesis, workflow_id, version, name, description, status, content_digest, lead_agent_json, component, catalog_revision, policy_revision, body_json, revision, updated_at}, principal_id = $principal, session_id = $session, session_genesis = $genesis, workflow_id = $workflow :limit 1",
                Some(p),
            )?)?;
            rows.into_iter().next()
        };
        row.map(|row| from_workflow_row(scope, &row)).transpose()
    }

    pub fn get_latest_object_workflow(
        &self,
        scope: &OrchestrationScope,
        workflow_id: &str,
    ) -> Result<Option<StoredObjectWorkflow>, CozoError> {
        self.get_object_workflow(scope, workflow_id, None)
    }

    pub fn list_object_workflows(
        &self,
        scope: &OrchestrationScope,
        after: Option<&str>,
        limit: usize,
    ) -> Result<Vec<StoredObjectWorkflow>, CozoError> {
        validate_scope(scope)?;
        let limit = page_limit(limit)?;
        let after = after.unwrap_or("");
        if !after.is_empty() {
            validate_text("workflow cursor", after, 256)?;
        }
        let _guard = self
            .runtime_document_transaction
            .lock()
            .map_err(|_| err("orchestration owner poisoned"))?;
        self.runtime_document_preflight()?;
        let mut p = scope_params(scope);
        p["after"] = serde_json::json!(after);
        let result = self.run_query(
            &format!(
                "?[workflow_id, version, name, description, status, content_digest, lead_agent_json, component, catalog_revision, policy_revision, body_json, revision, updated_at] := *object_workflow_heads{{principal_id, session_id, session_genesis, workflow_id, version, name, description, status, content_digest, lead_agent_json, component, catalog_revision, policy_revision, body_json, revision, updated_at}}, principal_id = $principal, session_id = $session, session_genesis = $genesis, workflow_id > $after :order workflow_id :limit {limit}"
            ),
            Some(p),
        )?;
        rows(result)?
            .iter()
            .map(|row| from_workflow_row(scope, row))
            .collect()
    }

    pub fn disable_object_workflow(
        &self,
        scope: &OrchestrationScope,
        workflow_id: &str,
        expected_revision: u64,
        updated_at: &str,
    ) -> Result<StoredObjectWorkflow, CozoError> {
        validate_scope(scope)?;
        validate_text("workflow id", workflow_id, 256)?;
        validate_timestamp("workflow updated_at", updated_at)?;
        if expected_revision == 0 {
            return Err(err("invalid orchestration workflow expected revision"));
        }
        let mut workflow = self
            .get_object_workflow(scope, workflow_id, None)?
            .ok_or_else(|| err("orchestration workflow does not exist"))?;
        if workflow.revision != expected_revision {
            return Err(err("orchestration workflow revision conflict"));
        }
        let _guard = self
            .runtime_document_transaction
            .lock()
            .map_err(|_| err("orchestration owner poisoned"))?;
        self.runtime_document_preflight()?;
        let mut check = scope_params(scope);
        check["workflow"] = serde_json::json!(workflow_id);
        let current = rows(self.run_query(
            "?[revision] := *object_workflow_heads{principal_id, session_id, session_genesis, workflow_id, revision}, principal_id = $principal, session_id = $session, session_genesis = $genesis, workflow_id = $workflow :limit 1",
            Some(check),
        )?)?;
        if current
            .first()
            .map(|row| integer(row, "revision"))
            .transpose()?
            != Some(expected_revision)
        {
            return Err(err("orchestration workflow revision conflict"));
        }
        workflow.status = "disabled".into();
        workflow.revision = expected_revision
            .checked_add(1)
            .ok_or_else(|| err("orchestration workflow revision exhausted"))?;
        workflow.updated_at = updated_at.into();
        let mut full = scope_params(scope);
        full["workflow"] = serde_json::json!(workflow.workflow_id);
        full["version"] = serde_json::json!(workflow.version);
        full["name"] = serde_json::json!(workflow.name);
        full["description"] = serde_json::json!(workflow.description);
        full["status"] = serde_json::json!(workflow.status);
        full["digest"] = serde_json::json!(workflow.content_digest);
        full["lead"] = serde_json::json!(workflow.lead_agent_json);
        full["component"] = serde_json::json!(workflow.component);
        full["catalog"] = serde_json::json!(workflow.catalog_revision);
        full["policy"] = serde_json::json!(workflow.policy_revision);
        full["body"] = serde_json::json!(workflow.body_json);
        full["revision"] = serde_json::json!(workflow.revision);
        full["updated"] = serde_json::json!(workflow.updated_at);
        self.run_query(
            "?[principal_id, session_id, session_genesis, workflow_id, version, name, description, status, content_digest, lead_agent_json, component, catalog_revision, policy_revision, body_json, revision, updated_at] <- [[$principal, $session, $genesis, $workflow, $version, $name, $description, $status, $digest, $lead, $component, $catalog, $policy, $body, $revision, $updated]] :put object_workflow_heads {principal_id, session_id, session_genesis, workflow_id => version, name, description, status, content_digest, lead_agent_json, component, catalog_revision, policy_revision, body_json, revision, updated_at}",
            Some(full),
        )?;
        self.sync_runtime_document_store()?;
        Ok(workflow)
    }

    pub fn query_object_nodes(
        &self,
        scope: &OrchestrationScope,
        workflow_id: &str,
        version: u64,
    ) -> Result<Vec<ObjectGraphNodeRow>, CozoError> {
        validate_scope(scope)?;
        validate_text("workflow id", workflow_id, 256)?;
        if version == 0 {
            return Err(err("invalid orchestration graph version"));
        }
        let _guard = self
            .runtime_document_transaction
            .lock()
            .map_err(|_| err("orchestration owner poisoned"))?;
        self.runtime_document_preflight()?;
        let mut p = scope_params(scope);
        p["workflow"] = serde_json::json!(workflow_id);
        p["version"] = serde_json::json!(version);
        let result = self.run_query(
            "?[workflow_id, version, node_id, plugin_id, object_path, schema_hash, schema_version, policy_revision, binding_kind, binding_json, input_ports_json, output_ports_json, arguments_json, condition_json, checkpoint_json] := *object_graph_nodes{principal_id, session_id, session_genesis, workflow_id, version, node_id, plugin_id, object_path, schema_hash, schema_version, policy_revision, binding_kind, binding_json, input_ports_json, output_ports_json, arguments_json, condition_json, checkpoint_json}, principal_id = $principal, session_id = $session, session_genesis = $genesis, workflow_id = $workflow, version = $version :order node_id",
            Some(p),
        )?;
        rows(result)?
            .iter()
            .map(|row| from_node_row(scope, row))
            .collect()
    }

    pub fn query_object_edges(
        &self,
        scope: &OrchestrationScope,
        workflow_id: &str,
        version: u64,
    ) -> Result<Vec<ObjectGraphEdgeRow>, CozoError> {
        validate_scope(scope)?;
        validate_text("workflow id", workflow_id, 256)?;
        if version == 0 {
            return Err(err("invalid orchestration graph version"));
        }
        let _guard = self
            .runtime_document_transaction
            .lock()
            .map_err(|_| err("orchestration owner poisoned"))?;
        self.runtime_document_preflight()?;
        let mut p = scope_params(scope);
        p["workflow"] = serde_json::json!(workflow_id);
        p["version"] = serde_json::json!(version);
        let result = self.run_query(
            "?[workflow_id, version, from_node, from_port, to_node, to_port, expected_contract_digest] := *object_graph_edges{principal_id, session_id, session_genesis, workflow_id, version, from_node, from_port, to_node, to_port, expected_contract_digest}, principal_id = $principal, session_id = $session, session_genesis = $genesis, workflow_id = $workflow, version = $version :order from_node, from_port, to_node, to_port",
            Some(p),
        )?;
        rows(result)?
            .iter()
            .map(|row| from_edge_row(scope, row))
            .collect()
    }

    /// Downstream port connections from one node (and optional output port).
    pub fn traverse_object_ports(
        &self,
        scope: &OrchestrationScope,
        workflow_id: &str,
        version: u64,
        from_node: &str,
        from_port: Option<&str>,
    ) -> Result<Vec<ObjectGraphEdgeRow>, CozoError> {
        let edges = self.query_object_edges(scope, workflow_id, version)?;
        Ok(edges
            .into_iter()
            .filter(|edge| {
                edge.from_node == from_node
                    && from_port.is_none_or(|port| edge.from_port == port)
            })
            .collect())
    }

    // ── Runs ───────────────────────────────────────────────────────────────

    pub fn put_workflow_run(
        &self,
        row: &StoredWorkflowRun,
        expected_revision: Option<u64>,
    ) -> Result<(), CozoError> {
        validate_run(row)?;
        if let Some(expected) = expected_revision {
            if row.revision <= expected {
                return Err(err("orchestration run revision is not monotonic"));
            }
        } else if row.revision == 0 {
            return Err(err("orchestration run revision is incomplete"));
        }
        let _guard = self
            .runtime_document_transaction
            .lock()
            .map_err(|_| err("orchestration owner poisoned"))?;
        self.runtime_document_preflight()?;
        let mut p = scope_params(&row.scope);
        p["run"] = serde_json::json!(row.run_id);
        let existing = rows(self.run_query(
            "?[workflow_id, accepted_at, revision] := *workflow_runs{principal_id, session_id, session_genesis, run_id, workflow_id, accepted_at, revision}, principal_id = $principal, session_id = $session, session_genesis = $genesis, run_id = $run :limit 1",
            Some(p.clone()),
        )?)?;
        match (expected_revision, existing.first()) {
            (None, None) => {}
            (Some(expected), Some(old)) => {
                if integer(old, "revision")? != expected
                    || text(old, "workflow_id")? != row.workflow_id
                    || text(old, "accepted_at")? != row.accepted_at
                {
                    return Err(err("orchestration run revision or attribution conflict"));
                }
            }
            _ => return Err(err("orchestration run expected revision conflict")),
        }
        p["workflow"] = serde_json::json!(row.workflow_id);
        p["workflow_version"] = serde_json::json!(row.workflow_version);
        p["digest"] = serde_json::json!(row.content_digest);
        p["status"] = serde_json::json!(row.status);
        p["revision"] = serde_json::json!(row.revision);
        p["lead"] = serde_json::json!(row.lead_agent_json);
        p["body"] = serde_json::json!(row.body_json);
        p["owner"] = serde_json::json!(row.owner_epoch);
        p["accepted"] = serde_json::json!(row.accepted_at);
        p["updated"] = serde_json::json!(row.updated_at);
        self.run_query(
            "?[principal_id, session_id, session_genesis, run_id, workflow_id, workflow_version, content_digest, status, revision, lead_agent_json, body_json, owner_epoch, accepted_at, updated_at] <- [[$principal, $session, $genesis, $run, $workflow, $workflow_version, $digest, $status, $revision, $lead, $body, $owner, $accepted, $updated]] :put workflow_runs {principal_id, session_id, session_genesis, run_id => workflow_id, workflow_version, content_digest, status, revision, lead_agent_json, body_json, owner_epoch, accepted_at, updated_at}",
            Some(p),
        )?;
        self.sync_runtime_document_store()?;
        Ok(())
    }

    pub fn get_workflow_run(
        &self,
        scope: &OrchestrationScope,
        run_id: &str,
    ) -> Result<Option<StoredWorkflowRun>, CozoError> {
        validate_scope(scope)?;
        validate_text("run id", run_id, 512)?;
        let _guard = self
            .runtime_document_transaction
            .lock()
            .map_err(|_| err("orchestration owner poisoned"))?;
        self.runtime_document_preflight()?;
        let mut p = scope_params(scope);
        p["run"] = serde_json::json!(run_id);
        let result = self.run_query(
            "?[run_id, workflow_id, workflow_version, content_digest, status, revision, lead_agent_json, body_json, owner_epoch, accepted_at, updated_at] := *workflow_runs{principal_id, session_id, session_genesis, run_id, workflow_id, workflow_version, content_digest, status, revision, lead_agent_json, body_json, owner_epoch, accepted_at, updated_at}, principal_id = $principal, session_id = $session, session_genesis = $genesis, run_id = $run :limit 1",
            Some(p),
        )?;
        let mut found = rows(result)?;
        found
            .pop()
            .map(|row| from_run_row(scope, &row))
            .transpose()
    }

    pub fn list_workflow_runs(
        &self,
        scope: &OrchestrationScope,
        workflow_id: Option<&str>,
        after: Option<&str>,
        limit: usize,
    ) -> Result<Vec<StoredWorkflowRun>, CozoError> {
        validate_scope(scope)?;
        let limit = page_limit(limit)?;
        let after = after.unwrap_or("");
        if !after.is_empty() {
            validate_text("run cursor", after, 512)?;
        }
        if let Some(workflow_id) = workflow_id {
            validate_text("workflow id", workflow_id, 256)?;
        }
        let _guard = self
            .runtime_document_transaction
            .lock()
            .map_err(|_| err("orchestration owner poisoned"))?;
        self.runtime_document_preflight()?;
        let mut p = scope_params(scope);
        p["after"] = serde_json::json!(after);
        p["workflow"] = serde_json::json!(workflow_id);
        let filter = if workflow_id.is_some() {
            ", workflow_id = $workflow"
        } else {
            ""
        };
        let result = self.run_query(
            &format!(
                "?[run_id, workflow_id, workflow_version, content_digest, status, revision, lead_agent_json, body_json, owner_epoch, accepted_at, updated_at] := *workflow_runs{{principal_id, session_id, session_genesis, run_id, workflow_id, workflow_version, content_digest, status, revision, lead_agent_json, body_json, owner_epoch, accepted_at, updated_at}}, principal_id = $principal, session_id = $session, session_genesis = $genesis, run_id > $after{filter} :order run_id :limit {limit}"
            ),
            Some(p),
        )?;
        rows(result)?
            .iter()
            .map(|row| from_run_row(scope, row))
            .collect()
    }

    /// Drop and re-materialize a authoritative core run projection when the
    /// Cozo row is ahead, drifted at the same revision or otherwise unreconcilable.
    /// Core remains the only authority; this never mutates core state.
    pub fn replace_workflow_run(&self, row: &StoredWorkflowRun) -> Result<(), CozoError> {
        validate_run(row)?;
        if row.revision == 0 {
            return Err(err("orchestration run revision is incomplete"));
        }
        {
            let _guard = self
                .runtime_document_transaction
                .lock()
                .map_err(|_| err("orchestration owner poisoned"))?;
            self.runtime_document_preflight()?;
            let mut p = scope_params(&row.scope);
            p["run"] = serde_json::json!(row.run_id);
            self.run_query(
                "?[principal_id, session_id, session_genesis, run_id] := *workflow_runs{principal_id, session_id, session_genesis, run_id}, principal_id = $principal, session_id = $session, session_genesis = $genesis, run_id = $run :rm workflow_runs {principal_id, session_id, session_genesis, run_id}",
                Some(p),
            )?;
        }
        self.put_workflow_run(row, None)
    }

    // ── Pending checkpoints ────────────────────────────────────────────────

    pub fn put_pending_checkpoint(&self, row: &StoredPendingCheckpoint) -> Result<(), CozoError> {
        validate_checkpoint(row)?;
        if row.revision == 0 {
            return Err(err("new orchestration checkpoint revision is incomplete"));
        }
        let _guard = self
            .runtime_document_transaction
            .lock()
            .map_err(|_| err("orchestration owner poisoned"))?;
        self.runtime_document_preflight()?;
        let mut p = scope_params(&row.scope);
        p["checkpoint"] = serde_json::json!(row.checkpoint_id);
        let existing = rows(self.run_query(
            "?[checkpoint_id] := *pending_checkpoints{principal_id, session_id, session_genesis, checkpoint_id}, principal_id = $principal, session_id = $session, session_genesis = $genesis, checkpoint_id = $checkpoint :limit 1",
            Some(p.clone()),
        )?)?;
        if !existing.is_empty() {
            return Err(err("orchestration pending checkpoint already exists"));
        }
        p["run"] = serde_json::json!(row.run_id);
        p["workflow"] = serde_json::json!(row.workflow_id);
        p["node"] = serde_json::json!(row.node_id);
        p["status"] = serde_json::json!(row.status);
        p["revision"] = serde_json::json!(row.revision);
        p["body"] = serde_json::json!(row.body_json);
        p["created"] = serde_json::json!(row.created_at);
        p["updated"] = serde_json::json!(row.updated_at);
        self.run_query(
            "?[principal_id, session_id, session_genesis, checkpoint_id, run_id, workflow_id, node_id, status, revision, body_json, created_at, updated_at] <- [[$principal, $session, $genesis, $checkpoint, $run, $workflow, $node, $status, $revision, $body, $created, $updated]] :put pending_checkpoints {principal_id, session_id, session_genesis, checkpoint_id => run_id, workflow_id, node_id, status, revision, body_json, created_at, updated_at}",
            Some(p),
        )?;
        self.sync_runtime_document_store()?;
        Ok(())
    }

    /// Drop and re-materialize an authoritative core checkpoint projection
    /// without pretending a non-adjacent revision is a legal consume.
    pub fn replace_pending_checkpoint(
        &self,
        row: &StoredPendingCheckpoint,
    ) -> Result<(), CozoError> {
        validate_checkpoint(row)?;
        if row.revision == 0 {
            return Err(err("orchestration checkpoint revision is incomplete"));
        }
        {
            let _guard = self
                .runtime_document_transaction
                .lock()
                .map_err(|_| err("orchestration owner poisoned"))?;
            self.runtime_document_preflight()?;
            let mut p = scope_params(&row.scope);
            p["checkpoint"] = serde_json::json!(row.checkpoint_id);
            self.run_query(
                "?[principal_id, session_id, session_genesis, checkpoint_id] := *pending_checkpoints{principal_id, session_id, session_genesis, checkpoint_id}, principal_id = $principal, session_id = $session, session_genesis = $genesis, checkpoint_id = $checkpoint :rm pending_checkpoints {principal_id, session_id, session_genesis, checkpoint_id}",
                Some(p),
            )?;
        }
        self.put_pending_checkpoint(row)
    }

    pub fn get_pending_checkpoint(
        &self,
        scope: &OrchestrationScope,
        checkpoint_id: &str,
    ) -> Result<Option<StoredPendingCheckpoint>, CozoError> {
        validate_scope(scope)?;
        validate_text("checkpoint id", checkpoint_id, 512)?;
        let _guard = self
            .runtime_document_transaction
            .lock()
            .map_err(|_| err("orchestration owner poisoned"))?;
        self.runtime_document_preflight()?;
        let mut p = scope_params(scope);
        p["checkpoint"] = serde_json::json!(checkpoint_id);
        let result = self.run_query(
            "?[checkpoint_id, run_id, workflow_id, node_id, status, revision, body_json, created_at, updated_at] := *pending_checkpoints{principal_id, session_id, session_genesis, checkpoint_id, run_id, workflow_id, node_id, status, revision, body_json, created_at, updated_at}, principal_id = $principal, session_id = $session, session_genesis = $genesis, checkpoint_id = $checkpoint :limit 1",
            Some(p),
        )?;
        let mut found = rows(result)?;
        found
            .pop()
            .map(|row| from_checkpoint_row(scope, &row))
            .transpose()
    }

    /// Exactly-once pending checkpoint consumption: existing revision must equal
    /// `expected_revision`, existing status must be `pending`, and the supplied
    /// row must be that revision + 1.
    pub fn consume_pending_checkpoint(
        &self,
        row: &StoredPendingCheckpoint,
        expected_revision: u64,
    ) -> Result<StoredPendingCheckpoint, CozoError> {
        validate_checkpoint(row)?;
        if expected_revision == 0
            || row.revision != expected_revision.saturating_add(1)
            || row.status == "pending"
        {
            return Err(err("invalid orchestration checkpoint consumption revision"));
        }
        let _guard = self
            .runtime_document_transaction
            .lock()
            .map_err(|_| err("orchestration owner poisoned"))?;
        self.runtime_document_preflight()?;
        let mut p = scope_params(&row.scope);
        p["checkpoint"] = serde_json::json!(row.checkpoint_id);
        let existing = rows(self.run_query(
            "?[run_id, workflow_id, node_id, status, revision, created_at] := *pending_checkpoints{principal_id, session_id, session_genesis, checkpoint_id, run_id, workflow_id, node_id, status, revision, created_at}, principal_id = $principal, session_id = $session, session_genesis = $genesis, checkpoint_id = $checkpoint :limit 1",
            Some(p.clone()),
        )?)?;
        let Some(old) = existing.first() else {
            return Err(err("orchestration checkpoint does not exist"));
        };
        if integer(old, "revision")? != expected_revision
            || text(old, "status")? != "pending"
            || text(old, "run_id")? != row.run_id
            || text(old, "workflow_id")? != row.workflow_id
            || text(old, "node_id")? != row.node_id
            || text(old, "created_at")? != row.created_at
        {
            return Err(err("orchestration checkpoint is stale, already consumed or changed"));
        }
        p["run"] = serde_json::json!(row.run_id);
        p["workflow"] = serde_json::json!(row.workflow_id);
        p["node"] = serde_json::json!(row.node_id);
        p["status"] = serde_json::json!(row.status);
        p["revision"] = serde_json::json!(row.revision);
        p["body"] = serde_json::json!(row.body_json);
        p["created"] = serde_json::json!(row.created_at);
        p["updated"] = serde_json::json!(row.updated_at);
        self.run_query(
            "?[principal_id, session_id, session_genesis, checkpoint_id, run_id, workflow_id, node_id, status, revision, body_json, created_at, updated_at] <- [[$principal, $session, $genesis, $checkpoint, $run, $workflow, $node, $status, $revision, $body, $created, $updated]] :put pending_checkpoints {principal_id, session_id, session_genesis, checkpoint_id => run_id, workflow_id, node_id, status, revision, body_json, created_at, updated_at}",
            Some(p),
        )?;
        self.sync_runtime_document_store()?;
        Ok(row.clone())
    }

    pub fn list_pending_checkpoints(
        &self,
        scope: &OrchestrationScope,
        run_id: Option<&str>,
        after: Option<&str>,
        limit: usize,
    ) -> Result<Vec<StoredPendingCheckpoint>, CozoError> {
        validate_scope(scope)?;
        let limit = page_limit(limit)?;
        let after = after.unwrap_or("");
        if !after.is_empty() {
            validate_text("checkpoint cursor", after, 512)?;
        }
        if let Some(run_id) = run_id {
            validate_text("run id", run_id, 512)?;
        }
        let _guard = self
            .runtime_document_transaction
            .lock()
            .map_err(|_| err("orchestration owner poisoned"))?;
        self.runtime_document_preflight()?;
        let mut p = scope_params(scope);
        p["after"] = serde_json::json!(after);
        p["run"] = serde_json::json!(run_id);
        let filter = if run_id.is_some() {
            ", run_id = $run"
        } else {
            ""
        };
        let result = self.run_query(
            &format!(
                "?[checkpoint_id, run_id, workflow_id, node_id, status, revision, body_json, created_at, updated_at] := *pending_checkpoints{{principal_id, session_id, session_genesis, checkpoint_id, run_id, workflow_id, node_id, status, revision, body_json, created_at, updated_at}}, principal_id = $principal, session_id = $session, session_genesis = $genesis, checkpoint_id > $after{filter} :order checkpoint_id :limit {limit}"
            ),
            Some(p),
        )?;
        rows(result)?
            .iter()
            .map(|row| from_checkpoint_row(scope, row))
            .collect()
    }

    // ── Workflow activity ──────────────────────────────────────────────────

    /// Next monotonic workflow activity sequence for this scoped run.
    pub fn next_workflow_activity_sequence(
        &self,
        scope: &OrchestrationScope,
        run_id: &str,
    ) -> Result<u64, CozoError> {
        validate_scope(scope)?;
        validate_text("run id", run_id, 512)?;
        let _guard = self
            .runtime_document_transaction
            .lock()
            .map_err(|_| err("orchestration owner poisoned"))?;
        self.runtime_document_preflight()?;
        let mut p = scope_params(scope);
        p["run"] = serde_json::json!(run_id);
        let latest = rows(self.run_query(
            "?[sequence] := *workflow_activity{principal_id, session_id, session_genesis, run_id, sequence}, principal_id = $principal, session_id = $session, session_genesis = $genesis, run_id = $run :order -sequence :limit 1",
            Some(p),
        )?)?;
        match latest.first() {
            Some(row) => integer(row, "sequence")?
                .checked_add(1)
                .ok_or_else(|| err("workflow activity sequence exhausted")),
            None => Ok(1),
        }
    }

    pub fn append_workflow_activity(&self, row: &WorkflowActivityRow) -> Result<(), CozoError> {
        validate_workflow_activity(row)?;
        let _guard = self
            .runtime_document_transaction
            .lock()
            .map_err(|_| err("orchestration owner poisoned"))?;
        self.runtime_document_preflight()?;
        let mut p = scope_params(&row.scope);
        p["run"] = serde_json::json!(row.run_id);
        let latest = rows(self.run_query(
            "?[sequence] := *workflow_activity{principal_id, session_id, session_genesis, run_id, sequence}, principal_id = $principal, session_id = $session, session_genesis = $genesis, run_id = $run :order -sequence :limit 1",
            Some(p.clone()),
        )?)?;
        let next = match latest.first() {
            Some(old) => integer(old, "sequence")?
                .checked_add(1)
                .ok_or_else(|| err("workflow activity sequence exhausted"))?,
            None => 1,
        };
        if row.sequence != next {
            return Err(err("workflow activity sequence is duplicate or out of order"));
        }
        p["sequence"] = serde_json::json!(row.sequence);
        p["workflow"] = serde_json::json!(row.workflow_id);
        p["task"] = serde_json::json!(row.task_id);
        p["node"] = serde_json::json!(row.node_id);
        p["kind"] = serde_json::json!(row.kind);
        p["status"] = serde_json::json!(row.status);
        p["operation"] = serde_json::json!(row.operation_id);
        p["receipt"] = serde_json::json!(row.receipt_ref_json);
        p["detail"] = serde_json::json!(row.detail_json);
        p["created"] = serde_json::json!(row.created_at);
        self.run_query(
            "?[principal_id, session_id, session_genesis, run_id, sequence, workflow_id, task_id, node_id, kind, status, operation_id, receipt_ref_json, detail_json, created_at] <- [[$principal, $session, $genesis, $run, $sequence, $workflow, $task, $node, $kind, $status, $operation, $receipt, $detail, $created]] :put workflow_activity {principal_id, session_id, session_genesis, run_id, sequence => workflow_id, task_id, node_id, kind, status, operation_id, receipt_ref_json, detail_json, created_at}",
            Some(p),
        )?;
        self.sync_runtime_document_store()?;
        Ok(())
    }

    pub fn list_workflow_activity(
        &self,
        scope: &OrchestrationScope,
        run_id: Option<&str>,
        workflow_id: Option<&str>,
        after_run_id: Option<&str>,
        after_sequence: Option<u64>,
        limit: usize,
    ) -> Result<Vec<WorkflowActivityRow>, CozoError> {
        validate_scope(scope)?;
        let limit = page_limit(limit)?;
        if let Some(run_id) = run_id {
            validate_text("run id", run_id, 512)?;
        }
        if let Some(workflow_id) = workflow_id {
            validate_text("workflow id", workflow_id, 256)?;
        }
        if let Some(after_run_id) = after_run_id {
            validate_text("activity run cursor", after_run_id, 512)?;
        }
        let cursor_run = match (after_run_id, after_sequence) {
            (None, None) => None,
            (Some(cursor), sequence) => Some((cursor, sequence.unwrap_or(0))),
            (None, Some(sequence)) => {
                if run_id.is_none() {
                    return Err(err(
                        "workflow activity pagination requires after_run_id or an exact run_id",
                    ));
                }
                Some((run_id.unwrap_or(""), sequence))
            }
        };
        let _guard = self
            .runtime_document_transaction
            .lock()
            .map_err(|_| err("orchestration owner poisoned"))?;
        self.runtime_document_preflight()?;
        let mut p = scope_params(scope);
        p["after"] = serde_json::json!(cursor_run.map(|(_, sequence)| sequence).unwrap_or(0));
        p["after_run"] = serde_json::json!(cursor_run.map(|(run, _)| run).unwrap_or(""));
        p["run"] = serde_json::json!(run_id);
        p["workflow"] = serde_json::json!(workflow_id);
        let run_filter = if run_id.is_some() {
            ", run_id = $run"
        } else {
            ""
        };
        let workflow_filter = if workflow_id.is_some() {
            ", workflow_id = $workflow"
        } else {
            ""
        };
        let selected = if cursor_run.is_some() && run_id.is_none() {
            let same_run = self.run_query(
                &format!(
                    "?[run_id, sequence, workflow_id, task_id, node_id, kind, status, operation_id, receipt_ref_json, detail_json, created_at] := *workflow_activity{{principal_id, session_id, session_genesis, run_id, sequence, workflow_id, task_id, node_id, kind, status, operation_id, receipt_ref_json, detail_json, created_at}}, principal_id = $principal, session_id = $session, session_genesis = $genesis, run_id = $after_run, sequence > $after{workflow_filter} :order sequence :limit {limit}"
                ),
                Some(p.clone()),
            )?;
            let later_runs = self.run_query(
                &format!(
                    "?[run_id, sequence, workflow_id, task_id, node_id, kind, status, operation_id, receipt_ref_json, detail_json, created_at] := *workflow_activity{{principal_id, session_id, session_genesis, run_id, sequence, workflow_id, task_id, node_id, kind, status, operation_id, receipt_ref_json, detail_json, created_at}}, principal_id = $principal, session_id = $session, session_genesis = $genesis, run_id > $after_run{workflow_filter} :order run_id, sequence :limit {limit}"
                ),
                Some(p),
            )?;
            let mut merged = rows(same_run)?;
            merged.extend(rows(later_runs)?);
            merged.sort_by(|left, right| {
                let left_key = (
                    left.get("run_id").and_then(Value::as_str).unwrap_or(""),
                    left.get("sequence").and_then(Value::as_u64).unwrap_or(0),
                );
                let right_key = (
                    right.get("run_id").and_then(Value::as_str).unwrap_or(""),
                    right.get("sequence").and_then(Value::as_u64).unwrap_or(0),
                );
                left_key.cmp(&right_key)
            });
            merged.truncate(limit);
            merged
        } else {
            let after_filter = if cursor_run.is_some() {
                ", sequence > $after"
            } else {
                ""
            };
            let result = self.run_query(
                &format!(
                    "?[run_id, sequence, workflow_id, task_id, node_id, kind, status, operation_id, receipt_ref_json, detail_json, created_at] := *workflow_activity{{principal_id, session_id, session_genesis, run_id, sequence, workflow_id, task_id, node_id, kind, status, operation_id, receipt_ref_json, detail_json, created_at}}, principal_id = $principal, session_id = $session, session_genesis = $genesis{run_filter}{workflow_filter}{after_filter} :order run_id, sequence :limit {limit}"
                ),
                Some(p),
            )?;
            rows(result)?
        };
        selected
            .iter()
            .map(|row| from_activity_row(scope, row))
            .collect()
    }

    // ── Shared root budget (64 asks+tasks+nodes per root) ──────────────────

    fn budget_view_locked(
        &self,
        scope: &OrchestrationScope,
        root_id: &str,
    ) -> Result<Option<RootBudgetView>, CozoError> {
        let mut p = scope_params(scope);
        p["root"] = serde_json::json!(root_id);
        let root = rows(self.run_query(
            "?[committed, reserved] := *orchestration_budget_roots{principal_id, session_id, session_genesis, root_id, committed, reserved}, principal_id = $principal, session_id = $session, session_genesis = $genesis, root_id = $root :limit 1",
            Some(p.clone()),
        )?)?;
        let Some(root) = root.first() else {
            return Ok(None);
        };
        let committed = integer(root, "committed")? as u32;
        let reserved = integer(root, "reserved")? as u32;
        let total = committed
            .checked_add(reserved)
            .ok_or_else(|| err("orchestration root budget overflow"))?;
        let mut p = scope_params(scope);
        p["root"] = serde_json::json!(root_id);
        let domains = rows(self.run_query(
            "?[domain, asks, tasks, nodes, committed, reserved] := *orchestration_budget_domains{principal_id, session_id, session_genesis, root_id, domain, asks, tasks, nodes, committed, reserved}, principal_id = $principal, session_id = $session, session_genesis = $genesis, root_id = $root :order domain",
            Some(p),
        )?)?;
        let mut per_domain = BTreeMap::new();
        for row in domains {
            let domain = text(&row, "domain")?;
            per_domain.insert(
                domain.clone(),
                RootBudgetDomainUsage {
                    domain,
                    asks: integer(&row, "asks")? as u32,
                    tasks: integer(&row, "tasks")? as u32,
                    nodes: integer(&row, "nodes")? as u32,
                    committed: integer(&row, "committed")? as u32,
                    reserved: integer(&row, "reserved")? as u32,
                },
            );
        }
        Ok(Some(RootBudgetView {
            root_id: root_id.to_owned(),
            total_asks_tasks_nodes: committed,
            reserved_asks_tasks_nodes: reserved,
            remaining: ORCHESTRATION_ROOT_BUDGET_MAX.saturating_sub(total),
            per_domain,
        }))
    }

    /// Execute fixed parameterized writes in one Cozo multi-transaction so a
    /// failure partway through budget accounting leaves no partial row updates.
    fn transact_orchestration_writes(
        &self,
        writes: &[(&str, Value)],
    ) -> Result<(), CozoError> {
        let txn = self.db.multi_transaction(true);
        for (query, params) in writes {
            if let Err(error) =
                txn.run_script(query, json_obj_to_params(params.clone()))
            {
                let _ = txn.abort();
                return Err(err(format!(
                    "orchestration transaction failed: {error}"
                )));
            }
        }
        txn.commit()
            .map_err(|error| err(format!("orchestration transaction commit failed: {error}")))
    }

    pub fn get_orchestration_budget(
        &self,
        scope: &OrchestrationScope,
        root_id: &str,
    ) -> Result<Option<RootBudgetView>, CozoError> {
        validate_scope(scope)?;
        validate_text("root", root_id, 512)?;
        let _guard = self
            .runtime_document_transaction
            .lock()
            .map_err(|_| err("orchestration owner poisoned"))?;
        self.runtime_document_preflight()?;
        self.budget_view_locked(scope, root_id)
    }

    /// Atomically reserve asks/tasks/nodes against a root's shared 64-unit
    /// budget. Idempotent for the exact same reservation id and counts;
    /// conflicting duplicates, out-of-cap requests and released reservations
    /// refuse.
    pub fn reserve_orchestration_budget(
        &self,
        scope: &OrchestrationScope,
        root_id: &str,
        domain: &str,
        reservation_id: &str,
        asks: u32,
        tasks: u32,
        nodes: u32,
    ) -> Result<RootBudgetReservation, CozoError> {
        validate_scope(scope)?;
        validate_text("root", root_id, 512)?;
        validate_text("budget domain", domain, 64)?;
        validate_text("budget reservation", reservation_id, 512)?;
        let requested = asks
            .checked_add(tasks)
            .and_then(|v| v.checked_add(nodes))
            .ok_or_else(|| err("orchestration root budget request overflow"))?;
        if requested == 0 {
            return Err(err("orchestration root budget request is empty"));
        }
        let _guard = self
            .runtime_document_transaction
            .lock()
            .map_err(|_| err("orchestration owner poisoned"))?;
        self.runtime_document_preflight()?;
        let mut p = scope_params(scope);
        p["root"] = serde_json::json!(root_id);
        p["reservation"] = serde_json::json!(reservation_id);
        let existing = rows(self.run_query(
            "?[domain, asks, tasks, nodes, status, created_at] := *orchestration_budget_reservations{principal_id, session_id, session_genesis, root_id, reservation_id, domain, asks, tasks, nodes, status, created_at}, principal_id = $principal, session_id = $session, session_genesis = $genesis, root_id = $root, reservation_id = $reservation :limit 1",
            Some(p.clone()),
        )?)?;
        if let Some(row) = existing.first() {
            if text(row, "domain")? == domain
                && integer(row, "asks")? == u64::from(asks)
                && integer(row, "tasks")? == u64::from(tasks)
                && integer(row, "nodes")? == u64::from(nodes)
                && text(row, "status")? == "reserved"
            {
                let view = self
                    .budget_view_locked(scope, root_id)?
                    .ok_or_else(|| err("orchestration root budget disappeared"))?;
                let total =
                    view.total_asks_tasks_nodes + view.reserved_asks_tasks_nodes;
                return Ok(RootBudgetReservation {
                    reservation_id: reservation_id.to_owned(),
                    root_id: root_id.to_owned(),
                    domain: domain.to_owned(),
                    asks,
                    tasks,
                    nodes,
                    total_after: total,
                    remaining: view.remaining,
                    created_at: text(row, "created_at")?,
                });
            }
            return Err(err("orchestration budget reservation duplicate or conflicting"));
        }
        let now = chrono::Utc::now().to_rfc3339_opts(chrono::SecondsFormat::Nanos, true);
        let root = rows(self.run_query(
            "?[committed, reserved, created_at] := *orchestration_budget_roots{principal_id, session_id, session_genesis, root_id, committed, reserved, created_at}, principal_id = $principal, session_id = $session, session_genesis = $genesis, root_id = $root :limit 1",
            Some(p.clone()),
        )?)?;
        let (committed, reserved, created_at) = match root.first() {
            Some(row) => (
                integer(row, "committed")? as u32,
                integer(row, "reserved")? as u32,
                text(row, "created_at")?,
            ),
            None => (0, 0, now.clone()),
        };
        let reserved_after = reserved
            .checked_add(requested)
            .ok_or_else(|| err("orchestration root budget reserved overflow"))?;
        let total_after = committed
            .checked_add(reserved_after)
            .ok_or_else(|| err("orchestration root budget total overflow"))?;
        if total_after > ORCHESTRATION_ROOT_BUDGET_MAX {
            return Err(err(format!(
                "shared root budget exhausted: {total_after} exceeds {ORCHESTRATION_ROOT_BUDGET_MAX}"
            )));
        }
        let mut dom = scope_params(scope);
        dom["root"] = serde_json::json!(root_id);
        dom["domain"] = serde_json::json!(domain);
        let domain_rows = rows(self.run_query(
            "?[asks, tasks, nodes, committed, reserved] := *orchestration_budget_domains{principal_id, session_id, session_genesis, root_id, domain, asks, tasks, nodes, committed, reserved}, principal_id = $principal, session_id = $session, session_genesis = $genesis, root_id = $root, domain = $domain :limit 1",
            Some(dom.clone()),
        )?)?;
        let (d_asks, d_tasks, d_nodes, d_committed, d_reserved) = match domain_rows.first() {
            Some(row) => (
                integer(row, "asks")? as u32,
                integer(row, "tasks")? as u32,
                integer(row, "nodes")? as u32,
                integer(row, "committed")? as u32,
                integer(row, "reserved")? as u32,
            ),
            None => (0, 0, 0, 0, 0),
        };
        let mut root_params = scope_params(scope);
        root_params["root"] = serde_json::json!(root_id);
        root_params["committed"] = serde_json::json!(committed);
        root_params["reserved"] = serde_json::json!(reserved_after);
        root_params["created"] = serde_json::json!(created_at);
        root_params["updated"] = serde_json::json!(now);
        let mut domain_params = dom;
        domain_params["asks"] = serde_json::json!(d_asks.saturating_add(asks));
        domain_params["tasks"] = serde_json::json!(d_tasks.saturating_add(tasks));
        domain_params["nodes"] = serde_json::json!(d_nodes.saturating_add(nodes));
        domain_params["committed"] = serde_json::json!(d_committed);
        domain_params["reserved"] = serde_json::json!(d_reserved.saturating_add(requested));
        let mut reservation_params = p;
        reservation_params["domain"] = serde_json::json!(domain);
        reservation_params["asks"] = serde_json::json!(asks);
        reservation_params["tasks"] = serde_json::json!(tasks);
        reservation_params["nodes"] = serde_json::json!(nodes);
        reservation_params["created"] = serde_json::json!(now);
        reservation_params["updated"] = serde_json::json!(now);
        self.transact_orchestration_writes(&[
            (
                "?[principal_id, session_id, session_genesis, root_id, committed, reserved, created_at, updated_at] <- [[$principal, $session, $genesis, $root, $committed, $reserved, $created, $updated]] :put orchestration_budget_roots {principal_id, session_id, session_genesis, root_id => committed, reserved, created_at, updated_at}",
                root_params,
            ),
            (
                "?[principal_id, session_id, session_genesis, root_id, domain, asks, tasks, nodes, committed, reserved] <- [[$principal, $session, $genesis, $root, $domain, $asks, $tasks, $nodes, $committed, $reserved]] :put orchestration_budget_domains {principal_id, session_id, session_genesis, root_id, domain => asks, tasks, nodes, committed, reserved}",
                domain_params,
            ),
            (
                "?[principal_id, session_id, session_genesis, root_id, reservation_id, domain, asks, tasks, nodes, status, created_at, updated_at] <- [[$principal, $session, $genesis, $root, $reservation, $domain, $asks, $tasks, $nodes, 'reserved', $created, $updated]] :put orchestration_budget_reservations {principal_id, session_id, session_genesis, root_id, reservation_id => domain, asks, tasks, nodes, status, created_at, updated_at}",
                reservation_params,
            ),
        ])?;
        self.sync_runtime_document_store()?;
        Ok(RootBudgetReservation {
            reservation_id: reservation_id.to_owned(),
            root_id: root_id.to_owned(),
            domain: domain.to_owned(),
            asks,
            tasks,
            nodes,
            total_after,
            remaining: ORCHESTRATION_ROOT_BUDGET_MAX - total_after,
            created_at: now,
        })
    }

    /// Commit a reserved unit so it becomes durable spent budget. A committed
    /// reservation can never be released to mint fresh allowance.
    pub fn commit_orchestration_budget_reservation(
        &self,
        scope: &OrchestrationScope,
        root_id: &str,
        reservation_id: &str,
    ) -> Result<RootBudgetReservation, CozoError> {
        validate_scope(scope)?;
        validate_text("root", root_id, 512)?;
        validate_text("budget reservation", reservation_id, 512)?;
        let _guard = self
            .runtime_document_transaction
            .lock()
            .map_err(|_| err("orchestration owner poisoned"))?;
        self.runtime_document_preflight()?;
        let mut p = scope_params(scope);
        p["root"] = serde_json::json!(root_id);
        p["reservation"] = serde_json::json!(reservation_id);
        let existing = rows(self.run_query(
            "?[domain, asks, tasks, nodes, status, created_at] := *orchestration_budget_reservations{principal_id, session_id, session_genesis, root_id, reservation_id, domain, asks, tasks, nodes, status, created_at}, principal_id = $principal, session_id = $session, session_genesis = $genesis, root_id = $root, reservation_id = $reservation :limit 1",
            Some(p.clone()),
        )?)?;
        let Some(row) = existing.first() else {
            return Err(err("orchestration budget reservation does not exist"));
        };
        let domain = text(row, "domain")?;
        let asks = integer(row, "asks")? as u32;
        let tasks = integer(row, "tasks")? as u32;
        let nodes = integer(row, "nodes")? as u32;
        let created_at = text(row, "created_at")?;
        let requested = asks
            .checked_add(tasks)
            .and_then(|v| v.checked_add(nodes))
            .ok_or_else(|| err("orchestration root budget overflow"))?;
        if requested == 0 {
            return Err(err("orchestration budget reservation is empty"));
        }
        let status = text(row, "status")?;
        if status == "released" {
            return Err(err("released orchestration budget reservation cannot be committed"));
        }
        if status == "committed" {
            let view = self
                .budget_view_locked(scope, root_id)?
                .ok_or_else(|| err("orchestration root budget disappeared"))?;
            let total = view.total_asks_tasks_nodes + view.reserved_asks_tasks_nodes;
            return Ok(RootBudgetReservation {
                reservation_id: reservation_id.to_owned(),
                root_id: root_id.to_owned(),
                domain,
                asks,
                tasks,
                nodes,
                total_after: total,
                remaining: view.remaining,
                created_at,
            });
        }
        let now = chrono::Utc::now().to_rfc3339_opts(chrono::SecondsFormat::Nanos, true);
        let root = rows(self.run_query(
            "?[committed, reserved, created_at] := *orchestration_budget_roots{principal_id, session_id, session_genesis, root_id, committed, reserved, created_at}, principal_id = $principal, session_id = $session, session_genesis = $genesis, root_id = $root :limit 1",
            Some(p.clone()),
        )?)?;
        let root = root
            .first()
            .ok_or_else(|| err("orchestration root budget root does not exist"))?;
        let committed = integer(root, "committed")? as u32;
        let reserved = integer(root, "reserved")? as u32;
        if reserved < requested {
            return Err(err("orchestration budget reservation accounting mismatch"));
        }
        let committed_after = committed
            .checked_add(requested)
            .ok_or_else(|| err("orchestration root budget overflow"))?;
        let reserved_after = reserved - requested;
        let total_after = committed_after + reserved_after;
        let mut dom = scope_params(scope);
        dom["root"] = serde_json::json!(root_id);
        dom["domain"] = serde_json::json!(domain);
        let domain_rows = rows(self.run_query(
            "?[asks, tasks, nodes, committed, reserved] := *orchestration_budget_domains{principal_id, session_id, session_genesis, root_id, domain, asks, tasks, nodes, committed, reserved}, principal_id = $principal, session_id = $session, session_genesis = $genesis, root_id = $root, domain = $domain :limit 1",
            Some(dom.clone()),
        )?)?;
        let d_row = domain_rows
            .first()
            .ok_or_else(|| err("orchestration budget domain row missing"))?;
        let d_asks = integer(d_row, "asks")? as u32;
        let d_tasks = integer(d_row, "tasks")? as u32;
        let d_nodes = integer(d_row, "nodes")? as u32;
        let d_committed = integer(d_row, "committed")? as u32;
        let d_reserved = integer(d_row, "reserved")? as u32;
        if d_reserved < requested {
            return Err(err("orchestration budget domain accounting mismatch"));
        }
        let mut root_params = scope_params(scope);
        root_params["root"] = serde_json::json!(root_id);
        root_params["committed"] = serde_json::json!(committed_after);
        root_params["reserved"] = serde_json::json!(reserved_after);
        root_params["created"] = serde_json::json!(text(root, "created_at")?);
        root_params["updated"] = serde_json::json!(now);
        let mut domain_params = dom;
        domain_params["asks"] = serde_json::json!(d_asks);
        domain_params["tasks"] = serde_json::json!(d_tasks);
        domain_params["nodes"] = serde_json::json!(d_nodes);
        domain_params["committed"] = serde_json::json!(d_committed.saturating_add(requested));
        domain_params["reserved"] = serde_json::json!(d_reserved - requested);
        let mut reservation_params = p;
        reservation_params["domain"] = serde_json::json!(domain);
        reservation_params["asks"] = serde_json::json!(asks);
        reservation_params["tasks"] = serde_json::json!(tasks);
        reservation_params["nodes"] = serde_json::json!(nodes);
        reservation_params["status"] = serde_json::json!("committed");
        reservation_params["created_at"] = serde_json::json!(created_at);
        reservation_params["updated_at"] = serde_json::json!(now);
        self.transact_orchestration_writes(&[
            (
                "?[principal_id, session_id, session_genesis, root_id, committed, reserved, created_at, updated_at] <- [[$principal, $session, $genesis, $root, $committed, $reserved, $created, $updated]] :put orchestration_budget_roots {principal_id, session_id, session_genesis, root_id => committed, reserved, created_at, updated_at}",
                root_params,
            ),
            (
                "?[principal_id, session_id, session_genesis, root_id, domain, asks, tasks, nodes, committed, reserved] <- [[$principal, $session, $genesis, $root, $domain, $asks, $tasks, $nodes, $committed, $reserved]] :put orchestration_budget_domains {principal_id, session_id, session_genesis, root_id, domain => asks, tasks, nodes, committed, reserved}",
                domain_params,
            ),
            (
                "?[principal_id, session_id, session_genesis, root_id, reservation_id, domain, asks, tasks, nodes, status, created_at, updated_at] <- [[$principal, $session, $genesis, $root, $reservation, $domain, $asks, $tasks, $nodes, $status, $created_at, $updated_at]] :put orchestration_budget_reservations {principal_id, session_id, session_genesis, root_id, reservation_id => domain, asks, tasks, nodes, status, created_at, updated_at}",
                reservation_params,
            ),
        ])?;
        self.sync_runtime_document_store()?;
        Ok(RootBudgetReservation {
            reservation_id: reservation_id.to_owned(),
            root_id: root_id.to_owned(),
            domain,
            asks,
            tasks,
            nodes,
            total_after,
            remaining: ORCHESTRATION_ROOT_BUDGET_MAX - total_after,
            created_at,
        })
    }

    /// Release only an unreserved/undispatched reservation. Committed units
    /// remain counted permanently so release cannot mint fresh allowance.
    pub fn release_orchestration_budget(
        &self,
        scope: &OrchestrationScope,
        root_id: &str,
        reservation_id: &str,
    ) -> Result<RootBudgetView, CozoError> {
        validate_scope(scope)?;
        validate_text("root", root_id, 512)?;
        validate_text("budget reservation", reservation_id, 512)?;
        let _guard = self
            .runtime_document_transaction
            .lock()
            .map_err(|_| err("orchestration owner poisoned"))?;
        self.runtime_document_preflight()?;
        let mut p = scope_params(scope);
        p["root"] = serde_json::json!(root_id);
        p["reservation"] = serde_json::json!(reservation_id);
        let existing = rows(self.run_query(
            "?[domain, asks, tasks, nodes, status, created_at] := *orchestration_budget_reservations{principal_id, session_id, session_genesis, root_id, reservation_id, domain, asks, tasks, nodes, status, created_at}, principal_id = $principal, session_id = $session, session_genesis = $genesis, root_id = $root, reservation_id = $reservation :limit 1",
            Some(p.clone()),
        )?)?;
        let Some(row) = existing.first() else {
            return Err(err("orchestration budget reservation does not exist"));
        };
        let domain = text(row, "domain")?;
        let asks = integer(row, "asks")? as u32;
        let tasks = integer(row, "tasks")? as u32;
        let nodes = integer(row, "nodes")? as u32;
        let requested = asks
            .checked_add(tasks)
            .and_then(|v| v.checked_add(nodes))
            .ok_or_else(|| err("orchestration root budget overflow"))?;
        if requested == 0 {
            return Err(err("orchestration budget reservation is empty"));
        }
        let reservation_created_at = text(row, "created_at")?;
        let status = text(row, "status")?;
        if status == "released" {
            return self
                .budget_view_locked(scope, root_id)?
                .ok_or_else(|| err("orchestration root budget disappeared"));
        }
        if status != "reserved" {
            return Err(err("committed or dispatched orchestration budget cannot be released"));
        }
        let now = chrono::Utc::now().to_rfc3339_opts(chrono::SecondsFormat::Nanos, true);
        let root = rows(self.run_query(
            "?[committed, reserved, created_at] := *orchestration_budget_roots{principal_id, session_id, session_genesis, root_id, committed, reserved, created_at}, principal_id = $principal, session_id = $session, session_genesis = $genesis, root_id = $root :limit 1",
            Some(p.clone()),
        )?)?;
        let root = root
            .first()
            .ok_or_else(|| err("orchestration root budget root does not exist"))?;
        let committed = integer(root, "committed")? as u32;
        let reserved = integer(root, "reserved")? as u32;
        if reserved < requested {
            return Err(err("orchestration budget reservation accounting mismatch"));
        }
        let reserved_after = reserved - requested;
        let mut dom = scope_params(scope);
        dom["root"] = serde_json::json!(root_id);
        dom["domain"] = serde_json::json!(domain);
        let domain_rows = rows(self.run_query(
            "?[asks, tasks, nodes, committed, reserved] := *orchestration_budget_domains{principal_id, session_id, session_genesis, root_id, domain, asks, tasks, nodes, committed, reserved}, principal_id = $principal, session_id = $session, session_genesis = $genesis, root_id = $root, domain = $domain :limit 1",
            Some(dom.clone()),
        )?)?;
        let d_row = domain_rows
            .first()
            .ok_or_else(|| err("orchestration budget domain row missing"))?;
        let d_asks = integer(d_row, "asks")? as u32;
        let d_tasks = integer(d_row, "tasks")? as u32;
        let d_nodes = integer(d_row, "nodes")? as u32;
        let d_committed = integer(d_row, "committed")? as u32;
        let d_reserved = integer(d_row, "reserved")? as u32;
        if d_reserved < requested || d_asks < asks || d_tasks < tasks || d_nodes < nodes {
            return Err(err("orchestration budget domain accounting mismatch"));
        }
        let mut root_params = scope_params(scope);
        root_params["root"] = serde_json::json!(root_id);
        root_params["committed"] = serde_json::json!(committed);
        root_params["reserved"] = serde_json::json!(reserved_after);
        root_params["created"] = serde_json::json!(text(root, "created_at")?);
        root_params["updated"] = serde_json::json!(now);
        let mut domain_params = dom;
        domain_params["asks"] = serde_json::json!(d_asks - asks);
        domain_params["tasks"] = serde_json::json!(d_tasks - tasks);
        domain_params["nodes"] = serde_json::json!(d_nodes - nodes);
        domain_params["committed"] = serde_json::json!(d_committed);
        domain_params["reserved"] = serde_json::json!(d_reserved - requested);
        let mut reservation_params = p;
        reservation_params["domain"] = serde_json::json!(domain);
        reservation_params["asks"] = serde_json::json!(asks);
        reservation_params["tasks"] = serde_json::json!(tasks);
        reservation_params["nodes"] = serde_json::json!(nodes);
        reservation_params["status"] = serde_json::json!("released");
        reservation_params["created_at"] = serde_json::json!(reservation_created_at);
        reservation_params["updated_at"] = serde_json::json!(now);
        self.transact_orchestration_writes(&[
            (
                "?[principal_id, session_id, session_genesis, root_id, committed, reserved, created_at, updated_at] <- [[$principal, $session, $genesis, $root, $committed, $reserved, $created, $updated]] :put orchestration_budget_roots {principal_id, session_id, session_genesis, root_id => committed, reserved, created_at, updated_at}",
                root_params,
            ),
            (
                "?[principal_id, session_id, session_genesis, root_id, domain, asks, tasks, nodes, committed, reserved] <- [[$principal, $session, $genesis, $root, $domain, $asks, $tasks, $nodes, $committed, $reserved]] :put orchestration_budget_domains {principal_id, session_id, session_genesis, root_id, domain => asks, tasks, nodes, committed, reserved}",
                domain_params,
            ),
            (
                "?[principal_id, session_id, session_genesis, root_id, reservation_id, domain, asks, tasks, nodes, status, created_at, updated_at] <- [[$principal, $session, $genesis, $root, $reservation, $domain, $asks, $tasks, $nodes, $status, $created_at, $updated_at]] :put orchestration_budget_reservations {principal_id, session_id, session_genesis, root_id, reservation_id => domain, asks, tasks, nodes, status, created_at, updated_at}",
                reservation_params,
            ),
        ])?;
        self.sync_runtime_document_store()?;
        self.budget_view_locked(scope, root_id)?
            .ok_or_else(|| err("orchestration root budget disappeared"))
    }

    // ── Shared global working-agent leases ─────────────────────────────────

    fn validate_slot_kind(kind: &str) -> Result<u32, CozoError> {
        match kind {
            "agent" => Ok(ORCHESTRATION_AGENT_SLOT_MAX),
            _ => Err(err("invalid orchestration slot kind")),
        }
    }

    fn slot_lease_from_row(
        kind: &str,
        owner_id: &str,
        row: &Value,
    ) -> Result<SlotLease, CozoError> {
        let lease_id = text(row, "lease_id")?;
        let acquired_at = text(row, "acquired_at")?;
        let expires_at_ms = integer(row, "expires_at_ms")? as i64;
        let ttl_seconds = integer(row, "ttl_seconds")?;
        let expires_at = chrono::DateTime::from_timestamp_millis(expires_at_ms)
            .ok_or_else(|| err("invalid orchestration slot expiry"))?
            .to_rfc3339_opts(chrono::SecondsFormat::Nanos, true);
        Ok(SlotLease {
            lease_id,
            kind: kind.to_owned(),
            owner_id: owner_id.to_owned(),
            acquired_at,
            expires_at,
            ttl_seconds,
        })
    }

    pub fn acquire_orchestration_slot(
        &self,
        kind: &str,
        owner_id: &str,
        ttl_seconds: u64,
    ) -> Result<SlotLease, CozoError> {
        self.try_acquire_orchestration_slot(kind, owner_id, ttl_seconds)?
            .ok_or_else(|| err(format!("orchestration {kind} slot capacity exhausted")))
    }

    /// None is the one pre-dispatch failure that can schedule a busy retry.
    /// Storage/lease errors never imply that capacity was exhausted.
    pub fn try_acquire_orchestration_slot(
        &self, kind: &str, owner_id: &str, ttl_seconds: u64,
    ) -> Result<Option<SlotLease>, CozoError> {
        let max = Self::validate_slot_kind(kind)?;
        validate_text("slot owner", owner_id, 512)?;
        if ttl_seconds == 0 || ttl_seconds > MAX_SLOT_TTL_SECONDS {
            return Err(err("orchestration slot ttl must be 1..=86400 seconds"));
        }
        let _guard = self
            .runtime_document_transaction
            .lock()
            .map_err(|_| err("orchestration owner poisoned"))?;
        self.runtime_document_preflight()?;
        let now = chrono::Utc::now();
        let now_ms = now.timestamp_millis();
        let expires_at_ms = now_ms
            .checked_add((ttl_seconds as i64).saturating_mul(1000))
            .ok_or_else(|| err("orchestration slot expiry overflow"))?;
        let mut p = serde_json::json!({
            "scope": SLOT_SCOPE_KEY,
            "kind": kind,
            "owner": owner_id,
            "now": now_ms,
        });
        let existing = rows(self.run_query(
            "?[lease_id, acquired_at, expires_at_ms, ttl_seconds] := *orchestration_slot_leases{scope_key, kind, owner_id, lease_id, acquired_at, expires_at_ms, ttl_seconds}, scope_key = $scope, kind = $kind, owner_id = $owner :limit 1",
            Some(p.clone()),
        )?)?;
        if let Some(row) = existing.first() {
            if integer(row, "expires_at_ms")? as i64 > now_ms {
                return Self::slot_lease_from_row(kind, owner_id, row).map(Some);
            }
            self.run_query(
                "?[scope_key, kind, owner_id] := *orchestration_slot_leases{scope_key, kind, owner_id, expires_at_ms}, scope_key = $scope, kind = $kind, owner_id = $owner, expires_at_ms <= $now :rm orchestration_slot_leases {scope_key, kind, owner_id}",
                Some(p.clone()),
            )?;
        }
        let active = rows(self.run_query(
            "?[lease_id] := *orchestration_slot_leases{scope_key, kind, owner_id, lease_id, expires_at_ms}, scope_key = $scope, kind = $kind, expires_at_ms > $now",
            Some(p.clone()),
        )?)?;
        if active.len() >= max as usize {
            return Ok(None);
        }
        let counter = SLOT_LEASE_COUNTER.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
        let lease_id = blake3::hash(
            format!("{SLOT_SCOPE_KEY}:{kind}:{owner_id}:{now_ms}:{counter}").as_bytes(),
        )
        .to_hex()
        .to_string();
        let acquired_at = now.to_rfc3339_opts(chrono::SecondsFormat::Nanos, true);
        p["lease"] = serde_json::json!(lease_id);
        p["acquired"] = serde_json::json!(acquired_at);
        p["expires"] = serde_json::json!(expires_at_ms);
        p["ttl"] = serde_json::json!(ttl_seconds);
        self.run_query(
            "?[scope_key, kind, owner_id, lease_id, acquired_at, expires_at_ms, ttl_seconds] <- [[$scope, $kind, $owner, $lease, $acquired, $expires, $ttl]] :put orchestration_slot_leases {scope_key, kind, owner_id => lease_id, acquired_at, expires_at_ms, ttl_seconds}",
            Some(p),
        )?;
        self.sync_runtime_document_store()?;
        let expires_at = chrono::DateTime::from_timestamp_millis(expires_at_ms)
            .ok_or_else(|| err("invalid orchestration slot expiry"))?
            .to_rfc3339_opts(chrono::SecondsFormat::Nanos, true);
        Ok(Some(SlotLease {
            lease_id,
            kind: kind.to_owned(),
            owner_id: owner_id.to_owned(),
            acquired_at,
            expires_at,
            ttl_seconds,
        }))
    }

    pub fn release_orchestration_slot(
        &self,
        kind: &str,
        owner_id: &str,
    ) -> Result<(), CozoError> {
        Self::validate_slot_kind(kind)?;
        validate_text("slot owner", owner_id, 512)?;
        let _guard = self
            .runtime_document_transaction
            .lock()
            .map_err(|_| err("orchestration owner poisoned"))?;
        self.runtime_document_preflight()?;
        let p = serde_json::json!({
            "scope": SLOT_SCOPE_KEY,
            "kind": kind,
            "owner": owner_id,
        });
        self.run_query(
            "?[scope_key, kind, owner_id] := *orchestration_slot_leases{scope_key, kind, owner_id}, scope_key = $scope, kind = $kind, owner_id = $owner :rm orchestration_slot_leases {scope_key, kind, owner_id}",
            Some(p),
        )?;
        self.sync_runtime_document_store()?;
        Ok(())
    }

    pub fn count_orchestration_slots(&self, kind: &str) -> Result<u32, CozoError> {
        Self::validate_slot_kind(kind)?;
        let _guard = self
            .runtime_document_transaction
            .lock()
            .map_err(|_| err("orchestration owner poisoned"))?;
        self.runtime_document_preflight()?;
        let now_ms = chrono::Utc::now().timestamp_millis();
        let p = serde_json::json!({
            "scope": SLOT_SCOPE_KEY,
            "kind": kind,
            "now": now_ms,
        });
        let active = rows(self.run_query(
            "?[lease_id] := *orchestration_slot_leases{scope_key, kind, owner_id, lease_id, expires_at_ms}, scope_key = $scope, kind = $kind, expires_at_ms > $now",
            Some(p),
        )?)?;
        Ok(active.len() as u32)
    }
}
