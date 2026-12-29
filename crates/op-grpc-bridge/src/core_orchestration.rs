//! Scoped orchestration records are projections of the existing core append
//! owner. A CAS holds the same commit boundary through durable append and SHM
//! publication; no episode/index database participates in acceptance.
use anyhow::{Context, Result, ensure};
use op_state_store::method_receipt::{MethodEventProof, validate_json_size};
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};

use super::*;

const MAX_VALUE_BYTES: usize = 128 * 1024;
const MAX_PAGE: usize = 256;

/// Private append metadata, not another record body or public receipt.
#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub(super) struct OrchestrationDelta {
    pub domain: String,
    pub key: String,
    pub revision: u64,
    pub operation_id: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub version: Option<OrchestrationVersionDelta>,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub(super) struct OrchestrationVersionDelta {
    pub key: String,
    pub revision: u64,
}

#[path = "core_agent_projection.rs"]
mod agents;
#[path = "core_owner_definitions.rs"]
mod owner_definitions;
pub(crate) use owner_definitions::{DefinitionApprovalState, OwnerDefinition};

#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct OrchestrationRecord {
    pub revision: u64,
    pub value: Value,
    pub owner_operation_id: String,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct OrchestrationCommit {
    pub record: OrchestrationRecord,
    pub proof: MethodEventProof,
}

#[derive(Clone, Debug)]
pub struct OrchestrationRecordUpdate {
    pub key: String,
    pub expected_revision: Option<u64>,
    pub value: Value,
}

/// Opaque native ownership for one exact scoped record. It retains attribution,
/// not a Runtime gate or authority to initiate another operation.
fn writer_scope(operation: &MethodOperation) -> Result<StateScope> {
    Ok(operation.owner().clone())
}

#[derive(Clone)]
pub(crate) struct OrchestrationWriter {
    operation: MethodOperation,
    domain: String,
    key: String,
    definition_guard: Option<std::sync::Arc<owner_definitions::DefinitionGuard>>,
}

fn validate_scope_domain(scope: &StateScope, domain: &str) -> Result<()> {
    projection::validate_scope(scope)?;
    ensure!(
        matches!(scope, StateScope::Private { .. }),
        "orchestration requires verified private scope"
    );
    ensure!(
        matches!(domain, "agents" | "workflows"),
        "unknown orchestration domain"
    );
    Ok(())
}

fn allowed_record_kind(domain: &str, kind: &str) -> bool {
    match domain {
        "agents" => matches!(
            kind,
            "agent"
                | "agent_version"
                | "agent_piece"
                | "agent_state"
                | "agent_activity"
                | "message"
                | "owner"
                | "step"
                | "workstack"
                | "role"
                | "role_version"
                | "policy"
                | "policy_version"
                | "checkpoint"
                | "step_recording"
                | "step_watch"
                | "step_pin"
                | "step_goals"
                | "step_gate"
                | "agent_timer"
                | "chatbot_plan"
                | "step_progress"
                | "step_hidden"
                | "step_failure"
                | "improve_attempts"
                | "improve_spend"
                | "split_day"
                | "merge_day"
                | "succession_day"
                | "successor"
                | "workflow_wake"
                | "agent_turn"
                | "search_record"
                | "lead_choice"
                | "choice_recording"
                | "base_step"
        ),
        "workflows" => matches!(
            kind,
            "graph" | "graph_version" | "run" | "checkpoint"
        ),
        _ => false,
    }
}

fn validate_key(scope: &StateScope, domain: &str, key: &str) -> Result<()> {
    validate_scope_domain(scope, domain)?;
    ensure!(
        !key.is_empty() && key.len() <= 512 && !key.chars().any(char::is_control),
        "invalid orchestration record key"
    );
    let (kind, id) = key
        .split_once(':')
        .context("orchestration record key lacks its kind prefix")?;
    ensure!(!id.is_empty(), "orchestration record key has an empty id");
    ensure!(
        allowed_record_kind(domain, kind),
        "unknown orchestration record kind {kind} for {domain}"
    );
    Ok(())
}

fn validate_address(scope: &StateScope, domain: &str, key: &str) -> Result<()> {
    validate_key(scope, domain, key)
}

fn decode_record(value: &Value) -> Result<OrchestrationRecord> {
    let record: OrchestrationRecord = serde_json::from_value(value.clone())?;
    ensure!(
        record.revision > 0,
        "invalid committed orchestration revision"
    );
    Ok(record)
}

fn definition_address<'a>(domain: &str, key: &'a str) -> Option<(&'a str, &'a str)> {
    let (kind, id) = key.split_once(':')?;
    (!id.is_empty()
        && matches!(
            (domain, kind),
            ("agents", "role" | "policy") | ("workflows", "graph")
        ))
    .then_some((kind, id))
}

fn immutable_definition_key(domain: &str, key: &str) -> bool {
    key.split_once(':').is_some_and(|(kind, _)| {
        matches!(
            (domain, kind),
            (
                "agents",
                "role_version" | "policy_version" | "agent_version" | "agent_piece" | "step"
            ) | ("workflows", "graph_version")
        )
    })
}

impl BridgeCore {
    pub fn orchestration_get(
        &self,
        scope: &StateScope,
        domain: &str,
        key: &str,
    ) -> Result<Option<OrchestrationRecord>> {
        validate_address(scope, domain, key)?;
        if agents::shared(domain, key) {
            return self.agent_projected_get(scope, key);
        }
        let Some(snapshot) =
            self.backend_snapshot(scope, domain, &op_plugins::canonical::plugin_path(domain))?
        else {
            return Ok(None);
        };
        snapshot
            .state
            .get("records")
            .and_then(|records| records.get(key))
            .map(decode_record)
            .transpose()
    }

    /// Select only outstanding messages from the verified owner's projection.
    /// No secondary mailbox, historical suffix limit or copy of read payloads.
    pub(crate) fn unread_agent_messages(
        &self,
        scope: &StateScope,
        agent: Option<&str>,
        workstack: Option<&str>,
    ) -> Result<Vec<op_agents::agent::MessageRecord>> {
        validate_scope_domain(scope, "agents")?;
        let Some(snapshot) = self.backend_snapshot(
            scope, "agents", &op_plugins::canonical::plugin_path("agents"),
        )? else {
            return Ok(Vec::new());
        };
        let Some(records) = snapshot.state.get("records") else { return Ok(Vec::new()) };
        let mut unread = Vec::new();
        for (key, envelope) in records.as_object().context("invalid agent records")? {
            if !key.starts_with("message:") {
                continue;
            }
            let value = &envelope["value"];
            if value["read"] == true
                || agent.is_some_and(|id| value["agent_id"] != id)
                || workstack.is_some_and(|id| value["workstack_id"] != id)
            {
                continue;
            }
            let message: op_agents::agent::MessageRecord = serde_json::from_value(value.clone())?;
            message.validate()?;
            ensure!(
                key == &op_agents::agent::message_key(&message.agent_id, message.sequence)
                    && envelope["revision"] == message.revision,
                "message identity or revision differs from its envelope"
            );
            unread.push(message);
        }
        unread.sort_unstable_by(|a, b| {
            (a.created_at_unix_ms, a.sequence, &a.agent_id)
                .cmp(&(b.created_at_unix_ms, b.sequence, &b.agent_id))
        });
        Ok(unread)
    }

    /// Bounded, sorted projection page. Prefix is a domain-owned record kind,
    /// never an authorization scope or a filesystem path.
    pub fn orchestration_list(
        &self,
        scope: &StateScope,
        domain: &str,
        prefix: &str,
        after: Option<&str>,
        limit: usize,
    ) -> Result<Vec<(String, OrchestrationRecord)>> {
        validate_scope_domain(scope, domain)?;
        ensure!(
            prefix.len() <= 512
                && !prefix.chars().any(char::is_control)
                && prefix.is_empty()
                    || prefix
                        .split_once(':')
                        .is_none_or(|(kind, _)| allowed_record_kind(domain, kind)),
            "invalid orchestration list prefix"
        );
        if let Some(after) = after {
            validate_address(scope, domain, after)?;
        }
        ensure!(
            limit > 0 && limit <= MAX_PAGE,
            "orchestration page limit must be 1..=256"
        );
        if agents::shared(domain, prefix) {
            return self.agent_projected_list(scope, prefix, after, limit);
        }
        let Some(snapshot) =
            self.backend_snapshot(scope, domain, &op_plugins::canonical::plugin_path(domain))?
        else {
            return Ok(Vec::new());
        };
        let Some(records) = snapshot.state.get("records") else {
            return Ok(Vec::new());
        };
        let records = records
            .as_object()
            .context("committed orchestration records are not an object")?;
        let mut keys: Vec<_> = records
            .keys()
            .filter(|key| key.starts_with(prefix) && after.is_none_or(|after| key.as_str() > after))
            .collect();
        keys.sort_unstable();
        keys.into_iter()
            .take(limit)
            .map(|key| Ok((key.clone(), decode_record(&records[key])?)))
            .collect()
    }

    pub(crate) fn orchestration_writer(
        &self,
        operation: &MethodOperation,
        domain: &str,
        key: &str,
    ) -> Result<OrchestrationWriter> {
        let _boundary = self
            .inner
            .commit
            .lock()
            .map_err(|_| anyhow::anyhow!("bridge commit owner poisoned"))?;
        let owner = self
            .inner
            .persistent
            .as_ref()
            .context("durable bridge required")?
            .lock()
            .map_err(|_| anyhow::anyhow!("durable bridge owner poisoned"))?;
        let (scope, schema_hash, method, capability) =
            owner.orchestration_attribution(operation, domain)?;
        ensure!(
            domain != "agents" || !owner_definitions::is_definition_key(key),
            "owner definition requires a canonical global-head guard"
        );
        validate_address(&scope, domain, key)?;
        let schema = owner.pin(&self.inner.catalog, domain, &schema_hash)?;
        let declaration = schema
            .methods
            .get(&method)
            .context("orchestration mutator absent from sealed owner")?;
        ensure!(
            declaration.side_effect == op_state_store::SideEffect::Mutation
                && declaration.required_capability.as_deref() == Some(capability.as_str()),
            "only an actual admitted mutation can own orchestration records"
        );
        Ok(OrchestrationWriter {
            operation: operation.clone(),
            domain: domain.to_owned(),
            key: key.to_owned(),
            definition_guard: None,
        })
    }

    /// Recover projection ownership, not execution authority. The original
    /// acceptance terminal and record creator must both match this scope.
    pub(crate) fn recover_orchestration_writer(
        &self,
        scope: &StateScope,
        operation_id: &str,
        acceptance: &MethodEventProof,
        domain: &str,
        key: &str,
    ) -> Result<OrchestrationWriter> {
        validate_address(scope, domain, key)?;
        let operation = {
            let _boundary = self
                .inner
                .commit
                .lock()
                .map_err(|_| anyhow::anyhow!("bridge commit owner poisoned"))?;
            let owner = self
                .inner
                .persistent
                .as_ref()
                .context("durable bridge required")?
                .lock()
                .map_err(|_| anyhow::anyhow!("durable bridge owner poisoned"))?;
            owner.require_available()?;
            let snapshot = owner
                .snapshot(
                    &self.inner.catalog,
                    scope,
                    domain,
                    &op_plugins::canonical::plugin_path(domain),
                    false,
                )?
                .context("orchestration record unavailable")?;
            let record = decode_record(
                snapshot
                    .state
                    .get("records")
                    .and_then(|records| records.get(key))
                    .context("orchestration record unavailable")?,
            )?;
            ensure!(
                record.owner_operation_id == operation_id,
                "orchestration record has another acceptance owner"
            );
            owner.recover_orchestration_operation(scope, operation_id, acceptance)?
        };
        self.orchestration_writer(&operation, domain, key)
    }

    /// Retained owners may reconcile already-dispatched effects after revocation.
    /// This does not re-admit effects or let a read grant mutate domain records.
    pub(crate) fn orchestration_cas(
        &self,
        writer: &OrchestrationWriter,
        expected_revision: Option<u64>,
        value: Value,
    ) -> Result<OrchestrationCommit> {
        if agents::shared(&writer.domain, &writer.key)
            || (writer.domain == "agents" && writer.key.starts_with("workstack:"))
        {
            return self.orchestration_cas_records(writer, vec![OrchestrationRecordUpdate {
                key: writer.key.clone(), expected_revision, value,
            }]);
        }
        self.orchestration_commit(writer, expected_revision, value, None)
            .map(|(commit, _)| commit)
    }

    /// Atomically commit several records under one admitted operation. The
    /// controller uses this to create an agent, its immutable definition and
    /// its ownership record in one durable append with no observable partial
    /// state.
    pub(crate) fn orchestration_cas_records(
        &self,
        writer: &OrchestrationWriter,
        updates: Vec<OrchestrationRecordUpdate>,
    ) -> Result<OrchestrationCommit> {
        ensure!(!updates.is_empty(), "atomic record update set is empty");
        ensure!(
            writer.definition_guard.is_none(),
            "definition guard cannot be combined with a multi-record update"
        );
        let domain = writer.domain.as_str();
        validate_scope_domain(&writer_scope(&writer.operation)?, domain)?;
        let _boundary = self
            .inner
            .commit
            .lock()
            .map_err(|_| anyhow::anyhow!("bridge commit owner poisoned"))?;
        let mut owner = self
            .inner
            .persistent
            .as_ref()
            .context("durable bridge required")?
            .lock()
            .map_err(|_| anyhow::anyhow!("durable bridge owner poisoned"))?;
        let (scope, schema_hash, method, capability_id) =
            owner.orchestration_attribution(&writer.operation, domain)?;
        ensure!(
            matches!(scope, StateScope::Private { .. }),
            "private orchestration owner required"
        );
        let StateScope::Private { principal_id, .. } = &scope else {
            anyhow::bail!("private orchestration owner required");
        };
        let schema = owner.pin(&self.inner.catalog, domain, &schema_hash)?;
        let declaration = schema
            .methods
            .get(&method)
            .context("orchestration mutator absent from sealed owner")?;
        ensure!(
            declaration.side_effect == op_state_store::SideEffect::Mutation
                && declaration.required_capability.as_deref() == Some(capability_id.as_str()),
            "only an actual admitted mutation can own orchestration records"
        );
        let path = op_plugins::canonical::plugin_path(domain);
        let snapshot = owner.snapshot(&self.inner.catalog, &scope, domain, &path, false)?;
        let mut root = snapshot
            .map(|snapshot| snapshot.state)
            .unwrap_or_else(|| json!({}));
        let mut records = match root
            .as_object_mut()
            .context("committed orchestration root is not an object")?
            .remove("records")
        {
            Some(Value::Object(records)) => records,
            None => serde_json::Map::new(),
            Some(_) => anyhow::bail!("committed orchestration records are not an object"),
        };
        let needs_system = domain == "agents" && updates.iter().any(|u|
            agents::shared(domain, &u.key) || u.key.starts_with("workstack:"));
        let mut system = if needs_system {
            match owner.snapshot(&self.inner.catalog, &StateScope::Public, domain, &path, false)?
                .and_then(|mut snapshot| snapshot.state.as_object_mut()?.remove("records"))
            {
                Some(Value::Object(map)) => map,
                None => serde_json::Map::new(),
                _ => anyhow::bail!("invalid controller agent projection"),
            }
        } else { serde_json::Map::new() };
        agents::prepare(domain, &updates, &records, &mut system, writer.operation.operation_id())?;
        let mut seen = std::collections::BTreeSet::new();
        let mut committed = Vec::with_capacity(updates.len());
        let mut version_delta: Option<OrchestrationVersionDelta> = None;
        for update in &updates {
            validate_key(&scope, domain, &update.key)?;
            ensure!(
                seen.insert(update.key.clone()),
                "atomic record update repeats a key"
            );
            validate_json_size(&update.value, MAX_VALUE_BYTES)?;
            let shared = agents::shared(domain, &update.key);
            let previous = (if shared { &system } else { &records })
                .get(&update.key)
                .map(decode_record)
                .transpose()?;
            ensure!(
                previous.as_ref().map(|record| record.revision) == update.expected_revision,
                "orchestration revision conflict; reload the committed record"
            );
            if immutable_definition_key(domain, &update.key) {
                ensure!(
                    previous.is_none() && update.expected_revision.is_none(),
                    "immutable definitions cannot be updated; publish a new record"
                );
            }
            if let Some((kind, id)) = definition_address(domain, &update.key) {
                let number = update
                    .value
                    .get("version")
                    .and_then(Value::as_u64)
                    .context("definition head version absent")?;
                let version_key = format!("{kind}_version:{id}:{number:020}");
                let has_version = updates.iter().any(|u| u.key == version_key);
                ensure!(
                    has_version
                        || previous
                            .as_ref()
                            .and_then(|record| record.value.get("version"))
                            .and_then(Value::as_u64)
                            == Some(number),
                    "definition creation or version change requires atomic publication"
                );
            }
            let revision = update
                .expected_revision
                .unwrap_or(0)
                .checked_add(1)
                .context("orchestration revision exhausted")?;
            let owner_operation_id = previous
                .as_ref()
                .map(|record| record.owner_operation_id.clone())
                .unwrap_or_else(|| writer.operation.operation_id().to_owned());
            let record = OrchestrationRecord {
                revision,
                value: update.value.clone(),
                owner_operation_id,
            };
            committed.push((update.key.clone(), record.clone(), revision));
            if shared {
                agents::publish(&update.key, &record, &mut records, &mut system)?;
            } else {
                records.insert(update.key.clone(), serde_json::to_value(&record)?);
            }
        }
        // Validate immutable version records carried in the same set after
        // all heads are visible, then populate their version delta.
        for update in &updates {
            if let Some((kind, id)) = definition_address(domain, &update.key) {
                let number = update
                    .value
                    .get("version")
                    .and_then(Value::as_u64)
                    .context("definition head version absent")?;
                let version_key = format!("{kind}_version:{id}:{number:020}");
                if let Some(version) = updates.iter().find(|u| u.key == version_key) {
                    validate_key(&scope, domain, &version_key)?;
                    let version_number = version
                        .value
                        .get("version")
                        .and_then(Value::as_u64)
                        .filter(|n| *n == number)
                        .context("atomic version body differs from its head")?;
                    ensure!(
                        version_number == number && version.expected_revision.is_none(),
                        "atomic immutable version must be a new exact version"
                    );
                    version_delta = Some(OrchestrationVersionDelta {
                        key: version_key,
                        revision: 1,
                    });
                }
            }
        }
        let mut projections = Vec::new();
        if needs_system {
            let mut fields = serde_json::Map::new();
            fields.insert("records".into(), Value::Object(system));
            projections.push(BackendProjection {
                plugin_id: domain.into(), object_path: path.clone(), schema_hash: schema_hash.clone(),
                scope: StateScope::Public, state: BackendStateUpdate::Fields(Value::Object(fields)),
            });
        }
        let primary_key = updates[0].key.clone();
        let (_, commit_record, primary_revision) = committed[0].clone();
        let mutation = CoreMutation {
            plugin_id: domain.to_owned(),
            object_path: path,
            operation: CoreOperation::ApplyPatch,
            member_name: method,
            value: json!({
                "record_keys": updates.iter().map(|u| u.key.clone()).collect::<Vec<_>>(),
                "revisions": committed.iter().map(|(_, _, revision)| *revision).collect::<Vec<_>>()
            }),
            actor_id: principal_id.clone(),
            capability_id,
            idempotency_key: uuid::Uuid::new_v4().to_string(),
        };
        let state = owner.commit_with_updates(
            &self.inner.catalog,
            scope.clone(),
            BackendCommit {
                mutation,
                scope: scope.clone(),
                schema_hash,
                state: BackendStateUpdate::Fields(json!({"records": records})),
                result: None,
            },
            projections,
            None,
            Some(OrchestrationDelta {
                domain: domain.to_owned(),
                key: primary_key,
                revision: primary_revision,
                operation_id: writer.operation.operation_id().to_owned(),
                version: version_delta,
            }),
        )?;
        let proof = MethodEventProof {
            event_id: state.event.event_id,
            event_hash: state.event.event_hash.clone(),
        };
        self.notify_committed(&state);
        Ok(OrchestrationCommit {
            record: commit_record,
            proof,
        })
    }

    /// One existing append publishes an immutable definition and its head.
    /// No observable orphan body or head can survive a crash between writes.
    pub(crate) fn orchestration_publish_definition(
        &self,
        writer: &OrchestrationWriter,
        expected_revision: Option<u64>,
        head: Value,
        version_key: &str,
        version: Value,
    ) -> Result<(OrchestrationCommit, OrchestrationRecord)> {
        ensure!(
            definition_address(&writer.domain, &writer.key).is_some(),
            "unknown definition head kind"
        );
        let (commit, version) = self.orchestration_commit(
            writer,
            expected_revision,
            head,
            Some((version_key, version)),
        )?;
        Ok((
            commit,
            version.context("atomic definition version record absent")?,
        ))
    }

    fn orchestration_commit(
        &self,
        writer: &OrchestrationWriter,
        expected_revision: Option<u64>,
        value: Value,
        version: Option<(&str, Value)>,
    ) -> Result<(OrchestrationCommit, Option<OrchestrationRecord>)> {
        validate_json_size(&value, MAX_VALUE_BYTES)?;
        if let Some((_, value)) = &version {
            validate_json_size(value, MAX_VALUE_BYTES)?;
        }
        let _boundary = self
            .inner
            .commit
            .lock()
            .map_err(|_| anyhow::anyhow!("bridge commit owner poisoned"))?;
        let mut owner = self
            .inner
            .persistent
            .as_ref()
            .context("durable bridge required")?
            .lock()
            .map_err(|_| anyhow::anyhow!("durable bridge owner poisoned"))?;
        let domain = writer.domain.as_str();
        let key = writer.key.as_str();
        let (scope, schema_hash, method, capability_id) =
            owner.orchestration_attribution(&writer.operation, domain)?;
        ensure!(
            !immutable_definition_key(domain, key) || expected_revision.is_none(),
            "immutable definitions cannot be updated; publish a new record"
        );
        let definition = definition_address(domain, key);
        if definition.is_some() {
            owner.require_live_definition_writer(&writer.operation)?;
        }
        if let Some(guard) = &writer.definition_guard {
            owner.validate_definition_guard(
                &writer.operation,
                guard,
                key,
                &value,
                expected_revision,
            )?;
            if let Some((version_key, version)) = &version {
                owner.validate_definition_guard(
                    &writer.operation,
                    guard,
                    version_key,
                    version,
                    None,
                )?;
            }
        } else {
            ensure!(
                domain != "agents" || !owner_definitions::is_definition_key(key),
                "owner definition requires a canonical global-head guard"
            );
        }
        let StateScope::Private {
            principal_id: actor_id,
            ..
        } = &scope
        else {
            anyhow::bail!("private orchestration owner required");
        };
        let path = op_plugins::canonical::plugin_path(domain);
        let snapshot = owner.snapshot(&self.inner.catalog, &scope, domain, &path, false)?;
        let mut root = snapshot
            .map(|snapshot| snapshot.state)
            .unwrap_or_else(|| json!({}));
        let mut records = match root
            .as_object_mut()
            .context("committed orchestration root is not an object")?
            .remove("records")
        {
            Some(Value::Object(records)) => records,
            None => serde_json::Map::new(),
            Some(_) => anyhow::bail!("committed orchestration records are not an object"),
        };
        let previous = records.get(key).map(decode_record).transpose()?;
        ensure!(
            previous.as_ref().map(|record| record.revision) == expected_revision,
            "orchestration revision conflict; reload the committed record"
        );
        let revision = expected_revision
            .unwrap_or(0)
            .checked_add(1)
            .context("orchestration revision exhausted")?;
        let mut version_delta = None;
        let version_record = if let Some((version_key, version_value)) = version {
            let (kind, id) =
                definition.context("atomic publication requires a known definition head")?;
            validate_address(&scope, domain, version_key)?;
            let number = version_value
                .get("version")
                .and_then(Value::as_u64)
                .filter(|number| *number > 0)
                .context("immutable definition version absent")?;
            ensure!(
                version_key == format!("{kind}_version:{id}:{number:020}")
                    && value.get("version").and_then(Value::as_u64) == Some(number)
                    && value.get("disabled").and_then(Value::as_bool) == Some(false),
                "definition head and immutable body do not identify the same enabled version"
            );
            ensure!(
                number
                    == previous
                        .as_ref()
                        .map(|record| record
                            .value
                            .get("version")
                            .and_then(Value::as_u64)
                            .context("previous definition head version absent"))
                        .transpose()?
                        .unwrap_or(0)
                        .checked_add(1)
                        .context("definition version exhausted")?,
                "definition publication requires next version"
            );
            ensure!(
                !records.contains_key(version_key),
                "immutable definition version already exists"
            );
            let record = OrchestrationRecord {
                revision: 1,
                value: version_value,
                owner_operation_id: writer.operation.operation_id().to_owned(),
            };
            records.insert(version_key.to_owned(), serde_json::to_value(&record)?);
            version_delta = Some(OrchestrationVersionDelta {
                key: version_key.to_owned(),
                revision: 1,
            });
            Some(record)
        } else {
            if definition.is_some() {
                let number = value
                    .get("version")
                    .and_then(Value::as_u64)
                    .context("definition head version absent")?;
                ensure!(
                    previous
                        .as_ref()
                        .and_then(|record| record.value.get("version"))
                        .and_then(Value::as_u64)
                        == Some(number),
                    "definition creation or version change requires atomic publication"
                );
            }
            None
        };
        let owner_operation_id = previous
            .as_ref()
            .map(|record| record.owner_operation_id.clone())
            .unwrap_or_else(|| writer.operation.operation_id().to_owned());
        let record = OrchestrationRecord {
            revision,
            value,
            owner_operation_id,
        };
        records.insert(key.to_owned(), serde_json::to_value(&record)?);
        let mutation = CoreMutation {
            plugin_id: domain.to_owned(),
            object_path: path,
            operation: CoreOperation::ApplyPatch,
            member_name: method,
            value: json!({"record_key":key,"expected_revision":expected_revision,"revision":revision}),
            actor_id: actor_id.clone(),
            capability_id,
            idempotency_key: uuid::Uuid::new_v4().to_string(),
        };
        let state = owner.commit_with_updates(
            &self.inner.catalog,
            scope.clone(),
            BackendCommit {
                mutation,
                scope: scope.clone(),
                schema_hash,
                state: BackendStateUpdate::Fields(json!({"records": records})),
                result: None,
            },
            Vec::new(),
            None,
            Some(OrchestrationDelta {
                domain: domain.to_owned(),
                key: key.to_owned(),
                revision,
                operation_id: writer.operation.operation_id().to_owned(),
                version: version_delta,
            }),
        )?;
        let proof = MethodEventProof {
            event_id: state.event.event_id,
            event_hash: state.event.event_hash.clone(),
        };
        self.notify_committed(&state);
        Ok((OrchestrationCommit { record, proof }, version_record))
    }
}
