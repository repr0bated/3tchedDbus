//! The system's agents tree is schema-private. A verified mutation owns the
//! append; the controller, not an argument or a principal string, picks which
//! rows go into that tree. No cross-principal private snapshot is ever read.
use super::*;
use std::collections::{BTreeMap, BTreeSet};
use serde_json::Map;

type Records = Map<String, Value>;

pub(super) fn shared(domain: &str, key: &str) -> bool {
    domain == "agents" && key.split_once(':').is_some_and(|(kind, _)| matches!(kind,
        "agent" | "agent_version" | "agent_piece" | "owner" | "successor" | "split_day" | "merge_day" | "succession_day"
        | "step" | "step_watch" | "step_recording" | "step_progress" | "step_goals" | "step_pin"
        | "step_hidden" | "step_failure" | "step_gate" | "base_step"
        | "improve_attempts" | "improve_spend" | "lead_choice" | "choice_recording" | "chatbot_plan"))
}

fn scoped_projection(key: &str) -> bool {
    key.starts_with("agent:")
}

const PERSONAL: &[&str] = &["notes", "notes_revision", "last_input_digest", "last_actions"];

fn attach_private(record: &mut OrchestrationRecord, key: &str, private: &Value) -> Result<()> {
    let Some(fields) = private.get(key).and_then(|row| row.get("value")) else { return Ok(()) };
    let head = record.value.as_object_mut().context("invalid agent definition")?;
    for &field in PERSONAL {
        if let Some(value) = fields.get(field) { head.insert(field.into(), value.clone()); }
    }
    Ok(())
}

impl BridgeCore {
    pub(crate) fn agent_shared_get(&self, key: &str) -> Result<Option<OrchestrationRecord>> {
        ensure!(shared("agents", key), "not a shared agent record");
        let Some(snapshot) = self.backend_snapshot(&StateScope::Public, "agents", &op_plugins::canonical::plugin_path("agents"))? else { return Ok(None) };
        snapshot.state["records"].get(key).map(decode_record).transpose()
    }

    pub(super) fn agent_projected_get(&self, scope: &StateScope, key: &str) -> Result<Option<OrchestrationRecord>> {
        let mut row = self.agent_shared_get(key)?;
        if scoped_projection(key) && let Some(record) = row.as_mut()
            && let Some(private) = self.backend_snapshot(scope, "agents", &op_plugins::canonical::plugin_path("agents"))?
        {
            attach_private(record, key, &private.state["records"])?;
        }
        Ok(row)
    }

    pub(crate) fn agent_shared_list(&self, prefix: &str, after: Option<&str>, limit: usize) -> Result<Vec<(String, OrchestrationRecord)>> {
        ensure!(shared("agents", prefix) && (1..=MAX_PAGE).contains(&limit), "invalid system agent page");
        let Some(snapshot) = self.backend_snapshot(&StateScope::Public, "agents", &op_plugins::canonical::plugin_path("agents"))? else { return Ok(Vec::new()) };
        let Some(records) = snapshot.state.get("records").and_then(Value::as_object) else { return Ok(Vec::new()) };
        let mut matching: Vec<_> = records.keys().filter(|key| key.starts_with(prefix) && after.is_none_or(|cursor| key.as_str() > cursor)).collect();
        matching.sort_unstable();
        matching.into_iter().take(limit).map(|key| Ok((key.clone(), decode_record(&records[key])?))).collect()
    }

    pub(super) fn agent_projected_list(&self, scope: &StateScope, prefix: &str, after: Option<&str>, limit: usize) -> Result<Vec<(String, OrchestrationRecord)>> {
        let mut rows = self.agent_shared_list(prefix, after, limit)?;
        if scoped_projection(prefix) && !rows.is_empty()
            && let Some(private) = self.backend_snapshot(scope, "agents", &op_plugins::canonical::plugin_path("agents"))?
        {
            for (key, row) in &mut rows { attach_private(row, key, &private.state["records"])?; }
        }
        Ok(rows)
    }

    pub(crate) fn agent_shared_cas_records(&self, operation: &MethodOperation, updates: Vec<OrchestrationRecordUpdate>) -> Result<OrchestrationCommit> {
        let first = updates.first().context("no shared records supplied")?;
        ensure!(updates.iter().all(|u| shared("agents", &u.key)), "private row in shared agent write");
        let writer = self.orchestration_writer(operation, "agents", &first.key)?;
        self.orchestration_cas_records(&writer, updates)
    }
}

// Track only aggregate references, never the private workstack IDs or who
// owns them. Handover is safe only when no uncompensated client is left.
fn membership(value: &Value, sign: i64, changes: &mut BTreeMap<String, i64>) -> Result<()> {
    let ws: op_agents::agent::WorkstackRecord = serde_json::from_value(value.clone())?;
    if !ws.is_terminal() {
        let ids: BTreeSet<_> = ws.lead_agent_id.into_iter().chain(ws.agents_asked).collect();
        for id in ids { *changes.entry(id).or_default() += sign; }
    }
    Ok(())
}

pub(super) fn prepare(domain: &str, updates: &[OrchestrationRecordUpdate], private: &Records, system: &mut Records, creator: &str) -> Result<()> {
    if domain != "agents" { return Ok(()) }
    let mut changes = BTreeMap::new();
    let mut handovers = BTreeMap::new();
    let succession = updates.iter().any(|u| u.key.starts_with("succession_day:"));
    for update in updates {
        if update.key.starts_with("workstack:") {
            if let Some(old) = private.get(&update.key) { membership(&old["value"], -1, &mut changes)?; }
            membership(&update.value, 1, &mut changes)?;
        } else if let Some(id) = update.key.strip_prefix("agent:") && let Some(previous) = system.get(&update.key) {
            let old = &previous["value"];
            let retiring = update.value["status"] == "retired" && old["status"] != "retired";
            if succession || retiring || old["components"] != update.value["components"] {
                handovers.insert(id, retiring);
            }
        }
    }
    if !handovers.is_empty() {
        let mut covered = BTreeMap::new();
        for update in updates.iter().filter(|u| u.key.starts_with("workstack:")) {
            if let Some(old) = private.get(&update.key) { membership(&old["value"], 1, &mut covered)?; }
        }
        for &id in handovers.keys() {
            let outstanding = system.get(&format!("active_references:{id}"))
                .map(|row| row["value"].as_i64().context("missing active reference count")).transpose()?.unwrap_or(0);
            ensure!(outstanding == covered.get(id).copied().unwrap_or(0),
                "agent still owns open work outside the pending handover");
        }
    }
    for (id, delta) in changes {
        if delta == 0 { continue }
        let key = format!("active_references:{id}");
        let mut count = system.get(&key).map(decode_record).transpose()?.unwrap_or_else(|| OrchestrationRecord {
            value: Value::from(0), revision: 0, owner_operation_id: creator.to_owned(),
        });
        let next = count.value.as_u64().context("invalid active reference count")?.checked_add_signed(delta)
            .context("active agent reference changed; review legacy work before handover")?;
        count.revision = count.revision.checked_add(1).context("active reference revision exhausted")?;
        count.value = next.into();
        system.insert(key, serde_json::to_value(count)?);
    }
    for (id, retiring) in handovers {
        ensure!(!retiring || system.get(&format!("active_references:{id}")).is_none_or(|row| row["value"] == 0),
            "retired agent still owns open work");
    }
    Ok(())
}

pub(super) fn publish(key: &str, record: &OrchestrationRecord, private: &mut Records, system: &mut Records) -> Result<()> {
    let mut row = serde_json::to_value(record)?;
    if scoped_projection(key) {
        let definition = row["value"].as_object_mut().context("invalid agent head")?;
        let mut fields = Records::new();
        for &field in PERSONAL {
            if let Some(value) = definition.remove(field) { fields.insert(field.into(), value); }
        }
        if !fields.is_empty() {
            private.insert(key.to_owned(), json!({"value":fields, "revision":record.revision, "owner_operation_id":record.owner_operation_id}));
        }
    }
    system.insert(key.to_owned(), row);
    Ok(())
}
