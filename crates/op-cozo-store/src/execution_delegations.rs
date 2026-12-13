//! Durable, CAS-fenced bindings from one exact requestor session to one exact
//! executor identity. Typed plugin/runtime code validates the role documents;
//! this owner preserves their bytes and original method-attempt provenance.

use super::{CozoError, CozoGraphShuttle, DataValue, Num, Params, cozo_run};
use std::collections::BTreeMap;

const MAX_PAGE: usize = 256;
const MAX_DOCUMENT_BYTES: usize = 256 * 1024;

#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ExecutionDelegationRecord {
    pub requestor_principal_id: String,
    pub requestor_session_id: String,
    pub role_id: String,
    pub revision: u64,
    pub requestor_session_genesis: String,
    pub executor_principal_id: String,
    pub executor_session_id: String,
    pub executor_session_genesis: String,
    pub container_id: String,
    pub role_json: String,
    pub intent_allowlist_json: String,
    pub active: bool,
    pub owner_operation_id: String,
    pub owner_method: String,
    pub owner_event_id: u64,
    pub owner_event_hash: String,
    pub updated_at: i64,
}

fn error(message: impl Into<String>) -> CozoError {
    CozoError::Other(message.into())
}

fn text(value: &DataValue, field: &str) -> Result<String, CozoError> {
    match value {
        DataValue::Str(value) => Ok(value.to_string()),
        _ => Err(error(format!("execution delegation {field} is not text"))),
    }
}

fn integer(value: &DataValue, field: &str) -> Result<i64, CozoError> {
    match value {
        DataValue::Num(Num::Int(value)) => Ok(*value),
        _ => Err(error(format!("execution delegation {field} is not an integer"))),
    }
}

fn boolean(value: &DataValue) -> Result<bool, CozoError> {
    match value {
        DataValue::Bool(value) => Ok(*value),
        _ => Err(error("execution delegation active flag is not boolean")),
    }
}

fn bounded_text(value: &str, field: &str, max: usize) -> Result<(), CozoError> {
    if value.is_empty() || value.len() > max || value.chars().any(char::is_control) {
        return Err(error(format!("invalid execution delegation {field}")));
    }
    Ok(())
}

fn validate(record: &ExecutionDelegationRecord) -> Result<(), CozoError> {
    for (field, value) in [
        ("requestor principal", record.requestor_principal_id.as_str()),
        ("requestor session", record.requestor_session_id.as_str()),
        ("requestor genesis", record.requestor_session_genesis.as_str()),
        ("role", record.role_id.as_str()),
        ("executor principal", record.executor_principal_id.as_str()),
        ("executor session", record.executor_session_id.as_str()),
        ("executor genesis", record.executor_session_genesis.as_str()),
        ("container", record.container_id.as_str()),
        ("owner method", record.owner_method.as_str()),
    ] {
        bounded_text(value, field, 512)?;
    }
    if !matches!(record.owner_method.as_str(), "bind_executor" | "revoke_executor") {
        return Err(error("invalid execution delegation owner method"));
    }
    if record.revision == 0
        || uuid::Uuid::parse_str(&record.requestor_session_id)
            .map(|id| id.to_string())
            .ok()
            .as_deref()
            != Some(record.requestor_session_id.as_str())
        || uuid::Uuid::parse_str(&record.executor_session_id)
            .map(|id| id.to_string())
            .ok()
            .as_deref()
            != Some(record.executor_session_id.as_str())
        || uuid::Uuid::parse_str(&record.owner_operation_id)
            .map(|id| id.to_string())
            .ok()
            .as_deref()
            != Some(record.owner_operation_id.as_str())
        || record.owner_event_id == 0
        || record.owner_event_hash.len() != 64
        || !record.owner_event_hash.bytes().all(|byte| byte.is_ascii_hexdigit() && !byte.is_ascii_uppercase())
    {
        return Err(error("invalid execution delegation revision or receipt provenance"));
    }
    if record.role_json.len() > MAX_DOCUMENT_BYTES
        || record.intent_allowlist_json.len() > MAX_DOCUMENT_BYTES
        || !serde_json::from_str::<serde_json::Value>(&record.role_json)?.is_object()
        || !serde_json::from_str::<serde_json::Value>(&record.intent_allowlist_json)?.is_array()
    {
        return Err(error("invalid execution delegation role or intent document"));
    }
    Ok(())
}

fn decode(row: &[DataValue]) -> Result<ExecutionDelegationRecord, CozoError> {
    if row.len() != 17 {
        return Err(error("execution delegation row has an unexpected width"));
    }
    let revision = u64::try_from(integer(&row[3], "revision")?)
        .map_err(|_| error("execution delegation revision is negative"))?;
    let owner_event_id = u64::try_from(integer(&row[14], "owner event")?)
        .map_err(|_| error("execution delegation owner event is negative"))?;
    let record = ExecutionDelegationRecord {
        requestor_principal_id: text(&row[0], "requestor principal")?,
        requestor_session_id: text(&row[1], "requestor session")?,
        role_id: text(&row[2], "role")?,
        revision,
        requestor_session_genesis: text(&row[4], "requestor genesis")?,
        executor_principal_id: text(&row[5], "executor principal")?,
        executor_session_id: text(&row[6], "executor session")?,
        executor_session_genesis: text(&row[7], "executor genesis")?,
        container_id: text(&row[8], "container")?,
        role_json: text(&row[9], "role document")?,
        intent_allowlist_json: text(&row[10], "intent allowlist")?,
        active: boolean(&row[11])?,
        owner_operation_id: text(&row[12], "owner operation")?,
        owner_method: text(&row[13], "owner method")?,
        owner_event_id,
        owner_event_hash: text(&row[15], "owner event hash")?,
        updated_at: integer(&row[16], "updated at")?,
    };
    validate(&record)?;
    Ok(record)
}

const READ_FIELDS: &str = "requestor_principal_id,requestor_session_id,role_id,revision,requestor_session_genesis,executor_principal_id,executor_session_id,executor_session_genesis,container_id,role_json,intent_allowlist_json,active,owner_operation_id,owner_method,owner_event_id,owner_event_hash,updated_at";

impl CozoGraphShuttle {
    pub fn read_execution_delegation(
        &self,
        requestor_principal_id: &str,
        requestor_session_id: &str,
        role_id: &str,
    ) -> Result<Option<ExecutionDelegationRecord>, CozoError> {
        let query = format!(
            "?[{READ_FIELDS}] := *execution_delegations{{{READ_FIELDS}}}, requestor_principal_id = $principal, requestor_session_id = $session, role_id = $role"
        );
        let rows = cozo_run(
            &self.db,
            &query,
            BTreeMap::from([
                ("principal".into(), DataValue::Str(requestor_principal_id.into())),
                ("session".into(), DataValue::Str(requestor_session_id.into())),
                ("role".into(), DataValue::Str(role_id.into())),
            ]),
        )?;
        if rows.rows.len() > 1 {
            return Err(error("execution delegation role is ambiguous"));
        }
        rows.rows.first().map(|row| decode(row)).transpose()
    }

    pub fn list_execution_delegations(
        &self,
        requestor_principal_id: &str,
        requestor_session_id: &str,
        after_role_id: Option<&str>,
        limit: usize,
    ) -> Result<Vec<ExecutionDelegationRecord>, CozoError> {
        if limit == 0 || limit > MAX_PAGE {
            return Err(error("execution delegation page limit must be 1..=256"));
        }
        let after = after_role_id.unwrap_or("");
        let query = format!(
            "?[{READ_FIELDS}] := *execution_delegations{{{READ_FIELDS}}}, requestor_principal_id = $principal, requestor_session_id = $session, role_id > $after :order role_id :limit {limit}"
        );
        cozo_run(
            &self.db,
            &query,
            BTreeMap::from([
                ("principal".into(), DataValue::Str(requestor_principal_id.into())),
                ("session".into(), DataValue::Str(requestor_session_id.into())),
                ("after".into(), DataValue::Str(after.into())),
            ]),
        )?
        .rows
        .iter()
        .map(|row| decode(row))
        .collect()
    }

    pub fn put_execution_delegation(
        &self,
        record: &ExecutionDelegationRecord,
        expected_revision: u64,
    ) -> Result<ExecutionDelegationRecord, CozoError> {
        validate(record)?;
        if record.revision != expected_revision.checked_add(1).ok_or_else(|| error("execution delegation revision exhausted"))? {
            return Err(error("execution delegation next revision differs from CAS"));
        }
        let _transaction = self.execution_delegation_transaction.lock()
            .map_err(|_| error("execution delegation transaction owner poisoned"))?;
        let current = self.read_execution_delegation(
            &record.requestor_principal_id,
            &record.requestor_session_id,
            &record.role_id,
        )?;
        if current.as_ref().map_or(0, |row| row.revision) != expected_revision {
            return Err(error("execution delegation revision conflict"));
        }
        if current.as_ref().is_some_and(|current| {
            current.requestor_session_genesis != record.requestor_session_genesis
        }) {
            return Err(error("execution delegation requestor genesis is immutable"));
        }
        if let Some(current) = &current
            && current.active
            && (current.executor_principal_id != record.executor_principal_id
                || current.executor_session_id != record.executor_session_id
                || current.executor_session_genesis != record.executor_session_genesis
                || current.container_id != record.container_id)
        {
            return Err(error("active execution delegation identity binding is immutable; revoke it before rebinding"));
        }
        let script = "?[requestor_principal_id,requestor_session_id,role_id,revision,requestor_session_genesis,executor_principal_id,executor_session_id,executor_session_genesis,container_id,role_json,intent_allowlist_json,active,owner_operation_id,owner_method,owner_event_id,owner_event_hash,updated_at] <- [[$principal,$session,$role,$revision,$requestor_genesis,$executor_principal,$executor_session,$executor_genesis,$container,$role_json,$intents,$active,$owner_operation,$owner_method,$owner_event,$owner_hash,$updated]] :put execution_delegations {requestor_principal_id,requestor_session_id,role_id => revision,requestor_session_genesis,executor_principal_id,executor_session_id,executor_session_genesis,container_id,role_json,intent_allowlist_json,active,owner_operation_id,owner_method,owner_event_id,owner_event_hash,updated_at}";
        let mut params = Params::new();
        for (name, value) in [
            ("principal", record.requestor_principal_id.as_str()),
            ("session", record.requestor_session_id.as_str()),
            ("role", record.role_id.as_str()),
            ("requestor_genesis", record.requestor_session_genesis.as_str()),
            ("executor_principal", record.executor_principal_id.as_str()),
            ("executor_session", record.executor_session_id.as_str()),
            ("executor_genesis", record.executor_session_genesis.as_str()),
            ("container", record.container_id.as_str()),
            ("role_json", record.role_json.as_str()),
            ("intents", record.intent_allowlist_json.as_str()),
            ("owner_operation", record.owner_operation_id.as_str()),
            ("owner_method", record.owner_method.as_str()),
            ("owner_hash", record.owner_event_hash.as_str()),
        ] {
            params.insert(name.into(), DataValue::Str(value.into()));
        }
        params.insert("revision".into(), DataValue::Num(Num::Int(i64::try_from(record.revision).map_err(|_| error("execution delegation revision overflow"))?)));
        params.insert("active".into(), DataValue::Bool(record.active));
        params.insert("owner_event".into(), DataValue::Num(Num::Int(i64::try_from(record.owner_event_id).map_err(|_| error("execution delegation event overflow"))?)));
        params.insert("updated".into(), DataValue::Num(Num::Int(record.updated_at)));
        cozo_run(&self.db, script, params)?;
        self.read_execution_delegation(
            &record.requestor_principal_id,
            &record.requestor_session_id,
            &record.role_id,
        )?.ok_or_else(|| error("execution delegation write has no readback"))
    }
}
