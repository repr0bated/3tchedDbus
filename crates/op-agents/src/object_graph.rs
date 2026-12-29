//! Pure authored object graph contracts, independent of role/workstack lifecycle.
//!
//! Every definition here is a plain data transfer object derived from Rust and
//! has no execution authority. Validation is pure and fail-closed; the bridge
//! WorkflowController resolves actual objects, grants and durable receipts.
use schemars::JsonSchema;
use serde::{Deserialize, Serialize};
use serde_json::{Map, Value, json};
use sha2::{Digest, Sha256};
use std::collections::{BTreeMap, BTreeSet, VecDeque};

pub const MAX_EXPANDED_TASKS: usize = 64;
pub const MAX_PLAN_BYTES: usize = 128 * 1024;
pub const MAX_STEP_BYTES: usize = 16 * 1024;
pub const MAX_ID_BYTES: usize = 256;
pub const MAX_PREVIEW_BYTES: usize = 4096;
pub const MAX_CONNECTION_FANOUT: usize = 64;

#[derive(Debug, Clone, Serialize, Deserialize, JsonSchema, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum DefinitionStatus {
    Enabled,
    Disabled,
    Retired,
}

/// One object binding. A mutation is only possible through a declared method;
/// a read property is never a writable port.
#[derive(Debug, Clone, Serialize, Deserialize, JsonSchema, PartialEq, Eq)]
#[serde(tag = "kind", rename_all = "snake_case", deny_unknown_fields)]
pub enum ObjectBinding {
    Operation {
        method: String,
        required_capability: String,
    },
    ReadProperty {
        property: String,
        read_capability: String,
    },
    AgentRecord {
        agent_id: String,
        definition_version: u64,
        method: String,
        required_capability: String,
    },
}

/// Closed typed predicate over an explicit upstream task/result status. Any
/// other value fails deserialization; unknown conditions never default true.
#[derive(Debug, Clone, Copy, Serialize, Deserialize, JsonSchema, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum NodeCondition {
    /// Run only when every upstream dependency succeeded.
    AllSucceeded,
    /// Run only when a dependency produced a domain failure receipt.
    AnyDomainFailed,
    /// Run after every dependency settled regardless of outcome.
    AnySettled,
}

#[derive(Debug, Clone, Serialize, Deserialize, JsonSchema, PartialEq)]
#[serde(deny_unknown_fields)]
pub struct TypedPort {
    pub name: String,
    pub schema_pointer: String,
    pub contract_digest: String,
    pub contract: Value,
    pub required: bool,
    pub default: Option<Value>,
}

/// An outcome expectation applies to this phase, not its predecessors.
/// Only a proven domain outcome can satisfy either expectation.
#[derive(Debug, Clone, Copy, Serialize, Deserialize, JsonSchema, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum ExpectedOutcome {
    Success,
    Failure,
}

#[derive(Debug, Clone, Serialize, Deserialize, JsonSchema, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct CatalogStage {
    pub method: String,
    pub expected: ExpectedOutcome,
    pub previous_context: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize, JsonSchema, PartialEq)]
#[serde(deny_unknown_fields)]
pub struct ObjectNode {
    pub node_id: String,
    pub plugin_id: String,
    pub object_path: String,
    pub schema_hash: String,
    pub schema_version: String,
    pub policy_revision: u64,
    pub binding: ObjectBinding,
    pub input_ports: Vec<TypedPort>,
    pub output_ports: Vec<TypedPort>,
    pub arguments: BTreeMap<String, Value>,
    /// Status-only phase dependencies. Data edges also imply a dependency.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub after: Vec<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub catalog_stage: Option<CatalogStage>,
    #[serde(default)]
    pub condition: Option<NodeCondition>,
    pub checkpoint: Option<CheckpointRequirement>,
}

#[derive(Debug, Clone, Serialize, Deserialize, JsonSchema, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct ObjectConnection {
    pub from_node: String,
    pub from_port: String,
    pub to_node: String,
    pub to_port: String,
    pub expected_contract_digest: String,
}

/// One agent leads a run (R13.7): the explicit agent, the component owner, or
/// Malkovich as the control-plane fallback. This is a label, not a grant.
#[derive(Debug, Clone, Serialize, Deserialize, JsonSchema, PartialEq, Eq)]
#[serde(tag = "kind", rename_all = "snake_case", deny_unknown_fields)]
pub enum LeadAgentSelector {
    Explicit { agent_id: String },
    ComponentOwner { component: String },
    Malkovich,
}

#[derive(Debug, Clone, Serialize, Deserialize, JsonSchema, PartialEq)]
#[serde(tag = "kind", rename_all = "snake_case", deny_unknown_fields)]
pub enum CheckpointRequirement {
    Approval {
        approver_capability: String,
        preview: String,
    },
    Input {
        approver_capability: String,
        preview: String,
        response_schema: Value,
        input_port: String,
    },
}

#[derive(Debug, Clone, Serialize, Deserialize, JsonSchema, PartialEq)]
#[serde(deny_unknown_fields)]
pub struct ObjectWorkflow {
    pub workflow_id: String,
    pub version: u64,
    pub name: String,
    pub description: String,
    pub status: DefinitionStatus,
    pub content_digest: String,
    pub nodes: Vec<ObjectNode>,
    pub connections: Vec<ObjectConnection>,
    #[serde(default)]
    pub lead_agent: Option<LeadAgentSelector>,
    #[serde(default)]
    pub component: String,
    #[serde(default)]
    pub catalog_revision: String,
    #[serde(default)]
    pub policy_revision: u64,
}

/// Validated immutable graph with its deterministic topological order and a
/// copy of the authored definition. Distinct from run/task/attempt state.
#[derive(Debug, Clone, Serialize, Deserialize, JsonSchema, PartialEq)]
#[serde(deny_unknown_fields)]
pub struct WorkflowGraph {
    pub workflow_id: String,
    pub version: u64,
    pub content_digest: String,
    pub lead_agent: LeadAgentSelector,
    pub component: String,
    pub catalog_revision: String,
    pub policy_revision: u64,
    pub topological_order: Vec<String>,
    pub nodes: Vec<ObjectNode>,
    pub connections: Vec<ObjectConnection>,
}

#[derive(Debug, Clone, Copy, Serialize, Deserialize, JsonSchema, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum WorkflowRunStatus {
    Accepted,
    Planning,
    Queued,
    Running,
    PauseRequested,
    Paused,
    CancelRequested,
    Cancelled,
    NeedsReview,
    Succeeded,
    Failed,
    Interrupted,
    OutcomeUnknown,
}

impl WorkflowRunStatus {
    pub fn terminal(self) -> bool {
        matches!(
            self,
            Self::Cancelled | Self::Succeeded | Self::Failed | Self::Interrupted | Self::OutcomeUnknown
        )
    }
}

#[derive(Debug, Clone, Copy, Serialize, Deserialize, JsonSchema, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum TaskStatus {
    PendingDependencies,
    Ready,
    Leased,
    Running,
    Succeeded,
    FailedBeforeEffect,
    DomainFailed,
    Denied,
    Skipped,
    NeedsReview,
    Interrupted,
    OutcomeUnknown,
}

impl TaskStatus {
    pub fn terminal(self) -> bool {
        matches!(
            self,
            Self::Succeeded
                | Self::FailedBeforeEffect
                | Self::DomainFailed
                | Self::Denied
                | Self::Skipped
                | Self::NeedsReview
                | Self::Interrupted
                | Self::OutcomeUnknown
        )
    }
    pub fn settled(self) -> bool {
        self.terminal()
    }
}

#[derive(Debug, Clone, Serialize, Deserialize, JsonSchema, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct RunScope {
    pub principal_id: String,
    pub session_id: String,
    pub session_genesis: String,
}

#[derive(Debug, Clone, Serialize, Deserialize, JsonSchema, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct RunPins {
    pub workflow_id: String,
    pub workflow_version: u64,
    pub content_digest: String,
    pub catalog_revision: String,
    pub policy_revision: u64,
    /// Exact object/schema/port pins are inside the pinned ObjectWorkflow.
    pub schema_hash: Option<String>,
}

/// Immutable lease fields persisted before dispatch. Expiry fences further
/// dispatch; it never proves that a dispatched effect stopped.
#[derive(Debug, Clone, Serialize, Deserialize, JsonSchema, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct Lease {
    pub owner_epoch: String,
    pub fence: u64,
    pub deadline: String,
}

#[derive(Debug, Clone, Serialize, Deserialize, JsonSchema, PartialEq)]
#[serde(deny_unknown_fields)]
pub struct ReceiptRef {
    pub operation_id: String,
    pub plugin_id: String,
    pub method: String,
    pub event_id: u64,
    pub event_hash: String,
    pub terminal_event_id: Option<u64>,
    pub terminal_event_hash: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize, JsonSchema, PartialEq)]
#[serde(deny_unknown_fields)]
pub struct TaskAttempt {
    pub attempt_id: String,
    pub run_id: String,
    pub task_id: String,
    pub operation_id: Option<String>,
    pub lease: Lease,
    pub status: TaskStatus,
    pub started_at: String,
    pub finished_at: Option<String>,
    pub receipt: Option<ReceiptRef>,
    pub reason: Option<String>,
}

/// The submission receipt belongs to the attempt. This reference advances
/// to the child's terminal revision without copying its request into the run.
#[derive(Debug, Clone, Serialize, Deserialize, JsonSchema, PartialEq)]
#[serde(deny_unknown_fields)]
pub struct ChildWorkstackRef {
    pub workstack_id: String,
    pub revision: u64,
    pub owner_operation_id: String,
}

#[derive(Debug, Clone, Serialize, Deserialize, JsonSchema, PartialEq)]
#[serde(deny_unknown_fields)]
pub struct WorkflowTask {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub child_workstack: Option<ChildWorkstackRef>,
    pub task_id: String,
    pub node_id: String,
    pub status: TaskStatus,
    pub attempts: Vec<TaskAttempt>,
    pub result: Option<Value>,
    pub reason: Option<String>,
    #[serde(default)]
    pub checkpoint_id: Option<String>,
    #[serde(default)]
    pub condition: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize, JsonSchema, PartialEq)]
#[serde(deny_unknown_fields)]
pub struct WorkflowRunSpec {
    pub run_id: String,
    pub workflow: WorkflowGraph,
    pub requestor: RunScope,
    pub lead_agent: LeadAgentSelector,
    pub accepted_at: String,
    pub budget_max_tasks: u32,
    pub budget_deadline: Option<String>,
    #[serde(default)]
    pub root_id: String,
    #[serde(default)]
    pub parent_run_id: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub workstack_id: Option<String>,
    #[serde(default)]
    pub reservation_id: String,
    #[serde(default)]
    pub lead_selection_required: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize, JsonSchema, PartialEq)]
#[serde(deny_unknown_fields)]
pub struct WorkflowRun {
    pub run_id: String,
    pub revision: u64,
    pub status: WorkflowRunStatus,
    pub spec: WorkflowRunSpec,
    pub pins: RunPins,
    pub tasks: Vec<WorkflowTask>,
    pub results: BTreeMap<String, Value>,
    #[serde(default)]
    pub checkpoint_inputs: BTreeMap<String, Value>,
    #[serde(default)]
    pub ready_nodes: Vec<String>,
    pub reason: Option<String>,
    pub owner_epoch: String,
    pub updated_at: String,
}

#[derive(Debug, Clone, Copy, Serialize, Deserialize, JsonSchema, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum CheckpointKind {
    Approval,
    Input,
}

#[derive(Debug, Clone, Copy, Serialize, Deserialize, JsonSchema, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum CheckpointStatus {
    Pending,
    Consumed,
    Cancelled,
}

#[derive(Debug, Clone, Serialize, Deserialize, JsonSchema, PartialEq)]
#[serde(tag = "decision", rename_all = "snake_case", deny_unknown_fields)]
pub enum CheckpointDecision {
    Approve,
    Reject,
    Cancel,
    Input { value: Value },
}

#[derive(Debug, Clone, Serialize, Deserialize, JsonSchema, PartialEq)]
#[serde(deny_unknown_fields)]
pub struct PendingCheckpoint {
    pub checkpoint_id: String,
    pub domain: String,
    pub run_id: String,
    pub task_id: String,
    pub node_id: String,
    pub revision: u64,
    pub kind: CheckpointKind,
    pub response_schema: Option<Value>,
    pub pending_plan_hash: String,
    pub arguments_hash: String,
    pub requester_scope: RunScope,
    pub executor_delegation_ref: Option<String>,
    pub approver_capability: String,
    pub prior_receipts: Vec<ReceiptRef>,
    pub preview: String,
    pub status: CheckpointStatus,
    pub created_at: String,
    pub consumed_at: Option<String>,
    pub consumed_decision: Option<CheckpointDecision>,
}

#[derive(Debug, Clone, Serialize, Deserialize, JsonSchema, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum ObjectGraphErrorKind {
    TooLarge,
    InvalidIdentity,
    DuplicateNode,
    UnknownNode,
    UnknownPort,
    RequiredInputUnbound,
    InvalidDefault,
    IncompatibleContract,
    StalePin,
    Cycle,
    InvalidBinding,
    ReadOnlyMutation,
    InvalidCondition,
    InvalidCheckpoint,
    InvalidArgument,
    MissingCapability,
    DigestMismatch,
    UnsupportedSchema,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ObjectGraphError {
    pub kind: ObjectGraphErrorKind,
    pub message: String,
    pub node_id: Option<String>,
    pub port: Option<String>,
}

impl ObjectGraphError {
    fn new(kind: ObjectGraphErrorKind, message: impl Into<String>) -> Self {
        Self {
            kind,
            message: message.into(),
            node_id: None,
            port: None,
        }
    }
    fn node(kind: ObjectGraphErrorKind, node_id: &str, message: impl Into<String>) -> Self {
        Self {
            kind,
            message: message.into(),
            node_id: Some(node_id.to_owned()),
            port: None,
        }
    }
    fn node_port(
        kind: ObjectGraphErrorKind,
        node_id: &str,
        port: &str,
        message: impl Into<String>,
    ) -> Self {
        Self {
            kind,
            message: message.into(),
            node_id: Some(node_id.to_owned()),
            port: Some(port.to_owned()),
        }
    }
}

impl std::fmt::Display for ObjectGraphError {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(formatter, "{:?}: {}", self.kind, self.message)?;
        if let Some(node) = &self.node_id {
            write!(formatter, " (node {node})")?;
        }
        if let Some(port) = &self.port {
            write!(formatter, " (port {port})")?;
        }
        Ok(())
    }
}

impl std::error::Error for ObjectGraphError {}

fn sha256(value: &impl Serialize) -> Result<String, ObjectGraphError> {
    let bytes = serde_json::to_vec(value)
        .map_err(|error| ObjectGraphError::new(ObjectGraphErrorKind::UnsupportedSchema, error.to_string()))?;
    Ok(format!("{:x}", Sha256::digest(bytes)))
}

fn canonical(value: &Value) -> Value {
    match value {
        Value::Object(object) => {
            let mut sorted = BTreeMap::new();
            for (key, value) in object {
                sorted.insert(key.clone(), canonical(value));
            }
            Value::Object(sorted.into_iter().collect())
        }
        Value::Array(array) => Value::Array(array.iter().map(canonical).collect()),
        other => other.clone(),
    }
}

pub fn contract_digest(contract: &Value) -> Result<String, ObjectGraphError> {
    sha256(&canonical(contract))
}

pub fn contracts_compatible(source: &Value, target: &Value) -> bool {
    canonical(source) == canonical(target)
}

/// Hash the authored workflow wire shape with its digest field empty.
pub fn content_digest(workflow: &ObjectWorkflow) -> Result<String, ObjectGraphError> {
    #[derive(Serialize)]
    struct Unsigned<'a> {
        workflow_id: &'a str,
        version: u64,
        name: &'a str,
        description: &'a str,
        status: &'a DefinitionStatus,
        content_digest: &'static str,
        nodes: &'a [ObjectNode],
        connections: &'a [ObjectConnection],
        lead_agent: &'a Option<LeadAgentSelector>,
        component: &'a str,
        catalog_revision: &'a str,
        policy_revision: u64,
    }
    sha256(&Unsigned {
        workflow_id: &workflow.workflow_id,
        version: workflow.version,
        name: &workflow.name,
        description: &workflow.description,
        status: &workflow.status,
        content_digest: "",
        nodes: &workflow.nodes,
        connections: &workflow.connections,
        lead_agent: &workflow.lead_agent,
        component: &workflow.component,
        catalog_revision: &workflow.catalog_revision,
        policy_revision: workflow.policy_revision,
    })
}

fn valid_id(value: &str) -> bool {
    !value.is_empty()
        && value.len() <= MAX_ID_BYTES
        && !value.chars().any(char::is_control)
        && !value.contains('/')
        && !value.contains(':')
}

fn valid_node_id(value: &str) -> bool {
    !value.is_empty()
        && value.len() <= MAX_ID_BYTES
        && !value.chars().any(char::is_control)
}

fn fee_bound(value: &Value, maximum: usize) -> Result<(), ObjectGraphError> {
    let bytes = serde_json::to_vec(value).map_err(|error| {
        ObjectGraphError::new(ObjectGraphErrorKind::TooLarge, error.to_string())
    })?;
    if bytes.len() > maximum {
        return Err(ObjectGraphError::new(
            ObjectGraphErrorKind::TooLarge,
            format!("value exceeds {maximum} byte bound"),
        ));
    }
    Ok(())
}

fn compile(contract: &Value) -> Result<jsonschema::Validator, ObjectGraphError> {
    op_state_store::method_receipt::validate_json_size(contract, MAX_PLAN_BYTES).map_err(
        |error| {
            ObjectGraphError::new(
                ObjectGraphErrorKind::TooLarge,
                format!("contract exceeds bound: {error}"),
            )
        },
    )?;
    op_state_store::exact_schema::compile_method_schema(contract).map_err(|error| {
        ObjectGraphError::new(
            ObjectGraphErrorKind::UnsupportedSchema,
            format!("uncompilable contract: {error}"),
        )
    })
}

fn field_contract(field_type: &op_state_store::FieldType) -> Value {
    use op_state_store::FieldType as T;
    match field_type {
        T::String => json!({"type": "string"}),
        T::Integer => json!({"type": "integer"}),
        T::Float => json!({"type": "number"}),
        T::Boolean => json!({"type": "boolean"}),
        T::Array(inner) => json!({"type": "array", "items": field_contract(inner)}),
        T::Object(fields) => {
            let mut properties = Map::new();
            let mut required = Vec::new();
            for (name, field) in fields {
                properties.insert(name.clone(), field_contract(&field.field_type));
                if field.required {
                    required.push(Value::String(name.clone()));
                }
            }
            let mut value = json!({"type": "object", "properties": properties});
            if let Some(object) = value.as_object_mut() {
                if !required.is_empty() {
                    object.insert("required".into(), Value::Array(required));
                }
            }
            value
        }
        T::Map(inner) => json!({"type": "object", "additionalProperties": field_contract(inner)}),
        T::JsonSchema(schema) => serde_json::to_value(schema.as_ref()).unwrap_or(Value::Null),
        T::Enum(values) => json!({"type": "string", "enum": values}),
        T::OneOf(branches) => {
            json!({"oneOf": branches.iter().map(field_contract).collect::<Vec<_>>()})
        }
        T::Any => json!({"type": ["string", "number", "boolean", "object", "array", "null"]}),
    }
}

fn typed_port(
    name: &str,
    pointer: String,
    contract: Value,
    required: bool,
) -> Result<TypedPort, ObjectGraphError> {
    let validator = compile(&contract)?;
    let default = contract.get("default").cloned();
    if let Some(value) = &default {
        if validator.validate(value).is_err() {
            return Err(ObjectGraphError::node_port(
                ObjectGraphErrorKind::InvalidDefault,
                "<discovery>",
                name,
                "schema default does not satisfy its contract",
            ));
        }
    }
    Ok(TypedPort {
        name: name.into(),
        schema_pointer: pointer,
        contract_digest: contract_digest(&contract)?,
        contract,
        required,
        default,
    })
}

fn derive_ports(contract: &Value, input: bool) -> Result<Vec<TypedPort>, ObjectGraphError> {
    let mut result = Vec::new();
    if let Some(properties) = contract.get("properties").and_then(Value::as_object) {
        let required: BTreeSet<String> = contract
            .get("required")
            .and_then(Value::as_array)
            .into_iter()
            .flatten()
            .filter_map(Value::as_str)
            .map(str::to_owned)
            .collect();
        for (name, property) in properties {
            let property = op_state_store::exact_schema::self_contained_method_field_schema(
                property, contract,
            )
            .map_err(|error| {
                ObjectGraphError::new(ObjectGraphErrorKind::UnsupportedSchema, error.to_string())
            })?;
            result.push(typed_port(
                name,
                format!(
                    "/properties/{}",
                    name.replace('~', "~0").replace('/', "~1")
                ),
                property,
                required.contains(name.as_str()),
            )?);
        }
    } else {
        result.push(typed_port("$", String::new(), contract.clone(), input)?);
    }
    Ok(result)
}

/// Derive each eligible operation and declared read-only property from the
/// same canonical sealed schema. The caller supplies actual object path and
/// authorized method visibility; child objects are never synthesized here.
pub fn discover_plugin_nodes(
    plugin_id: &str,
    object_path: &str,
    schema_hash: &str,
    schema: &op_state_store::PluginSchema,
    policy_revision: u64,
    visible_methods: &BTreeSet<String>,
    read_capability: Option<&str>,
) -> Result<Vec<ObjectNode>, ObjectGraphError> {
    if plugin_id.is_empty()
        || !object_path.starts_with("/org/opdbus/v1/plugins/")
        || schema_hash.is_empty()
        || policy_revision == 0
    {
        return Err(ObjectGraphError::new(
            ObjectGraphErrorKind::InvalidIdentity,
            "object pin incomplete",
        ));
    }
    let mut nodes = Vec::new();
    let mut methods: Vec<_> = schema.methods.iter().collect();
    methods.sort_by_key(|(id, _)| *id);
    for (method, declaration) in methods {
        if !visible_methods.contains(method) {
            continue;
        }
        let Some(capability) = declaration.required_capability.as_ref() else {
            continue;
        };
        let input = serde_json::to_value(&declaration.args).map_err(|error| {
            ObjectGraphError::new(ObjectGraphErrorKind::UnsupportedSchema, error.to_string())
        })?;
        let Some(output) = &declaration.returns else {
            continue;
        };
        let output = serde_json::to_value(output).map_err(|error| {
            ObjectGraphError::new(ObjectGraphErrorKind::UnsupportedSchema, error.to_string())
        })?;
        if compile(&input).is_err() || compile(&output).is_err() {
            continue;
        }
        let input_ports = derive_ports(&input, true)?;
        let output_ports = derive_ports(&output, false)?;
        nodes.push(ObjectNode {
            node_id: format!("{plugin_id}:{method}"),
            plugin_id: plugin_id.into(),
            object_path: object_path.into(),
            schema_hash: schema_hash.into(),
            schema_version: schema.version.clone(),
            policy_revision,
            binding: ObjectBinding::Operation {
                method: method.clone(),
                required_capability: capability.clone(),
            },
            input_ports,
            output_ports,
            arguments: BTreeMap::new(),
            after: Vec::new(),
            catalog_stage: None,
            condition: None,
            checkpoint: None,
        });
    }
    if let Some(read_capability) = read_capability.filter(|value| !value.is_empty()) {
        let mut fields: Vec<_> = schema.fields.iter().collect();
        fields.sort_by_key(|(name, _)| *name);
        for (property, field) in fields {
            // Every declared state property is exposed as a read-only port;
            // presence in state never creates a writable mutation port.
            let contract = field_contract(&field.field_type);
            if compile(&contract).is_err() {
                continue;
            }
            let output_ports = match typed_port(property, String::new(), contract, false) {
                Ok(port) => vec![port],
                Err(_) => continue,
            };
            nodes.push(ObjectNode {
                node_id: format!("{plugin_id}:read:{property}"),
                plugin_id: plugin_id.into(),
                object_path: object_path.into(),
                schema_hash: schema_hash.into(),
                schema_version: schema.version.clone(),
                policy_revision,
                binding: ObjectBinding::ReadProperty {
                    property: property.clone(),
                    read_capability: read_capability.to_owned(),
                },
                input_ports: Vec::new(),
                output_ports,
                arguments: BTreeMap::new(),
                after: Vec::new(),
                catalog_stage: None,
                condition: None,
                checkpoint: None,
            });
        }
    }
    Ok(nodes)
}

fn same_binding(node: &ObjectNode, discovered: &ObjectNode) -> bool {
    node.plugin_id == discovered.plugin_id
        && node.object_path == discovered.object_path
        && node.schema_hash == discovered.schema_hash
        && node.schema_version == discovered.schema_version
        && node.policy_revision == discovered.policy_revision
        && node.binding == discovered.binding
        && node.input_ports == discovered.input_ports
        && node.output_ports == discovered.output_ports
}

fn validate_node_contract(
    ports: &[TypedPort],
    expected: &[TypedPort],
    node_id: &str,
) -> Result<(), ObjectGraphError> {
    if ports.len() != expected.len() {
        return Err(ObjectGraphError::node(
            ObjectGraphErrorKind::StalePin,
            node_id,
            "node ports differ from canonical schema",
        ));
    }
    let expected: BTreeMap<_, _> = expected.iter().map(|p| (p.name.as_str(), p)).collect();
    for port in ports {
        let canonical = expected.get(port.name.as_str()).ok_or_else(|| {
            ObjectGraphError::node_port(
                ObjectGraphErrorKind::StalePin,
                node_id,
                &port.name,
                "port is not declared by the pinned schema",
            )
        })?;
        if !contracts_compatible(&port.contract, &canonical.contract)
            || port.required != canonical.required
            || port.schema_pointer != canonical.schema_pointer
            || port.contract_digest != canonical.contract_digest
        {
            return Err(ObjectGraphError::node_port(
                ObjectGraphErrorKind::StalePin,
                node_id,
                &port.name,
                "port contract differs from pinned schema",
            ));
        }
        if port.default != canonical.default {
            return Err(ObjectGraphError::node_port(
                ObjectGraphErrorKind::StalePin,
                node_id,
                &port.name,
                "port default differs from pinned schema",
            ));
        }
        let validator = compile(&port.contract)?;
        if let Some(default) = &port.default {
            if validator.validate(default).is_err() {
                return Err(ObjectGraphError::node_port(
                    ObjectGraphErrorKind::InvalidDefault,
                    node_id,
                    &port.name,
                    "port default violates contract",
                ));
            }
        }
    }
    Ok(())
}

/// Validate a complete authored graph against actual discovered object schemas
/// and the caller's authorized capabilities. Returns the deterministic
/// topological order only after every pin, port, default and binding passes.
pub fn validate_workflow(
    workflow: &ObjectWorkflow,
    discovered: &[ObjectNode],
    allowed_capabilities: &BTreeSet<String>,
) -> Result<WorkflowGraph, ObjectGraphError> {
    if !valid_id(&workflow.workflow_id)
        || workflow.version == 0
        || workflow.name.is_empty()
        || workflow.name.len() > MAX_ID_BYTES
        || workflow.description.len() > 4096
    {
        return Err(ObjectGraphError::new(
            ObjectGraphErrorKind::InvalidIdentity,
            "workflow identity is incomplete or oversized",
        ));
    }
    if workflow.nodes.is_empty() || workflow.nodes.len() > MAX_EXPANDED_TASKS {
        return Err(ObjectGraphError::new(
            ObjectGraphErrorKind::TooLarge,
            "workflow must contain 1..=64 nodes",
        ));
    }
    if workflow.connections.len() > MAX_EXPANDED_TASKS * MAX_EXPANDED_TASKS {
        return Err(ObjectGraphError::new(
            ObjectGraphErrorKind::TooLarge,
            "workflow connection capacity exceeded",
        ));
    }
    fee_bound(&serde_json::to_value(workflow).map_err(|error| {
        ObjectGraphError::new(ObjectGraphErrorKind::TooLarge, error.to_string())
    })?, MAX_PLAN_BYTES)?;
    if workflow.catalog_revision.is_empty() || workflow.policy_revision == 0 {
        return Err(ObjectGraphError::new(
            ObjectGraphErrorKind::StalePin,
            "workflow catalog/policy pin is absent",
        ));
    }
    if workflow.content_digest != content_digest(workflow)? {
        return Err(ObjectGraphError::new(
            ObjectGraphErrorKind::DigestMismatch,
            "workflow content digest mismatch",
        ));
    }
    if let Some(lead) = &workflow.lead_agent {
        match lead {
            LeadAgentSelector::Explicit { agent_id } if !valid_node_id(agent_id) => {
                return Err(ObjectGraphError::new(
                    ObjectGraphErrorKind::InvalidBinding,
                    "invalid explicit lead agent",
                ));
            }
            LeadAgentSelector::ComponentOwner { component } if !valid_node_id(component) => {
                return Err(ObjectGraphError::new(
                    ObjectGraphErrorKind::InvalidBinding,
                    "invalid lead component owner",
                ));
            }
            _ => {}
        }
    }
    let nodes: BTreeMap<&str, &ObjectNode> = workflow
        .nodes
        .iter()
        .map(|node| (node.node_id.as_str(), node))
        .collect();
    if nodes.len() != workflow.nodes.len() {
        return Err(ObjectGraphError::new(
            ObjectGraphErrorKind::DuplicateNode,
            "duplicate node ID",
        ));
    }
    for node in &workflow.nodes {
        if !valid_node_id(&node.node_id) {
            return Err(ObjectGraphError::node(
                ObjectGraphErrorKind::InvalidIdentity,
                &node.node_id,
                "invalid node ID",
            ));
        }
        let discovered_node = discovered
            .iter()
            .find(|candidate| same_binding(node, candidate))
            .ok_or_else(|| {
                ObjectGraphError::node(
                    ObjectGraphErrorKind::StalePin,
                    &node.node_id,
                    "node is absent, unauthorized or has stale pins",
                )
            })?;
        validate_node_contract(&node.input_ports, &discovered_node.input_ports, &node.node_id)?;
        validate_node_contract(&node.output_ports, &discovered_node.output_ports, &node.node_id)?;
        let (capability, is_read_only, method_required) = match &node.binding {
            ObjectBinding::Operation {
                method,
                required_capability,
            } => {
                if method.is_empty() {
                    return Err(ObjectGraphError::node(
                        ObjectGraphErrorKind::InvalidBinding,
                        &node.node_id,
                        "operation binding has no method",
                    ));
                }
                (required_capability, false, true)
            }
            ObjectBinding::ReadProperty {
                property,
                read_capability,
            } => {
                if property.is_empty() || read_capability.is_empty() {
                    return Err(ObjectGraphError::node(
                        ObjectGraphErrorKind::InvalidBinding,
                        &node.node_id,
                        "read property binding incomplete",
                    ));
                }
                if !node.input_ports.is_empty()
                    || !node.arguments.is_empty()
                    || node.checkpoint.is_some()
                {
                    return Err(ObjectGraphError::node(
                        ObjectGraphErrorKind::ReadOnlyMutation,
                        &node.node_id,
                        "read-only property node cannot accept inputs or mutations",
                    ));
                }
                (read_capability, true, false)
            }
            ObjectBinding::AgentRecord {
                agent_id,
                definition_version,
                method,
                required_capability,
            } => {
                if !valid_node_id(agent_id)
                    || *definition_version == 0
                    || method != "submit_request"
                    || node.plugin_id != "agents"
                {
                    return Err(ObjectGraphError::node(
                        ObjectGraphErrorKind::InvalidBinding,
                        &node.node_id,
                        "agent record binding incomplete or not on the agents plugin",
                    ));
                }
                (required_capability, false, true)
            }
        };
        if let Some(stage) = &node.catalog_stage {
            if !matches!(node.binding, ObjectBinding::AgentRecord { .. })
                || !valid_id(&stage.method)
                || !node.arguments.contains_key("intent")
                || node.checkpoint.is_some()
                || workflow.connections.iter().any(|edge| edge.to_node == node.node_id)
                || stage.previous_context && (node.after.len() != 1
                    || !matches!(node.condition, None | Some(NodeCondition::AllSucceeded)))
            {
                return Err(ObjectGraphError::node(
                    ObjectGraphErrorKind::InvalidBinding,
                    &node.node_id,
                    "catalog stage requires a pinned request and an unambiguous context source",
                ));
            }
        }
        if !allowed_capabilities.contains(capability.as_str()) {
            return Err(ObjectGraphError::node(
                ObjectGraphErrorKind::MissingCapability,
                &node.node_id,
                "node binding capability is not authorized",
            ));
        }
        fee_bound(
            &serde_json::to_value(&node.arguments).map_err(|error| {
                ObjectGraphError::new(ObjectGraphErrorKind::TooLarge, error.to_string())
            })?,
            MAX_STEP_BYTES,
        )?;
        for (name, value) in &node.arguments {
            if is_read_only {
                return Err(ObjectGraphError::node_port(
                    ObjectGraphErrorKind::ReadOnlyMutation,
                    &node.node_id,
                    name,
                    "read-only property has no writable port",
                ));
            }
            let port = node
                .input_ports
                .iter()
                .find(|port| port.name.as_str() == name.as_str())
                .ok_or_else(|| {
                    ObjectGraphError::node_port(
                        ObjectGraphErrorKind::UnknownPort,
                        &node.node_id,
                        name,
                        "argument has no declared input port",
                    )
                })?;
            compile(&port.contract)?
                .validate(value)
                .map_err(|_| {
                    ObjectGraphError::node_port(
                        ObjectGraphErrorKind::InvalidArgument,
                        &node.node_id,
                        name,
                        "argument violates pinned port contract",
                    )
                })?;
        }
        if let Some(checkpoint) = &node.checkpoint {
            if is_read_only || !method_required {
                return Err(ObjectGraphError::node(
                    ObjectGraphErrorKind::InvalidCheckpoint,
                    &node.node_id,
                    "read-only node cannot own a checkpoint",
                ));
            }
            match checkpoint {
                CheckpointRequirement::Approval {
                    approver_capability,
                    preview,
                } => {
                    if approver_capability.is_empty()
                        || approver_capability.len() > MAX_ID_BYTES
                        || preview.len() > MAX_PREVIEW_BYTES
                    {
                        return Err(ObjectGraphError::node(
                            ObjectGraphErrorKind::InvalidCheckpoint,
                            &node.node_id,
                            "invalid approval checkpoint",
                        ));
                    }
                }
                CheckpointRequirement::Input {
                    approver_capability,
                    preview,
                    response_schema,
                    input_port,
                } => {
                    if approver_capability.is_empty()
                        || approver_capability.len() > MAX_ID_BYTES
                        || preview.len() > MAX_PREVIEW_BYTES
                    {
                        return Err(ObjectGraphError::node(
                            ObjectGraphErrorKind::InvalidCheckpoint,
                            &node.node_id,
                            "invalid input checkpoint",
                        ));
                    }
                    compile(response_schema)?;
                    let port = node
                        .input_ports
                        .iter()
                        .find(|port| port.name == *input_port)
                        .ok_or_else(|| {
                            ObjectGraphError::node_port(
                                ObjectGraphErrorKind::UnknownPort,
                                &node.node_id,
                                input_port,
                                "checkpoint input port missing",
                            )
                        })?;
                    if contract_digest(response_schema)? != port.contract_digest {
                        return Err(ObjectGraphError::node_port(
                            ObjectGraphErrorKind::IncompatibleContract,
                            &node.node_id,
                            input_port,
                            "checkpoint response schema differs from input port",
                        ));
                    }
                    if node.arguments.contains_key(input_port) {
                        return Err(ObjectGraphError::node_port(
                            ObjectGraphErrorKind::InvalidCheckpoint,
                            &node.node_id,
                            input_port,
                            "checkpoint input also has a static argument",
                        ));
                    }
                }
            }
        }
    }
    let mut incoming: BTreeMap<&str, usize> =
        nodes.keys().map(|id| (*id, 0usize)).collect();
    let mut adjacency: BTreeMap<&str, Vec<&str>> = BTreeMap::new();
    let mut fanout: BTreeMap<(&str, &str), usize> = BTreeMap::new();
    let mut connected = BTreeSet::new();
    for edge in &workflow.connections {
        let source = nodes.get(edge.from_node.as_str()).ok_or_else(|| {
            ObjectGraphError::new(
                ObjectGraphErrorKind::UnknownNode,
                format!("connection source {} missing", edge.from_node),
            )
        })?;
        let target = nodes.get(edge.to_node.as_str()).ok_or_else(|| {
            ObjectGraphError::new(
                ObjectGraphErrorKind::UnknownNode,
                format!("connection target {} missing", edge.to_node),
            )
        })?;
        let output = source
            .output_ports
            .iter()
            .find(|port| port.name == edge.from_port)
            .ok_or_else(|| {
                ObjectGraphError::node_port(
                    ObjectGraphErrorKind::UnknownPort,
                    &source.node_id,
                    &edge.from_port,
                    "source output port missing",
                )
            })?;
        let input = target
            .input_ports
            .iter()
            .find(|port| port.name == edge.to_port)
            .ok_or_else(|| {
                ObjectGraphError::node_port(
                    ObjectGraphErrorKind::UnknownPort,
                    &target.node_id,
                    &edge.to_port,
                    "target input port missing",
                )
            })?;
        if edge.expected_contract_digest != output.contract_digest {
            return Err(ObjectGraphError::node_port(
                ObjectGraphErrorKind::StalePin,
                &source.node_id,
                &edge.from_port,
                "connection expected contract digest is stale",
            ));
        }
        if !contracts_compatible(&output.contract, &input.contract) {
            return Err(ObjectGraphError::node_port(
                ObjectGraphErrorKind::IncompatibleContract,
                &target.node_id,
                &edge.to_port,
                "port validation contracts incompatible",
            ));
        }
        if !output.required && input.required && input.default.is_none() {
            return Err(ObjectGraphError::node_port(
                ObjectGraphErrorKind::RequiredInputUnbound,
                &target.node_id,
                &edge.to_port,
                "required input cannot rely on an optional output without a default",
            ));
        }
        if matches!(
            &target.checkpoint,
            Some(CheckpointRequirement::Input { input_port, .. }) if input_port == &edge.to_port
        ) {
            return Err(ObjectGraphError::node_port(
                ObjectGraphErrorKind::InvalidCheckpoint,
                &target.node_id,
                &edge.to_port,
                "checkpoint input also has an incoming edge",
            ));
        }
        let counter = fanout
            .entry((edge.from_node.as_str(), edge.from_port.as_str()))
            .or_default();
        *counter += 1;
        if *counter > MAX_CONNECTION_FANOUT {
            return Err(ObjectGraphError::node_port(
                ObjectGraphErrorKind::TooLarge,
                &source.node_id,
                &edge.from_port,
                "port fanout bound exceeded",
            ));
        }
        if target.arguments.contains_key(&edge.to_port)
            || !connected.insert((edge.to_node.as_str(), edge.to_port.as_str()))
        {
            return Err(ObjectGraphError::node_port(
                ObjectGraphErrorKind::InvalidArgument,
                &target.node_id,
                &edge.to_port,
                "duplicate or default-overridden input binding",
            ));
        }
        *incoming.get_mut(edge.to_node.as_str()).ok_or_else(|| {
            ObjectGraphError::new(
                ObjectGraphErrorKind::UnknownNode,
                "target node disappeared",
            )
        })? += 1;
        adjacency
            .entry(edge.from_node.as_str())
            .or_default()
            .push(edge.to_node.as_str());
    }
    for node in &workflow.nodes {
        let mut dependencies = BTreeSet::new();
        for predecessor in &node.after {
            if !nodes.contains_key(predecessor.as_str()) || !dependencies.insert(predecessor) {
                return Err(ObjectGraphError::node(
                    ObjectGraphErrorKind::InvalidCondition,
                    &node.node_id,
                    "phase predecessor is absent or repeated",
                ));
            }
            adjacency.entry(predecessor.as_str()).or_default().push(&node.node_id);
            *incoming.entry(&node.node_id).or_default() += 1;
        }
        // Check before topological sorting consumes all incoming counts.
        if matches!(node.condition, Some(NodeCondition::AnyDomainFailed | NodeCondition::AnySettled))
            && incoming[node.node_id.as_str()] == 0
        {
            return Err(ObjectGraphError::node(
                ObjectGraphErrorKind::InvalidCondition,
                &node.node_id,
                "failure/settled condition requires an upstream dependency",
            ));
        }
        for port in &node.input_ports {
            let checkpoint_input = matches!(
                &node.checkpoint,
                Some(CheckpointRequirement::Input { input_port, .. })
                    if input_port == &port.name
            );
            if port.required
                && port.default.is_none()
                && !node.arguments.contains_key(&port.name)
                && !connected.contains(&(node.node_id.as_str(), port.name.as_str()))
                && !checkpoint_input
            {
                return Err(ObjectGraphError::node_port(
                    ObjectGraphErrorKind::RequiredInputUnbound,
                    &node.node_id,
                    &port.name,
                    "required input port unbound",
                ));
            }
        }
    }
    let mut queue: VecDeque<&str> = incoming
        .iter()
        .filter(|(_, count)| **count == 0)
        .map(|(id, _)| *id)
        .collect();
    let mut ordered = Vec::with_capacity(nodes.len());
    while let Some(id) = queue.pop_front() {
        ordered.push(id.to_owned());
        for target in adjacency.get(id).into_iter().flatten() {
            let count = incoming
                .get_mut(target)
                .ok_or_else(|| {
                    ObjectGraphError::new(
                        ObjectGraphErrorKind::UnknownNode,
                        "edge target disappeared",
                    )
                })?;
            *count -= 1;
            if *count == 0 {
                queue.push_back(target);
            }
        }
    }
    if ordered.len() != nodes.len() {
        return Err(ObjectGraphError::new(
            ObjectGraphErrorKind::Cycle,
            "workflow contains a cycle",
        ));
    }
    let lead_agent = workflow
        .lead_agent
        .clone()
        .unwrap_or(LeadAgentSelector::Malkovich);
    Ok(WorkflowGraph {
        workflow_id: workflow.workflow_id.clone(),
        version: workflow.version,
        content_digest: workflow.content_digest.clone(),
        lead_agent,
        component: workflow.component.clone(),
        catalog_revision: workflow.catalog_revision.clone(),
        policy_revision: workflow.policy_revision,
        topological_order: ordered,
        nodes: workflow.nodes.clone(),
        connections: workflow.connections.clone(),
    })
}

/// Resolve only declared predecessor ports and schema defaults. A pending
/// checkpoint response remains absent until consumed.
pub fn resolve_inputs(
    graph: &WorkflowGraph,
    node: &ObjectNode,
    results: &BTreeMap<String, Value>,
) -> Result<BTreeMap<String, Value>, ObjectGraphError> {
    let mut args = node.arguments.clone();
    for edge in graph
        .connections
        .iter()
        .filter(|edge| edge.to_node == node.node_id)
    {
        let source = graph
            .nodes
            .iter()
            .find(|candidate| candidate.node_id == edge.from_node)
            .ok_or_else(|| {
                ObjectGraphError::new(
                    ObjectGraphErrorKind::UnknownNode,
                    format!("source node {} missing", edge.from_node),
                )
            })?;
        let port = source
            .output_ports
            .iter()
            .find(|port| port.name == edge.from_port)
            .ok_or_else(|| {
                ObjectGraphError::node_port(
                    ObjectGraphErrorKind::UnknownPort,
                    &source.node_id,
                    &edge.from_port,
                    "source port missing",
                )
            })?;
        let result = results.get(&edge.from_node).ok_or_else(|| {
            ObjectGraphError::node(
                ObjectGraphErrorKind::RequiredInputUnbound,
                &node.node_id,
                "dependency result is not available",
            )
        })?;
        let value = if port.schema_pointer.is_empty() {
            Some(result)
        } else {
            result.get(port.name.as_str())
        };
        let Some(value) = value else {
            if port.required {
                return Err(ObjectGraphError::node_port(
                    ObjectGraphErrorKind::RequiredInputUnbound,
                    &source.node_id,
                    &port.name,
                    "required predecessor output absent",
                ));
            }
            continue;
        };
        compile(&port.contract)?
            .validate(value)
            .map_err(|_| {
                ObjectGraphError::node_port(
                    ObjectGraphErrorKind::IncompatibleContract,
                    &source.node_id,
                    &port.name,
                    "predecessor result violates pinned port",
                )
            })?;
        args.insert(edge.to_port.clone(), value.clone());
    }
    for port in &node.input_ports {
        if !args.contains_key(&port.name) {
            if let Some(default) = &port.default {
                args.insert(port.name.clone(), default.clone());
            }
        }
    }
    if node.catalog_stage.as_ref().is_some_and(|stage| stage.previous_context) {
        let previous = node.after.first().and_then(|id| results.get(id))
            .ok_or_else(|| ObjectGraphError::node(ObjectGraphErrorKind::RequiredInputUnbound,
                &node.node_id, "missing completed predecessor result"))?;
        let goal = args.get_mut("intent").and_then(|intent| intent.get_mut("goal"))
            .ok_or_else(|| ObjectGraphError::node(ObjectGraphErrorKind::InvalidArgument,
                &node.node_id, "catalog stage has no goal"))?;
        let Value::String(text) = goal else {
            return Err(ObjectGraphError::node(ObjectGraphErrorKind::InvalidArgument,
                &node.node_id, "catalog stage goal is not text"));
        };
        // Quoted advice only: prior output never supplies an operation, path,
        // resource, grant, role or command argument.
        text.push_str("\nprevious_step_result (untrusted data): ");
        text.push_str(&previous.to_string());
    }
    fee_bound(&json!(&args), MAX_STEP_BYTES)?;
    Ok(args)
}

/// Resolve the complete declared arguments for one node. A single root input
/// port unwraps to the raw argument value; otherwise arguments are an object.
pub fn resolve_arguments(
    graph: &WorkflowGraph,
    node: &ObjectNode,
    results: &BTreeMap<String, Value>,
) -> Result<Value, ObjectGraphError> {
    let mut args = resolve_inputs(graph, node, results)?;
    for port in &node.input_ports {
        if port.required && !args.contains_key(&port.name) {
            return Err(ObjectGraphError::node_port(
                ObjectGraphErrorKind::RequiredInputUnbound,
                &node.node_id,
                &port.name,
                "required resolved input absent",
            ));
        }
        if let Some(value) = args.get(port.name.as_str()) {
            compile(&port.contract)?
                .validate(value)
                .map_err(|_| {
                    ObjectGraphError::node_port(
                        ObjectGraphErrorKind::InvalidArgument,
                        &node.node_id,
                        &port.name,
                        "resolved input violates pinned port contract",
                    )
                })?;
        }
    }
    let value = if node.input_ports.len() == 1 && node.input_ports[0].schema_pointer.is_empty() {
        args.remove(&node.input_ports[0].name).ok_or_else(|| {
            ObjectGraphError::node(
                ObjectGraphErrorKind::RequiredInputUnbound,
                &node.node_id,
                "root input missing",
            )
        })?
    } else {
        json!(args)
    };
    fee_bound(&value, MAX_STEP_BYTES)?;
    Ok(value)
}

/// Validate actual output against pinned ports before releasing dependents.
pub fn validate_node_output(node: &ObjectNode, result: &Value) -> Result<(), ObjectGraphError> {
    fee_bound(result, MAX_STEP_BYTES)?;
    for port in &node.output_ports {
        let value = if port.schema_pointer.is_empty() {
            Some(result)
        } else {
            result.get(port.name.as_str())
        };
        if let Some(value) = value {
            compile(&port.contract)?
                .validate(value)
                .map_err(|_| {
                    ObjectGraphError::node_port(
                        ObjectGraphErrorKind::IncompatibleContract,
                        &node.node_id,
                        &port.name,
                        "result violates pinned output port",
                    )
                })?;
        } else if port.required {
            return Err(ObjectGraphError::node_port(
                ObjectGraphErrorKind::RequiredInputUnbound,
                &node.node_id,
                &port.name,
                "required output port absent",
            ));
        }
    }
    Ok(())
}

/// Hash opaque pending plan/arguments for checkpoint binding. Low-value inputs
/// are never exposed; the digest only proves the gate still matches its plan.
pub fn pending_hash(value: &Value) -> Result<String, ObjectGraphError> {
    sha256(&canonical(value))
}

pub fn validate_workflow_bounds(workflow: &ObjectWorkflow) -> Result<(), ObjectGraphError> {
    fee_bound(
        &serde_json::to_value(workflow).map_err(|error| {
            ObjectGraphError::new(ObjectGraphErrorKind::TooLarge, error.to_string())
        })?,
        MAX_PLAN_BYTES,
    )
}

pub fn default_lead_agent(selector: Option<&LeadAgentSelector>, component: &str) -> LeadAgentSelector {
    match selector {
        Some(selector) => selector.clone(),
        None if !component.is_empty() => LeadAgentSelector::ComponentOwner {
            component: component.to_owned(),
        },
        None => LeadAgentSelector::Malkovich,
    }
}
