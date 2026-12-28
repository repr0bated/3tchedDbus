//! Login/session management through the upstream login1 D-Bus interface.

mod methods;
pub use methods::*;

use anyhow::Result;
use async_trait::async_trait;
use op_state::{
    ApplyResult, Checkpoint, DiffMetadata, PluginCapabilities, StateAction, StateDiff, StatePlugin,
};
use op_state_store::{FieldSchema, FieldType, PluginSchema};
use serde::{Deserialize, Serialize};
use simd_json::{OwnedValue as Value, json};
use zbus::zvariant::OwnedObjectPath;
use zbus::{Connection, Proxy};

/// Login1 state containing active sessions.
/// See: https://www.freedesktop.org/wiki/Software/systemd/Login1/
#[derive(Debug, Clone, Serialize, Deserialize, schemars::JsonSchema)]
pub struct Login1State {
    /// Active login sessions
    pub sessions: Vec<SessionInfo>,
}

/// Login1 session information.
/// See: https://www.freedesktop.org/wiki/Software/systemd/Login1/
#[derive(Debug, Clone, Serialize, Deserialize, schemars::JsonSchema)]
pub struct SessionInfo {
    /// Session ID
    pub id: String,
    /// User ID
    pub uid: u32,
    /// Username
    pub user: String,
    /// Seat name
    pub seat: String,
    /// Session object path
    pub path: String,
}

pub struct Login1Plugin;

impl Login1Plugin {
    pub fn new() -> Self {
        Self
    }

    async fn connect_manager(&self) -> Result<Proxy<'static>> {
        let conn = Connection::system().await?;
        let p = Proxy::new(
            &conn,
            "org.freedesktop.login1",
            "/org/freedesktop/login1",
            "org.freedesktop.login1.Manager",
        )
        .await?;
        Ok(p)
    }
}

impl Default for Login1Plugin {
    fn default() -> Self {
        Self::new()
    }
}

#[async_trait]
impl StatePlugin for Login1Plugin {
    fn name(&self) -> &str {
        "login1"
    }
    fn version(&self) -> &str {
        "2.0.0"
    }

    fn schema(&self) -> Option<PluginSchema> {
        Some(login1_schema().subsidiary(|capability| matches!(capability, "login1.read")))
    }

    async fn calculate_diff(&self, current: &Value, desired: &Value) -> Result<StateDiff> {
        let actions = if current != desired {
            vec![StateAction::Modify {
                resource: "login1".into(),
                changes: desired.clone(),
            }]
        } else {
            vec![]
        };
        Ok(StateDiff {
            plugin: self.name().to_string(),
            actions,
            metadata: DiffMetadata {
                timestamp: chrono::Utc::now().timestamp(),
                current_hash: format!("{:x}", md5::compute(simd_json::to_string(current)?)),
                desired_hash: format!("{:x}", md5::compute(simd_json::to_string(desired)?)),
            },
        })
    }

    async fn apply_state(&self, _diff: &StateDiff) -> Result<ApplyResult> {
        Ok(ApplyResult {
            success: true,
            changes_applied: vec!["read-only".into()],
            errors: vec![],
            checkpoint: None,
        })
    }

    async fn verify_state(&self, _desired: &Value) -> Result<bool> {
        Ok(true)
    }

    async fn create_checkpoint(&self) -> Result<Checkpoint> {
        Ok(Checkpoint {
            id: format!("login1-{}", chrono::Utc::now().timestamp()),
            plugin: self.name().into(),
            timestamp: chrono::Utc::now().timestamp(),
            state_snapshot: json!({}),
            backend_checkpoint: None,
        })
    }

    async fn rollback(&self, _checkpoint: &Checkpoint) -> Result<()> {
        Ok(())
    }

    fn capabilities(&self) -> PluginCapabilities {
        PluginCapabilities {
            supports_rollback: false,
            supports_checkpoints: false,
            supports_verification: false,
            atomic_operations: false,
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize, schemars::JsonSchema)]
pub struct GetSessionInput {
    pub session_id: String,
}

#[derive(Debug, Clone, Serialize, Deserialize, schemars::JsonSchema)]
pub struct GetUserInput {
    pub uid: u32,
}

#[derive(Debug, Clone, Serialize, Deserialize, schemars::JsonSchema)]
pub struct GetSeatInput {
    pub seat_id: String,
}

#[derive(Debug, Clone, Serialize, Deserialize, schemars::JsonSchema)]
pub struct PowerOffInput {
    pub interactive: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize, schemars::JsonSchema)]
pub struct CreateSessionInput {
    pub uid: u32,
    pub pid: u32,
    pub service: String,
    pub type_: String,
    pub class: String,
    pub desktop: String,
    pub seat_id: String,
    pub vtnr: u32,
    pub tty: String,
    pub display: String,
    pub remote: bool,
    pub remote_user: String,
    pub remote_host: String,
    #[serde(default)]
    pub properties: Vec<SessionProperty>,
}

#[derive(Debug, Clone, Serialize, Deserialize, schemars::JsonSchema)]
pub struct SessionIdInput {
    pub session_id: String,
}

#[derive(Debug, Clone, Serialize, Deserialize, schemars::JsonSchema)]
pub struct KillSessionInput {
    pub session_id: String,
    pub who: String,
    pub signal_number: i32,
}

#[derive(Debug, Clone, Serialize, Deserialize, schemars::JsonSchema)]
pub struct UidInput {
    pub uid: u32,
}

#[derive(Debug, Clone, Serialize, Deserialize, schemars::JsonSchema)]
pub struct KillUserInput {
    pub uid: u32,
    pub signal_number: i32,
}

#[derive(Debug, Clone, Serialize, Deserialize, schemars::JsonSchema)]
pub struct SetUserLingerInput {
    pub uid: u32,
    pub enable: bool,
    pub interactive: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize, schemars::JsonSchema)]
pub struct SeatIdInput {
    pub seat_id: String,
}

#[derive(Debug, Clone, Serialize, Deserialize, schemars::JsonSchema)]
pub struct AttachDeviceInput {
    pub seat_id: String,
    pub sysfs_path: String,
    pub interactive: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize, schemars::JsonSchema)]
pub struct InteractiveInput {
    pub interactive: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize, schemars::JsonSchema)]
pub struct SleepInput {
    /// login1 Sleep flags, not an operation selector.
    pub flags: u64,
}

pub(crate) fn login1_schema() -> PluginSchema {
    let mut schema = PluginSchema::builder("login1")
        .category("service")
        .version("2.0.0")
        .description("Login sessions, users and seats through the upstream login1 D-Bus API")
        .field(
            "sessions",
            FieldSchema {
                field_type: FieldType::Any,
                required: true,
                description: "Active sessions".to_string(),
                default: Some(json!([])),
                example: None,
                constraints: Vec::new(),
                read_only: false,
                read_only_when: None,
            },
        )
        .build();

    // org.freedesktop.login1.Manager methods
    // Spec: https://www.freedesktop.org/software/systemd/man/latest/org.freedesktop.login1.html
    schema.methods.insert(
        "list_sessions".to_string(),
        super::plugin_scaffold_helpers::method_decl_from_schemars_with_output::<
            (),
            ListSessionsOutput,
        >(
            "ListSessions",
            op_state_store::SideEffect::Read,
            true,
            "login1.read",
            "obs.software.login1.sessions.list@v1",
        ),
    );
    schema.methods.insert(
        "list_users".to_string(),
        super::plugin_scaffold_helpers::method_decl_from_schemars_with_output::<
            (),
            ListUsersOutput,
        >(
            "ListUsers",
            op_state_store::SideEffect::Read,
            true,
            "login1.read",
            "obs.software.login1.users.list@v1",
        ),
    );
    schema.methods.insert(
        "list_seats".to_string(),
        super::plugin_scaffold_helpers::method_decl_from_schemars_with_output::<
            (),
            ListSeatsOutput,
        >(
            "ListSeats",
            op_state_store::SideEffect::Read,
            true,
            "login1.read",
            "obs.software.login1.seats.list@v1",
        ),
    );
    schema.methods.insert(
        "get_session".to_string(),
        super::plugin_scaffold_helpers::method_decl_from_schemars_with_output::<
            GetSessionInput,
            GetObjectOutput,
        >(
            "GetSession",
            op_state_store::SideEffect::Read,
            true,
            "login1.read",
            "obs.software.login1.session.get@v1",
        ),
    );
    schema.methods.insert(
        "get_user".to_string(),
        super::plugin_scaffold_helpers::method_decl_from_schemars_with_output::<
            GetUserInput,
            GetObjectOutput,
        >(
            "GetUser",
            op_state_store::SideEffect::Read,
            true,
            "login1.read",
            "obs.software.login1.user.get@v1",
        ),
    );
    schema.methods.insert(
        "get_seat".to_string(),
        super::plugin_scaffold_helpers::method_decl_from_schemars_with_output::<
            GetSeatInput,
            GetObjectOutput,
        >(
            "GetSeat",
            op_state_store::SideEffect::Read,
            true,
            "login1.read",
            "obs.software.login1.seat.get@v1",
        ),
    );
    schema.methods.insert(
        "power_off".to_string(),
        super::plugin_scaffold_helpers::method_decl_from_schemars_with_output::<
            PowerOffInput,
            LoginOperationOutput,
        >(
            "PowerOff",
            op_state_store::SideEffect::Mutation,
            false,
            "login1.admin",
            "mut.software.login1.system.poweroff@v1",
        ),
    );
    schema.methods.insert(
        "reboot".to_string(),
        super::plugin_scaffold_helpers::method_decl_from_schemars_with_output::<
            PowerOffInput,
            LoginOperationOutput,
        >(
            "Reboot",
            op_state_store::SideEffect::Mutation,
            false,
            "login1.admin",
            "mut.software.login1.system.reboot@v1",
        ),
    );
    schema.methods.insert(
        "create_session".to_string(),
        super::plugin_scaffold_helpers::method_decl_from_schemars_with_output::<
            CreateSessionInput,
            CreateSessionOutput,
        >(
            "CreateSession",
            op_state_store::SideEffect::Mutation,
            false,
            "login1.write",
            "mut.software.login1.session.create@v1",
        ),
    );
    schema.methods.insert(
        "release_session".to_string(),
        super::plugin_scaffold_helpers::method_decl_from_schemars_with_output::<
            SessionIdInput,
            LoginOperationOutput,
        >(
            "ReleaseSession",
            op_state_store::SideEffect::Mutation,
            true,
            "login1.write",
            "mut.software.login1.session.release@v1",
        ),
    );
    schema.methods.insert(
        "terminate_session".to_string(),
        super::plugin_scaffold_helpers::method_decl_from_schemars_with_output::<
            SessionIdInput,
            LoginOperationOutput,
        >(
            "TerminateSession",
            op_state_store::SideEffect::Mutation,
            true,
            "login1.write",
            "mut.software.login1.session.terminate@v1",
        ),
    );
    schema.methods.insert(
        "lock_session".to_string(),
        super::plugin_scaffold_helpers::method_decl_from_schemars_with_output::<
            SessionIdInput,
            LoginOperationOutput,
        >(
            "LockSession",
            op_state_store::SideEffect::Mutation,
            true,
            "login1.write",
            "mut.software.login1.session.lock@v1",
        ),
    );
    schema.methods.insert(
        "unlock_session".to_string(),
        super::plugin_scaffold_helpers::method_decl_from_schemars_with_output::<
            SessionIdInput,
            LoginOperationOutput,
        >(
            "UnlockSession",
            op_state_store::SideEffect::Mutation,
            true,
            "login1.write",
            "mut.software.login1.session.unlock@v1",
        ),
    );
    schema.methods.insert(
        "kill_session".to_string(),
        super::plugin_scaffold_helpers::method_decl_from_schemars_with_output::<
            KillSessionInput,
            LoginOperationOutput,
        >(
            "KillSession",
            op_state_store::SideEffect::Mutation,
            false,
            "login1.write",
            "mut.software.login1.session.kill@v1",
        ),
    );
    schema.methods.insert(
        "terminate_user".to_string(),
        super::plugin_scaffold_helpers::method_decl_from_schemars_with_output::<
            UidInput,
            LoginOperationOutput,
        >(
            "TerminateUser",
            op_state_store::SideEffect::Mutation,
            true,
            "login1.admin",
            "mut.software.login1.user.terminate@v1",
        ),
    );
    schema.methods.insert(
        "kill_user".to_string(),
        super::plugin_scaffold_helpers::method_decl_from_schemars_with_output::<
            KillUserInput,
            LoginOperationOutput,
        >(
            "KillUser",
            op_state_store::SideEffect::Mutation,
            false,
            "login1.admin",
            "mut.software.login1.user.kill@v1",
        ),
    );
    schema.methods.insert(
        "set_user_linger".to_string(),
        super::plugin_scaffold_helpers::method_decl_from_schemars_with_output::<
            SetUserLingerInput,
            LoginOperationOutput,
        >(
            "SetUserLinger",
            op_state_store::SideEffect::Mutation,
            true,
            "login1.admin",
            "mut.software.login1.user.linger.set@v1",
        ),
    );
    schema.methods.insert(
        "terminate_seat".to_string(),
        super::plugin_scaffold_helpers::method_decl_from_schemars_with_output::<
            SeatIdInput,
            LoginOperationOutput,
        >(
            "TerminateSeat",
            op_state_store::SideEffect::Mutation,
            true,
            "login1.admin",
            "mut.software.login1.seat.terminate@v1",
        ),
    );
    schema.methods.insert(
        "attach_device".to_string(),
        super::plugin_scaffold_helpers::method_decl_from_schemars_with_output::<
            AttachDeviceInput,
            LoginOperationOutput,
        >(
            "AttachDevice",
            op_state_store::SideEffect::Mutation,
            true,
            "login1.admin",
            "mut.software.login1.device.attach@v1",
        ),
    );
    schema.methods.insert(
        "flush_devices".to_string(),
        super::plugin_scaffold_helpers::method_decl_from_schemars_with_output::<
            InteractiveInput,
            LoginOperationOutput,
        >(
            "FlushDevices",
            op_state_store::SideEffect::Mutation,
            true,
            "login1.admin",
            "mut.software.login1.devices.flush@v1",
        ),
    );
    schema.methods.insert(
        "suspend".to_string(),
        super::plugin_scaffold_helpers::method_decl_from_schemars_with_output::<
            InteractiveInput,
            LoginOperationOutput,
        >(
            "Suspend",
            op_state_store::SideEffect::Mutation,
            false,
            "login1.admin",
            "mut.software.login1.system.suspend@v1",
        ),
    );
    schema.methods.insert(
        "hibernate".to_string(),
        super::plugin_scaffold_helpers::method_decl_from_schemars_with_output::<
            InteractiveInput,
            LoginOperationOutput,
        >(
            "Hibernate",
            op_state_store::SideEffect::Mutation,
            false,
            "login1.admin",
            "mut.software.login1.system.hibernate@v1",
        ),
    );
    schema.methods.insert(
        "sleep".to_string(),
        super::plugin_scaffold_helpers::method_decl_from_schemars_with_output::<
            SleepInput,
            LoginOperationOutput,
        >(
            "Sleep",
            op_state_store::SideEffect::Mutation,
            false,
            "login1.admin",
            "mut.software.login1.system.sleep@v1",
        ),
    );
    schema.capabilities.insert(
        "login1.read".to_string(),
        op_state_store::CapabilityDecl {
            id: "login1.read".to_string(),
            description:
                "Grants: list_sessions, list_users, list_seats, get_session, get_user, get_seat."
                    .to_string(),
        },
    );
    schema.capabilities.insert(
        "login1.admin".to_string(),
        op_state_store::CapabilityDecl {
            id: "login1.admin".to_string(),
            description: "Grants: power_off, reboot, suspend, hibernate, sleep, terminate_seat, attach_device, flush_devices, terminate_user, kill_user, set_user_linger.".to_string(),
        },
    );
    schema.capabilities.insert(
        "login1.write".to_string(),
        op_state_store::CapabilityDecl {
            id: "login1.write".to_string(),
            description: "Grants: create_session, release_session, terminate_session, lock_session, unlock_session, kill_session.".to_string(),
        },
    );

    schema
}

// Self-registration: the plugin registry discovers this via inventory
// (single source of the catalog; no central dispatch list).
inventory::submit! {
    crate::default_registry::PluginReg::new("login1", |_ctx| std::sync::Arc::new(Login1Plugin::new()))
}

// Source-owned Jev field context. Candidate classifications require review.
inventory::submit! {
    op_blob::field_context::PluginFieldContexts {
        plugin_id: "login1",
        contract_sha256: "de3f3512b98c1435b9f89806c99107630e6d966361f91a58948bdd8d3e37559e",
        annotations_json: r####"{"version":2,"runs":[{"model":"jev-1.16.0","questions_sha256":"ccbfe5b0f3852cf895b03e49d8f616019e7b471535a6ecde2ba77def254c27a3","date":"2026-12-28"}],"categories":["enumerations_sets_choice","identifiers_references","networking_infrastructure_systems","coding_vcs_software_architecture","quantities","temporal_date_time","ai_search_analytics","text_markup_structured_content","observability_audit_governance"],"types":["record_ref","file_path","name","enum","display_text","handle","service_ref","session_ref","bitflags","structured_doc","ipc_interface","version","method_ref"],"restricted_reasons":["personal"],"labels":[
{"run":0,"secret":["unresolved",230,"contents"],"personal":["unresolved",300,"contents"],"restricted":"unresolved","targets":["method_input:attach_device#/methods/attach_device/args"]},
{"run":0,"category":0,"secret":["no",10,"schema"],"personal":["no",10,"schema"],"restricted":"no","targets":["method_input:attach_device#/methods/attach_device/args/properties/interactive"]},
{"run":0,"category":1,"type":[0,730],"secret":["no",40,"panel"],"personal":["no",310,"panel"],"restricted":"no","targets":["method_input:attach_device#/methods/attach_device/args/properties/seat_id"]},
{"run":0,"category":2,"type":[1,980],"secret":["no",10,"model"],"personal":["no",10,"model"],"restricted":"no","targets":["method_input:attach_device#/methods/attach_device/args/properties/sysfs_path"]},
{"run":0,"secret":["no",340,"contents"],"personal":["yes",670,"contents"],"restricted":"yes","reasons":[0],"targets":["method_input:create_session#/methods/create_session/args"]},
{"run":0,"secret":["unresolved",80,"contents"],"personal":["unresolved",150,"contents"],"restricted":"unresolved","targets":["method_input:create_session#/methods/create_session/args/$defs/SessionProperty"]},
{"run":0,"category":1,"type":[2,730],"secret":["no",10,"model"],"personal":["no",110,"model"],"restricted":"no","targets":["method_input:create_session#/methods/create_session/args/$defs/SessionProperty/properties/name"]},
{"run":0,"secret":["unresolved",200,"contents"],"personal":["unresolved",330,"contents"],"restricted":"unresolved","targets":["method_input:create_session#/methods/create_session/args/$defs/SessionProperty/properties/value"]},
{"run":0,"category":3,"secret":["unresolved",210,"contents"],"personal":["unresolved",110,"contents"],"restricted":"unresolved","targets":["method_input:create_session#/methods/create_session/args/$defs/SessionPropertyValue"]},
{"run":0,"secret":["no",250,"contents"],"personal":["no",340,"contents"],"restricted":"no","targets":["method_input:create_session#/methods/create_session/args/$defs/SessionPropertyValue/oneOf/0"]},
{"run":0,"category":0,"type":[3,990],"secret":["no",10,"model"],"personal":["no",10,"model"],"restricted":"no","targets":["method_input:create_session#/methods/create_session/args/$defs/SessionPropertyValue/oneOf/0/properties/type"]},
{"run":0,"category":0,"secret":["no",20,"schema"],"personal":["no",40,"schema"],"restricted":"no","targets":["method_input:create_session#/methods/create_session/args/$defs/SessionPropertyValue/oneOf/0/properties/value"]},
{"run":0,"secret":["no",250,"contents"],"personal":["no",340,"contents"],"restricted":"no","targets":["method_input:create_session#/methods/create_session/args/$defs/SessionPropertyValue/oneOf/1"]},
{"run":0,"category":0,"type":[3,990],"secret":["no",10,"model"],"personal":["no",30,"model"],"restricted":"no","targets":["method_input:create_session#/methods/create_session/args/$defs/SessionPropertyValue/oneOf/1/properties/type"]},
{"run":0,"category":0,"secret":["no",50,"model"],"personal":["no",90,"model"],"restricted":"no","targets":["method_input:create_session#/methods/create_session/args/$defs/SessionPropertyValue/oneOf/1/properties/value"]},
{"run":0,"secret":["no",250,"contents"],"personal":["no",340,"contents"],"restricted":"no","targets":["method_input:create_session#/methods/create_session/args/$defs/SessionPropertyValue/oneOf/2"]},
{"run":0,"category":0,"type":[3,970],"secret":["no",10,"model"],"personal":["no",20,"model"],"restricted":"no","targets":["method_input:create_session#/methods/create_session/args/$defs/SessionPropertyValue/oneOf/2/properties/type"]},
{"run":0,"category":4,"secret":["no",60,"model"],"personal":["no",110,"model"],"restricted":"no","targets":["method_input:create_session#/methods/create_session/args/$defs/SessionPropertyValue/oneOf/2/properties/value"]},
{"run":0,"secret":["no",240,"contents"],"personal":["no",350,"contents"],"restricted":"no","targets":["method_input:create_session#/methods/create_session/args/$defs/SessionPropertyValue/oneOf/3"]},
{"run":0,"category":0,"type":[3,970],"secret":["no",10,"model"],"personal":["no",40,"model"],"restricted":"no","targets":["method_input:create_session#/methods/create_session/args/$defs/SessionPropertyValue/oneOf/3/properties/type"]},
{"run":0,"category":4,"secret":["no",60,"model"],"personal":["no",170,"model"],"restricted":"no","targets":["method_input:create_session#/methods/create_session/args/$defs/SessionPropertyValue/oneOf/3/properties/value"]},
{"run":0,"secret":["no",240,"contents"],"personal":["no",290,"contents"],"restricted":"no","targets":["method_input:create_session#/methods/create_session/args/$defs/SessionPropertyValue/oneOf/4"]},
{"run":0,"category":0,"type":[3,990],"secret":["no",10,"model"],"personal":["no",30,"model"],"restricted":"no","targets":["method_input:create_session#/methods/create_session/args/$defs/SessionPropertyValue/oneOf/4/properties/type"]},
{"run":0,"category":5,"secret":["no",100,"panel"],"personal":["no",230,"panel"],"restricted":"no","targets":["method_input:create_session#/methods/create_session/args/$defs/SessionPropertyValue/oneOf/4/properties/value"]},
{"run":0,"secret":["unresolved",200,"contents"],"personal":["unresolved",310,"contents"],"restricted":"unresolved","targets":["method_input:create_session#/methods/create_session/args/$defs/SessionPropertyValue/oneOf/5"]},
{"run":0,"category":0,"type":[3,980],"secret":["no",10,"model"],"personal":["no",30,"model"],"restricted":"no","targets":["method_input:create_session#/methods/create_session/args/$defs/SessionPropertyValue/oneOf/5/properties/type"]},
{"run":0,"category":5,"secret":["no",90,"model"],"personal":["no",220,"model"],"restricted":"unresolved","targets":["method_input:create_session#/methods/create_session/args/$defs/SessionPropertyValue/oneOf/5/properties/value"]},
{"run":0,"secret":["no",200,"contents"],"personal":["no",260,"contents"],"restricted":"no","targets":["method_input:create_session#/methods/create_session/args/$defs/SessionPropertyValue/oneOf/6"]},
{"run":0,"category":0,"type":[3,950],"secret":["no",10,"model"],"personal":["no",20,"model"],"restricted":"no","targets":["method_input:create_session#/methods/create_session/args/$defs/SessionPropertyValue/oneOf/6/properties/type"]},
{"run":0,"category":6,"secret":["no",50,"model"],"personal":["no",80,"model"],"restricted":"no","targets":["method_input:create_session#/methods/create_session/args/$defs/SessionPropertyValue/oneOf/6/properties/value"]},
{"run":0,"secret":["no",260,"contents"],"personal":["no",320,"contents"],"restricted":"no","targets":["method_input:create_session#/methods/create_session/args/$defs/SessionPropertyValue/oneOf/7"]},
{"run":0,"category":0,"type":[3,960],"secret":["no",10,"model"],"personal":["no",50,"model"],"restricted":"no","targets":["method_input:create_session#/methods/create_session/args/$defs/SessionPropertyValue/oneOf/7/properties/type"]},
{"run":0,"category":7,"secret":["no",250,"panel"],"personal":["no",330,"panel"],"restricted":"no","targets":["method_input:create_session#/methods/create_session/args/$defs/SessionPropertyValue/oneOf/7/properties/value"]},
{"run":0,"secret":["no",250,"contents"],"personal":["no",320,"contents"],"restricted":"no","targets":["method_input:create_session#/methods/create_session/args/$defs/SessionPropertyValue/oneOf/8"]},
{"run":0,"category":0,"type":[3,950],"secret":["no",10,"model"],"personal":["no",30,"model"],"restricted":"no","targets":["method_input:create_session#/methods/create_session/args/$defs/SessionPropertyValue/oneOf/8/properties/type"]},
{"run":0,"category":0,"secret":["no",210,"contents"],"personal":["no",250,"contents"],"restricted":"no","targets":["method_input:create_session#/methods/create_session/args/$defs/SessionPropertyValue/oneOf/8/properties/value"]},
{"run":0,"category":0,"secret":["no",110,"panel"],"personal":["no",140,"panel"],"restricted":"no","targets":["method_input:create_session#/methods/create_session/args/$defs/SessionPropertyValue/oneOf/8/properties/value/items"]},
{"run":0,"secret":["no",190,"contents"],"personal":["no",310,"contents"],"restricted":"no","targets":["method_input:create_session#/methods/create_session/args/$defs/SessionPropertyValue/oneOf/9"]},
{"run":0,"category":0,"type":[3,950],"secret":["no",10,"model"],"personal":["no",30,"model"],"restricted":"no","targets":["method_input:create_session#/methods/create_session/args/$defs/SessionPropertyValue/oneOf/9/properties/type"]},
{"run":0,"category":0,"secret":["no",220,"contents"],"personal":["no",250,"contents"],"restricted":"no","targets":["method_input:create_session#/methods/create_session/args/$defs/SessionPropertyValue/oneOf/9/properties/value"]},
{"run":0,"category":0,"secret":["no",40,"model"],"personal":["no",60,"model"],"restricted":"no","targets":["method_input:create_session#/methods/create_session/args/$defs/SessionPropertyValue/oneOf/9/properties/value/items"]},
{"run":0,"category":0,"type":[3,790],"secret":["no",20,"model"],"personal":["no",90,"model"],"restricted":"no","targets":["method_input:create_session#/methods/create_session/args/properties/class"]},
{"run":0,"category":0,"secret":["no",10,"model"],"personal":["no",70,"model"],"restricted":"no","targets":["method_input:create_session#/methods/create_session/args/properties/desktop"]},
{"run":0,"category":7,"type":[4,900],"secret":["no",10,"panel"],"personal":["no",570,"panel"],"restricted":"no","targets":["method_input:create_session#/methods/create_session/args/properties/display"]},
{"run":0,"category":1,"type":[0,790],"secret":["no",20,"model"],"personal":["no",70,"model"],"restricted":"no","targets":["method_input:create_session#/methods/create_session/args/properties/pid"]},
{"run":0,"secret":["unresolved",110,"contents"],"personal":["unresolved",220,"contents"],"restricted":"unresolved","targets":["method_input:create_session#/methods/create_session/args/properties/properties"]},
{"run":0,"secret":["unresolved",100,"contents"],"personal":["unresolved",190,"contents"],"restricted":"unresolved","targets":["method_input:create_session#/methods/create_session/args/properties/properties/items"]},
{"run":0,"category":0,"secret":["no",10,"schema"],"personal":["no",40,"schema"],"restricted":"no","targets":["method_input:create_session#/methods/create_session/args/properties/remote"]},
{"run":0,"category":2,"secret":["no",10,"model"],"personal":["no",80,"model"],"restricted":"unresolved","targets":["method_input:create_session#/methods/create_session/args/properties/remote_host"]},
{"run":0,"category":1,"type":[5,1000],"secret":["no",20,"panel"],"personal":["yes",940,"panel"],"restricted":"yes","reasons":[0],"targets":["method_input:create_session#/methods/create_session/args/properties/remote_user"]},
{"run":0,"category":1,"type":[0,730],"secret":["no",40,"model"],"personal":["no",270,"model"],"restricted":"unresolved","targets":["method_input:create_session#/methods/create_session/args/properties/seat_id"]},
{"run":0,"category":2,"type":[6,920],"secret":["no",10,"model"],"personal":["no",20,"model"],"restricted":"no","targets":["method_input:create_session#/methods/create_session/args/properties/service"]},
{"run":0,"category":2,"secret":["no",10,"model"],"personal":["no",20,"model"],"restricted":"no","targets":["method_input:create_session#/methods/create_session/args/properties/tty"]},
{"run":0,"category":0,"type":[3,960],"secret":["no",10,"model"],"personal":["no",20,"model"],"restricted":"no","targets":["method_input:create_session#/methods/create_session/args/properties/type_"]},
{"run":0,"category":8,"secret":["no",50,"panel"],"personal":["yes",970,"panel"],"restricted":"yes","reasons":[0],"targets":["method_input:create_session#/methods/create_session/args/properties/uid"]},
{"run":0,"category":1,"secret":["no",20,"model"],"personal":["no",100,"model"],"restricted":"no","targets":["method_input:create_session#/methods/create_session/args/properties/vtnr"]},
{"run":0,"secret":["no",110,"contents"],"personal":["no",160,"contents"],"restricted":"no","targets":["method_input:flush_devices#/methods/flush_devices/args"]},
{"run":0,"category":0,"secret":["no",10,"schema"],"personal":["no",10,"schema"],"restricted":"no","targets":["method_input:flush_devices#/methods/flush_devices/args/properties/interactive"]},
{"run":0,"secret":["unresolved",160,"contents"],"personal":["unresolved",440,"contents"],"restricted":"unresolved","targets":["method_input:get_seat#/methods/get_seat/args"]},
{"run":0,"category":1,"type":[0,890],"secret":["no",20,"model"],"personal":["no",110,"model"],"restricted":"no","targets":["method_input:get_seat#/methods/get_seat/args/properties/seat_id"]},
{"run":0,"secret":["unresolved",310,"contents"],"personal":["unresolved",530,"contents"],"restricted":"unresolved","targets":["method_input:get_session#/methods/get_session/args"]},
{"run":0,"category":1,"type":[7,1000],"secret":["no",570,"panel"],"personal":["no",290,"panel"],"restricted":"no","targets":["method_input:get_session#/methods/get_session/args/properties/session_id"]},
{"run":0,"secret":["no",150,"contents"],"personal":["yes",770,"contents"],"restricted":"yes","reasons":[0],"targets":["method_input:get_user#/methods/get_user/args"]},
{"run":0,"category":1,"type":[0,920],"secret":["no",50,"panel"],"personal":["yes",970,"panel"],"restricted":"yes","reasons":[0],"targets":["method_input:get_user#/methods/get_user/args/properties/uid"]},
{"run":0,"secret":["unresolved",220,"contents"],"personal":["unresolved",290,"contents"],"restricted":"unresolved","targets":["method_input:hibernate#/methods/hibernate/args"]},
{"run":0,"category":0,"secret":["no",10,"schema"],"personal":["no",10,"schema"],"restricted":"no","targets":["method_input:hibernate#/methods/hibernate/args/properties/interactive"]},
{"run":0,"secret":["no",240,"contents"],"personal":["yes",300,"contents"],"restricted":"yes","reasons":[0],"targets":["method_input:kill_session#/methods/kill_session/args"]},
{"run":0,"category":1,"type":[7,1000],"secret":["no",190,"panel"],"personal":["no",150,"panel"],"restricted":"no","targets":["method_input:kill_session#/methods/kill_session/args/properties/session_id"]},
{"run":0,"category":0,"secret":["no",10,"model"],"personal":["no",10,"model"],"restricted":"no","targets":["method_input:kill_session#/methods/kill_session/args/properties/signal_number"]},
{"run":0,"category":1,"type":[5,850],"secret":["no",30,"panel"],"personal":["yes",910,"tiebreak"],"restricted":"yes","reasons":[0],"targets":["method_input:kill_session#/methods/kill_session/args/properties/who"]},
{"run":0,"secret":["no",90,"contents"],"personal":["yes",850,"contents"],"restricted":"yes","reasons":[0],"targets":["method_input:kill_user#/methods/kill_user/args"]},
{"run":0,"category":0,"secret":["no",10,"model"],"personal":["no",10,"model"],"restricted":"no","targets":["method_input:kill_user#/methods/kill_user/args/properties/signal_number"]},
{"run":0,"category":1,"type":[0,840],"secret":["no",90,"panel"],"personal":["yes",950,"panel"],"restricted":"yes","reasons":[0],"targets":["method_input:kill_user#/methods/kill_user/args/properties/uid"]},
{"run":0,"secret":["no",110,"schema"],"personal":["no",180,"schema"],"restricted":"no","targets":["method_input:list_seats#/methods/list_seats/args"]},
{"run":0,"secret":["no",90,"schema"],"personal":["no",240,"schema"],"restricted":"no","targets":["method_input:list_sessions#/methods/list_sessions/args"]},
{"run":0,"secret":["no",90,"schema"],"personal":["no",170,"schema"],"restricted":"no","targets":["method_input:list_users#/methods/list_users/args"]},
{"run":0,"secret":["unresolved",240,"contents"],"personal":["unresolved",420,"contents"],"restricted":"unresolved","targets":["method_input:lock_session#/methods/lock_session/args"]},
{"run":0,"category":1,"type":[7,1000],"secret":["no",360,"panel"],"personal":["no",230,"panel"],"restricted":"no","targets":["method_input:lock_session#/methods/lock_session/args/properties/session_id"]},
{"run":0,"secret":["no",60,"contents"],"personal":["no",80,"contents"],"restricted":"no","targets":["method_input:power_off#/methods/power_off/args"]},
{"run":0,"category":0,"secret":["no",0,"schema"],"personal":["no",0,"schema"],"restricted":"no","targets":["method_input:power_off#/methods/power_off/args/properties/interactive"]},
{"run":0,"secret":["no",120,"contents"],"personal":["no",80,"contents"],"restricted":"no","targets":["method_input:reboot#/methods/reboot/args"]},
{"run":0,"category":0,"secret":["no",10,"schema"],"personal":["no",10,"schema"],"restricted":"no","targets":["method_input:reboot#/methods/reboot/args/properties/interactive"]},
{"run":0,"secret":["unresolved",250,"contents"],"personal":["unresolved",360,"contents"],"restricted":"unresolved","targets":["method_input:release_session#/methods/release_session/args"]},
{"run":0,"category":1,"type":[7,1000],"secret":["no",400,"panel"],"personal":["no",270,"panel"],"restricted":"no","targets":["method_input:release_session#/methods/release_session/args/properties/session_id"]},
{"run":0,"secret":["no",130,"contents"],"personal":["yes",750,"contents"],"restricted":"yes","reasons":[0],"targets":["method_input:set_user_linger#/methods/set_user_linger/args"]},
{"run":0,"category":0,"secret":["no",10,"schema"],"personal":["no",40,"schema"],"restricted":"no","targets":["method_input:set_user_linger#/methods/set_user_linger/args/properties/enable"]},
{"run":0,"category":0,"secret":["no",10,"schema"],"personal":["no",30,"schema"],"restricted":"no","targets":["method_input:set_user_linger#/methods/set_user_linger/args/properties/interactive"]},
{"run":0,"category":1,"secret":["no",60,"panel"],"personal":["yes",960,"panel"],"restricted":"yes","reasons":[0],"targets":["method_input:set_user_linger#/methods/set_user_linger/args/properties/uid"]},
{"run":0,"secret":["no",50,"contents"],"personal":["no",80,"contents"],"restricted":"no","targets":["method_input:sleep#/methods/sleep/args"]},
{"run":0,"category":0,"type":[8,1000],"secret":["no",10,"model"],"personal":["no",10,"model"],"restricted":"no","targets":["method_input:sleep#/methods/sleep/args/properties/flags"]},
{"run":0,"secret":["unresolved",110,"contents"],"personal":["unresolved",420,"contents"],"restricted":"unresolved","targets":["method_input:suspend#/methods/suspend/args"]},
{"run":0,"category":0,"secret":["no",10,"schema"],"personal":["no",10,"schema"],"restricted":"no","targets":["method_input:suspend#/methods/suspend/args/properties/interactive"]},
{"run":0,"secret":["unresolved",120,"contents"],"personal":["unresolved",630,"contents"],"restricted":"unresolved","targets":["method_input:terminate_seat#/methods/terminate_seat/args"]},
{"run":0,"category":1,"type":[0,790],"secret":["no",40,"model"],"personal":["no",290,"model"],"restricted":"unresolved","targets":["method_input:terminate_seat#/methods/terminate_seat/args/properties/seat_id"]},
{"run":0,"secret":["no",290,"contents"],"personal":["no",390,"contents"],"restricted":"no","targets":["method_input:terminate_session#/methods/terminate_session/args"]},
{"run":0,"category":1,"type":[7,1000],"secret":["no",330,"panel"],"personal":["no",180,"panel"],"restricted":"no","targets":["method_input:terminate_session#/methods/terminate_session/args/properties/session_id"]},
{"run":0,"secret":["no",120,"contents"],"personal":["yes",890,"contents"],"restricted":"yes","reasons":[0],"targets":["method_input:terminate_user#/methods/terminate_user/args"]},
{"run":0,"category":1,"type":[0,950],"secret":["no",80,"panel"],"personal":["yes",980,"panel"],"restricted":"yes","reasons":[0],"targets":["method_input:terminate_user#/methods/terminate_user/args/properties/uid"]},
{"run":0,"secret":["unresolved",520,"contents"],"personal":["unresolved",490,"contents"],"restricted":"unresolved","targets":["method_input:unlock_session#/methods/unlock_session/args"]},
{"run":0,"category":1,"type":[7,1000],"secret":["no",640,"panel"],"personal":["no",270,"panel"],"restricted":"no","targets":["method_input:unlock_session#/methods/unlock_session/args/properties/session_id"]},
{"run":0,"category":7,"type":[9,750],"secret":["no",10,"contents"],"personal":["no",10,"contents"],"restricted":"no","targets":["method_result:attach_device#/methods/attach_device/returns"]},
{"run":0,"category":0,"type":[3,970],"secret":["no",10,"model"],"personal":["no",20,"model"],"restricted":"no","targets":["method_result:attach_device#/methods/attach_device/returns/$defs/LoginOperationDisposition","method_result:flush_devices#/methods/flush_devices/returns/$defs/LoginOperationDisposition","method_result:hibernate#/methods/hibernate/returns/$defs/LoginOperationDisposition","method_result:kill_session#/methods/kill_session/returns/$defs/LoginOperationDisposition","method_result:kill_user#/methods/kill_user/returns/$defs/LoginOperationDisposition","method_result:lock_session#/methods/lock_session/returns/$defs/LoginOperationDisposition","method_result:power_off#/methods/power_off/returns/$defs/LoginOperationDisposition","method_result:reboot#/methods/reboot/returns/$defs/LoginOperationDisposition","method_result:release_session#/methods/release_session/returns/$defs/LoginOperationDisposition","method_result:set_user_linger#/methods/set_user_linger/returns/$defs/LoginOperationDisposition","method_result:sleep#/methods/sleep/returns/$defs/LoginOperationDisposition","method_result:suspend#/methods/suspend/returns/$defs/LoginOperationDisposition","method_result:terminate_seat#/methods/terminate_seat/returns/$defs/LoginOperationDisposition","method_result:terminate_session#/methods/terminate_session/returns/$defs/LoginOperationDisposition","method_result:terminate_user#/methods/terminate_user/returns/$defs/LoginOperationDisposition","method_result:unlock_session#/methods/unlock_session/returns/$defs/LoginOperationDisposition"]},
{"run":0,"category":0,"type":[3,930],"secret":["no",20,"contents"],"personal":["no",40,"contents"],"restricted":"no","targets":["method_result:attach_device#/methods/attach_device/returns/properties/disposition"]},
{"run":0,"category":0,"secret":["no",30,"model"],"personal":["no",30,"model"],"restricted":"no","targets":["method_result:attach_device#/methods/attach_device/returns/properties/operation"]},
{"run":0,"secret":["no",600,"contents"],"personal":["yes",680,"contents"],"restricted":"yes","reasons":[0],"targets":["method_result:create_session#/methods/create_session/returns"]},
{"run":0,"category":0,"secret":["no",10,"schema"],"personal":["no",20,"schema"],"restricted":"no","targets":["method_result:create_session#/methods/create_session/returns/properties/existing"]},
{"run":0,"category":3,"type":[10,760],"secret":["no",30,"model"],"personal":["no",30,"model"],"restricted":"no","targets":["method_result:create_session#/methods/create_session/returns/properties/object_path"]},
{"run":0,"category":2,"type":[1,940],"secret":["no",40,"model"],"personal":["no",20,"model"],"restricted":"no","targets":["method_result:create_session#/methods/create_session/returns/properties/runtime_path"]},
{"run":0,"category":1,"type":[0,740],"secret":["no",20,"model"],"personal":["no",210,"model"],"restricted":"unresolved","targets":["method_result:create_session#/methods/create_session/returns/properties/seat_id"]},
{"run":0,"category":1,"type":[7,1000],"secret":["no",710,"panel"],"personal":["no",130,"panel"],"restricted":"no","targets":["method_result:create_session#/methods/create_session/returns/properties/session_id"]},
{"run":0,"category":1,"secret":["no",20,"panel"],"personal":["yes",930,"panel"],"restricted":"yes","reasons":[0],"targets":["method_result:create_session#/methods/create_session/returns/properties/uid"]},
{"run":0,"category":1,"type":[11,920],"secret":["no",30,"model"],"personal":["no",160,"model"],"restricted":"no","targets":["method_result:create_session#/methods/create_session/returns/properties/vtnr"]},
{"run":0,"category":7,"secret":["no",0,"contents"],"personal":["no",10,"contents"],"restricted":"no","targets":["method_result:flush_devices#/methods/flush_devices/returns"]},
{"run":0,"category":0,"type":[3,960],"secret":["no",10,"contents"],"personal":["no",20,"contents"],"restricted":"no","targets":["method_result:flush_devices#/methods/flush_devices/returns/properties/disposition"]},
{"run":0,"category":3,"secret":["no",10,"model"],"personal":["no",20,"model"],"restricted":"no","targets":["method_result:flush_devices#/methods/flush_devices/returns/properties/operation"]},
{"run":0,"secret":["unresolved",220,"contents"],"personal":["unresolved",470,"contents"],"restricted":"unresolved","targets":["method_result:get_seat#/methods/get_seat/returns"]},
{"run":0,"category":3,"type":[10,840],"secret":["no",30,"model"],"personal":["no",70,"model"],"restricted":"no","targets":["method_result:get_seat#/methods/get_seat/returns/properties/object_path"]},
{"run":0,"secret":["unresolved",470,"contents"],"personal":["unresolved",770,"contents"],"restricted":"unresolved","targets":["method_result:get_session#/methods/get_session/returns"]},
{"run":0,"category":3,"type":[10,840],"secret":["no",30,"model"],"personal":["no",70,"model"],"restricted":"no","targets":["method_result:get_session#/methods/get_session/returns/properties/object_path"]},
{"run":0,"secret":["unresolved",140,"contents"],"personal":["unresolved",950,"contents"],"restricted":"unresolved","targets":["method_result:get_user#/methods/get_user/returns"]},
{"run":0,"category":3,"type":[10,810],"secret":["no",20,"model"],"personal":["no",100,"model"],"restricted":"no","targets":["method_result:get_user#/methods/get_user/returns/properties/object_path"]},
{"run":0,"category":7,"secret":["no",0,"contents"],"personal":["no",10,"contents"],"restricted":"no","targets":["method_result:hibernate#/methods/hibernate/returns"]},
{"run":0,"category":0,"type":[3,940],"secret":["no",20,"contents"],"personal":["no",20,"contents"],"restricted":"no","targets":["method_result:hibernate#/methods/hibernate/returns/properties/disposition"]},
{"run":0,"category":3,"secret":["no",20,"model"],"personal":["no",20,"model"],"restricted":"no","targets":["method_result:hibernate#/methods/hibernate/returns/properties/operation"]},
{"run":0,"category":7,"secret":["no",10,"contents"],"personal":["no",10,"contents"],"restricted":"no","targets":["method_result:kill_session#/methods/kill_session/returns"]},
{"run":0,"category":0,"type":[3,970],"secret":["no",10,"contents"],"personal":["no",30,"contents"],"restricted":"no","targets":["method_result:kill_session#/methods/kill_session/returns/properties/disposition"]},
{"run":0,"category":3,"secret":["no",10,"model"],"personal":["no",30,"model"],"restricted":"no","targets":["method_result:kill_session#/methods/kill_session/returns/properties/operation"]},
{"run":0,"category":7,"secret":["no",10,"contents"],"personal":["no",30,"contents"],"restricted":"no","targets":["method_result:kill_user#/methods/kill_user/returns"]},
{"run":0,"category":0,"type":[3,940],"secret":["no",20,"contents"],"personal":["no",60,"contents"],"restricted":"no","targets":["method_result:kill_user#/methods/kill_user/returns/properties/disposition"]},
{"run":0,"category":3,"secret":["no",10,"model"],"personal":["no",40,"model"],"restricted":"no","targets":["method_result:kill_user#/methods/kill_user/returns/properties/operation"]},
{"run":0,"secret":["unresolved",80,"contents"],"personal":["unresolved",270,"contents"],"restricted":"unresolved","targets":["method_result:list_seats#/methods/list_seats/returns"]},
{"run":0,"secret":["unresolved",40,"contents"],"personal":["unresolved",430,"contents"],"restricted":"unresolved","targets":["method_result:list_seats#/methods/list_seats/returns/$defs/SeatInfo"]},
{"run":0,"category":1,"secret":["no",20,"model"],"personal":["no",240,"model"],"restricted":"unresolved","targets":["method_result:list_seats#/methods/list_seats/returns/$defs/SeatInfo/properties/id"]},
{"run":0,"category":1,"secret":["no",50,"model"],"personal":["no",60,"model"],"restricted":"no","targets":["method_result:list_seats#/methods/list_seats/returns/$defs/SeatInfo/properties/path"]},
{"run":0,"secret":["unresolved",20,"contents"],"personal":["unresolved",220,"contents"],"restricted":"unresolved","targets":["method_result:list_seats#/methods/list_seats/returns/properties/seats"]},
{"run":0,"secret":["unresolved",40,"contents"],"personal":["unresolved",420,"contents"],"restricted":"unresolved","targets":["method_result:list_seats#/methods/list_seats/returns/properties/seats/items"]},
{"run":0,"secret":["no",220,"contents"],"personal":["yes",590,"contents"],"restricted":"yes","reasons":[0],"targets":["method_result:list_sessions#/methods/list_sessions/returns"]},
{"run":0,"secret":["no",30,"contents"],"personal":["yes",870,"contents"],"restricted":"yes","reasons":[0],"targets":["method_result:list_sessions#/methods/list_sessions/returns/$defs/SessionInfo"]},
{"run":0,"category":1,"type":[7,1000],"secret":["no",160,"panel"],"personal":["no",140,"tiebreak"],"restricted":"no","targets":["method_result:list_sessions#/methods/list_sessions/returns/$defs/SessionInfo/properties/id"]},
{"run":0,"category":3,"type":[10,700],"secret":["no",50,"model"],"personal":["no",60,"model"],"restricted":"no","targets":["method_result:list_sessions#/methods/list_sessions/returns/$defs/SessionInfo/properties/path"]},
{"run":0,"category":1,"type":[2,960],"secret":["no",10,"model"],"personal":["no",210,"model"],"restricted":"unresolved","targets":["method_result:list_sessions#/methods/list_sessions/returns/$defs/SessionInfo/properties/seat"]},
{"run":0,"category":8,"secret":["no",10,"panel"],"personal":["yes",990,"panel"],"restricted":"yes","reasons":[0],"targets":["method_result:list_sessions#/methods/list_sessions/returns/$defs/SessionInfo/properties/uid"]},
{"run":0,"category":1,"type":[5,1000],"secret":["no",10,"panel"],"personal":["yes",980,"panel"],"restricted":"yes","reasons":[0],"targets":["method_result:list_sessions#/methods/list_sessions/returns/$defs/SessionInfo/properties/user"]},
{"run":0,"secret":["no",310,"contents"],"personal":["yes",630,"contents"],"restricted":"yes","reasons":[0],"targets":["method_result:list_sessions#/methods/list_sessions/returns/properties/sessions"]},
{"run":0,"secret":["no",210,"contents"],"personal":["yes",690,"contents"],"restricted":"yes","reasons":[0],"targets":["method_result:list_sessions#/methods/list_sessions/returns/properties/sessions/items"]},
{"run":0,"secret":["no",120,"contents"],"personal":["yes",560,"contents"],"restricted":"yes","reasons":[0],"targets":["method_result:list_users#/methods/list_users/returns"]},
{"run":0,"secret":["no",80,"contents"],"personal":["yes",970,"contents"],"restricted":"yes","reasons":[0],"targets":["method_result:list_users#/methods/list_users/returns/$defs/UserInfo"]},
{"run":0,"category":2,"secret":["no",50,"panel"],"personal":["yes",500,"tiebreak"],"restricted":"yes","reasons":[0],"targets":["method_result:list_users#/methods/list_users/returns/$defs/UserInfo/properties/path"]},
{"run":0,"category":1,"type":[0,710],"secret":["no",10,"panel"],"personal":["yes",960,"panel"],"restricted":"yes","reasons":[0],"targets":["method_result:list_users#/methods/list_users/returns/$defs/UserInfo/properties/uid"]},
{"run":0,"category":1,"type":[5,990],"secret":["no",10,"panel"],"personal":["yes",920,"panel"],"restricted":"yes","reasons":[0],"targets":["method_result:list_users#/methods/list_users/returns/$defs/UserInfo/properties/user"]},
{"run":0,"secret":["no",50,"contents"],"personal":["yes",840,"contents"],"restricted":"yes","reasons":[0],"targets":["method_result:list_users#/methods/list_users/returns/properties/users"]},
{"run":0,"secret":["no",70,"contents"],"personal":["yes",980,"contents"],"restricted":"yes","reasons":[0],"targets":["method_result:list_users#/methods/list_users/returns/properties/users/items"]},
{"run":0,"category":7,"secret":["no",0,"contents"],"personal":["no",10,"contents"],"restricted":"no","targets":["method_result:lock_session#/methods/lock_session/returns"]},
{"run":0,"category":0,"type":[3,920],"secret":["no",10,"contents"],"personal":["no",20,"contents"],"restricted":"no","targets":["method_result:lock_session#/methods/lock_session/returns/properties/disposition"]},
{"run":0,"category":3,"secret":["no",20,"model"],"personal":["no",30,"model"],"restricted":"no","targets":["method_result:lock_session#/methods/lock_session/returns/properties/operation"]},
{"run":0,"category":7,"type":[9,710],"secret":["no",0,"contents"],"personal":["no",10,"contents"],"restricted":"no","targets":["method_result:power_off#/methods/power_off/returns"]},
{"run":0,"category":0,"type":[3,930],"secret":["no",20,"contents"],"personal":["no",30,"contents"],"restricted":"no","targets":["method_result:power_off#/methods/power_off/returns/properties/disposition"]},
{"run":0,"category":3,"secret":["no",10,"model"],"personal":["no",20,"model"],"restricted":"no","targets":["method_result:power_off#/methods/power_off/returns/properties/operation"]},
{"run":0,"category":7,"secret":["no",0,"contents"],"personal":["no",10,"contents"],"restricted":"no","targets":["method_result:reboot#/methods/reboot/returns"]},
{"run":0,"category":0,"type":[3,960],"secret":["no",10,"contents"],"personal":["no",30,"contents"],"restricted":"no","targets":["method_result:reboot#/methods/reboot/returns/properties/disposition"]},
{"run":0,"category":0,"secret":["no",10,"model"],"personal":["no",20,"model"],"restricted":"no","targets":["method_result:reboot#/methods/reboot/returns/properties/operation"]},
{"run":0,"category":7,"secret":["no",0,"contents"],"personal":["no",10,"contents"],"restricted":"no","targets":["method_result:release_session#/methods/release_session/returns"]},
{"run":0,"category":0,"type":[3,960],"secret":["no",10,"contents"],"personal":["no",30,"contents"],"restricted":"no","targets":["method_result:release_session#/methods/release_session/returns/properties/disposition"]},
{"run":0,"category":3,"secret":["no",10,"model"],"personal":["no",20,"model"],"restricted":"no","targets":["method_result:release_session#/methods/release_session/returns/properties/operation"]},
{"run":0,"category":7,"type":[9,720],"secret":["no",10,"contents"],"personal":["no",20,"contents"],"restricted":"no","targets":["method_result:set_user_linger#/methods/set_user_linger/returns"]},
{"run":0,"category":0,"type":[3,960],"secret":["no",10,"contents"],"personal":["no",40,"contents"],"restricted":"no","targets":["method_result:set_user_linger#/methods/set_user_linger/returns/properties/disposition"]},
{"run":0,"category":3,"secret":["no",20,"model"],"personal":["no",30,"model"],"restricted":"no","targets":["method_result:set_user_linger#/methods/set_user_linger/returns/properties/operation"]},
{"run":0,"category":7,"secret":["no",0,"contents"],"personal":["no",10,"contents"],"restricted":"no","targets":["method_result:sleep#/methods/sleep/returns"]},
{"run":0,"category":0,"type":[3,960],"secret":["no",20,"contents"],"personal":["no",30,"contents"],"restricted":"no","targets":["method_result:sleep#/methods/sleep/returns/properties/disposition"]},
{"run":0,"category":3,"type":[12,710],"secret":["no",20,"model"],"personal":["no",30,"model"],"restricted":"no","targets":["method_result:sleep#/methods/sleep/returns/properties/operation"]},
{"run":0,"category":7,"type":[9,730],"secret":["no",0,"contents"],"personal":["no",10,"contents"],"restricted":"no","targets":["method_result:suspend#/methods/suspend/returns"]},
{"run":0,"category":0,"type":[3,950],"secret":["no",10,"contents"],"personal":["no",40,"contents"],"restricted":"no","targets":["method_result:suspend#/methods/suspend/returns/properties/disposition"]},
{"run":0,"category":3,"secret":["no",10,"model"],"personal":["no",20,"model"],"restricted":"no","targets":["method_result:suspend#/methods/suspend/returns/properties/operation"]},
{"run":0,"category":7,"secret":["no",0,"contents"],"personal":["no",10,"contents"],"restricted":"no","targets":["method_result:terminate_seat#/methods/terminate_seat/returns"]},
{"run":0,"category":0,"type":[3,960],"secret":["no",10,"contents"],"personal":["no",40,"contents"],"restricted":"no","targets":["method_result:terminate_seat#/methods/terminate_seat/returns/properties/disposition"]},
{"run":0,"category":3,"secret":["no",10,"model"],"personal":["no",20,"model"],"restricted":"no","targets":["method_result:terminate_seat#/methods/terminate_seat/returns/properties/operation"]},
{"run":0,"category":7,"secret":["no",0,"contents"],"personal":["no",10,"contents"],"restricted":"no","targets":["method_result:terminate_session#/methods/terminate_session/returns"]},
{"run":0,"category":0,"type":[3,970],"secret":["no",10,"contents"],"personal":["no",20,"contents"],"restricted":"no","targets":["method_result:terminate_session#/methods/terminate_session/returns/properties/disposition"]},
{"run":0,"category":3,"secret":["no",10,"model"],"personal":["no",10,"model"],"restricted":"no","targets":["method_result:terminate_session#/methods/terminate_session/returns/properties/operation"]},
{"run":0,"category":7,"secret":["no",10,"contents"],"personal":["no",20,"contents"],"restricted":"no","targets":["method_result:terminate_user#/methods/terminate_user/returns"]},
{"run":0,"category":0,"type":[3,960],"secret":["no",10,"contents"],"personal":["no",90,"contents"],"restricted":"no","targets":["method_result:terminate_user#/methods/terminate_user/returns/properties/disposition"]},
{"run":0,"category":3,"secret":["no",10,"model"],"personal":["no",40,"model"],"restricted":"no","targets":["method_result:terminate_user#/methods/terminate_user/returns/properties/operation"]},
{"run":0,"category":7,"secret":["no",10,"contents"],"personal":["no",10,"contents"],"restricted":"no","targets":["method_result:unlock_session#/methods/unlock_session/returns"]},
{"run":0,"category":0,"type":[3,950],"secret":["no",20,"contents"],"personal":["no",30,"contents"],"restricted":"no","targets":["method_result:unlock_session#/methods/unlock_session/returns/properties/disposition"]},
{"run":0,"category":3,"secret":["no",20,"model"],"personal":["no",20,"model"],"restricted":"no","targets":["method_result:unlock_session#/methods/unlock_session/returns/properties/operation"]},
{"run":0,"secret":["no",720,"panel"],"personal":["unresolved",460,"panel"],"restricted":"unresolved","targets":["state#/fields/sessions"]}
]}"####,
    }
}
// End source-owned Jev field context.
