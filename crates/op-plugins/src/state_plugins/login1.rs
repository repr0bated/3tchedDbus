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
    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"identity_access","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"identifier","source_fingerprint":"a5fe0e4bb7640afc3489df4d2e0dc876bcec856c7d170f2ad8c6dc31f98be6ed","unstructured":"yes"} */ /// Session ID
    pub id: String,
    /* x-3tched-field-context: {"direct_pii":"yes","domain":"identity_access","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"yes","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"identity","source_fingerprint":"4ae6c413322b543558945ba66fdc925181e122d099311da8527fef76a8500898","unstructured":"yes"} */ /// User ID
    pub uid: u32,
    /* x-3tched-field-context: {"direct_pii":"yes","domain":"identity_access","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"yes","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"identity","source_fingerprint":"1894ede11949597a5dbaff312f6e3409c4847fa43588ce2a5bf19df4d280f52e","unstructured":"yes"} */ /// Username
    pub user: String,
    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"245fb7876c6af2cbf9334514c0c1014fa2c19d349559ccd3354f2d6ac11646de","unstructured":"yes"} */ /// Seat name
    pub seat: String,
    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"bcbba2b6a6bfad036eb1d9e2f0b175685f546915fcb014cbbb24387b0a2c4017","unstructured":"yes"} */ /// Session object path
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
    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"e2923a1d323bf31b3cc1a25f732cc065e19d0fe2b62b042dcfefb4c3cc7893ed","unstructured":"unresolved"} */ /// login1 Sleep flags, not an operation selector.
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
        annotations_json: r####"{
"group#a5fe0e4bb7640afc3489df4d2e0dc876bcec856c7d170f2ad8c6dc31f98be6ed":{"direct_pii":"unresolved","domain":"identity_access","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"identifier","source_fingerprint":"a5fe0e4bb7640afc3489df4d2e0dc876bcec856c7d170f2ad8c6dc31f98be6ed","unstructured":"yes","targets":["method_result:list_sessions#/methods/list_sessions/returns/$defs/SessionInfo/properties/id"]},
"group#4ae6c413322b543558945ba66fdc925181e122d099311da8527fef76a8500898":{"direct_pii":"yes","domain":"identity_access","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"yes","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"identity","source_fingerprint":"4ae6c413322b543558945ba66fdc925181e122d099311da8527fef76a8500898","unstructured":"yes","targets":["method_result:list_sessions#/methods/list_sessions/returns/$defs/SessionInfo/properties/uid"]},
"group#1894ede11949597a5dbaff312f6e3409c4847fa43588ce2a5bf19df4d280f52e":{"direct_pii":"yes","domain":"identity_access","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"yes","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"identity","source_fingerprint":"1894ede11949597a5dbaff312f6e3409c4847fa43588ce2a5bf19df4d280f52e","unstructured":"yes","targets":["method_result:list_sessions#/methods/list_sessions/returns/$defs/SessionInfo/properties/user"]},
"group#245fb7876c6af2cbf9334514c0c1014fa2c19d349559ccd3354f2d6ac11646de":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"245fb7876c6af2cbf9334514c0c1014fa2c19d349559ccd3354f2d6ac11646de","unstructured":"yes","targets":["method_result:list_sessions#/methods/list_sessions/returns/$defs/SessionInfo/properties/seat"]},
"group#bcbba2b6a6bfad036eb1d9e2f0b175685f546915fcb014cbbb24387b0a2c4017":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"bcbba2b6a6bfad036eb1d9e2f0b175685f546915fcb014cbbb24387b0a2c4017","unstructured":"yes","targets":["method_result:list_sessions#/methods/list_sessions/returns/$defs/SessionInfo/properties/path"]},
"group#e2923a1d323bf31b3cc1a25f732cc065e19d0fe2b62b042dcfefb4c3cc7893ed":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"e2923a1d323bf31b3cc1a25f732cc065e19d0fe2b62b042dcfefb4c3cc7893ed","unstructured":"unresolved","targets":["method_input:sleep#/methods/sleep/args/properties/flags"]},
"group#ad2058de7c6860834533d63adc62808403d3349e34bdd3a216c5335df9bf7c97":{"direct_pii":"unresolved","domain":"identity_access","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"ad2058de7c6860834533d63adc62808403d3349e34bdd3a216c5335df9bf7c97","unstructured":"yes","targets":["state#/fields/sessions"]},
"group#4bf792cf08b12f936533024c10a131cfd9f4edacff79e10b49eb42fb09a0b6da":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"container","source_fingerprint":"4bf792cf08b12f936533024c10a131cfd9f4edacff79e10b49eb42fb09a0b6da","unstructured":"yes","targets":["method_input:attach_device#/methods/attach_device/args"]},
"group#bd8765247924e4507967d0b2800954816c6f738ab1925534ec28fcd61678ed98":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"bd8765247924e4507967d0b2800954816c6f738ab1925534ec28fcd61678ed98","unstructured":"no","targets":["method_input:attach_device#/methods/attach_device/args/properties/interactive"]},
"group#bb8b8ff29f121fb1baa0aa5e3ba4e98e1b1edb0d39056b391e1fa4d4af08874b":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"bb8b8ff29f121fb1baa0aa5e3ba4e98e1b1edb0d39056b391e1fa4d4af08874b","unstructured":"yes","targets":["method_input:attach_device#/methods/attach_device/args/properties/seat_id"]},
"group#80d2fa9fbe73afc9440a1b6f4064f59ce8ea36b390da139044e854d9d041f051":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"80d2fa9fbe73afc9440a1b6f4064f59ce8ea36b390da139044e854d9d041f051","unstructured":"yes","targets":["method_input:attach_device#/methods/attach_device/args/properties/sysfs_path"]},
"group#92008c625fd501f21d2e57ebc4b0669f6df295ad0740187e634255aeb693502f":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"92008c625fd501f21d2e57ebc4b0669f6df295ad0740187e634255aeb693502f","unstructured":"yes","targets":["method_result:attach_device#/methods/attach_device/returns"]},
"group#fa8410bffa2b08fe4d6382a53d217472a995275dde46207457ef90cf96f4cb20":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"outcome","source_fingerprint":"fa8410bffa2b08fe4d6382a53d217472a995275dde46207457ef90cf96f4cb20","unstructured":"yes","targets":["method_result:attach_device#/methods/attach_device/returns/$defs/LoginOperationDisposition","method_result:flush_devices#/methods/flush_devices/returns/$defs/LoginOperationDisposition","method_result:hibernate#/methods/hibernate/returns/$defs/LoginOperationDisposition","method_result:kill_session#/methods/kill_session/returns/$defs/LoginOperationDisposition","method_result:kill_user#/methods/kill_user/returns/$defs/LoginOperationDisposition","method_result:lock_session#/methods/lock_session/returns/$defs/LoginOperationDisposition","method_result:power_off#/methods/power_off/returns/$defs/LoginOperationDisposition","method_result:reboot#/methods/reboot/returns/$defs/LoginOperationDisposition","method_result:release_session#/methods/release_session/returns/$defs/LoginOperationDisposition","method_result:set_user_linger#/methods/set_user_linger/returns/$defs/LoginOperationDisposition","method_result:sleep#/methods/sleep/returns/$defs/LoginOperationDisposition","method_result:suspend#/methods/suspend/returns/$defs/LoginOperationDisposition","method_result:terminate_seat#/methods/terminate_seat/returns/$defs/LoginOperationDisposition","method_result:terminate_session#/methods/terminate_session/returns/$defs/LoginOperationDisposition","method_result:terminate_user#/methods/terminate_user/returns/$defs/LoginOperationDisposition","method_result:unlock_session#/methods/unlock_session/returns/$defs/LoginOperationDisposition"]},
"group#192b4d14c92dbec6e2235f1f84c99927192f586155e5e261caf42d2484cd119d":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"outcome","source_fingerprint":"192b4d14c92dbec6e2235f1f84c99927192f586155e5e261caf42d2484cd119d","unstructured":"unresolved","targets":["method_result:attach_device#/methods/attach_device/returns/properties/disposition"]},
"group#0b59e43362e82a48d09bb27d9215e64117a6b00d799f63a5b55e8bb91cc8acba":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"action","source_fingerprint":"0b59e43362e82a48d09bb27d9215e64117a6b00d799f63a5b55e8bb91cc8acba","unstructured":"yes","targets":["method_result:attach_device#/methods/attach_device/returns/properties/operation"]},
"group#03d5d2a75578c6a647274b1b054ef75eb8c1014038ea8b6af8ad1c6f21ec1637":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"container","source_fingerprint":"03d5d2a75578c6a647274b1b054ef75eb8c1014038ea8b6af8ad1c6f21ec1637","unstructured":"yes","targets":["method_input:create_session#/methods/create_session/args"]},
"group#b6781d7ffa6ef41ba4b83903acd07f4880577cdb96678745b5f11b250a8e9c19":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"container","source_fingerprint":"b6781d7ffa6ef41ba4b83903acd07f4880577cdb96678745b5f11b250a8e9c19","unstructured":"yes","targets":["method_input:create_session#/methods/create_session/args/$defs/SessionProperty"]},
"group#80094e15e3cc4544753e499c2588e3037a98eb36650c25ab30467d3bfa123467":{"direct_pii":"unresolved","domain":"software","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"80094e15e3cc4544753e499c2588e3037a98eb36650c25ab30467d3bfa123467","unstructured":"yes","targets":["method_input:create_session#/methods/create_session/args/$defs/SessionProperty/properties/name"]},
"group#4a83f2d2a1a6118ff4ccbf1fb35b0b3593a749d07dd7c20b1837445663504f1d":{"direct_pii":"unresolved","domain":"software","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"4a83f2d2a1a6118ff4ccbf1fb35b0b3593a749d07dd7c20b1837445663504f1d","unstructured":"yes","targets":["method_input:create_session#/methods/create_session/args/$defs/SessionProperty/properties/value"]},
"group#3754e0026d12c1c413432d61761de85245abfac4678688f022016224035a2812":{"direct_pii":"unresolved","domain":"software","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"container","source_fingerprint":"3754e0026d12c1c413432d61761de85245abfac4678688f022016224035a2812","unstructured":"yes","targets":["method_input:create_session#/methods/create_session/args/$defs/SessionPropertyValue"]},
"group#3921bf89cb4057e54761d9163d5b60e8db645db36333b79dfe7e406e1b9e069e":{"direct_pii":"unresolved","domain":"software","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"container","source_fingerprint":"3921bf89cb4057e54761d9163d5b60e8db645db36333b79dfe7e406e1b9e069e","unstructured":"yes","targets":["method_input:create_session#/methods/create_session/args/$defs/SessionPropertyValue/oneOf/0"]},
"group#7e676c70cf7a19fc7a393bfd5f7ed1798ca318b3690914ea9995d22ace9e9367":{"direct_pii":"no","domain":"software","evidence":[{"chunk_id":"chk_ver_f6780474c73e60d4cb3c9aa6_structured-v3_106","chunk_sha256":"1299269ea94776efcdfb12941fbc444a687e582262e03760569ec1d192d19217","source_sha256":"6bc872788f9237e3687e3434353a233b71ed54d7092ab4502f2dab56d1855ad6","source_uri":"https://pages.nist.gov/OSCAL-Reference/models/v1.2.3/mapping/json-reference/","version_id":"ver_f6780474c73e60d4cb3c9aa6"}],"evidence_sufficient":"yes","linkable_pii":"no","model":"jev-1.16.0","proprietary_ip":"no","restricted":"no","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"no","semantic_role":"unresolved","source_fingerprint":"7e676c70cf7a19fc7a393bfd5f7ed1798ca318b3690914ea9995d22ace9e9367","unstructured":"yes","targets":["method_input:create_session#/methods/create_session/args/$defs/SessionPropertyValue/oneOf/0/properties/type"]},
"group#d4928c594e5b874c2a90e7f68d93d9950b1649e4cabb7d5d38b002d7437e2636":{"direct_pii":"unresolved","domain":"software","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"content","source_fingerprint":"d4928c594e5b874c2a90e7f68d93d9950b1649e4cabb7d5d38b002d7437e2636","unstructured":"no","targets":["method_input:create_session#/methods/create_session/args/$defs/SessionPropertyValue/oneOf/0/properties/value"]},
"group#f32202c323fb1ed0fb1b6a55ce36865890bd61d870b6ad83a05b2d9b956895cb":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"container","source_fingerprint":"f32202c323fb1ed0fb1b6a55ce36865890bd61d870b6ad83a05b2d9b956895cb","unstructured":"unresolved","targets":["method_input:create_session#/methods/create_session/args/$defs/SessionPropertyValue/oneOf/1"]},
"group#cc41a72fabdf7038fcb99a7a1ba48e03881aa7f8a0b8b61451f8db222fec2c83":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"cc41a72fabdf7038fcb99a7a1ba48e03881aa7f8a0b8b61451f8db222fec2c83","unstructured":"yes","targets":["method_input:create_session#/methods/create_session/args/$defs/SessionPropertyValue/oneOf/1/properties/type"]},
"group#7f88a196f879ca0da4d74c68d70dfa80f7133aab580700dfed9113081307202f":{"direct_pii":"unresolved","domain":"identity_access","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"7f88a196f879ca0da4d74c68d70dfa80f7133aab580700dfed9113081307202f","unstructured":"no","targets":["method_input:create_session#/methods/create_session/args/$defs/SessionPropertyValue/oneOf/1/properties/value"]},
"group#975d6dc15c2d3038e1f5b63b1782714e33fc042b8d1c3a450c504180aa2e51b9":{"direct_pii":"unresolved","domain":"identity_access","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"975d6dc15c2d3038e1f5b63b1782714e33fc042b8d1c3a450c504180aa2e51b9","unstructured":"unresolved","targets":["method_input:create_session#/methods/create_session/args/$defs/SessionPropertyValue/oneOf/2"]},
"group#7288be119e256766d5a6afad84a3ab4fb46825ed8db3d131b135d006bcf8505f":{"direct_pii":"no","domain":"identity_access","evidence":[{"chunk_id":"chk_ver_253e1c534eadebef74e71a75_structured-v2_810","chunk_sha256":"bc07af33b4b47ca65b8a9a7368dfe47ff4feadf598b60de30409d210935f8297","source_sha256":"d387f35fdfd8e7dae996ca345fbc2e21807ec131df29502279a95ec2c66bac24","source_uri":"https://raw.githubusercontent.com/usnistgov/oscal-content/v1.0.0/nist.gov/SP800-53/rev4/json/NIST_SP-800-53_rev4_catalog.json","version_id":"ver_253e1c534eadebef74e71a75"}],"evidence_sufficient":"yes","linkable_pii":"no","model":"jev-1.16.0","proprietary_ip":"no","restricted":"no","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"no","semantic_role":"unresolved","source_fingerprint":"7288be119e256766d5a6afad84a3ab4fb46825ed8db3d131b135d006bcf8505f","unstructured":"yes","targets":["method_input:create_session#/methods/create_session/args/$defs/SessionPropertyValue/oneOf/2/properties/type"]},
"group#1940a88fe15fb54a7928729f061b72d5e8e0265c09e7d0765e1f48be66f81381":{"direct_pii":"no","domain":"identity_access","evidence":[{"chunk_id":"chk_ver_253e1c534eadebef74e71a75_structured-v2_811","chunk_sha256":"9c35d6607b234ad343bab308388f894214998dbf5ca3a2d2a510a6d50380ca3c","source_sha256":"d387f35fdfd8e7dae996ca345fbc2e21807ec131df29502279a95ec2c66bac24","source_uri":"https://raw.githubusercontent.com/usnistgov/oscal-content/v1.0.0/nist.gov/SP800-53/rev4/json/NIST_SP-800-53_rev4_catalog.json","version_id":"ver_253e1c534eadebef74e71a75"}],"evidence_sufficient":"yes","linkable_pii":"no","model":"jev-1.16.0","proprietary_ip":"no","restricted":"no","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"no","semantic_role":"unresolved","source_fingerprint":"1940a88fe15fb54a7928729f061b72d5e8e0265c09e7d0765e1f48be66f81381","unstructured":"no","targets":["method_input:create_session#/methods/create_session/args/$defs/SessionPropertyValue/oneOf/2/properties/value"]},
"group#bbbacb44dd0286a8e095ca302a3a944fe6ed57d40703bdcf0f8c222939b8aac4":{"direct_pii":"unresolved","domain":"identity_access","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"bbbacb44dd0286a8e095ca302a3a944fe6ed57d40703bdcf0f8c222939b8aac4","unstructured":"unresolved","targets":["method_input:create_session#/methods/create_session/args/$defs/SessionPropertyValue/oneOf/3"]},
"group#1791a90c6ebef35b1fd3d3389bcb3ac2efa5d0a83aed4ca4d1f6df74668f090f":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"1791a90c6ebef35b1fd3d3389bcb3ac2efa5d0a83aed4ca4d1f6df74668f090f","unstructured":"yes","targets":["method_input:create_session#/methods/create_session/args/$defs/SessionPropertyValue/oneOf/3/properties/type"]},
"group#c126e0840209bfda31ef016afb53e03d1b32af30d6a5f1c0e72e96acfdf8d485":{"direct_pii":"unresolved","domain":"identity_access","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"c126e0840209bfda31ef016afb53e03d1b32af30d6a5f1c0e72e96acfdf8d485","unstructured":"no","targets":["method_input:create_session#/methods/create_session/args/$defs/SessionPropertyValue/oneOf/3/properties/value"]},
"group#1d2eb8c9ba0a6418829a6e06e325a769d50a62fb5277dce1626e939b98d20596":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"container","source_fingerprint":"1d2eb8c9ba0a6418829a6e06e325a769d50a62fb5277dce1626e939b98d20596","unstructured":"unresolved","targets":["method_input:create_session#/methods/create_session/args/$defs/SessionPropertyValue/oneOf/4"]},
"group#510ffe2f0181be31df24fc8cef0834ff3f1168840556ffd92b397012e6c66653":{"direct_pii":"unresolved","domain":"identity_access","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"510ffe2f0181be31df24fc8cef0834ff3f1168840556ffd92b397012e6c66653","unstructured":"yes","targets":["method_input:create_session#/methods/create_session/args/$defs/SessionPropertyValue/oneOf/4/properties/type"]},
"group#85c87e9b24e2b6010e19608567257302dcec517c06d54d8dbf0b0b9e91d76ab7":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"85c87e9b24e2b6010e19608567257302dcec517c06d54d8dbf0b0b9e91d76ab7","unstructured":"unresolved","targets":["method_input:create_session#/methods/create_session/args/$defs/SessionPropertyValue/oneOf/4/properties/value"]},
"group#36e2905cdb6c170eda5d5fe6ef0541bd6d7a0e290df7cfa3b5938b54fec06223":{"direct_pii":"unresolved","domain":"software","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"36e2905cdb6c170eda5d5fe6ef0541bd6d7a0e290df7cfa3b5938b54fec06223","unstructured":"yes","targets":["method_input:create_session#/methods/create_session/args/$defs/SessionPropertyValue/oneOf/5"]},
"group#e0722de858ecc3a7b4fb158c2edc81da7f20dba942fd68544529fd050bcef32a":{"direct_pii":"unresolved","domain":"software","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"e0722de858ecc3a7b4fb158c2edc81da7f20dba942fd68544529fd050bcef32a","unstructured":"yes","targets":["method_input:create_session#/methods/create_session/args/$defs/SessionPropertyValue/oneOf/5/properties/type"]},
"group#9a1e3f0db45753c36fba80afa66959a4b34457a0bd33c484801a9d585956cc8d":{"direct_pii":"unresolved","domain":"software","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"9a1e3f0db45753c36fba80afa66959a4b34457a0bd33c484801a9d585956cc8d","unstructured":"unresolved","targets":["method_input:create_session#/methods/create_session/args/$defs/SessionPropertyValue/oneOf/5/properties/value"]},
"group#59bc88b8c92a1d4c43e6b24219fd06d99cc647fd7b3e43a90c0c5325009cb79c":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"59bc88b8c92a1d4c43e6b24219fd06d99cc647fd7b3e43a90c0c5325009cb79c","unstructured":"unresolved","targets":["method_input:create_session#/methods/create_session/args/$defs/SessionPropertyValue/oneOf/6"]},
"group#233954906c65f43003545815f4cddbd80a7ed1589f604ecea5782353476f435d":{"direct_pii":"unresolved","domain":"software","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"233954906c65f43003545815f4cddbd80a7ed1589f604ecea5782353476f435d","unstructured":"unresolved","targets":["method_input:create_session#/methods/create_session/args/$defs/SessionPropertyValue/oneOf/6/properties/type"]},
"group#391bd8fcf2b742a73e0bc7cc31a2afe0b9bb81ca22ce9a05356f33c406b52148":{"direct_pii":"unresolved","domain":"privacy_compliance","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"391bd8fcf2b742a73e0bc7cc31a2afe0b9bb81ca22ce9a05356f33c406b52148","unstructured":"unresolved","targets":["method_input:create_session#/methods/create_session/args/$defs/SessionPropertyValue/oneOf/6/properties/value"]},
"group#4651d6d6af83951dbe5614c4b19ddf55675c096f39af5277209a9c9facfdb769":{"direct_pii":"no","domain":"software","evidence":[{"chunk_id":"chk_ver_f6780474c73e60d4cb3c9aa6_structured-v3_160","chunk_sha256":"736cf7a3fcb55526529cc068d418893c8f867b19068543a50984c110f5eb584b","source_sha256":"6bc872788f9237e3687e3434353a233b71ed54d7092ab4502f2dab56d1855ad6","source_uri":"https://pages.nist.gov/OSCAL-Reference/models/v1.2.3/mapping/json-reference/","version_id":"ver_f6780474c73e60d4cb3c9aa6"}],"evidence_sufficient":"yes","linkable_pii":"no","model":"jev-1.16.0","proprietary_ip":"no","restricted":"no","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"no","semantic_role":"unresolved","source_fingerprint":"4651d6d6af83951dbe5614c4b19ddf55675c096f39af5277209a9c9facfdb769","unstructured":"yes","targets":["method_input:create_session#/methods/create_session/args/$defs/SessionPropertyValue/oneOf/7"]},
"group#cf51ab02d0c92da9b137e6b90633949784d73d48ac07842ce11086df679858b1":{"direct_pii":"unresolved","domain":"software","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"cf51ab02d0c92da9b137e6b90633949784d73d48ac07842ce11086df679858b1","unstructured":"yes","targets":["method_input:create_session#/methods/create_session/args/$defs/SessionPropertyValue/oneOf/7/properties/type"]},
"group#2b4415794aaa486dc5f33d6fad9eff54a055abd05a2088e155d9dfd25b78dcaa":{"direct_pii":"unresolved","domain":"software","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"2b4415794aaa486dc5f33d6fad9eff54a055abd05a2088e155d9dfd25b78dcaa","unstructured":"yes","targets":["method_input:create_session#/methods/create_session/args/$defs/SessionPropertyValue/oneOf/7/properties/value"]},
"group#8f628b034955ccf29ed3a8da665e5c8ad75a1258f0df403947d5aeb950a719de":{"direct_pii":"unresolved","domain":"software","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"8f628b034955ccf29ed3a8da665e5c8ad75a1258f0df403947d5aeb950a719de","unstructured":"yes","targets":["method_input:create_session#/methods/create_session/args/$defs/SessionPropertyValue/oneOf/8"]},
"group#e9e4bfc8738baa6d2d10b535300fe00b2df56b578744e3bca905bbaff0ae0339":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"e9e4bfc8738baa6d2d10b535300fe00b2df56b578744e3bca905bbaff0ae0339","unstructured":"yes","targets":["method_input:create_session#/methods/create_session/args/$defs/SessionPropertyValue/oneOf/8/properties/type"]},
"group#145b28b2f8a28838fc1644050239f001718f7da3efd8aaa629320c7b771a45d9":{"direct_pii":"unresolved","domain":"software","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"145b28b2f8a28838fc1644050239f001718f7da3efd8aaa629320c7b771a45d9","unstructured":"yes","targets":["method_input:create_session#/methods/create_session/args/$defs/SessionPropertyValue/oneOf/8/properties/value"]},
"group#c2b84d14054abb186b38eefa5ecc7ca5d9ade68b79344ae2ac4a9297c7282bc3":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"c2b84d14054abb186b38eefa5ecc7ca5d9ade68b79344ae2ac4a9297c7282bc3","unstructured":"yes","targets":["method_input:create_session#/methods/create_session/args/$defs/SessionPropertyValue/oneOf/8/properties/value/items"]},
"group#0d26b3663ea3d9c707145259c8f1eb77d3cced6032adedf2ea9ba9bd9d8af902":{"direct_pii":"unresolved","domain":"identity_access","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"container","source_fingerprint":"0d26b3663ea3d9c707145259c8f1eb77d3cced6032adedf2ea9ba9bd9d8af902","unstructured":"yes","targets":["method_input:create_session#/methods/create_session/args/$defs/SessionPropertyValue/oneOf/9"]},
"group#93a45389877d7f31ed1ec44035c8a0355861f31c0fe120507c9d9669aa1338fc":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"93a45389877d7f31ed1ec44035c8a0355861f31c0fe120507c9d9669aa1338fc","unstructured":"yes","targets":["method_input:create_session#/methods/create_session/args/$defs/SessionPropertyValue/oneOf/9/properties/type"]},
"group#bf3be6e87d4b487ad853adeb08a5e2f02b638f2e386a2af0cff5803feff14a1e":{"direct_pii":"unresolved","domain":"privacy_compliance","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"bf3be6e87d4b487ad853adeb08a5e2f02b638f2e386a2af0cff5803feff14a1e","unstructured":"yes","targets":["method_input:create_session#/methods/create_session/args/$defs/SessionPropertyValue/oneOf/9/properties/value"]},
"group#a460017b4e511a0b2d0a917316bd7d81780a30bf46a0329f2f8d2ab3359c046a":{"direct_pii":"unresolved","domain":"privacy_compliance","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"a460017b4e511a0b2d0a917316bd7d81780a30bf46a0329f2f8d2ab3359c046a","unstructured":"unresolved","targets":["method_input:create_session#/methods/create_session/args/$defs/SessionPropertyValue/oneOf/9/properties/value/items"]},
"group#6a0772da6c2d7372331c17adf5f1bded2ca7d9f0dfbd82384b2c3bb3d5d03fe7":{"direct_pii":"no","domain":"software","evidence":[{"chunk_id":"chk_ver_f6780474c73e60d4cb3c9aa6_structured-v3_267","chunk_sha256":"d4252862183350e52102fad93aa94280b1cfa6206438333d7da6bc350fb3fe46","source_sha256":"6bc872788f9237e3687e3434353a233b71ed54d7092ab4502f2dab56d1855ad6","source_uri":"https://pages.nist.gov/OSCAL-Reference/models/v1.2.3/mapping/json-reference/","version_id":"ver_f6780474c73e60d4cb3c9aa6"}],"evidence_sufficient":"yes","linkable_pii":"no","model":"jev-1.16.0","proprietary_ip":"no","restricted":"no","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"no","semantic_role":"unresolved","source_fingerprint":"6a0772da6c2d7372331c17adf5f1bded2ca7d9f0dfbd82384b2c3bb3d5d03fe7","unstructured":"yes","targets":["method_input:create_session#/methods/create_session/args/properties/class"]},
"group#66ff32884674d3ec66bd0ddaf68100f7dd6a866ac07d190b5d51376fb882efec":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"66ff32884674d3ec66bd0ddaf68100f7dd6a866ac07d190b5d51376fb882efec","unstructured":"yes","targets":["method_input:create_session#/methods/create_session/args/properties/desktop"]},
"group#b84d1fcde5f5f55691063c2c1666a8c9f44265b451a47689f48f82981d9c3efb":{"direct_pii":"no","domain":"identity_access","evidence":[{"chunk_id":"chk_ver_f22e7af6a63b7e63846c6dd2_structured-v2_1084","chunk_sha256":"0ce97da62879a0f46d65d797edd65f80c7056f6ff15862fea5414abf00a013db","source_sha256":"81cf2de45ede9aef3de7ce09d65ea9d32f662c483bbf916f6e346292b22f7763","source_uri":"https://raw.githubusercontent.com/usnistgov/oscal-content/refs/tags/v1.3.0/nist.gov/SP800-53/rev5/json/NIST_SP-800-53_rev5_catalog.json","version_id":"ver_f22e7af6a63b7e63846c6dd2"}],"evidence_sufficient":"yes","linkable_pii":"no","model":"jev-1.16.0","proprietary_ip":"no","restricted":"no","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"no","semantic_role":"unresolved","source_fingerprint":"b84d1fcde5f5f55691063c2c1666a8c9f44265b451a47689f48f82981d9c3efb","unstructured":"yes","targets":["method_input:create_session#/methods/create_session/args/properties/display"]},
"group#4ad5fde15581507dac52c83b3aca18dc1b19389e232fed14014f91fb017a8648":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"4ad5fde15581507dac52c83b3aca18dc1b19389e232fed14014f91fb017a8648","unstructured":"unresolved","targets":["method_input:create_session#/methods/create_session/args/properties/pid"]},
"group#5e024d24e9f18ac15522cef11a2d1ea9451615aa9b491a3c58b0a76382a6496d":{"direct_pii":"no","domain":"software","evidence":[{"chunk_id":"chk_ver_f6780474c73e60d4cb3c9aa6_structured-v3_109","chunk_sha256":"736cf7a3fcb55526529cc068d418893c8f867b19068543a50984c110f5eb584b","source_sha256":"6bc872788f9237e3687e3434353a233b71ed54d7092ab4502f2dab56d1855ad6","source_uri":"https://pages.nist.gov/OSCAL-Reference/models/v1.2.3/mapping/json-reference/","version_id":"ver_f6780474c73e60d4cb3c9aa6"}],"evidence_sufficient":"yes","linkable_pii":"no","model":"jev-1.16.0","proprietary_ip":"no","restricted":"no","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"no","semantic_role":"container","source_fingerprint":"5e024d24e9f18ac15522cef11a2d1ea9451615aa9b491a3c58b0a76382a6496d","unstructured":"yes","targets":["method_input:create_session#/methods/create_session/args/properties/properties"]},
"group#ca39773afbec0d0ef1ed9e93914ada9c7c2f331ce3a677cdedb242e81905f137":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"ca39773afbec0d0ef1ed9e93914ada9c7c2f331ce3a677cdedb242e81905f137","unstructured":"yes","targets":["method_input:create_session#/methods/create_session/args/properties/properties/items"]},
"group#c10c375129bb1f3a92e3947b099e7d13104e3c5be1fe07190186005c768c6dcf":{"direct_pii":"no","domain":"unresolved","evidence":[{"chunk_id":"chk_ver_a4bf287e6c75ef47a792e631_structured-v2_851","chunk_sha256":"4c68b61edcb80ea611f0ccee5cbcea9f73f6814a5d84fbc8e1222ccf04df3fca","source_sha256":"9324021d5d88aeb4ba8f52dd225321bbc64ccc52af0270f9c1b26f1be18ed8ea","source_uri":"https://raw.githubusercontent.com/usnistgov/oscal-content/refs/tags/v1.6.0/nist.gov/SP800-53/rev4/json/NIST_SP-800-53_rev4_catalog.json","version_id":"ver_a4bf287e6c75ef47a792e631"}],"evidence_sufficient":"yes","linkable_pii":"no","model":"jev-1.16.0","proprietary_ip":"no","restricted":"no","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"no","semantic_role":"unresolved","source_fingerprint":"c10c375129bb1f3a92e3947b099e7d13104e3c5be1fe07190186005c768c6dcf","unstructured":"no","targets":["method_input:create_session#/methods/create_session/args/properties/remote"]},
"group#0b6cfd661ce594a8940bcb15c0c827d996fe708838f6d025ab637ca40c4c69b3":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"0b6cfd661ce594a8940bcb15c0c827d996fe708838f6d025ab637ca40c4c69b3","unstructured":"yes","targets":["method_input:create_session#/methods/create_session/args/properties/remote_host"]},
"group#08ee08473bba120ca8623e78974919dc99e7cc63f26fb0c64678bcfab93fe774":{"direct_pii":"yes","domain":"identity_access","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"yes","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"identity","source_fingerprint":"08ee08473bba120ca8623e78974919dc99e7cc63f26fb0c64678bcfab93fe774","unstructured":"yes","targets":["method_input:create_session#/methods/create_session/args/properties/remote_user"]},
"group#4eb41771f27f39833e50024a52c59d9b1891d847365dba220d58b0a8e17436b2":{"direct_pii":"unresolved","domain":"identity_access","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"4eb41771f27f39833e50024a52c59d9b1891d847365dba220d58b0a8e17436b2","unstructured":"yes","targets":["method_input:create_session#/methods/create_session/args/properties/seat_id"]},
"group#61517b932baa0297d6d27ceb176a9b50efb10c9e3958b7061c0238bd2879210d":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"61517b932baa0297d6d27ceb176a9b50efb10c9e3958b7061c0238bd2879210d","unstructured":"yes","targets":["method_input:create_session#/methods/create_session/args/properties/service"]},
"group#1f775d756b331557b15e22c0c9d531abfc51040d741ecff786a861e6f33942aa":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"1f775d756b331557b15e22c0c9d531abfc51040d741ecff786a861e6f33942aa","unstructured":"yes","targets":["method_input:create_session#/methods/create_session/args/properties/tty"]},
"group#d7dcd25f1e3643e68321d5fb3cfbfa1737bf47105705e4259456a822f480acb9":{"direct_pii":"unresolved","domain":"identity_access","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"d7dcd25f1e3643e68321d5fb3cfbfa1737bf47105705e4259456a822f480acb9","unstructured":"yes","targets":["method_input:create_session#/methods/create_session/args/properties/type_"]},
"group#26cbdf098e7a3f2560372364b303f27cd936a421a77999b5103199e2048a0e83":{"direct_pii":"unresolved","domain":"identity_access","evidence":[],"evidence_sufficient":"no","linkable_pii":"yes","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"26cbdf098e7a3f2560372364b303f27cd936a421a77999b5103199e2048a0e83","unstructured":"yes","targets":["method_input:create_session#/methods/create_session/args/properties/uid"]},
"group#61c9b36ae61f2d2bc345d6ebc48d548443158c7e5c5be95f0e38cc0472f4c179":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"61c9b36ae61f2d2bc345d6ebc48d548443158c7e5c5be95f0e38cc0472f4c179","unstructured":"unresolved","targets":["method_input:create_session#/methods/create_session/args/properties/vtnr"]},
"group#31db752179cb724fe8a69458822b973f35427d006056375d2e701ff2cb8d65ae":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"container","source_fingerprint":"31db752179cb724fe8a69458822b973f35427d006056375d2e701ff2cb8d65ae","unstructured":"yes","targets":["method_result:create_session#/methods/create_session/returns"]},
"group#a8d60b956d1de1b563e33dcf6e44e71416fd6c3cd8046f3d3d9f6dd1f734b2b1":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"a8d60b956d1de1b563e33dcf6e44e71416fd6c3cd8046f3d3d9f6dd1f734b2b1","unstructured":"no","targets":["method_result:create_session#/methods/create_session/returns/properties/existing"]},
"group#f3d6677972bedf40f907e105d45a1337d43d3fa3fe4cd938063e595e6fc9fbda":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"f3d6677972bedf40f907e105d45a1337d43d3fa3fe4cd938063e595e6fc9fbda","unstructured":"yes","targets":["method_result:create_session#/methods/create_session/returns/properties/object_path"]},
"group#1b6a40259c8e6326821cbc559001b370ddd49918c06d9b887abee654f6c15766":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"1b6a40259c8e6326821cbc559001b370ddd49918c06d9b887abee654f6c15766","unstructured":"yes","targets":["method_result:create_session#/methods/create_session/returns/properties/runtime_path"]},
"group#04b64b3deb4598b70c215c482c647f14c3fd3cdaf32afa68a10931a49c52eadc":{"direct_pii":"unresolved","domain":"identity_access","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"04b64b3deb4598b70c215c482c647f14c3fd3cdaf32afa68a10931a49c52eadc","unstructured":"yes","targets":["method_result:create_session#/methods/create_session/returns/properties/seat_id"]},
"group#07e095e4845f999f735dd3fe9bd0d622b785f3b1fa55f2f872d89c514e424423":{"direct_pii":"no","domain":"identity_access","evidence":[{"chunk_id":"chk_ver_a4bf287e6c75ef47a792e631_structured-v2_8269","chunk_sha256":"0949c8910ec3f2d1a9db65ba591252341a158eac299367327af4be38bfb02bb3","source_sha256":"9324021d5d88aeb4ba8f52dd225321bbc64ccc52af0270f9c1b26f1be18ed8ea","source_uri":"https://raw.githubusercontent.com/usnistgov/oscal-content/refs/tags/v1.6.0/nist.gov/SP800-53/rev4/json/NIST_SP-800-53_rev4_catalog.json","version_id":"ver_a4bf287e6c75ef47a792e631"}],"evidence_sufficient":"yes","linkable_pii":"no","model":"jev-1.16.0","proprietary_ip":"no","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"no","semantic_role":"identifier","source_fingerprint":"07e095e4845f999f735dd3fe9bd0d622b785f3b1fa55f2f872d89c514e424423","unstructured":"yes","targets":["method_result:create_session#/methods/create_session/returns/properties/session_id"]},
"group#676fdb5f1a37d89e22ccd49fc4acc32be1dd2280bce23a206242062127377935":{"direct_pii":"unresolved","domain":"identity_access","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"676fdb5f1a37d89e22ccd49fc4acc32be1dd2280bce23a206242062127377935","unstructured":"unresolved","targets":["method_result:create_session#/methods/create_session/returns/properties/uid"]},
"group#15675206de959921b26d99378ef3aca9dc0e88e7af3f2ae8ef1a00dc83bd9b0b":{"direct_pii":"unresolved","domain":"identity_access","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"15675206de959921b26d99378ef3aca9dc0e88e7af3f2ae8ef1a00dc83bd9b0b","unstructured":"unresolved","targets":["method_result:create_session#/methods/create_session/returns/properties/vtnr"]},
"group#e0a07f2509685671567ef3853b09d00c8e71a06feb40a14c7e487bcc53607779":{"direct_pii":"unresolved","domain":"identity_access","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"container","source_fingerprint":"e0a07f2509685671567ef3853b09d00c8e71a06feb40a14c7e487bcc53607779","unstructured":"yes","targets":["method_input:flush_devices#/methods/flush_devices/args"]},
"group#f5eee607f68143d5e0fc78f1154eaef5868adc3b51883ebeabe5fcd30d064e01":{"direct_pii":"unresolved","domain":"identity_access","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"f5eee607f68143d5e0fc78f1154eaef5868adc3b51883ebeabe5fcd30d064e01","unstructured":"no","targets":["method_input:flush_devices#/methods/flush_devices/args/properties/interactive"]},
"group#58f6ae9bbf56f015cda860019c8829734711de9358e5af1acedb44694a98505b":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"58f6ae9bbf56f015cda860019c8829734711de9358e5af1acedb44694a98505b","unstructured":"yes","targets":["method_result:flush_devices#/methods/flush_devices/returns"]},
"group#b141e7c6fe7f7ecc347891d1ad697f7378088557c868dbb648afe704e23a1528":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"outcome","source_fingerprint":"b141e7c6fe7f7ecc347891d1ad697f7378088557c868dbb648afe704e23a1528","unstructured":"unresolved","targets":["method_result:flush_devices#/methods/flush_devices/returns/properties/disposition"]},
"group#1a26702211978980ef6f10a4d6d139e71b59a89833852a5e3cfdc46631bc37c6":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"action","source_fingerprint":"1a26702211978980ef6f10a4d6d139e71b59a89833852a5e3cfdc46631bc37c6","unstructured":"yes","targets":["method_result:flush_devices#/methods/flush_devices/returns/properties/operation"]},
"group#268abdea485af0c9e0cd88229fb48402a153ee031c9663e636b0537d9edda783":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"container","source_fingerprint":"268abdea485af0c9e0cd88229fb48402a153ee031c9663e636b0537d9edda783","unstructured":"yes","targets":["method_input:get_seat#/methods/get_seat/args"]},
"group#214db5294477aa8c3f1d9ee838f4340fa3e971d1950f2fbc556d3e9abf509a42":{"direct_pii":"unresolved","domain":"identity_access","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"214db5294477aa8c3f1d9ee838f4340fa3e971d1950f2fbc556d3e9abf509a42","unstructured":"yes","targets":["method_input:get_seat#/methods/get_seat/args/properties/seat_id"]},
"group#dedc89570c4f4838774c7e04f1b88f66ec3381c3fc4bc6d716d9a64804653899":{"direct_pii":"unresolved","domain":"identity_access","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"container","source_fingerprint":"dedc89570c4f4838774c7e04f1b88f66ec3381c3fc4bc6d716d9a64804653899","unstructured":"yes","targets":["method_result:get_seat#/methods/get_seat/returns"]},
"group#643de77b8509ddd39106f4654d7f6b3227748eb7b34f4185f44d56e3c5ff3f62":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"643de77b8509ddd39106f4654d7f6b3227748eb7b34f4185f44d56e3c5ff3f62","unstructured":"yes","targets":["method_result:get_seat#/methods/get_seat/returns/properties/object_path"]},
"group#fe6e63b61adbc2d3009fdcfbf4b3040dee3200938ffdeb8a33ee2ad669fb4153":{"direct_pii":"unresolved","domain":"identity_access","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"container","source_fingerprint":"fe6e63b61adbc2d3009fdcfbf4b3040dee3200938ffdeb8a33ee2ad669fb4153","unstructured":"yes","targets":["method_input:get_session#/methods/get_session/args"]},
"group#d8fa27fb638a003812e603b831d3cbd5c2d019143b111e42d7e55535dbadd4f4":{"direct_pii":"unresolved","domain":"identity_access","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"d8fa27fb638a003812e603b831d3cbd5c2d019143b111e42d7e55535dbadd4f4","unstructured":"yes","targets":["method_input:get_session#/methods/get_session/args/properties/session_id"]},
"group#988a751fc060c6318e309e7ab80ec261ec046a9e81a35f1ca088d634a283970d":{"direct_pii":"unresolved","domain":"identity_access","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"container","source_fingerprint":"988a751fc060c6318e309e7ab80ec261ec046a9e81a35f1ca088d634a283970d","unstructured":"yes","targets":["method_result:get_session#/methods/get_session/returns"]},
"group#97170802b897aabe77466a6825dd3178d92ae8c66ebe79f315e9120be30544a8":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"97170802b897aabe77466a6825dd3178d92ae8c66ebe79f315e9120be30544a8","unstructured":"yes","targets":["method_result:get_session#/methods/get_session/returns/properties/object_path"]},
"group#25908c63a36b547cb4de82c459d4c0a96a67816166c051f71059c83018f26f89":{"direct_pii":"unresolved","domain":"identity_access","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"yes","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"25908c63a36b547cb4de82c459d4c0a96a67816166c051f71059c83018f26f89","unstructured":"yes","targets":["method_input:get_user#/methods/get_user/args"]},
"group#0884f3d47390aacdd1b617e20c733ca8cb9db27e963fd470fc10c4a03576c029":{"direct_pii":"yes","domain":"identity_access","evidence":[{"chunk_id":"chk_ver_884d4468e577f76c8de25261_structured-v3_2","chunk_sha256":"ab1f39396b4c603d4e84a12acb933b62e1c9837e0432a26ee6fafc112ab65ffa","source_sha256":"f09465ab7d6625fb743401f62ce78f82c73bc8a3d26b698aefbcd6e26e543a91","source_uri":"https://raw.githubusercontent.com/oscal-compass/compliance-trestle-demos/55275d2e5b29d672c74d78eefecfd53d2d46d6d5/ssp_author_demo/test_system/ia/ia-8.md","version_id":"ver_884d4468e577f76c8de25261"}],"evidence_sufficient":"yes","linkable_pii":"yes","model":"jev-1.16.0","proprietary_ip":"no","restricted":"no","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"no","semantic_role":"identity","source_fingerprint":"0884f3d47390aacdd1b617e20c733ca8cb9db27e963fd470fc10c4a03576c029","unstructured":"unresolved","targets":["method_input:get_user#/methods/get_user/args/properties/uid"]},
"group#96ef133135807d25777a4414f2001717f0f5cc0c5afbea9bdfe1f2a31cd80b51":{"direct_pii":"unresolved","domain":"identity_access","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"96ef133135807d25777a4414f2001717f0f5cc0c5afbea9bdfe1f2a31cd80b51","unstructured":"yes","targets":["method_result:get_user#/methods/get_user/returns"]},
"group#f8d0226d10c5f4bcdbb3b85ed911d3b4b246047661c3cc00798db35e5628621f":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"f8d0226d10c5f4bcdbb3b85ed911d3b4b246047661c3cc00798db35e5628621f","unstructured":"yes","targets":["method_result:get_user#/methods/get_user/returns/properties/object_path"]},
"group#c9bdc3b5384c0119fbfd2eacb226d8204de99aeea52a1d3d51fb5414bf0f5065":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"container","source_fingerprint":"c9bdc3b5384c0119fbfd2eacb226d8204de99aeea52a1d3d51fb5414bf0f5065","unstructured":"yes","targets":["method_input:hibernate#/methods/hibernate/args"]},
"group#9cdead0777d887bcc53fdd68dbaca9d0e6f994375d9406b693bd1f35ce399de8":{"direct_pii":"unresolved","domain":"compute","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"9cdead0777d887bcc53fdd68dbaca9d0e6f994375d9406b693bd1f35ce399de8","unstructured":"no","targets":["method_input:hibernate#/methods/hibernate/args/properties/interactive"]},
"group#647e1699de110987fdd0331376a33be0a7a2bd04e69cc52eca83abf38814a981":{"direct_pii":"unresolved","domain":"compute","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"647e1699de110987fdd0331376a33be0a7a2bd04e69cc52eca83abf38814a981","unstructured":"yes","targets":["method_result:hibernate#/methods/hibernate/returns"]},
"group#442aee7273089526ceefacc28f79579c155810fa21309c1985cc51b382bc898e":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"outcome","source_fingerprint":"442aee7273089526ceefacc28f79579c155810fa21309c1985cc51b382bc898e","unstructured":"unresolved","targets":["method_result:hibernate#/methods/hibernate/returns/properties/disposition"]},
"group#d6eb43ff1269926a8bb2fe9cc6d280174b86e5de821b458f6eec8f840a552de2":{"direct_pii":"unresolved","domain":"identity_access","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"action","source_fingerprint":"d6eb43ff1269926a8bb2fe9cc6d280174b86e5de821b458f6eec8f840a552de2","unstructured":"yes","targets":["method_result:hibernate#/methods/hibernate/returns/properties/operation"]},
"group#664dddc5aec7d8411e4cab8db9bf826b02d272a90ad253fabaf95d39f6c31a4d":{"direct_pii":"unresolved","domain":"identity_access","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"container","source_fingerprint":"664dddc5aec7d8411e4cab8db9bf826b02d272a90ad253fabaf95d39f6c31a4d","unstructured":"yes","targets":["method_input:kill_session#/methods/kill_session/args"]},
"group#9000fd06e2388df7605f11ad9112730d5585f8a7b13d2ba2bad5b05b07047a0e":{"direct_pii":"no","domain":"identity_access","evidence":[{"chunk_id":"chk_ver_253e1c534eadebef74e71a75_structured-v2_8257","chunk_sha256":"614980632e3f990e5d999d4567c23382bd9755decf338d2c9d1c84c23498fdd3","source_sha256":"d387f35fdfd8e7dae996ca345fbc2e21807ec131df29502279a95ec2c66bac24","source_uri":"https://raw.githubusercontent.com/usnistgov/oscal-content/v1.0.0/nist.gov/SP800-53/rev4/json/NIST_SP-800-53_rev4_catalog.json","version_id":"ver_253e1c534eadebef74e71a75"}],"evidence_sufficient":"yes","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"no","restricted":"no","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"no","semantic_role":"unresolved","source_fingerprint":"9000fd06e2388df7605f11ad9112730d5585f8a7b13d2ba2bad5b05b07047a0e","unstructured":"yes","targets":["method_input:kill_session#/methods/kill_session/args/properties/session_id"]},
"group#59743065bfb3fb597727885a10ddccdf52105bf1fa900cd57f0439550fa3e89d":{"direct_pii":"unresolved","domain":"identity_access","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"action","source_fingerprint":"59743065bfb3fb597727885a10ddccdf52105bf1fa900cd57f0439550fa3e89d","unstructured":"no","targets":["method_input:kill_session#/methods/kill_session/args/properties/signal_number"]},
"group#b812b7db9cb81db787c4c0ed15c6c03c4d2601a06f3c0dd3dbdab77a1434a5f1":{"direct_pii":"unresolved","domain":"identity_access","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"b812b7db9cb81db787c4c0ed15c6c03c4d2601a06f3c0dd3dbdab77a1434a5f1","unstructured":"yes","targets":["method_input:kill_session#/methods/kill_session/args/properties/who"]},
"group#a2139c4c7782acbe9bf442f3c8589ddb54196bc649406db76ad3099854760ff5":{"direct_pii":"unresolved","domain":"identity_access","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"a2139c4c7782acbe9bf442f3c8589ddb54196bc649406db76ad3099854760ff5","unstructured":"yes","targets":["method_result:kill_session#/methods/kill_session/returns"]},
"group#c5932d41f36b3874db731933201e67b7618e18cdcac21bd1ddec2f4ac920fafa":{"direct_pii":"unresolved","domain":"identity_access","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"outcome","source_fingerprint":"c5932d41f36b3874db731933201e67b7618e18cdcac21bd1ddec2f4ac920fafa","unstructured":"unresolved","targets":["method_result:kill_session#/methods/kill_session/returns/properties/disposition"]},
"group#142d27cf56cde722f8f434048a9cea94d66b5404227d81a2a44ccb6d5513adf3":{"direct_pii":"unresolved","domain":"identity_access","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"action","source_fingerprint":"142d27cf56cde722f8f434048a9cea94d66b5404227d81a2a44ccb6d5513adf3","unstructured":"yes","targets":["method_result:kill_session#/methods/kill_session/returns/properties/operation"]},
"group#1ed7980646634fb8408050126f08203cb6dd73d92c92b59e8f108c19deb6af30":{"direct_pii":"unresolved","domain":"identity_access","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"container","source_fingerprint":"1ed7980646634fb8408050126f08203cb6dd73d92c92b59e8f108c19deb6af30","unstructured":"yes","targets":["method_input:kill_user#/methods/kill_user/args"]},
"group#04e3c76a11c9a4f2bd7571a3c634a46b66d6376d59f647b562213f0649c4f055":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"action","source_fingerprint":"04e3c76a11c9a4f2bd7571a3c634a46b66d6376d59f647b562213f0649c4f055","unstructured":"no","targets":["method_input:kill_user#/methods/kill_user/args/properties/signal_number"]},
"group#9175473b9db12610a06bd8fe4a50d2c2ae4ede737939566a8941d33a34c7e830":{"direct_pii":"unresolved","domain":"identity_access","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"yes","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"identity","source_fingerprint":"9175473b9db12610a06bd8fe4a50d2c2ae4ede737939566a8941d33a34c7e830","unstructured":"unresolved","targets":["method_input:kill_user#/methods/kill_user/args/properties/uid"]},
"group#4f4520ff0c5b1291be0980eb8151c669d681047d6ec1f00fabca3c715898b7eb":{"direct_pii":"unresolved","domain":"identity_access","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"4f4520ff0c5b1291be0980eb8151c669d681047d6ec1f00fabca3c715898b7eb","unstructured":"yes","targets":["method_result:kill_user#/methods/kill_user/returns"]},
"group#a03f4be89c46a852ec8900ade0c61a6a15aa5e339c63cf51c85507ed43e0ca93":{"direct_pii":"unresolved","domain":"identity_access","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"outcome","source_fingerprint":"a03f4be89c46a852ec8900ade0c61a6a15aa5e339c63cf51c85507ed43e0ca93","unstructured":"no","targets":["method_result:kill_user#/methods/kill_user/returns/properties/disposition"]},
"group#b9f87179e535205e338722d57b38f75b80fd9af7810de58abe592fd26b00adf1":{"direct_pii":"unresolved","domain":"identity_access","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"action","source_fingerprint":"b9f87179e535205e338722d57b38f75b80fd9af7810de58abe592fd26b00adf1","unstructured":"yes","targets":["method_result:kill_user#/methods/kill_user/returns/properties/operation"]},
"group#ea8d90cb82f32a7b9d9b23265bea2c9715b8ba6fe85c3441977a9bd386441c48":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"ea8d90cb82f32a7b9d9b23265bea2c9715b8ba6fe85c3441977a9bd386441c48","unstructured":"no","targets":["method_input:list_seats#/methods/list_seats/args"]},
"group#c8c929339d7ad8591a7dee2010f97460d2679997085046a0c83943bba38ce17f":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"container","source_fingerprint":"c8c929339d7ad8591a7dee2010f97460d2679997085046a0c83943bba38ce17f","unstructured":"yes","targets":["method_result:list_seats#/methods/list_seats/returns"]},
"group#651473aa8bc56faf52540e8e2b61a472d649910c0d4b5407ef454edcd34c4096":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"container","source_fingerprint":"651473aa8bc56faf52540e8e2b61a472d649910c0d4b5407ef454edcd34c4096","unstructured":"yes","targets":["method_result:list_seats#/methods/list_seats/returns/$defs/SeatInfo"]},
"group#da6ee825aa08de804dbb5b646d123290c42c1b3bfbb948b089540180220d730a":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"identifier","source_fingerprint":"da6ee825aa08de804dbb5b646d123290c42c1b3bfbb948b089540180220d730a","unstructured":"yes","targets":["method_result:list_seats#/methods/list_seats/returns/$defs/SeatInfo/properties/id"]},
"group#466678000ed451066c063d62bd6dbf6f407b9fb4ec3ca2ed5df8fb02b39518b0":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"466678000ed451066c063d62bd6dbf6f407b9fb4ec3ca2ed5df8fb02b39518b0","unstructured":"yes","targets":["method_result:list_seats#/methods/list_seats/returns/$defs/SeatInfo/properties/path"]},
"group#8dc4ca76506b040223b40cc360ec32c17f7384f8d6341e12c7dc3d3f88a3f243":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"container","source_fingerprint":"8dc4ca76506b040223b40cc360ec32c17f7384f8d6341e12c7dc3d3f88a3f243","unstructured":"yes","targets":["method_result:list_seats#/methods/list_seats/returns/properties/seats"]},
"group#31a6be77e92ebcb574697774f6f141120248d37376aed6d47dd174cdeb09944a":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"container","source_fingerprint":"31a6be77e92ebcb574697774f6f141120248d37376aed6d47dd174cdeb09944a","unstructured":"yes","targets":["method_result:list_seats#/methods/list_seats/returns/properties/seats/items"]},
"group#771f06cb249eec81a769c2bb47f84a15d7013d8847dc2c27ade865612d2e0d4b":{"direct_pii":"unresolved","domain":"identity_access","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"771f06cb249eec81a769c2bb47f84a15d7013d8847dc2c27ade865612d2e0d4b","unstructured":"no","targets":["method_input:list_sessions#/methods/list_sessions/args"]},
"group#4f8958332cbf6ad4ef962dc4130cd85fd0af8589d47afde44e8974e7e0f8e105":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"container","source_fingerprint":"4f8958332cbf6ad4ef962dc4130cd85fd0af8589d47afde44e8974e7e0f8e105","unstructured":"yes","targets":["method_result:list_sessions#/methods/list_sessions/returns"]},
"group#f6ca0aade5e083256c93b50e14c0707522f8aa532b15cb1919712935bd799c76":{"direct_pii":"unresolved","domain":"identity_access","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"container","source_fingerprint":"f6ca0aade5e083256c93b50e14c0707522f8aa532b15cb1919712935bd799c76","unstructured":"yes","targets":["method_result:list_sessions#/methods/list_sessions/returns/$defs/SessionInfo"]},
"group#818c44cbc885b7bdca2250fbd8c0b522239b7a18f9191087ec5fcd222537832a":{"direct_pii":"unresolved","domain":"identity_access","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"container","source_fingerprint":"818c44cbc885b7bdca2250fbd8c0b522239b7a18f9191087ec5fcd222537832a","unstructured":"yes","targets":["method_result:list_sessions#/methods/list_sessions/returns/properties/sessions"]},
"group#fdc2f9dd1621b669f48dafb7754d1c65def896368066389dc462211f94354070":{"direct_pii":"no","domain":"identity_access","evidence":[{"chunk_id":"chk_ver_a4bf287e6c75ef47a792e631_structured-v2_851","chunk_sha256":"4c68b61edcb80ea611f0ccee5cbcea9f73f6814a5d84fbc8e1222ccf04df3fca","source_sha256":"9324021d5d88aeb4ba8f52dd225321bbc64ccc52af0270f9c1b26f1be18ed8ea","source_uri":"https://raw.githubusercontent.com/usnistgov/oscal-content/refs/tags/v1.6.0/nist.gov/SP800-53/rev4/json/NIST_SP-800-53_rev4_catalog.json","version_id":"ver_a4bf287e6c75ef47a792e631"}],"evidence_sufficient":"yes","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"no","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"no","semantic_role":"unresolved","source_fingerprint":"fdc2f9dd1621b669f48dafb7754d1c65def896368066389dc462211f94354070","unstructured":"yes","targets":["method_result:list_sessions#/methods/list_sessions/returns/properties/sessions/items"]},
"group#3dc973395f4a01505f6d912a7d892f47f81b143065fd8ec4b9fe33f06485ac0a":{"direct_pii":"unresolved","domain":"identity_access","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"3dc973395f4a01505f6d912a7d892f47f81b143065fd8ec4b9fe33f06485ac0a","unstructured":"no","targets":["method_input:list_users#/methods/list_users/args"]},
"group#c4db8227e403173bcbd9f06e7d01cfb7f3695b9d6ad94055d59e37e582aa6630":{"direct_pii":"unresolved","domain":"identity_access","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"container","source_fingerprint":"c4db8227e403173bcbd9f06e7d01cfb7f3695b9d6ad94055d59e37e582aa6630","unstructured":"yes","targets":["method_result:list_users#/methods/list_users/returns"]},
"group#72948b4e7bdecc5bcfd82cff7be24a5e91e573d4cc820fd555261d7d7aa63089":{"direct_pii":"unresolved","domain":"identity_access","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"yes","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"72948b4e7bdecc5bcfd82cff7be24a5e91e573d4cc820fd555261d7d7aa63089","unstructured":"yes","targets":["method_result:list_users#/methods/list_users/returns/$defs/UserInfo"]},
"group#b6bd17f0360802a9f173ae7e2d6acf2f8fb406fa373f7ba7ee2a5da297e52d27":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"b6bd17f0360802a9f173ae7e2d6acf2f8fb406fa373f7ba7ee2a5da297e52d27","unstructured":"yes","targets":["method_result:list_users#/methods/list_users/returns/$defs/UserInfo/properties/path"]},
"group#7c8900369fc20d6c37ced7a669fb37b570b266c7e334d311df6d02b3c0998ff1":{"direct_pii":"unresolved","domain":"identity_access","evidence":[{"chunk_id":"chk_ver_11eba0056d2b055999b0daf4_structured-v2_2103","chunk_sha256":"e7158127a2a4ea53025d5ee99adcd200dcda3f12e247f364f66fa85b64b967f1","source_sha256":"4d254976acfcb6b208538c6f859bca516e6e5bf220fbfc8d3bbfb4afb60838ec","source_uri":"https://raw.githubusercontent.com/usnistgov/oscal-content/refs/tags/v1.6.0/nist.gov/SP800-53/rev5/json/NIST_SP-800-53_rev5_MODERATE-baseline-resolved-profile_catalog.json","version_id":"ver_11eba0056d2b055999b0daf4"}],"evidence_sufficient":"yes","linkable_pii":"yes","model":"jev-1.16.0","proprietary_ip":"no","restricted":"no","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"no","semantic_role":"unresolved","source_fingerprint":"7c8900369fc20d6c37ced7a669fb37b570b266c7e334d311df6d02b3c0998ff1","unstructured":"unresolved","targets":["method_result:list_users#/methods/list_users/returns/$defs/UserInfo/properties/uid"]},
"group#199a836bc2cad8d5c35a92a65947865fbe1a525704f979d1cb877330ee256413":{"direct_pii":"yes","domain":"identity_access","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"yes","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"identity","source_fingerprint":"199a836bc2cad8d5c35a92a65947865fbe1a525704f979d1cb877330ee256413","unstructured":"yes","targets":["method_result:list_users#/methods/list_users/returns/$defs/UserInfo/properties/user"]},
"group#9f71fa20db3465e2d4baa45ee91e92eca3ba0fc34eb43ae2271ceb315d7d800d":{"direct_pii":"unresolved","domain":"identity_access","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"yes","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"container","source_fingerprint":"9f71fa20db3465e2d4baa45ee91e92eca3ba0fc34eb43ae2271ceb315d7d800d","unstructured":"yes","targets":["method_result:list_users#/methods/list_users/returns/properties/users"]},
"group#5885073def8565b03039f166601e2a6b00a1322adde33179085b0886f3d2cca3":{"direct_pii":"unresolved","domain":"identity_access","evidence":[{"chunk_id":"chk_ver_bf9e4a606076a9a6ab379d78_structured-v2_1940","chunk_sha256":"c26907f8cad52ddff24d1044ea9c626b534b73177ce56b52127aca1d4589c26a","source_sha256":"a408708dcc11c864ebf98e8df9f64c07e0daf778e33f8bd71b40120da3db6a96","source_uri":"https://raw.githubusercontent.com/usnistgov/oscal-content/refs/tags/v1.6.0/nist.gov/SP800-53/rev5/json/NIST_SP-800-53_rev5_HIGH-baseline-resolved-profile_catalog.json","version_id":"ver_bf9e4a606076a9a6ab379d78"}],"evidence_sufficient":"yes","linkable_pii":"yes","model":"jev-1.16.0","proprietary_ip":"no","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"no","semantic_role":"unresolved","source_fingerprint":"5885073def8565b03039f166601e2a6b00a1322adde33179085b0886f3d2cca3","unstructured":"yes","targets":["method_result:list_users#/methods/list_users/returns/properties/users/items"]},
"group#77e25126def08a7784b78605691fc100a4662e9d6f5f2f21942da322c1fb65ab":{"direct_pii":"unresolved","domain":"identity_access","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"container","source_fingerprint":"77e25126def08a7784b78605691fc100a4662e9d6f5f2f21942da322c1fb65ab","unstructured":"yes","targets":["method_input:lock_session#/methods/lock_session/args"]},
"group#729a00d2010352b1433ff00de8d19531c858e8eee97599b998cefd568c56471d":{"direct_pii":"unresolved","domain":"identity_access","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"729a00d2010352b1433ff00de8d19531c858e8eee97599b998cefd568c56471d","unstructured":"yes","targets":["method_input:lock_session#/methods/lock_session/args/properties/session_id"]},
"group#8d3c6de0dc507062ab2a266e4d0a4ba39c2fb090c884969415b7543b329ae724":{"direct_pii":"unresolved","domain":"identity_access","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"container","source_fingerprint":"8d3c6de0dc507062ab2a266e4d0a4ba39c2fb090c884969415b7543b329ae724","unstructured":"yes","targets":["method_result:lock_session#/methods/lock_session/returns"]},
"group#34a86be94f9677af0bc758e65c807b1f1f230d6450d4bfd93946e26edf33a858":{"direct_pii":"unresolved","domain":"identity_access","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"outcome","source_fingerprint":"34a86be94f9677af0bc758e65c807b1f1f230d6450d4bfd93946e26edf33a858","unstructured":"no","targets":["method_result:lock_session#/methods/lock_session/returns/properties/disposition"]},
"group#29a5e1ca060976f422e38ec36ec8e8cfcc320a29e60259134311143c24b13904":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"action","source_fingerprint":"29a5e1ca060976f422e38ec36ec8e8cfcc320a29e60259134311143c24b13904","unstructured":"yes","targets":["method_result:lock_session#/methods/lock_session/returns/properties/operation"]},
"group#e1631d7fa5673ee95d758787a2bb42425b450cc232ea924ded0fa56962de3250":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"container","source_fingerprint":"e1631d7fa5673ee95d758787a2bb42425b450cc232ea924ded0fa56962de3250","unstructured":"yes","targets":["method_input:power_off#/methods/power_off/args"]},
"group#b82120f1dc173d552444e1a0ab0c9a2580d87c1a1c8699e2da3046ab0f7a8300":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"b82120f1dc173d552444e1a0ab0c9a2580d87c1a1c8699e2da3046ab0f7a8300","unstructured":"no","targets":["method_input:power_off#/methods/power_off/args/properties/interactive"]},
"group#20dfdbebefddb5af1f116393d65e693917e2ba36a9307539950e1bef5f698560":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"20dfdbebefddb5af1f116393d65e693917e2ba36a9307539950e1bef5f698560","unstructured":"yes","targets":["method_result:power_off#/methods/power_off/returns"]},
"group#b81d71f414e2bf8c3b3d435770405d36da2f67efe6fb17d0efc3ff2e754d9ec7":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"outcome","source_fingerprint":"b81d71f414e2bf8c3b3d435770405d36da2f67efe6fb17d0efc3ff2e754d9ec7","unstructured":"no","targets":["method_result:power_off#/methods/power_off/returns/properties/disposition"]},
"group#ad7362306f087c0c7ca3d49d3ae9fc01df696eeb29a421223193819fd1522905":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"action","source_fingerprint":"ad7362306f087c0c7ca3d49d3ae9fc01df696eeb29a421223193819fd1522905","unstructured":"yes","targets":["method_result:power_off#/methods/power_off/returns/properties/operation"]},
"group#2f312c123cd2557af2f32e8218ebcf5b2d8af861c972ae3d5ad7c5e8a8810eb1":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"container","source_fingerprint":"2f312c123cd2557af2f32e8218ebcf5b2d8af861c972ae3d5ad7c5e8a8810eb1","unstructured":"yes","targets":["method_input:reboot#/methods/reboot/args"]},
"group#1247e54cd17085286f714a47efea2a8ba46e760e03b5d3c8211ff9a5fed5c1e0":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"1247e54cd17085286f714a47efea2a8ba46e760e03b5d3c8211ff9a5fed5c1e0","unstructured":"no","targets":["method_input:reboot#/methods/reboot/args/properties/interactive"]},
"group#1e82d0afc3ed7443207d3ec02d27209f2c7442e5627944c7668aee1f071899e1":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"1e82d0afc3ed7443207d3ec02d27209f2c7442e5627944c7668aee1f071899e1","unstructured":"yes","targets":["method_result:reboot#/methods/reboot/returns"]},
"group#58d7ba82f3b1abe53bdc90b7d56ca9191049d9597d6e69ed519dd546445d2c5a":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"outcome","source_fingerprint":"58d7ba82f3b1abe53bdc90b7d56ca9191049d9597d6e69ed519dd546445d2c5a","unstructured":"unresolved","targets":["method_result:reboot#/methods/reboot/returns/properties/disposition"]},
"group#d0dfba04ee4fd02e5131f912d9f183d4d7cc87c209bc179902fb939fd8d44b7a":{"direct_pii":"unresolved","domain":"compute","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"action","source_fingerprint":"d0dfba04ee4fd02e5131f912d9f183d4d7cc87c209bc179902fb939fd8d44b7a","unstructured":"yes","targets":["method_result:reboot#/methods/reboot/returns/properties/operation"]},
"group#d54410d01380f60ee192a0d7475f11cdee41f85c48bed5f6952fecb64c8ecbc0":{"direct_pii":"unresolved","domain":"identity_access","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"container","source_fingerprint":"d54410d01380f60ee192a0d7475f11cdee41f85c48bed5f6952fecb64c8ecbc0","unstructured":"yes","targets":["method_input:release_session#/methods/release_session/args"]},
"group#37602df92321784b7d73b1dbd5af631939d8f41c40b86d01c1b0824c5a646bc7":{"direct_pii":"no","domain":"identity_access","evidence":[{"chunk_id":"chk_ver_a4bf287e6c75ef47a792e631_structured-v2_8257","chunk_sha256":"614980632e3f990e5d999d4567c23382bd9755decf338d2c9d1c84c23498fdd3","source_sha256":"9324021d5d88aeb4ba8f52dd225321bbc64ccc52af0270f9c1b26f1be18ed8ea","source_uri":"https://raw.githubusercontent.com/usnistgov/oscal-content/refs/tags/v1.6.0/nist.gov/SP800-53/rev4/json/NIST_SP-800-53_rev4_catalog.json","version_id":"ver_a4bf287e6c75ef47a792e631"}],"evidence_sufficient":"yes","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"no","restricted":"no","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"no","semantic_role":"unresolved","source_fingerprint":"37602df92321784b7d73b1dbd5af631939d8f41c40b86d01c1b0824c5a646bc7","unstructured":"yes","targets":["method_input:release_session#/methods/release_session/args/properties/session_id"]},
"group#4c1dbcde79674f74ad34ec67981d9aa5c1504166f935d5087e5d8bb306020048":{"direct_pii":"unresolved","domain":"identity_access","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"4c1dbcde79674f74ad34ec67981d9aa5c1504166f935d5087e5d8bb306020048","unstructured":"yes","targets":["method_result:release_session#/methods/release_session/returns"]},
"group#87ee62ec5b6583d5598a0001d662f422e7c93a6dc5bd005685ad84257d0ed1b4":{"direct_pii":"no","domain":"identity_access","evidence":[{"chunk_id":"chk_ver_253e1c534eadebef74e71a75_structured-v2_846","chunk_sha256":"1069e8528d589c7d95185c6e6544db30350f756232d70247d082e5dc48be492e","source_sha256":"d387f35fdfd8e7dae996ca345fbc2e21807ec131df29502279a95ec2c66bac24","source_uri":"https://raw.githubusercontent.com/usnistgov/oscal-content/v1.0.0/nist.gov/SP800-53/rev4/json/NIST_SP-800-53_rev4_catalog.json","version_id":"ver_253e1c534eadebef74e71a75"}],"evidence_sufficient":"yes","linkable_pii":"no","model":"jev-1.16.0","proprietary_ip":"no","restricted":"no","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"no","semantic_role":"outcome","source_fingerprint":"87ee62ec5b6583d5598a0001d662f422e7c93a6dc5bd005685ad84257d0ed1b4","unstructured":"no","targets":["method_result:release_session#/methods/release_session/returns/properties/disposition"]},
"group#84e0e012d904de6b8094b3cd2a92a4571329db2e172696182b4588d191fb3aa6":{"direct_pii":"no","domain":"identity_access","evidence":[{"chunk_id":"chk_ver_1b13b976f8a7fa5a91d8ad04_structured-v2_1115","chunk_sha256":"24c9ea7d5a2b130087d0249fec77f7a540d3b13fd59c594722407c2261da171a","source_sha256":"64ca6b4161de51ab6af098a7d101d326f14c95e1abf721396cd8a049e8115eeb","source_uri":"https://raw.githubusercontent.com/usnistgov/oscal-content/refs/tags/v1.6.0/nist.gov/SP800-53/rev5/json/NIST_SP-800-53_rev5_catalog.json","version_id":"ver_1b13b976f8a7fa5a91d8ad04"}],"evidence_sufficient":"yes","linkable_pii":"no","model":"jev-1.16.0","proprietary_ip":"no","restricted":"no","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"no","semantic_role":"action","source_fingerprint":"84e0e012d904de6b8094b3cd2a92a4571329db2e172696182b4588d191fb3aa6","unstructured":"yes","targets":["method_result:release_session#/methods/release_session/returns/properties/operation"]},
"group#f18fb1bcef4f182689b128757e2568a55ba9e808966513a1f320d7ee2fc44570":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"container","source_fingerprint":"f18fb1bcef4f182689b128757e2568a55ba9e808966513a1f320d7ee2fc44570","unstructured":"yes","targets":["method_input:set_user_linger#/methods/set_user_linger/args"]},
"group#bea155654183f5838c58e077957c23ae81fdadef8a341fcbf15c81fcba4f53b2":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"configuration","source_fingerprint":"bea155654183f5838c58e077957c23ae81fdadef8a341fcbf15c81fcba4f53b2","unstructured":"no","targets":["method_input:set_user_linger#/methods/set_user_linger/args/properties/enable"]},
"group#f366b14ed6b6c2f3a8244d4518103b47898eff1a629f0dfa1a28a484c7210654":{"direct_pii":"unresolved","domain":"identity_access","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"f366b14ed6b6c2f3a8244d4518103b47898eff1a629f0dfa1a28a484c7210654","unstructured":"no","targets":["method_input:set_user_linger#/methods/set_user_linger/args/properties/interactive"]},
"group#6f773938059f59ffba46e169bf7de10f2331d76c673e1cfe027e5e193b406a31":{"direct_pii":"yes","domain":"identity_access","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"yes","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"identity","source_fingerprint":"6f773938059f59ffba46e169bf7de10f2331d76c673e1cfe027e5e193b406a31","unstructured":"unresolved","targets":["method_input:set_user_linger#/methods/set_user_linger/args/properties/uid"]},
"group#d9d63e35e131d00009912d2d81686bb4a54eca2eec47ff17da0a56f1d4d3e114":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"d9d63e35e131d00009912d2d81686bb4a54eca2eec47ff17da0a56f1d4d3e114","unstructured":"unresolved","targets":["method_result:set_user_linger#/methods/set_user_linger/returns"]},
"group#e7470a72d6b9ae30a2c7412bd0abcbce6156216a8d0885cb0205ff2daab70ddc":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"outcome","source_fingerprint":"e7470a72d6b9ae30a2c7412bd0abcbce6156216a8d0885cb0205ff2daab70ddc","unstructured":"unresolved","targets":["method_result:set_user_linger#/methods/set_user_linger/returns/properties/disposition"]},
"group#4f7ae7551b8060078b416d82b1f6fd33cf5bbdc8bfd90aed123597740cfc8e0c":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"action","source_fingerprint":"4f7ae7551b8060078b416d82b1f6fd33cf5bbdc8bfd90aed123597740cfc8e0c","unstructured":"yes","targets":["method_result:set_user_linger#/methods/set_user_linger/returns/properties/operation"]},
"group#ab6220e295945c477aa2e7330898997049d7a59c8fad92017050c6774bf9a468":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"container","source_fingerprint":"ab6220e295945c477aa2e7330898997049d7a59c8fad92017050c6774bf9a468","unstructured":"yes","targets":["method_input:sleep#/methods/sleep/args"]},
"group#fee100a9351992f486397c0887d2b18ad595b3493932ebc125709fef133906aa":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"fee100a9351992f486397c0887d2b18ad595b3493932ebc125709fef133906aa","unstructured":"yes","targets":["method_result:sleep#/methods/sleep/returns"]},
"group#677582b2a13509eaab3804dd02be67840d1b41f347d1fd44f5bcd01963eb605e":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"outcome","source_fingerprint":"677582b2a13509eaab3804dd02be67840d1b41f347d1fd44f5bcd01963eb605e","unstructured":"no","targets":["method_result:sleep#/methods/sleep/returns/properties/disposition"]},
"group#37891460dbd29acab90de73d460642a0d59ff1886066f4027713d3c1780f7d22":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"action","source_fingerprint":"37891460dbd29acab90de73d460642a0d59ff1886066f4027713d3c1780f7d22","unstructured":"yes","targets":["method_result:sleep#/methods/sleep/returns/properties/operation"]},
"group#094eebfd0194d3e239282db509f189adbc9c3e8191b563a240bbd5402503d49f":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"container","source_fingerprint":"094eebfd0194d3e239282db509f189adbc9c3e8191b563a240bbd5402503d49f","unstructured":"yes","targets":["method_input:suspend#/methods/suspend/args"]},
"group#80cde71fc3ae34aa22027c4c78b91b8d6d342f2c98cd371849270e69181dea10":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"80cde71fc3ae34aa22027c4c78b91b8d6d342f2c98cd371849270e69181dea10","unstructured":"no","targets":["method_input:suspend#/methods/suspend/args/properties/interactive"]},
"group#62c76a460b0b9b7136353c5b6657e0f42f0485053ecc9fdb92d44d418e4a01b6":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"62c76a460b0b9b7136353c5b6657e0f42f0485053ecc9fdb92d44d418e4a01b6","unstructured":"yes","targets":["method_result:suspend#/methods/suspend/returns"]},
"group#0f510e06168096033490791373745d9eb3848e3a6a6a972e91095318979cc95a":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"outcome","source_fingerprint":"0f510e06168096033490791373745d9eb3848e3a6a6a972e91095318979cc95a","unstructured":"no","targets":["method_result:suspend#/methods/suspend/returns/properties/disposition"]},
"group#588442f3f6ff3e936df4cd81afc45dafa956219e4585913748496e8cf7e5b987":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"action","source_fingerprint":"588442f3f6ff3e936df4cd81afc45dafa956219e4585913748496e8cf7e5b987","unstructured":"yes","targets":["method_result:suspend#/methods/suspend/returns/properties/operation"]},
"group#b044245f9dc875ed317cf89555a32e053bfc7507d184e79c5cf603faa9aeca3e":{"direct_pii":"unresolved","domain":"identity_access","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"container","source_fingerprint":"b044245f9dc875ed317cf89555a32e053bfc7507d184e79c5cf603faa9aeca3e","unstructured":"yes","targets":["method_input:terminate_seat#/methods/terminate_seat/args"]},
"group#457596350b9a3de9246e0eb5a7d818d32143cf2546f87eb4a29fae0d9baa2e36":{"direct_pii":"unresolved","domain":"identity_access","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"457596350b9a3de9246e0eb5a7d818d32143cf2546f87eb4a29fae0d9baa2e36","unstructured":"yes","targets":["method_input:terminate_seat#/methods/terminate_seat/args/properties/seat_id"]},
"group#c54d13a6a441577d15bf361e8d1e800bd24dab06e7f734e05d975d61d899eaae":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"c54d13a6a441577d15bf361e8d1e800bd24dab06e7f734e05d975d61d899eaae","unstructured":"yes","targets":["method_result:terminate_seat#/methods/terminate_seat/returns"]},
"group#eedf5e97daa6ec1624ef038b3fe1645ae2cf34779e7e0d6b9781e7eacd678b7a":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"outcome","source_fingerprint":"eedf5e97daa6ec1624ef038b3fe1645ae2cf34779e7e0d6b9781e7eacd678b7a","unstructured":"no","targets":["method_result:terminate_seat#/methods/terminate_seat/returns/properties/disposition"]},
"group#39422f52b0fd17fe1a9a24e4339a97f96dce538e64b34047126e506f434424e5":{"direct_pii":"no","domain":"identity_access","evidence":[{"chunk_id":"chk_ver_1b13b976f8a7fa5a91d8ad04_structured-v2_1115","chunk_sha256":"24c9ea7d5a2b130087d0249fec77f7a540d3b13fd59c594722407c2261da171a","source_sha256":"64ca6b4161de51ab6af098a7d101d326f14c95e1abf721396cd8a049e8115eeb","source_uri":"https://raw.githubusercontent.com/usnistgov/oscal-content/refs/tags/v1.6.0/nist.gov/SP800-53/rev5/json/NIST_SP-800-53_rev5_catalog.json","version_id":"ver_1b13b976f8a7fa5a91d8ad04"}],"evidence_sufficient":"yes","linkable_pii":"no","model":"jev-1.16.0","proprietary_ip":"no","restricted":"no","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"no","semantic_role":"action","source_fingerprint":"39422f52b0fd17fe1a9a24e4339a97f96dce538e64b34047126e506f434424e5","unstructured":"yes","targets":["method_result:terminate_seat#/methods/terminate_seat/returns/properties/operation"]},
"group#00c238870a03b5ae8da87056c045acdc32cffea15dd703c700214194ca016daa":{"direct_pii":"unresolved","domain":"identity_access","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"container","source_fingerprint":"00c238870a03b5ae8da87056c045acdc32cffea15dd703c700214194ca016daa","unstructured":"yes","targets":["method_input:terminate_session#/methods/terminate_session/args"]},
"group#e560b5e41d2f4a4cdda24eb3f1522267026aabcab35488f863031764447f984d":{"direct_pii":"no","domain":"identity_access","evidence":[{"chunk_id":"chk_ver_a4bf287e6c75ef47a792e631_structured-v2_8257","chunk_sha256":"614980632e3f990e5d999d4567c23382bd9755decf338d2c9d1c84c23498fdd3","source_sha256":"9324021d5d88aeb4ba8f52dd225321bbc64ccc52af0270f9c1b26f1be18ed8ea","source_uri":"https://raw.githubusercontent.com/usnistgov/oscal-content/refs/tags/v1.6.0/nist.gov/SP800-53/rev4/json/NIST_SP-800-53_rev4_catalog.json","version_id":"ver_a4bf287e6c75ef47a792e631"}],"evidence_sufficient":"yes","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"no","restricted":"no","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"no","semantic_role":"unresolved","source_fingerprint":"e560b5e41d2f4a4cdda24eb3f1522267026aabcab35488f863031764447f984d","unstructured":"yes","targets":["method_input:terminate_session#/methods/terminate_session/args/properties/session_id"]},
"group#c5b88c3727c1e5e94b70200017274c77bec6752bc0bb5553872803826709229e":{"direct_pii":"unresolved","domain":"identity_access","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"container","source_fingerprint":"c5b88c3727c1e5e94b70200017274c77bec6752bc0bb5553872803826709229e","unstructured":"yes","targets":["method_result:terminate_session#/methods/terminate_session/returns"]},
"group#3a0769d7bdae47315b312ce8803572d795ec75e1a2c3954f78800b17905ee499":{"direct_pii":"unresolved","domain":"identity_access","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"outcome","source_fingerprint":"3a0769d7bdae47315b312ce8803572d795ec75e1a2c3954f78800b17905ee499","unstructured":"no","targets":["method_result:terminate_session#/methods/terminate_session/returns/properties/disposition"]},
"group#99fa4adc48551a55a4c8373ad9781d581b4bf8a39e4ea7eb2ee7636fd327d45c":{"direct_pii":"no","domain":"identity_access","evidence":[{"chunk_id":"chk_ver_1b13b976f8a7fa5a91d8ad04_structured-v2_1115","chunk_sha256":"24c9ea7d5a2b130087d0249fec77f7a540d3b13fd59c594722407c2261da171a","source_sha256":"64ca6b4161de51ab6af098a7d101d326f14c95e1abf721396cd8a049e8115eeb","source_uri":"https://raw.githubusercontent.com/usnistgov/oscal-content/refs/tags/v1.6.0/nist.gov/SP800-53/rev5/json/NIST_SP-800-53_rev5_catalog.json","version_id":"ver_1b13b976f8a7fa5a91d8ad04"}],"evidence_sufficient":"yes","linkable_pii":"no","model":"jev-1.16.0","proprietary_ip":"no","restricted":"no","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"no","semantic_role":"action","source_fingerprint":"99fa4adc48551a55a4c8373ad9781d581b4bf8a39e4ea7eb2ee7636fd327d45c","unstructured":"yes","targets":["method_result:terminate_session#/methods/terminate_session/returns/properties/operation"]},
"group#5e0594950e4e477b3b33b74216049b5c8d88e2285547e79c834d0588e5890542":{"direct_pii":"unresolved","domain":"identity_access","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"container","source_fingerprint":"5e0594950e4e477b3b33b74216049b5c8d88e2285547e79c834d0588e5890542","unstructured":"yes","targets":["method_input:terminate_user#/methods/terminate_user/args"]},
"group#0c1d25cab51795f69cd57c079b2cc346fd566dc8823f47435f24759b166ed0bf":{"direct_pii":"yes","domain":"identity_access","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"yes","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"identity","source_fingerprint":"0c1d25cab51795f69cd57c079b2cc346fd566dc8823f47435f24759b166ed0bf","unstructured":"unresolved","targets":["method_input:terminate_user#/methods/terminate_user/args/properties/uid"]},
"group#d99bc47df7973a932935cb4d5212150719dc205fa37d444e32f8f1703fde4fb5":{"direct_pii":"unresolved","domain":"identity_access","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"d99bc47df7973a932935cb4d5212150719dc205fa37d444e32f8f1703fde4fb5","unstructured":"yes","targets":["method_result:terminate_user#/methods/terminate_user/returns"]},
"group#b2b6e8ed3924396b29d28965d71299447e147b2a746f59391a0db38a69671840":{"direct_pii":"unresolved","domain":"identity_access","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"outcome","source_fingerprint":"b2b6e8ed3924396b29d28965d71299447e147b2a746f59391a0db38a69671840","unstructured":"unresolved","targets":["method_result:terminate_user#/methods/terminate_user/returns/properties/disposition"]},
"group#83ddbb1c044d53a1232f72009645d29f7c5f44d01a5212021d31bf966c0c716e":{"direct_pii":"no","domain":"identity_access","evidence":[{"chunk_id":"chk_ver_1b13b976f8a7fa5a91d8ad04_structured-v2_1115","chunk_sha256":"24c9ea7d5a2b130087d0249fec77f7a540d3b13fd59c594722407c2261da171a","source_sha256":"64ca6b4161de51ab6af098a7d101d326f14c95e1abf721396cd8a049e8115eeb","source_uri":"https://raw.githubusercontent.com/usnistgov/oscal-content/refs/tags/v1.6.0/nist.gov/SP800-53/rev5/json/NIST_SP-800-53_rev5_catalog.json","version_id":"ver_1b13b976f8a7fa5a91d8ad04"}],"evidence_sufficient":"yes","linkable_pii":"no","model":"jev-1.16.0","proprietary_ip":"no","restricted":"no","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"no","semantic_role":"action","source_fingerprint":"83ddbb1c044d53a1232f72009645d29f7c5f44d01a5212021d31bf966c0c716e","unstructured":"yes","targets":["method_result:terminate_user#/methods/terminate_user/returns/properties/operation"]},
"group#0e6dc9bfd5284da6238e1e38ad8ace912745a7b4e3875bce24aeaf7770449a97":{"direct_pii":"unresolved","domain":"identity_access","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"container","source_fingerprint":"0e6dc9bfd5284da6238e1e38ad8ace912745a7b4e3875bce24aeaf7770449a97","unstructured":"yes","targets":["method_input:unlock_session#/methods/unlock_session/args"]},
"group#8f77c02a3dae23d8695a43ae3d25f85d9ca4a4675b7fddb6b77ed4f7f7fbfbb4":{"direct_pii":"unresolved","domain":"identity_access","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"8f77c02a3dae23d8695a43ae3d25f85d9ca4a4675b7fddb6b77ed4f7f7fbfbb4","unstructured":"yes","targets":["method_input:unlock_session#/methods/unlock_session/args/properties/session_id"]},
"group#6527a57b3807399068ee7ef4f537c77a74a6216cb6b42dc33c648c204aa3cd77":{"direct_pii":"unresolved","domain":"identity_access","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"6527a57b3807399068ee7ef4f537c77a74a6216cb6b42dc33c648c204aa3cd77","unstructured":"yes","targets":["method_result:unlock_session#/methods/unlock_session/returns"]},
"group#943c853c41f1608cb7292b41104674b7a4f9b264dfa003bc78cdcce3ebd0f06a":{"direct_pii":"unresolved","domain":"identity_access","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"outcome","source_fingerprint":"943c853c41f1608cb7292b41104674b7a4f9b264dfa003bc78cdcce3ebd0f06a","unstructured":"no","targets":["method_result:unlock_session#/methods/unlock_session/returns/properties/disposition"]},
"group#298dd4eafa599c0d4e764e1525d956ba2a6f93b3f1270169a722be212dcf6f27":{"direct_pii":"unresolved","domain":"identity_access","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"action","source_fingerprint":"298dd4eafa599c0d4e764e1525d956ba2a6f93b3f1270169a722be212dcf6f27","unstructured":"yes","targets":["method_result:unlock_session#/methods/unlock_session/returns/properties/operation"]}
}"####,
    }
}
// End source-owned Jev field context.
