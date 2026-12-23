use anyhow::{Context, Result};
use async_trait::async_trait;
use op_state::{
    ApplyResult, Checkpoint, DiffMetadata, PluginCapabilities, StateAction, StateDiff, StatePlugin,
};
use op_state_store::{FieldSchema, FieldType, PluginSchema};
use serde::{Deserialize, Serialize};
use simd_json::OwnedValue as Value;
use simd_json::json;
use std::collections::HashMap;
use std::path::{Path, PathBuf};

const DEFAULT_PRIVACY_ROUTES_PATH: &str = "/var/lib/op-dbus/privacy-routes.json";
static STORE_WRITER: tokio::sync::Mutex<()> = tokio::sync::Mutex::const_new(());

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct PrivacyRoutesState {
    #[serde(default)]
    pub routes: Vec<PrivacyRoute>,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq, schemars::JsonSchema)]
pub struct PrivacyRoute {
    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"8c8dd83d6acd688e25e8414fca40b251010b007c17e1e9b170e090d06e1bd1a1","unstructured":"yes"} */ pub name: String,
    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"identifier","source_fingerprint":"3d2acf29fc59521d64b87d0e42b6f6de3b4b4a149cc19e950e1c20b53137c55d","unstructured":"yes"} */ pub route_id: String,
    /* x-3tched-field-context: {"direct_pii":"yes","domain":"unresolved","evidence":[{"chunk_id":"chk_ver_f22e7af6a63b7e63846c6dd2_structured-v2_11060","chunk_sha256":"c8e364a3ebc7533d12c1d618245c6dc29bf8cda59534da5ce311b4e11dbf70f0","source_sha256":"81cf2de45ede9aef3de7ce09d65ea9d32f662c483bbf916f6e346292b22f7763","source_uri":"https://raw.githubusercontent.com/usnistgov/oscal-content/refs/tags/v1.3.0/nist.gov/SP800-53/rev5/json/NIST_SP-800-53_rev5_catalog.json","version_id":"ver_f22e7af6a63b7e63846c6dd2"}],"evidence_sufficient":"yes","linkable_pii":"yes","model":"jev-1.16.0","proprietary_ip":"no","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"no","semantic_role":"identity","source_fingerprint":"e2ecc3409d6ebe193d1862628049dd99e559ea64f5fce484bbcdafaf694c0166","unstructured":"yes"} */ pub user_id: String,
    /* x-3tched-field-context: {"direct_pii":"yes","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"yes","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"identity","source_fingerprint":"c0d4a25e0772b1b0239bdf31de04270df5c39235f05b092b201956372b419f46","unstructured":"yes"} */ pub email: String,
    /* x-3tched-field-context: {"direct_pii":"no","domain":"network","evidence":[{"chunk_id":"chk_ver_f22e7af6a63b7e63846c6dd2_structured-v2_11060","chunk_sha256":"c8e364a3ebc7533d12c1d618245c6dc29bf8cda59534da5ce311b4e11dbf70f0","source_sha256":"81cf2de45ede9aef3de7ce09d65ea9d32f662c483bbf916f6e346292b22f7763","source_uri":"https://raw.githubusercontent.com/usnistgov/oscal-content/refs/tags/v1.3.0/nist.gov/SP800-53/rev5/json/NIST_SP-800-53_rev5_catalog.json","version_id":"ver_f22e7af6a63b7e63846c6dd2"}],"evidence_sufficient":"yes","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"no","restricted":"no","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"no","semantic_role":"unresolved","source_fingerprint":"aeefdac64c509c70acd666e99f342bf6cbdbb81248a5f1925244d7fca7a0f36d","unstructured":"yes"} */ pub wireguard_public_key: String,
    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"9507d2d5bff1971efe3a881b06edbbe0be055c2c19731c4ff8913544076b62ce","unstructured":"yes"} */ pub assigned_ip: String,
    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"8e544f2417068c46db75ff38afa4755d86247ce68a06378cf27c95b6b8bc88ef","unstructured":"yes"} */ pub selector_ip: String,
    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"b79a5ff40d63ead51c903126685d21081b310bbca396f1ae363e7bfc266ef315","unstructured":"yes"} */ #[serde(default, skip_serializing_if = "Option::is_none")]
    pub container_name: Option<String>,
    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"configuration","source_fingerprint":"271fe081224d79ae81c5bf9c05eb8e33620cefb450b3061768d187b63273df4f","unstructured":"yes"} */ pub ingress_port: String,
    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"a9ad68f06bf130de043a01bd08d78070200406decdfdc191d70750929aae9d36","unstructured":"yes"} */ pub next_hop: String,
    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"b7e1dfc5582843a20c259d40aad5140e66c552319c3784f01ba725f40abe70ad","unstructured":"no"} */ pub enabled: bool,
    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"time","source_fingerprint":"78d3620b44aa5035db77ebab9749edfee6d0f06945be912a0d542940136a7525","unstructured":"yes"} */ pub created_at: String,
    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"time","source_fingerprint":"3d1005e727da4324915d0320ab92840b27a2ecd9e65f576231e7e910bbc34d9b","unstructured":"yes"} */ pub updated_at: String,
}

pub struct PrivacyRoutesPlugin {
    store_path: PathBuf,
}

impl Default for PrivacyRoutesPlugin {
    fn default() -> Self {
        Self::new(DEFAULT_PRIVACY_ROUTES_PATH)
    }
}

impl PrivacyRoutesPlugin {
    pub fn new(store_path: impl Into<PathBuf>) -> Self {
        Self {
            store_path: store_path.into(),
        }
    }

    async fn load_store(&self) -> Result<PrivacyRoutesState> {
        match tokio::fs::read_to_string(&self.store_path).await {
            Ok(content) => {
                let mut state: PrivacyRoutesState =
                    serde_json::from_str(&content).context("invalid privacy route store")?;
                state.routes.sort_by(|a, b| a.route_id.cmp(&b.route_id));
                Ok(state)
            }
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => {
                Ok(PrivacyRoutesState { routes: Vec::new() })
            }
            Err(error) => Err(error)
                .with_context(|| format!("read privacy route store {}", self.store_path.display())),
        }
    }

    async fn save_store(&self, state: &PrivacyRoutesState) -> Result<()> {
        let path = self.store_path.clone();
        let content = serde_json::to_vec_pretty(state).context("serialize privacy routes")?;
        tokio::task::spawn_blocking(move || -> Result<()> {
            use std::io::Write;
            let parent = path.parent().context("privacy route store has no parent")?;
            std::fs::create_dir_all(parent)?;
            let mut temporary = tempfile::NamedTempFile::new_in(parent)?;
            temporary.write_all(&content)?;
            temporary.as_file().sync_all()?;
            temporary
                .persist(&path)
                .context("replace privacy route store")?;
            std::fs::File::open(parent)?.sync_all()?;
            Ok(())
        })
        .await?
    }
}

#[async_trait]
impl StatePlugin for PrivacyRoutesPlugin {
    fn name(&self) -> &str {
        "privacy_routes"
    }

    fn version(&self) -> &str {
        "1.0.0"
    }

    fn schema(&self) -> Option<op_state_store::PluginSchema> {
        Some(
            privacy_routes_schema()
                .subsidiary(|capability| matches!(capability, "privacy_routes.read")),
        )
    }

    async fn calculate_diff(&self, current: &Value, desired: &Value) -> Result<StateDiff> {
        let current_state: PrivacyRoutesState = simd_json::serde::from_owned_value(current.clone())
            .context("deserialize current privacy routes")?;
        let desired_state: PrivacyRoutesState = simd_json::serde::from_owned_value(desired.clone())
            .context("deserialize desired privacy routes")?;

        let current_by_id: HashMap<&str, &PrivacyRoute> = current_state
            .routes
            .iter()
            .map(|route| (route.route_id.as_str(), route))
            .collect();
        let desired_by_id: HashMap<&str, &PrivacyRoute> = desired_state
            .routes
            .iter()
            .map(|route| (route.route_id.as_str(), route))
            .collect();

        let mut actions = Vec::new();

        for desired_route in &desired_state.routes {
            match current_by_id.get(desired_route.route_id.as_str()) {
                Some(current_route) if *current_route == desired_route => {}
                Some(_) => actions.push(StateAction::Modify {
                    resource: desired_route.route_id.clone(),
                    changes: simd_json::serde::to_owned_value(desired_route.clone())
                        .context("serialize desired privacy route modify")?,
                }),
                None => actions.push(StateAction::Create {
                    resource: desired_route.route_id.clone(),
                    config: simd_json::serde::to_owned_value(desired_route.clone())
                        .context("serialize desired privacy route create")?,
                }),
            }
        }

        for current_route in &current_state.routes {
            if !desired_by_id.contains_key(current_route.route_id.as_str()) {
                actions.push(StateAction::Delete {
                    resource: current_route.route_id.clone(),
                });
            }
        }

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

    async fn apply_state(&self, diff: &StateDiff) -> Result<ApplyResult> {
        let _writer = STORE_WRITER.lock().await;
        let mut state = self.load_store().await?;
        let mut routes_by_id: HashMap<String, PrivacyRoute> = state
            .routes
            .drain(..)
            .map(|route| (route.route_id.clone(), route))
            .collect();

        let mut changes_applied = Vec::new();
        let mut errors = Vec::new();

        for action in &diff.actions {
            match action {
                StateAction::Create { resource, config } => {
                    let route: PrivacyRoute = simd_json::serde::from_owned_value(config.clone())
                        .context("deserialize route create")?;
                    routes_by_id.insert(resource.clone(), route);
                    changes_applied.push(format!("created privacy route {}", resource));
                }
                StateAction::Modify { resource, changes } => {
                    let route: PrivacyRoute = simd_json::serde::from_owned_value(changes.clone())
                        .context("deserialize route modify")?;
                    routes_by_id.insert(resource.clone(), route);
                    changes_applied.push(format!("updated privacy route {}", resource));
                }
                StateAction::Delete { resource } => {
                    if routes_by_id.remove(resource).is_none() {
                        errors.push(format!("privacy route {} does not exist", resource));
                        continue;
                    }
                    changes_applied.push(format!("deleted privacy route {}", resource));
                }
                StateAction::NoOp { .. } => {}
            }
        }

        state.routes = routes_by_id.into_values().collect();
        state.routes.sort_by(|a, b| a.route_id.cmp(&b.route_id));

        if let Err(e) = self.save_store(&state).await {
            errors.push(e.to_string());
        }

        Ok(ApplyResult {
            success: errors.is_empty(),
            changes_applied,
            errors,
            checkpoint: None,
        })
    }

    async fn verify_state(&self, desired: &Value) -> Result<bool> {
        let mut desired: PrivacyRoutesState = simd_json::serde::from_owned_value(desired.clone())?;
        desired.routes.sort_by(|a, b| a.route_id.cmp(&b.route_id));
        Ok(self.load_store().await? == desired)
    }

    async fn create_checkpoint(&self) -> Result<Checkpoint> {
        let current = simd_json::serde::to_owned_value(self.load_store().await?)?;
        Ok(Checkpoint {
            id: format!("privacy-routes-{}", chrono::Utc::now().timestamp()),
            plugin: self.name().to_string(),
            timestamp: chrono::Utc::now().timestamp(),
            state_snapshot: current,
            backend_checkpoint: None,
        })
    }

    async fn rollback(&self, checkpoint: &Checkpoint) -> Result<()> {
        anyhow::ensure!(
            checkpoint.plugin == self.name(),
            "checkpoint belongs to another plugin"
        );
        let _writer = STORE_WRITER.lock().await;
        let state: PrivacyRoutesState =
            simd_json::serde::from_owned_value(checkpoint.state_snapshot.clone())?;
        self.save_store(&state).await
    }

    fn capabilities(&self) -> PluginCapabilities {
        PluginCapabilities {
            supports_rollback: true,
            supports_checkpoints: true,
            supports_verification: true,
            atomic_operations: false,
        }
    }
}

pub(crate) fn privacy_routes_schema() -> PluginSchema {
    let route_fields = {
        let mut fields = HashMap::new();
        fields.insert(
            "name".to_string(),
            FieldSchema {
                field_type: FieldType::String,
                required: true,
                description: "Stable route object identifier".to_string(),
                default: None,
                example: Some(json!(
                    "4f5e7f1a2d3c4b5a6e7f8091a2b3c4d5e6f708192a3b4c5d6e7f8091a2b3c4d5"
                )),
                constraints: Vec::new(),
                read_only: true,
                read_only_when: None,
            },
        );
        fields.insert(
            "route_id".to_string(),
            FieldSchema {
                field_type: FieldType::String,
                required: true,
                description: "Derived route ID from WireGuard public key and shared secret"
                    .to_string(),
                default: None,
                example: Some(json!(
                    "4f5e7f1a2d3c4b5a6e7f8091a2b3c4d5e6f708192a3b4c5d6e7f8091a2b3c4d5"
                )),
                constraints: Vec::new(),
                read_only: true,
                read_only_when: None,
            },
        );
        fields.insert(
            "user_id".to_string(),
            FieldSchema {
                field_type: FieldType::String,
                required: true,
                description: "Internal privacy user identifier".to_string(),
                default: None,
                example: Some(json!("550e8400-e29b-41d4-a716-446655440000")),
                constraints: Vec::new(),
                read_only: true,
                read_only_when: None,
            },
        );
        fields.insert(
            "email".to_string(),
            FieldSchema {
                field_type: FieldType::String,
                required: true,
                description: "User email for audit and publication context".to_string(),
                default: None,
                example: Some(json!("user@example.com")),
                constraints: Vec::new(),
                read_only: false,
                read_only_when: None,
            },
        );
        fields.insert(
            "wireguard_public_key".to_string(),
            FieldSchema {
                field_type: FieldType::String,
                required: true,
                description: "WireGuard public key backing this route identity".to_string(),
                default: None,
                example: Some(json!("P8c9Kjnv4B3r6C4+J4Q6VQ2sY4bXn4XWz0P2r5s6t7U=")),
                constraints: Vec::new(),
                read_only: true,
                read_only_when: None,
            },
        );
        fields.insert(
            "assigned_ip".to_string(),
            FieldSchema {
                field_type: FieldType::String,
                required: true,
                description: "Assigned WireGuard tunnel address".to_string(),
                default: None,
                example: Some(json!("10.100.0.2/32")),
                constraints: Vec::new(),
                read_only: false,
                read_only_when: None,
            },
        );
        fields.insert(
            "selector_ip".to_string(),
            FieldSchema {
                field_type: FieldType::String,
                required: true,
                description: "Packet-visible selector used for OpenFlow matching".to_string(),
                default: None,
                example: Some(json!("10.100.0.2")),
                constraints: Vec::new(),
                read_only: false,
                read_only_when: None,
            },
        );
        fields.insert(
            "container_name".to_string(),
            FieldSchema {
                field_type: FieldType::String,
                required: false,
                description: "Associated Incus instance name".to_string(),
                default: None,
                example: Some(json!("privacy-user-550e8400")),
                constraints: Vec::new(),
                read_only: false,
                read_only_when: None,
            },
        );
        fields.insert(
            "ingress_port".to_string(),
            FieldSchema {
                field_type: FieldType::String,
                required: true,
                description: "Shared OVS ingress port for route matching".to_string(),
                default: Some(json!("ovsbr0-sock")),
                example: Some(json!("ovsbr0-sock")),
                constraints: Vec::new(),
                read_only: false,
                read_only_when: None,
            },
        );
        fields.insert(
            "next_hop".to_string(),
            FieldSchema {
                field_type: FieldType::String,
                required: true,
                description: "First logical next hop for this route".to_string(),
                default: Some(json!("gbr_wg")),
                example: Some(json!("gbr_wg")),
                constraints: Vec::new(),
                read_only: false,
                read_only_when: None,
            },
        );
        fields.insert(
            "enabled".to_string(),
            FieldSchema {
                field_type: FieldType::Boolean,
                required: true,
                description: "Whether this route should be active".to_string(),
                default: Some(json!(true)),
                example: Some(json!(true)),
                constraints: Vec::new(),
                read_only: false,
                read_only_when: None,
            },
        );
        fields.insert(
            "created_at".to_string(),
            FieldSchema {
                field_type: FieldType::String,
                required: true,
                description: "Creation timestamp".to_string(),
                default: None,
                example: Some(json!("2026-01-01T00:00:00Z")),
                constraints: Vec::new(),
                read_only: true,
                read_only_when: None,
            },
        );
        fields.insert(
            "updated_at".to_string(),
            FieldSchema {
                field_type: FieldType::String,
                required: true,
                description: "Last update timestamp".to_string(),
                default: None,
                example: Some(json!("2026-01-01T00:05:00Z")),
                constraints: Vec::new(),
                read_only: false,
                read_only_when: None,
            },
        );
        fields
    };

    use super::plugin_scaffold_helpers::{EmptyInput, method_decl_from_schemars_with_output};
    use op_state_store::SideEffect;

    #[derive(Debug, Clone, Serialize, Deserialize, schemars::JsonSchema)]
    pub struct ListRoutesOutput {
        pub routes: Vec<PrivacyRoute>,
    }
    #[derive(Debug, Clone, Serialize, Deserialize, schemars::JsonSchema)]
    pub struct DeleteRouteInput {
        pub route_id: String,
    }

    let methods = {
        let mut methods = HashMap::new();
        methods.insert(
            "list_routes".to_string(),
            method_decl_from_schemars_with_output::<EmptyInput, ListRoutesOutput>(
                "list_routes",
                SideEffect::Read,
                true,
                "privacy_routes.read",
                "obs.network.plugin.privacy-routes.routes.list@v1",
            ),
        );
        methods.insert(
            "delete_route".to_string(),
            method_decl_from_schemars_with_output::<DeleteRouteInput, ListRoutesOutput>(
                "delete_route",
                SideEffect::Mutation,
                true,
                "privacy_routes.write",
                "mut.network.plugin.privacy-routes.route.delete@v1",
            ),
        );
        methods
    };

    PluginSchema::builder("privacy_routes")
        .category("network")
        .version("1.0.0")
        .description("Per-user privacy route objects keyed by WireGuard identity")
        .dependency("wireguard")
        .dependency("privacy_router")
        .array_field(
            "routes",
            FieldType::Object(route_fields),
            true,
            "Published privacy route objects",
        )
        .methods(methods)
        .example(json!({
            "routes": [
                {
                    "name": "4f5e7f1a2d3c4b5a6e7f8091a2b3c4d5e6f708192a3b4c5d6e7f8091a2b3c4d5",
                    "route_id": "4f5e7f1a2d3c4b5a6e7f8091a2b3c4d5e6f708192a3b4c5d6e7f8091a2b3c4d5",
                    "user_id": "550e8400-e29b-41d4-a716-446655440000",
                    "email": "user@example.com",
                    "wireguard_public_key": "P8c9Kjnv4B3r6C4+J4Q6VQ2sY4bXn4XWz0P2r5s6t7U=",
                    "assigned_ip": "10.100.0.2/32",
                    "selector_ip": "10.100.0.2",
                    "container_name": "privacy-user-550e8400",
                    "ingress_port": "ovsbr0-sock",
                    "next_hop": "gbr_wg",
                    "enabled": true,
                    "created_at": "2026-01-01T00:00:00Z",
                    "updated_at": "2026-01-01T00:00:00Z"
                }
            ]
        }))
        .capability(op_state_store::CapabilityDecl {
            id: "privacy_routes.read".to_string(),
            description: "Grants: list_routes.".to_string(),
        })
        .capability(op_state_store::CapabilityDecl {
            id: "privacy_routes.write".to_string(),
            description: "Grants: delete_route.".to_string(),
        })
        .build()
}

/// Dispatch a `privacy_routes` schema method. Called from `op-grpc-bridge`'s
/// `MutationEngine::dispatch_method_call`.
pub async fn dispatch_privacy_routes_method(
    method: &str,
    args: &serde_json::Value,
) -> Result<serde_json::Value> {
    dispatch_privacy_routes_method_at(DEFAULT_PRIVACY_ROUTES_PATH, method, args).await
}

/// Isolated-owner seam used by tests and migration tooling. Production callers
/// use `dispatch_privacy_routes_method`, which remains bound to the configured
/// canonical store path.
pub async fn dispatch_privacy_routes_method_at(
    store_path: impl AsRef<Path>,
    method: &str,
    args: &serde_json::Value,
) -> Result<serde_json::Value> {
    let plugin = PrivacyRoutesPlugin::new(store_path.as_ref().to_owned());
    let _writer = STORE_WRITER.lock().await;
    match method {
        "list_routes" => {
            let state = plugin.load_store().await?;
            Ok(serde_json::json!({ "routes": state.routes }))
        }
        "delete_route" => {
            let route_id = args
                .get("route_id")
                .and_then(|v| v.as_str())
                .ok_or_else(|| anyhow::anyhow!("route_id is required"))?;
            let mut state = plugin.load_store().await?;
            let before = state.routes.len();
            state.routes.retain(|r| r.route_id != route_id);
            anyhow::ensure!(
                state.routes.len() != before,
                "privacy route {route_id} does not exist"
            );
            plugin.save_store(&state).await?;
            Ok(serde_json::json!({ "routes": state.routes }))
        }
        other => Err(anyhow::anyhow!("unknown privacy_routes method: {}", other)),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    fn route(route_id: &str, name: &str) -> PrivacyRoute {
        PrivacyRoute {
            name: name.to_owned(),
            route_id: route_id.to_owned(),
            user_id: format!("user-{name}"),
            email: format!("{name}@example.test"),
            wireguard_public_key: format!("key-{name}"),
            assigned_ip: format!("10.100.0.{name}/32"),
            selector_ip: format!("10.100.0.{name}"),
            container_name: Some(format!("privacy-{name}")),
            ingress_port: format!("port-{name}"),
            next_hop: "gbr_wg".to_owned(),
            enabled: true,
            created_at: "2026-01-01T00:00:00Z".to_owned(),
            updated_at: "2026-01-01T00:00:00Z".to_owned(),
        }
    }

    #[tokio::test]
    async fn list_and_delete_routes_use_isolated_owner_and_read_back_siblings() {
        let directory = tempfile::tempdir().unwrap();
        let store = directory.path().join("privacy-routes.json");
        let initial = PrivacyRoutesState {
            routes: vec![route("route-b", "2"), route("route-a", "1")],
        };
        tokio::fs::write(&store, serde_json::to_vec(&initial).unwrap())
            .await
            .unwrap();

        let listed = dispatch_privacy_routes_method_at(&store, "list_routes", &json!({}))
            .await
            .unwrap();
        assert_eq!(listed["routes"][0]["route_id"], "route-a");
        assert_eq!(listed["routes"][1]["route_id"], "route-b");

        let deleted = dispatch_privacy_routes_method_at(
            &store,
            "delete_route",
            &json!({"route_id":"route-a"}),
        )
        .await
        .unwrap();
        assert_eq!(deleted["routes"].as_array().unwrap().len(), 1);
        assert_eq!(deleted["routes"][0]["route_id"], "route-b");

        let readback = dispatch_privacy_routes_method_at(&store, "list_routes", &json!({}))
            .await
            .unwrap();
        assert_eq!(readback["routes"], deleted["routes"]);
        assert!(
            readback["routes"]
                .as_array()
                .unwrap()
                .iter()
                .all(|entry| entry["route_id"] != "route-a")
        );

        assert!(
            dispatch_privacy_routes_method_at(
                &store,
                "delete_route",
                &json!({"route_id":"route-a"}),
            )
            .await
            .is_err()
        );
        assert!(
            dispatch_privacy_routes_method_at(&store, "delete_route", &json!({}))
                .await
                .is_err()
        );
    }

    #[tokio::test]
    async fn list_routes_distinguishes_missing_store_from_invalid_or_unreadable_store() {
        let directory = tempfile::tempdir().unwrap();
        let missing = directory.path().join("missing.json");
        let empty = dispatch_privacy_routes_method_at(&missing, "list_routes", &json!({}))
            .await
            .unwrap();
        assert_eq!(empty["routes"], json!([]));

        let invalid = directory.path().join("invalid.json");
        tokio::fs::write(&invalid, b"not-json").await.unwrap();
        assert!(
            dispatch_privacy_routes_method_at(&invalid, "list_routes", &json!({}))
                .await
                .is_err()
        );

        let unreadable = directory.path().join("directory");
        tokio::fs::create_dir(&unreadable).await.unwrap();
        assert!(
            dispatch_privacy_routes_method_at(&unreadable, "list_routes", &json!({}))
                .await
                .is_err()
        );
    }

    #[tokio::test]
    async fn concurrent_deletes_do_not_restore_removed_routes_and_checkpoint_has_real_state() {
        let directory = tempfile::tempdir().unwrap();
        let store = directory.path().join("privacy-routes.json");
        let plugin = PrivacyRoutesPlugin::new(&store);
        let initial = PrivacyRoutesState {
            routes: vec![route("a", "1"), route("b", "2"), route("c", "3")],
        };
        plugin.save_store(&initial).await.unwrap();
        let checkpoint = plugin.create_checkpoint().await.unwrap();
        let expected = simd_json::serde::to_owned_value(&initial).unwrap();
        assert_eq!(checkpoint.state_snapshot, expected);
        let a = json!({"route_id":"a"});
        let b = json!({"route_id":"b"});
        let (a, b) = tokio::join!(
            dispatch_privacy_routes_method_at(&store, "delete_route", &a),
            dispatch_privacy_routes_method_at(&store, "delete_route", &b),
        );
        a.unwrap();
        b.unwrap();
        assert_eq!(
            plugin.load_store().await.unwrap().routes,
            vec![route("c", "3")]
        );
        assert!(!plugin.verify_state(&expected).await.unwrap());
        plugin.rollback(&checkpoint).await.unwrap();
        assert!(plugin.verify_state(&expected).await.unwrap());
        use std::os::unix::fs::PermissionsExt;
        assert_eq!(
            std::fs::metadata(&store).unwrap().permissions().mode() & 0o777,
            0o600
        );
    }
}

// Self-registration: the plugin registry discovers this via inventory
// (single source of the catalog; no central dispatch list).
inventory::submit! {
    crate::default_registry::PluginReg::new("privacy_routes", |_ctx| std::sync::Arc::new(PrivacyRoutesPlugin::default()))
}

// Source-owned Jev field context. Candidate classifications require review.
inventory::submit! {
    op_blob::field_context::PluginFieldContexts {
        plugin_id: "privacy_routes",
        contract_sha256: "3785a50a503932e879192818c5e268992fec7f7f1aa4950c774d83c260831fd0",
        annotations_json: r####"{
"group#8c8dd83d6acd688e25e8414fca40b251010b007c17e1e9b170e090d06e1bd1a1":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"8c8dd83d6acd688e25e8414fca40b251010b007c17e1e9b170e090d06e1bd1a1","unstructured":"yes","targets":["method_result:delete_route#/methods/delete_route/returns/$defs/PrivacyRoute/properties/name","method_result:list_routes#/methods/list_routes/returns/$defs/PrivacyRoute/properties/name"]},
"group#3d2acf29fc59521d64b87d0e42b6f6de3b4b4a149cc19e950e1c20b53137c55d":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"identifier","source_fingerprint":"3d2acf29fc59521d64b87d0e42b6f6de3b4b4a149cc19e950e1c20b53137c55d","unstructured":"yes","targets":["method_result:delete_route#/methods/delete_route/returns/$defs/PrivacyRoute/properties/route_id","method_result:list_routes#/methods/list_routes/returns/$defs/PrivacyRoute/properties/route_id"]},
"group#e2ecc3409d6ebe193d1862628049dd99e559ea64f5fce484bbcdafaf694c0166":{"direct_pii":"yes","domain":"unresolved","evidence":[{"chunk_id":"chk_ver_f22e7af6a63b7e63846c6dd2_structured-v2_11060","chunk_sha256":"c8e364a3ebc7533d12c1d618245c6dc29bf8cda59534da5ce311b4e11dbf70f0","source_sha256":"81cf2de45ede9aef3de7ce09d65ea9d32f662c483bbf916f6e346292b22f7763","source_uri":"https://raw.githubusercontent.com/usnistgov/oscal-content/refs/tags/v1.3.0/nist.gov/SP800-53/rev5/json/NIST_SP-800-53_rev5_catalog.json","version_id":"ver_f22e7af6a63b7e63846c6dd2"}],"evidence_sufficient":"yes","linkable_pii":"yes","model":"jev-1.16.0","proprietary_ip":"no","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"no","semantic_role":"identity","source_fingerprint":"e2ecc3409d6ebe193d1862628049dd99e559ea64f5fce484bbcdafaf694c0166","unstructured":"yes","targets":["method_result:delete_route#/methods/delete_route/returns/$defs/PrivacyRoute/properties/user_id","method_result:list_routes#/methods/list_routes/returns/$defs/PrivacyRoute/properties/user_id"]},
"group#c0d4a25e0772b1b0239bdf31de04270df5c39235f05b092b201956372b419f46":{"direct_pii":"yes","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"yes","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"identity","source_fingerprint":"c0d4a25e0772b1b0239bdf31de04270df5c39235f05b092b201956372b419f46","unstructured":"yes","targets":["method_result:delete_route#/methods/delete_route/returns/$defs/PrivacyRoute/properties/email","method_result:list_routes#/methods/list_routes/returns/$defs/PrivacyRoute/properties/email"]},
"group#aeefdac64c509c70acd666e99f342bf6cbdbb81248a5f1925244d7fca7a0f36d":{"direct_pii":"no","domain":"network","evidence":[{"chunk_id":"chk_ver_f22e7af6a63b7e63846c6dd2_structured-v2_11060","chunk_sha256":"c8e364a3ebc7533d12c1d618245c6dc29bf8cda59534da5ce311b4e11dbf70f0","source_sha256":"81cf2de45ede9aef3de7ce09d65ea9d32f662c483bbf916f6e346292b22f7763","source_uri":"https://raw.githubusercontent.com/usnistgov/oscal-content/refs/tags/v1.3.0/nist.gov/SP800-53/rev5/json/NIST_SP-800-53_rev5_catalog.json","version_id":"ver_f22e7af6a63b7e63846c6dd2"}],"evidence_sufficient":"yes","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"no","restricted":"no","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"no","semantic_role":"unresolved","source_fingerprint":"aeefdac64c509c70acd666e99f342bf6cbdbb81248a5f1925244d7fca7a0f36d","unstructured":"yes","targets":["method_result:delete_route#/methods/delete_route/returns/$defs/PrivacyRoute/properties/wireguard_public_key","method_result:list_routes#/methods/list_routes/returns/$defs/PrivacyRoute/properties/wireguard_public_key"]},
"group#9507d2d5bff1971efe3a881b06edbbe0be055c2c19731c4ff8913544076b62ce":{"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"9507d2d5bff1971efe3a881b06edbbe0be055c2c19731c4ff8913544076b62ce","unstructured":"yes","targets":["method_result:delete_route#/methods/delete_route/returns/$defs/PrivacyRoute/properties/assigned_ip","method_result:list_routes#/methods/list_routes/returns/$defs/PrivacyRoute/properties/assigned_ip"]},
"group#8e544f2417068c46db75ff38afa4755d86247ce68a06378cf27c95b6b8bc88ef":{"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"8e544f2417068c46db75ff38afa4755d86247ce68a06378cf27c95b6b8bc88ef","unstructured":"yes","targets":["method_result:delete_route#/methods/delete_route/returns/$defs/PrivacyRoute/properties/selector_ip","method_result:list_routes#/methods/list_routes/returns/$defs/PrivacyRoute/properties/selector_ip"]},
"group#b79a5ff40d63ead51c903126685d21081b310bbca396f1ae363e7bfc266ef315":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"b79a5ff40d63ead51c903126685d21081b310bbca396f1ae363e7bfc266ef315","unstructured":"yes","targets":["method_result:delete_route#/methods/delete_route/returns/$defs/PrivacyRoute/properties/container_name","method_result:list_routes#/methods/list_routes/returns/$defs/PrivacyRoute/properties/container_name"]},
"group#271fe081224d79ae81c5bf9c05eb8e33620cefb450b3061768d187b63273df4f":{"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"configuration","source_fingerprint":"271fe081224d79ae81c5bf9c05eb8e33620cefb450b3061768d187b63273df4f","unstructured":"yes","targets":["method_result:delete_route#/methods/delete_route/returns/$defs/PrivacyRoute/properties/ingress_port","method_result:list_routes#/methods/list_routes/returns/$defs/PrivacyRoute/properties/ingress_port"]},
"group#a9ad68f06bf130de043a01bd08d78070200406decdfdc191d70750929aae9d36":{"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"a9ad68f06bf130de043a01bd08d78070200406decdfdc191d70750929aae9d36","unstructured":"yes","targets":["method_result:delete_route#/methods/delete_route/returns/$defs/PrivacyRoute/properties/next_hop","method_result:list_routes#/methods/list_routes/returns/$defs/PrivacyRoute/properties/next_hop"]},
"group#b7e1dfc5582843a20c259d40aad5140e66c552319c3784f01ba725f40abe70ad":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"b7e1dfc5582843a20c259d40aad5140e66c552319c3784f01ba725f40abe70ad","unstructured":"no","targets":["method_result:delete_route#/methods/delete_route/returns/$defs/PrivacyRoute/properties/enabled","method_result:list_routes#/methods/list_routes/returns/$defs/PrivacyRoute/properties/enabled"]},
"group#78d3620b44aa5035db77ebab9749edfee6d0f06945be912a0d542940136a7525":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"time","source_fingerprint":"78d3620b44aa5035db77ebab9749edfee6d0f06945be912a0d542940136a7525","unstructured":"yes","targets":["method_result:delete_route#/methods/delete_route/returns/$defs/PrivacyRoute/properties/created_at","method_result:list_routes#/methods/list_routes/returns/$defs/PrivacyRoute/properties/created_at"]},
"group#3d1005e727da4324915d0320ab92840b27a2ecd9e65f576231e7e910bbc34d9b":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"time","source_fingerprint":"3d1005e727da4324915d0320ab92840b27a2ecd9e65f576231e7e910bbc34d9b","unstructured":"yes","targets":["method_result:delete_route#/methods/delete_route/returns/$defs/PrivacyRoute/properties/updated_at","method_result:list_routes#/methods/list_routes/returns/$defs/PrivacyRoute/properties/updated_at"]},
"group#7a62662c94826d8102765c218261a32bd8fb35c4020e2dd0e0571bad6b5a3006":{"direct_pii":"no","domain":"unresolved","evidence":[{"chunk_id":"chk_ver_f6780474c73e60d4cb3c9aa6_structured-v3_106","chunk_sha256":"1299269ea94776efcdfb12941fbc444a687e582262e03760569ec1d192d19217","source_sha256":"6bc872788f9237e3687e3434353a233b71ed54d7092ab4502f2dab56d1855ad6","source_uri":"https://pages.nist.gov/OSCAL-Reference/models/v1.2.3/mapping/json-reference/","version_id":"ver_f6780474c73e60d4cb3c9aa6"}],"evidence_sufficient":"yes","linkable_pii":"no","model":"jev-1.16.0","proprietary_ip":"no","restricted":"no","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"no","semantic_role":"identifier","source_fingerprint":"7a62662c94826d8102765c218261a32bd8fb35c4020e2dd0e0571bad6b5a3006","unstructured":"yes","targets":["state#/fields/routes/field_type/array/object/name"]},
"group#be4bdb914ca7a89241f25fe44256949fdc8cb91d51facc592a1f08a32f97201c":{"direct_pii":"no","domain":"unresolved","evidence":[{"chunk_id":"chk_ver_f22e7af6a63b7e63846c6dd2_structured-v2_4724","chunk_sha256":"dd83c1634659029a270ca483a69f985ee0b5615c0222172cf6bd8440ab17895c","source_sha256":"81cf2de45ede9aef3de7ce09d65ea9d32f662c483bbf916f6e346292b22f7763","source_uri":"https://raw.githubusercontent.com/usnistgov/oscal-content/refs/tags/v1.3.0/nist.gov/SP800-53/rev5/json/NIST_SP-800-53_rev5_catalog.json","version_id":"ver_f22e7af6a63b7e63846c6dd2"}],"evidence_sufficient":"yes","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"no","restricted":"no","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"no","semantic_role":"identifier","source_fingerprint":"be4bdb914ca7a89241f25fe44256949fdc8cb91d51facc592a1f08a32f97201c","unstructured":"yes","targets":["state#/fields/routes/field_type/array/object/route_id"]},
"group#a40306465d99e9fd0b26c90cf1bb44b6fb0255a9794b64d2ca0ac83c085f841d":{"direct_pii":"unresolved","domain":"privacy_compliance","evidence":[{"chunk_id":"chk_ver_f22e7af6a63b7e63846c6dd2_structured-v2_1236","chunk_sha256":"8244dd360178eadb1033f69ed547774c03c456e12a9acad8bdfcf0818413b8f9","source_sha256":"81cf2de45ede9aef3de7ce09d65ea9d32f662c483bbf916f6e346292b22f7763","source_uri":"https://raw.githubusercontent.com/usnistgov/oscal-content/refs/tags/v1.3.0/nist.gov/SP800-53/rev5/json/NIST_SP-800-53_rev5_catalog.json","version_id":"ver_f22e7af6a63b7e63846c6dd2"}],"evidence_sufficient":"yes","linkable_pii":"yes","model":"jev-1.16.0","proprietary_ip":"no","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"no","semantic_role":"identity","source_fingerprint":"a40306465d99e9fd0b26c90cf1bb44b6fb0255a9794b64d2ca0ac83c085f841d","unstructured":"yes","targets":["state#/fields/routes/field_type/array/object/user_id"]},
"group#17e096af0b35b48276fa3e68f69fe509f183248bf39465b11109bf999552199a":{"direct_pii":"yes","domain":"unresolved","evidence":[{"chunk_id":"chk_ver_ea67b73902df68053fc810de_structured-v3_3","chunk_sha256":"54a165d85aef51b80057d3944ecf09449d9d782b6a0ba7c5c00a02b41bdac1ba","source_sha256":"1eca2bb40dd3e1a9e30293e24f56bb78c2472605001d918d280d293132fd5b2e","source_uri":"https://raw.githubusercontent.com/oscal-compass/compliance-trestle-demos/55275d2e5b29d672c74d78eefecfd53d2d46d6d5/ssp_author_demo/test_system/au/au-3.md","version_id":"ver_ea67b73902df68053fc810de"}],"evidence_sufficient":"yes","linkable_pii":"yes","model":"jev-1.16.0","proprietary_ip":"no","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"no","semantic_role":"identity","source_fingerprint":"17e096af0b35b48276fa3e68f69fe509f183248bf39465b11109bf999552199a","unstructured":"yes","targets":["state#/fields/routes/field_type/array/object/email"]},
"group#0f8d38f3c1c7f7b2c618032893ed21f2a76cd8b273d031f5ee9909fb8ce24282":{"direct_pii":"no","domain":"unresolved","evidence":[{"chunk_id":"chk_ver_f22e7af6a63b7e63846c6dd2_structured-v2_4730","chunk_sha256":"e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855","source_sha256":"81cf2de45ede9aef3de7ce09d65ea9d32f662c483bbf916f6e346292b22f7763","source_uri":"https://raw.githubusercontent.com/usnistgov/oscal-content/refs/tags/v1.3.0/nist.gov/SP800-53/rev5/json/NIST_SP-800-53_rev5_catalog.json","version_id":"ver_f22e7af6a63b7e63846c6dd2"}],"evidence_sufficient":"yes","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"no","restricted":"no","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"no","semantic_role":"unresolved","source_fingerprint":"0f8d38f3c1c7f7b2c618032893ed21f2a76cd8b273d031f5ee9909fb8ce24282","unstructured":"yes","targets":["state#/fields/routes/field_type/array/object/wireguard_public_key"]},
"group#5396c2dd34294af3cbd74a95bfa83999af958faa4c662c0f8e8af164228fad8f":{"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"5396c2dd34294af3cbd74a95bfa83999af958faa4c662c0f8e8af164228fad8f","unstructured":"yes","targets":["state#/fields/routes/field_type/array/object/assigned_ip"]},
"group#c0aab7699f63509c2945f7c38939b735a0b9d83dc22c519d006cd94112e79850":{"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"c0aab7699f63509c2945f7c38939b735a0b9d83dc22c519d006cd94112e79850","unstructured":"yes","targets":["state#/fields/routes/field_type/array/object/selector_ip"]},
"group#d129c241721b092047f89a592359d9d51d524aa6e25fd1659a930d7bb552c956":{"direct_pii":"unresolved","domain":"compute","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"d129c241721b092047f89a592359d9d51d524aa6e25fd1659a930d7bb552c956","unstructured":"yes","targets":["state#/fields/routes/field_type/array/object/container_name"]},
"group#168292e603820bb187cace732a1dd174144cfa26b5ba62411036424cc869d1d8":{"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"configuration","source_fingerprint":"168292e603820bb187cace732a1dd174144cfa26b5ba62411036424cc869d1d8","unstructured":"yes","targets":["state#/fields/routes/field_type/array/object/ingress_port"]},
"group#81429eda42437485af9a310cf26a494f8e1b576b91517286dc376e321741c19c":{"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"81429eda42437485af9a310cf26a494f8e1b576b91517286dc376e321741c19c","unstructured":"yes","targets":["state#/fields/routes/field_type/array/object/next_hop"]},
"group#3e664ba3f1bf8ed2627043247c46df40142e03ae09e34c9abd4faea25cca420c":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"configuration","source_fingerprint":"3e664ba3f1bf8ed2627043247c46df40142e03ae09e34c9abd4faea25cca420c","unstructured":"no","targets":["state#/fields/routes/field_type/array/object/enabled"]},
"group#09e62029ce2b0d803ed9d5c373ca51225e8ff1bdc79c9678847a64135c81fe3a":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"time","source_fingerprint":"09e62029ce2b0d803ed9d5c373ca51225e8ff1bdc79c9678847a64135c81fe3a","unstructured":"yes","targets":["state#/fields/routes/field_type/array/object/created_at"]},
"group#b238eb1fb842507f6ab2d9cf4edbbd96180f44fb67ab8dbcf0ae9ccc9d0040b1":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"time","source_fingerprint":"b238eb1fb842507f6ab2d9cf4edbbd96180f44fb67ab8dbcf0ae9ccc9d0040b1","unstructured":"yes","targets":["state#/fields/routes/field_type/array/object/updated_at"]},
"group#b29bad5e6a3506b1d91a5495aa42389c57c8633ad0ef56d33263a8dfc8244f9f":{"direct_pii":"unresolved","domain":"privacy_compliance","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"container","source_fingerprint":"b29bad5e6a3506b1d91a5495aa42389c57c8633ad0ef56d33263a8dfc8244f9f","unstructured":"yes","targets":["state#/fields/routes"]},
"group#a6ae6abf9bea46c141cfa418e40668de87a3092d159e6b2e70594df12553572b":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"container","source_fingerprint":"a6ae6abf9bea46c141cfa418e40668de87a3092d159e6b2e70594df12553572b","unstructured":"yes","targets":["state#/fields/routes/field_type/array"]},
"group#4e7354fb6df935279b3122a4d8e4f3422c68b9d5c8dc78fa958b9c2a2f9632f3":{"direct_pii":"unresolved","domain":"privacy_compliance","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"container","source_fingerprint":"4e7354fb6df935279b3122a4d8e4f3422c68b9d5c8dc78fa958b9c2a2f9632f3","unstructured":"unresolved","targets":["method_input:delete_route#/methods/delete_route/args"]},
"group#5db9953fc715c6728fbca59010b4e8cd703377b190ff7b0184028a7c31d2d0ca":{"direct_pii":"unresolved","domain":"privacy_compliance","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"5db9953fc715c6728fbca59010b4e8cd703377b190ff7b0184028a7c31d2d0ca","unstructured":"yes","targets":["method_input:delete_route#/methods/delete_route/args/properties/route_id"]},
"group#774e1f6683713cfed250a2b12a6f85fbd9c2af521abd6d8bec3e242ad66a7dfa":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"container","source_fingerprint":"774e1f6683713cfed250a2b12a6f85fbd9c2af521abd6d8bec3e242ad66a7dfa","unstructured":"unresolved","targets":["method_result:delete_route#/methods/delete_route/returns"]},
"group#492debb5eae7ad041513d9a2791fa43c50af471c0671147830c56fa7344412d8":{"direct_pii":"unresolved","domain":"privacy_compliance","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"492debb5eae7ad041513d9a2791fa43c50af471c0671147830c56fa7344412d8","unstructured":"yes","targets":["method_result:delete_route#/methods/delete_route/returns/$defs/PrivacyRoute","method_result:list_routes#/methods/list_routes/returns/$defs/PrivacyRoute"]},
"group#2895ca62da23b917635ac4f942ceed5153b09248ca1b076ce4c32aa3dc7090e7":{"direct_pii":"unresolved","domain":"privacy_compliance","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"container","source_fingerprint":"2895ca62da23b917635ac4f942ceed5153b09248ca1b076ce4c32aa3dc7090e7","unstructured":"yes","targets":["method_result:delete_route#/methods/delete_route/returns/properties/routes"]},
"group#9b06283582675cbd2052e59aadf65360c5991b4ed2b0c61c97072b862e9616ff":{"direct_pii":"unresolved","domain":"privacy_compliance","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"9b06283582675cbd2052e59aadf65360c5991b4ed2b0c61c97072b862e9616ff","unstructured":"yes","targets":["method_result:delete_route#/methods/delete_route/returns/properties/routes/items"]},
"group#81141d04b92b3038d98d4cb86619f9483ea6b028974261cab88fe7346740ded5":{"direct_pii":"unresolved","domain":"privacy_compliance","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"81141d04b92b3038d98d4cb86619f9483ea6b028974261cab88fe7346740ded5","unstructured":"yes","targets":["method_input:list_routes#/methods/list_routes/args"]},
"group#dc183e7214d97fd968e8f411b80c675ff5a4325d72f6501f15056f4ddacfe1c3":{"direct_pii":"unresolved","domain":"privacy_compliance","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"container","source_fingerprint":"dc183e7214d97fd968e8f411b80c675ff5a4325d72f6501f15056f4ddacfe1c3","unstructured":"yes","targets":["method_result:list_routes#/methods/list_routes/returns"]},
"group#bb19279685be809bff84f64ccaee6afdfc76dfa55f89f05af07580b9cca343b4":{"direct_pii":"unresolved","domain":"privacy_compliance","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"container","source_fingerprint":"bb19279685be809bff84f64ccaee6afdfc76dfa55f89f05af07580b9cca343b4","unstructured":"yes","targets":["method_result:list_routes#/methods/list_routes/returns/properties/routes"]},
"group#d05354f6255c5dca535f144392067bc0d76e0290a31905a17c429884ade9706b":{"direct_pii":"unresolved","domain":"privacy_compliance","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"d05354f6255c5dca535f144392067bc0d76e0290a31905a17c429884ade9706b","unstructured":"yes","targets":["method_result:list_routes#/methods/list_routes/returns/properties/routes/items"]}
}"####,
    }
}
// End source-owned Jev field context.
