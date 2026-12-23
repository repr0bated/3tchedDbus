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
    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":470,"context":"infrastructure","ip":[40,960],"pii":[790,700]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"38031dc3d9d64cdda00e929a77d3f93e662c01ba67729aaf8e3b4127a94d7f28","unstructured":"yes"} */ pub name: String,
    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":570,"context":"infrastructure","ip":[20,990],"pii":[300,710]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"identifier","source_fingerprint":"36b5bb368a3401e216a33779ffcaac154bbc9a7cd4e3a441a25dd91bd3d9af45","unstructured":"yes"} */ pub route_id: String,
    /* x-3tched-field-context: {"direct_pii":"yes","domain":"unresolved","evidence":[{"chunk_id":"chk_ver_f22e7af6a63b7e63846c6dd2_structured-v2_11060","chunk_sha256":"c8e364a3ebc7533d12c1d618245c6dc29bf8cda59534da5ce311b4e11dbf70f0","source_sha256":"81cf2de45ede9aef3de7ce09d65ea9d32f662c483bbf916f6e346292b22f7763","source_uri":"https://raw.githubusercontent.com/usnistgov/oscal-content/refs/tags/v1.3.0/nist.gov/SP800-53/rev5/json/NIST_SP-800-53_rev5_catalog.json","version_id":"ver_f22e7af6a63b7e63846c6dd2"}],"evidence_sufficient":"yes","linkable_pii":"yes","model":"jev-1.16.0","proprietary_ip":"no","restricted":"unresolved","review_required":true,"routing":{"confidence":590,"context":"identity_access"},"rubric":"field-context-grounded-v3-shared","secret":"no","semantic_role":"identity","source_fingerprint":"71ffd3fab8e8431ed8505e4b33a75042ae7af65a2edc1200e20a958b5149da2f","unstructured":"yes"} */ pub user_id: String,
    /* x-3tched-field-context: {"direct_pii":"yes","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"yes","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":520,"context":"identity_access","ip":[0,1000]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"identity","source_fingerprint":"506054b33c714aa4f4ac5d32d66b861e0b341f4f492540f034beb58e70950be8","unstructured":"yes"} */ pub email: String,
    /* x-3tched-field-context: {"direct_pii":"no","domain":"network","evidence":[{"chunk_id":"chk_ver_f22e7af6a63b7e63846c6dd2_structured-v2_11060","chunk_sha256":"c8e364a3ebc7533d12c1d618245c6dc29bf8cda59534da5ce311b4e11dbf70f0","source_sha256":"81cf2de45ede9aef3de7ce09d65ea9d32f662c483bbf916f6e346292b22f7763","source_uri":"https://raw.githubusercontent.com/usnistgov/oscal-content/refs/tags/v1.3.0/nist.gov/SP800-53/rev5/json/NIST_SP-800-53_rev5_catalog.json","version_id":"ver_f22e7af6a63b7e63846c6dd2"}],"evidence_sufficient":"yes","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"no","restricted":"no","review_required":true,"routing":{"confidence":440,"context":"infrastructure","pii":[1270,370]},"rubric":"field-context-grounded-v3-shared","secret":"no","semantic_role":"unresolved","source_fingerprint":"6fc18efe918e838486c0cb3e28fd3dac0e057c9c30d713d5ef7fe58f052669b4","unstructured":"yes"} */ pub wireguard_public_key: String,
    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":930,"context":"infrastructure","ip":[10,990],"pii":[560,440]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"a1564e9c3bb894f2e74a8062bf40a5612e6e1d61aae18b9e7c45a01cb6c81077","unstructured":"yes"} */ pub assigned_ip: String,
    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":930,"context":"infrastructure","ip":[20,980],"pii":[330,670]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"d68fa32aa38ee901c31b7c7e78ac9f104ab371bdc668f33db479d9f084ca3707","unstructured":"yes"} */ pub selector_ip: String,
    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":840,"context":"infrastructure","ip":[10,990],"pii":[390,590]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"b9ed21d5fb7842d4f6a45f3c87d2f2d4a8846c442cbaf33444e4d4e4ba3294f9","unstructured":"yes"} */ #[serde(default, skip_serializing_if = "Option::is_none")]
    pub container_name: Option<String>,
    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":960,"context":"infrastructure","ip":[0,1000],"pii":[60,950]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"configuration","source_fingerprint":"82a4009958151157bae88a207d2753b1691c138cfbff68b0d69b3119d2ac6f26","unstructured":"yes"} */ pub ingress_port: String,
    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":960,"context":"infrastructure","ip":[20,980],"pii":[110,910]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"93283cfd670a9f9aba888e5a14452523874638f1843a7cf4a27f70cf0c35376b","unstructured":"yes"} */ pub next_hop: String,
    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":880,"context":"infrastructure","ip":[0,1000],"pii":[80,930]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"7df63a51609f7df637cffaa42dd9423995ae60dacea68d4f42819be13d2140c0","unstructured":"no"} */ pub enabled: bool,
    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":530,"context":"structural_metadata","ip":[0,1000],"pii":[210,800]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"time","source_fingerprint":"882af55b803285fc20162ded085938f10c108135839d826fcce2fe3981736404","unstructured":"yes"} */ pub created_at: String,
    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":560,"context":"structural_metadata","ip":[0,1000],"pii":[130,870]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"time","source_fingerprint":"5474a0faa34b6f838da684713627a9218ebc6dee2d7ef1e6e553479913db0c6b","unstructured":"yes"} */ pub updated_at: String,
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
"group#38031dc3d9d64cdda00e929a77d3f93e662c01ba67729aaf8e3b4127a94d7f28":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":470,"context":"infrastructure","ip":[40,960],"pii":[790,700]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"38031dc3d9d64cdda00e929a77d3f93e662c01ba67729aaf8e3b4127a94d7f28","unstructured":"yes","targets":["method_result:delete_route#/methods/delete_route/returns/$defs/PrivacyRoute/properties/name","method_result:list_routes#/methods/list_routes/returns/$defs/PrivacyRoute/properties/name"]},
"group#36b5bb368a3401e216a33779ffcaac154bbc9a7cd4e3a441a25dd91bd3d9af45":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":570,"context":"infrastructure","ip":[20,990],"pii":[300,710]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"identifier","source_fingerprint":"36b5bb368a3401e216a33779ffcaac154bbc9a7cd4e3a441a25dd91bd3d9af45","unstructured":"yes","targets":["method_result:delete_route#/methods/delete_route/returns/$defs/PrivacyRoute/properties/route_id","method_result:list_routes#/methods/list_routes/returns/$defs/PrivacyRoute/properties/route_id"]},
"group#71ffd3fab8e8431ed8505e4b33a75042ae7af65a2edc1200e20a958b5149da2f":{"direct_pii":"yes","domain":"unresolved","evidence":[{"chunk_id":"chk_ver_f22e7af6a63b7e63846c6dd2_structured-v2_11060","chunk_sha256":"c8e364a3ebc7533d12c1d618245c6dc29bf8cda59534da5ce311b4e11dbf70f0","source_sha256":"81cf2de45ede9aef3de7ce09d65ea9d32f662c483bbf916f6e346292b22f7763","source_uri":"https://raw.githubusercontent.com/usnistgov/oscal-content/refs/tags/v1.3.0/nist.gov/SP800-53/rev5/json/NIST_SP-800-53_rev5_catalog.json","version_id":"ver_f22e7af6a63b7e63846c6dd2"}],"evidence_sufficient":"yes","linkable_pii":"yes","model":"jev-1.16.0","proprietary_ip":"no","restricted":"unresolved","review_required":true,"routing":{"confidence":590,"context":"identity_access"},"rubric":"field-context-grounded-v3-shared","secret":"no","semantic_role":"identity","source_fingerprint":"71ffd3fab8e8431ed8505e4b33a75042ae7af65a2edc1200e20a958b5149da2f","unstructured":"yes","targets":["method_result:delete_route#/methods/delete_route/returns/$defs/PrivacyRoute/properties/user_id","method_result:list_routes#/methods/list_routes/returns/$defs/PrivacyRoute/properties/user_id"]},
"group#506054b33c714aa4f4ac5d32d66b861e0b341f4f492540f034beb58e70950be8":{"direct_pii":"yes","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"yes","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":520,"context":"identity_access","ip":[0,1000]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"identity","source_fingerprint":"506054b33c714aa4f4ac5d32d66b861e0b341f4f492540f034beb58e70950be8","unstructured":"yes","targets":["method_result:delete_route#/methods/delete_route/returns/$defs/PrivacyRoute/properties/email","method_result:list_routes#/methods/list_routes/returns/$defs/PrivacyRoute/properties/email"]},
"group#6fc18efe918e838486c0cb3e28fd3dac0e057c9c30d713d5ef7fe58f052669b4":{"direct_pii":"no","domain":"network","evidence":[{"chunk_id":"chk_ver_f22e7af6a63b7e63846c6dd2_structured-v2_11060","chunk_sha256":"c8e364a3ebc7533d12c1d618245c6dc29bf8cda59534da5ce311b4e11dbf70f0","source_sha256":"81cf2de45ede9aef3de7ce09d65ea9d32f662c483bbf916f6e346292b22f7763","source_uri":"https://raw.githubusercontent.com/usnistgov/oscal-content/refs/tags/v1.3.0/nist.gov/SP800-53/rev5/json/NIST_SP-800-53_rev5_catalog.json","version_id":"ver_f22e7af6a63b7e63846c6dd2"}],"evidence_sufficient":"yes","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"no","restricted":"no","review_required":true,"routing":{"confidence":440,"context":"infrastructure","pii":[1270,370]},"rubric":"field-context-grounded-v3-shared","secret":"no","semantic_role":"unresolved","source_fingerprint":"6fc18efe918e838486c0cb3e28fd3dac0e057c9c30d713d5ef7fe58f052669b4","unstructured":"yes","targets":["method_result:delete_route#/methods/delete_route/returns/$defs/PrivacyRoute/properties/wireguard_public_key","method_result:list_routes#/methods/list_routes/returns/$defs/PrivacyRoute/properties/wireguard_public_key"]},
"group#a1564e9c3bb894f2e74a8062bf40a5612e6e1d61aae18b9e7c45a01cb6c81077":{"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":930,"context":"infrastructure","ip":[10,990],"pii":[560,440]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"a1564e9c3bb894f2e74a8062bf40a5612e6e1d61aae18b9e7c45a01cb6c81077","unstructured":"yes","targets":["method_result:delete_route#/methods/delete_route/returns/$defs/PrivacyRoute/properties/assigned_ip","method_result:list_routes#/methods/list_routes/returns/$defs/PrivacyRoute/properties/assigned_ip"]},
"group#d68fa32aa38ee901c31b7c7e78ac9f104ab371bdc668f33db479d9f084ca3707":{"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":930,"context":"infrastructure","ip":[20,980],"pii":[330,670]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"d68fa32aa38ee901c31b7c7e78ac9f104ab371bdc668f33db479d9f084ca3707","unstructured":"yes","targets":["method_result:delete_route#/methods/delete_route/returns/$defs/PrivacyRoute/properties/selector_ip","method_result:list_routes#/methods/list_routes/returns/$defs/PrivacyRoute/properties/selector_ip"]},
"group#b9ed21d5fb7842d4f6a45f3c87d2f2d4a8846c442cbaf33444e4d4e4ba3294f9":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":840,"context":"infrastructure","ip":[10,990],"pii":[390,590]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"b9ed21d5fb7842d4f6a45f3c87d2f2d4a8846c442cbaf33444e4d4e4ba3294f9","unstructured":"yes","targets":["method_result:delete_route#/methods/delete_route/returns/$defs/PrivacyRoute/properties/container_name","method_result:list_routes#/methods/list_routes/returns/$defs/PrivacyRoute/properties/container_name"]},
"group#82a4009958151157bae88a207d2753b1691c138cfbff68b0d69b3119d2ac6f26":{"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":960,"context":"infrastructure","ip":[0,1000],"pii":[60,950]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"configuration","source_fingerprint":"82a4009958151157bae88a207d2753b1691c138cfbff68b0d69b3119d2ac6f26","unstructured":"yes","targets":["method_result:delete_route#/methods/delete_route/returns/$defs/PrivacyRoute/properties/ingress_port","method_result:list_routes#/methods/list_routes/returns/$defs/PrivacyRoute/properties/ingress_port"]},
"group#93283cfd670a9f9aba888e5a14452523874638f1843a7cf4a27f70cf0c35376b":{"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":960,"context":"infrastructure","ip":[20,980],"pii":[110,910]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"93283cfd670a9f9aba888e5a14452523874638f1843a7cf4a27f70cf0c35376b","unstructured":"yes","targets":["method_result:delete_route#/methods/delete_route/returns/$defs/PrivacyRoute/properties/next_hop","method_result:list_routes#/methods/list_routes/returns/$defs/PrivacyRoute/properties/next_hop"]},
"group#7df63a51609f7df637cffaa42dd9423995ae60dacea68d4f42819be13d2140c0":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":880,"context":"infrastructure","ip":[0,1000],"pii":[80,930]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"7df63a51609f7df637cffaa42dd9423995ae60dacea68d4f42819be13d2140c0","unstructured":"no","targets":["method_result:delete_route#/methods/delete_route/returns/$defs/PrivacyRoute/properties/enabled","method_result:list_routes#/methods/list_routes/returns/$defs/PrivacyRoute/properties/enabled"]},
"group#882af55b803285fc20162ded085938f10c108135839d826fcce2fe3981736404":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":530,"context":"structural_metadata","ip":[0,1000],"pii":[210,800]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"time","source_fingerprint":"882af55b803285fc20162ded085938f10c108135839d826fcce2fe3981736404","unstructured":"yes","targets":["method_result:delete_route#/methods/delete_route/returns/$defs/PrivacyRoute/properties/created_at","method_result:list_routes#/methods/list_routes/returns/$defs/PrivacyRoute/properties/created_at"]},
"group#5474a0faa34b6f838da684713627a9218ebc6dee2d7ef1e6e553479913db0c6b":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":560,"context":"structural_metadata","ip":[0,1000],"pii":[130,870]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"time","source_fingerprint":"5474a0faa34b6f838da684713627a9218ebc6dee2d7ef1e6e553479913db0c6b","unstructured":"yes","targets":["method_result:delete_route#/methods/delete_route/returns/$defs/PrivacyRoute/properties/updated_at","method_result:list_routes#/methods/list_routes/returns/$defs/PrivacyRoute/properties/updated_at"]},
"group#48f11ed97dc9c5c4bdf6b138723d5469b764286f8dcd85c72fa5f01cb8ccf82d":{"direct_pii":"no","domain":"unresolved","evidence":[{"chunk_id":"chk_ver_f6780474c73e60d4cb3c9aa6_structured-v3_106","chunk_sha256":"1299269ea94776efcdfb12941fbc444a687e582262e03760569ec1d192d19217","source_sha256":"6bc872788f9237e3687e3434353a233b71ed54d7092ab4502f2dab56d1855ad6","source_uri":"https://pages.nist.gov/OSCAL-Reference/models/v1.2.3/mapping/json-reference/","version_id":"ver_f6780474c73e60d4cb3c9aa6"}],"evidence_sufficient":"yes","linkable_pii":"no","model":"jev-1.16.0","proprietary_ip":"no","restricted":"no","review_required":true,"routing":{"confidence":480,"context":"infrastructure"},"rubric":"field-context-grounded-v3-shared","secret":"no","semantic_role":"identifier","source_fingerprint":"48f11ed97dc9c5c4bdf6b138723d5469b764286f8dcd85c72fa5f01cb8ccf82d","unstructured":"yes","targets":["state#/fields/routes/field_type/array/object/name"]},
"group#e013691f9d7036551bebccc140097565d3837a35bc058b1639da612a3f58cf65":{"direct_pii":"no","domain":"unresolved","evidence":[{"chunk_id":"chk_ver_f22e7af6a63b7e63846c6dd2_structured-v2_4724","chunk_sha256":"dd83c1634659029a270ca483a69f985ee0b5615c0222172cf6bd8440ab17895c","source_sha256":"81cf2de45ede9aef3de7ce09d65ea9d32f662c483bbf916f6e346292b22f7763","source_uri":"https://raw.githubusercontent.com/usnistgov/oscal-content/refs/tags/v1.3.0/nist.gov/SP800-53/rev5/json/NIST_SP-800-53_rev5_catalog.json","version_id":"ver_f22e7af6a63b7e63846c6dd2"}],"evidence_sufficient":"yes","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"no","restricted":"no","review_required":true,"routing":{"confidence":580,"context":"infrastructure","pii":[1360,430]},"rubric":"field-context-grounded-v3-shared","secret":"no","semantic_role":"identifier","source_fingerprint":"e013691f9d7036551bebccc140097565d3837a35bc058b1639da612a3f58cf65","unstructured":"yes","targets":["state#/fields/routes/field_type/array/object/route_id"]},
"group#0d8781e40ca8a37130ba2d2f805c0a73950282ae2715075f5200da7bb05609b9":{"direct_pii":"unresolved","domain":"privacy_compliance","evidence":[{"chunk_id":"chk_ver_f22e7af6a63b7e63846c6dd2_structured-v2_1236","chunk_sha256":"8244dd360178eadb1033f69ed547774c03c456e12a9acad8bdfcf0818413b8f9","source_sha256":"81cf2de45ede9aef3de7ce09d65ea9d32f662c483bbf916f6e346292b22f7763","source_uri":"https://raw.githubusercontent.com/usnistgov/oscal-content/refs/tags/v1.3.0/nist.gov/SP800-53/rev5/json/NIST_SP-800-53_rev5_catalog.json","version_id":"ver_f22e7af6a63b7e63846c6dd2"}],"evidence_sufficient":"yes","linkable_pii":"yes","model":"jev-1.16.0","proprietary_ip":"no","restricted":"unresolved","review_required":true,"routing":{"confidence":900,"context":"identity_access","pii":[1940,420]},"rubric":"field-context-grounded-v3-shared","secret":"no","semantic_role":"identity","source_fingerprint":"0d8781e40ca8a37130ba2d2f805c0a73950282ae2715075f5200da7bb05609b9","unstructured":"yes","targets":["state#/fields/routes/field_type/array/object/user_id"]},
"group#72474c9d8a7069a8927da576720bfde79f8a1a1a330ad137929e1f543325d305":{"direct_pii":"yes","domain":"unresolved","evidence":[{"chunk_id":"chk_ver_ea67b73902df68053fc810de_structured-v3_3","chunk_sha256":"54a165d85aef51b80057d3944ecf09449d9d782b6a0ba7c5c00a02b41bdac1ba","source_sha256":"1eca2bb40dd3e1a9e30293e24f56bb78c2472605001d918d280d293132fd5b2e","source_uri":"https://raw.githubusercontent.com/oscal-compass/compliance-trestle-demos/55275d2e5b29d672c74d78eefecfd53d2d46d6d5/ssp_author_demo/test_system/au/au-3.md","version_id":"ver_ea67b73902df68053fc810de"}],"evidence_sufficient":"yes","linkable_pii":"yes","model":"jev-1.16.0","proprietary_ip":"no","restricted":"unresolved","review_required":true,"routing":{"confidence":670,"context":"identity_access"},"rubric":"field-context-grounded-v3-shared","secret":"no","semantic_role":"identity","source_fingerprint":"72474c9d8a7069a8927da576720bfde79f8a1a1a330ad137929e1f543325d305","unstructured":"yes","targets":["state#/fields/routes/field_type/array/object/email"]},
"group#78cdd995f3b2f365dfd94c215acbaa54cce2f51c403646d3048422740d90fe54":{"direct_pii":"no","domain":"unresolved","evidence":[{"chunk_id":"chk_ver_f22e7af6a63b7e63846c6dd2_structured-v2_4730","chunk_sha256":"e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855","source_sha256":"81cf2de45ede9aef3de7ce09d65ea9d32f662c483bbf916f6e346292b22f7763","source_uri":"https://raw.githubusercontent.com/usnistgov/oscal-content/refs/tags/v1.3.0/nist.gov/SP800-53/rev5/json/NIST_SP-800-53_rev5_catalog.json","version_id":"ver_f22e7af6a63b7e63846c6dd2"}],"evidence_sufficient":"yes","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"no","restricted":"no","review_required":true,"routing":{"confidence":810,"context":"identity_access","pii":[1440,390]},"rubric":"field-context-grounded-v3-shared","secret":"no","semantic_role":"unresolved","source_fingerprint":"78cdd995f3b2f365dfd94c215acbaa54cce2f51c403646d3048422740d90fe54","unstructured":"yes","targets":["state#/fields/routes/field_type/array/object/wireguard_public_key"]},
"group#e3c46983ddedea7b15b0d1d8838087b44baae7a0d0480cb6308a807c291c9768":{"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":980,"context":"infrastructure","ip":[10,990],"pii":[890,530]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"e3c46983ddedea7b15b0d1d8838087b44baae7a0d0480cb6308a807c291c9768","unstructured":"yes","targets":["state#/fields/routes/field_type/array/object/assigned_ip"]},
"group#6d92f77d73e016c04548e4849496c7f2401a0a8e1232b89c02c3d0560116b517":{"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":980,"context":"infrastructure","ip":[10,990],"pii":[620,490]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"6d92f77d73e016c04548e4849496c7f2401a0a8e1232b89c02c3d0560116b517","unstructured":"yes","targets":["state#/fields/routes/field_type/array/object/selector_ip"]},
"group#01e0e7b4d3ee644e9ea8c879c3c20b04e9bf9d5051c94e888f69e76b212e5cbd":{"direct_pii":"unresolved","domain":"compute","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":960,"context":"infrastructure","ip":[10,990],"pii":[490,530]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"01e0e7b4d3ee644e9ea8c879c3c20b04e9bf9d5051c94e888f69e76b212e5cbd","unstructured":"yes","targets":["state#/fields/routes/field_type/array/object/container_name"]},
"group#edeb4e5738f181033afc27726c77b92f5ca6639c90ebd303d33ff2f11f7b6eff":{"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":980,"context":"infrastructure","ip":[10,1000],"pii":[130,870]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"configuration","source_fingerprint":"edeb4e5738f181033afc27726c77b92f5ca6639c90ebd303d33ff2f11f7b6eff","unstructured":"yes","targets":["state#/fields/routes/field_type/array/object/ingress_port"]},
"group#6a6df67086d1746b959dfcf7387fc7fb4ed110ad00522b2f8a79fcf5369be0ce":{"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":990,"context":"infrastructure","ip":[10,990],"pii":[230,770]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"6a6df67086d1746b959dfcf7387fc7fb4ed110ad00522b2f8a79fcf5369be0ce","unstructured":"yes","targets":["state#/fields/routes/field_type/array/object/next_hop"]},
"group#33888963b6d45101854fdda28223e6701d83ffd05aa5d789b88e1e4148ca8e8b":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":940,"context":"infrastructure","ip":[0,1000],"pii":[130,880]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"configuration","source_fingerprint":"33888963b6d45101854fdda28223e6701d83ffd05aa5d789b88e1e4148ca8e8b","unstructured":"no","targets":["state#/fields/routes/field_type/array/object/enabled"]},
"group#4f03008abf694062fc6eb37960e2827f7782c6b516489be3033bc4590235c9c1":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":670,"context":"structural_metadata","ip":[0,1000],"pii":[220,780]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"time","source_fingerprint":"4f03008abf694062fc6eb37960e2827f7782c6b516489be3033bc4590235c9c1","unstructured":"yes","targets":["state#/fields/routes/field_type/array/object/created_at"]},
"group#e91534b0e70929dae2597419a08826d3cfb9222c62920f1a03678e1f95ff5686":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":680,"context":"structural_metadata","ip":[0,1000],"pii":[140,870]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"time","source_fingerprint":"e91534b0e70929dae2597419a08826d3cfb9222c62920f1a03678e1f95ff5686","unstructured":"yes","targets":["state#/fields/routes/field_type/array/object/updated_at"]},
"group#5eed7e90bf9abaf139bcb6fc5107d62f46630021742751cc43c8a9c2116530d2":{"direct_pii":"unresolved","domain":"privacy_compliance","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":820,"context":"infrastructure","ip":[10,990],"pii":[1430,300]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"container","source_fingerprint":"5eed7e90bf9abaf139bcb6fc5107d62f46630021742751cc43c8a9c2116530d2","unstructured":"yes","targets":["state#/fields/routes"]},
"group#229a4d5422c6359aa7ca61fa648bee2f7c3d761a39631d7fd0f10f37206d5908":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":360,"context":"structural_metadata","ip":[10,990],"pii":[790,560]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"container","source_fingerprint":"229a4d5422c6359aa7ca61fa648bee2f7c3d761a39631d7fd0f10f37206d5908","unstructured":"yes","targets":["state#/fields/routes/field_type/array"]},
"group#d6f2e6b310c071e502493ee6275330358c9e3b93232e858348bbcfb9606493fb":{"direct_pii":"unresolved","domain":"privacy_compliance","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":320,"context":"code_schema","ip":[20,980],"pii":[210,790]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"container","source_fingerprint":"d6f2e6b310c071e502493ee6275330358c9e3b93232e858348bbcfb9606493fb","unstructured":"unresolved","targets":["method_input:delete_route#/methods/delete_route/args"]},
"group#94cfe329ad48600e9d72382151821edca357de4b5501592f8ca64324636eef55":{"direct_pii":"unresolved","domain":"privacy_compliance","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":540,"context":"infrastructure","ip":[10,990],"pii":[170,820]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"94cfe329ad48600e9d72382151821edca357de4b5501592f8ca64324636eef55","unstructured":"yes","targets":["method_input:delete_route#/methods/delete_route/args/properties/route_id"]},
"group#e6144e31c01a6832de9a64ab18fc85f6be415fe71088e17828f9f4ffdabdbd01":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":340,"context":"code_schema","ip":[20,980],"pii":[130,880]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"container","source_fingerprint":"e6144e31c01a6832de9a64ab18fc85f6be415fe71088e17828f9f4ffdabdbd01","unstructured":"unresolved","targets":["method_result:delete_route#/methods/delete_route/returns"]},
"group#df2ade10bbc8d79283e9715ac8f82bb3037a75fbc680b058c650843186566436":{"direct_pii":"unresolved","domain":"privacy_compliance","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":580,"context":"code_schema","ip":[30,980],"pii":[1070,420]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"df2ade10bbc8d79283e9715ac8f82bb3037a75fbc680b058c650843186566436","unstructured":"yes","targets":["method_result:delete_route#/methods/delete_route/returns/$defs/PrivacyRoute","method_result:list_routes#/methods/list_routes/returns/$defs/PrivacyRoute"]},
"group#5a7c1b2362f3b374da4749e35ffbf111c7432d6c91bab63016c65aa1b45801f8":{"direct_pii":"unresolved","domain":"privacy_compliance","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":500,"context":"infrastructure","ip":[20,990],"pii":[1200,380]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"container","source_fingerprint":"5a7c1b2362f3b374da4749e35ffbf111c7432d6c91bab63016c65aa1b45801f8","unstructured":"yes","targets":["method_result:delete_route#/methods/delete_route/returns/properties/routes"]},
"group#40fa8b95fb753bd70c1f80a657bd541f81a9497feb0eb71dcce0d422be55239e":{"direct_pii":"unresolved","domain":"privacy_compliance","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":630,"context":"infrastructure","ip":[20,980],"pii":[1110,480]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"40fa8b95fb753bd70c1f80a657bd541f81a9497feb0eb71dcce0d422be55239e","unstructured":"yes","targets":["method_result:delete_route#/methods/delete_route/returns/properties/routes/items"]},
"group#a27e376e35a47176a0fbee57d0b8b9714ce1658e4fd91c4f80c0b14fedaef91e":{"direct_pii":"unresolved","domain":"privacy_compliance","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":490,"context":"infrastructure","ip":[20,990],"pii":[730,270]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"a27e376e35a47176a0fbee57d0b8b9714ce1658e4fd91c4f80c0b14fedaef91e","unstructured":"yes","targets":["method_input:list_routes#/methods/list_routes/args"]},
"group#b32fcf652bbf79a9b199df05659b0c5a2b6d3d99755fdcabd4dee468debe207e":{"direct_pii":"unresolved","domain":"privacy_compliance","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":460,"context":"infrastructure","ip":[20,980],"pii":[1300,400]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"container","source_fingerprint":"b32fcf652bbf79a9b199df05659b0c5a2b6d3d99755fdcabd4dee468debe207e","unstructured":"yes","targets":["method_result:list_routes#/methods/list_routes/returns"]},
"group#7f942af37bc790e9926d59abfa3ff9fcb6ea33c40d93e863e8553804ce775400":{"direct_pii":"unresolved","domain":"privacy_compliance","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":730,"context":"infrastructure","ip":[30,980],"pii":[1170,340]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"container","source_fingerprint":"7f942af37bc790e9926d59abfa3ff9fcb6ea33c40d93e863e8553804ce775400","unstructured":"yes","targets":["method_result:list_routes#/methods/list_routes/returns/properties/routes"]},
"group#79a4df4ee6f4c78d96e616f86b53c441267e1d7d8f65c7ae36ee05de1a6aa791":{"direct_pii":"unresolved","domain":"privacy_compliance","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":600,"context":"infrastructure","ip":[30,980],"pii":[1210,400]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"79a4df4ee6f4c78d96e616f86b53c441267e1d7d8f65c7ae36ee05de1a6aa791","unstructured":"yes","targets":["method_result:list_routes#/methods/list_routes/returns/properties/routes/items"]}
}"####,
    }
}
// End source-owned Jev field context.
