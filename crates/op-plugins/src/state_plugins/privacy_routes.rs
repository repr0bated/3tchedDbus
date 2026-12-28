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
    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":470,"context":"infrastructure","ip":[40,960],"pii":[790,700]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"ebc04c0b4515df577a4e6e6a8822b9a25f6e2b02834cfc31d77532231c453c73","st":[57,780,3],"unstructured":"yes","semantic_type_hint":"resource_identifier"} */ pub name: String,
    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":570,"context":"infrastructure","ip":[20,990],"pii":[300,710]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"identifier","source_fingerprint":"6b00d783b812446d4e1663950b867b4e79747214cce8dbc1ec90c9916c0c00e8","st":[57,960,3],"unstructured":"yes","semantic_type_hint":"resource_identifier"} */ pub route_id: String,
    /* x-3tched-field-context: {"direct_pii":"yes","domain":"unresolved","evidence":[{"chunk_id":"chk_ver_f22e7af6a63b7e63846c6dd2_structured-v2_11060","chunk_sha256":"c8e364a3ebc7533d12c1d618245c6dc29bf8cda59534da5ce311b4e11dbf70f0","source_sha256":"81cf2de45ede9aef3de7ce09d65ea9d32f662c483bbf916f6e346292b22f7763","source_uri":"https://raw.githubusercontent.com/usnistgov/oscal-content/refs/tags/v1.3.0/nist.gov/SP800-53/rev5/json/NIST_SP-800-53_rev5_catalog.json","version_id":"ver_f22e7af6a63b7e63846c6dd2"}],"evidence_sufficient":"yes","linkable_pii":"yes","model":"jev-1.16.0","proprietary_ip":"no","restricted":"unresolved","review_required":true,"routing":{"confidence":590,"context":"identity_access"},"rubric":"field-context-grounded-v3-shared","secret":"no","semantic_role":"identity","source_fingerprint":"c2004276906aac4e211d52049220b7b09ccb7f6f96910c10c053fe9bbf5723af","st":[72,960,1],"unstructured":"yes","semantic_type_hint":"user_identifier"} */ pub user_id: String,
    /* x-3tched-field-context: {"direct_pii":"yes","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"yes","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":520,"context":"identity_access","ip":[0,1000]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"identity","source_fingerprint":"8222410dc03afb5540205f514351b1bd004a72b6d5fdfde152959821793a4dc3","st":[18,960,1],"unstructured":"yes","semantic_type_hint":"email_address"} */ pub email: String,
    /* x-3tched-field-context: {"direct_pii":"no","domain":"network","evidence":[{"chunk_id":"chk_ver_f22e7af6a63b7e63846c6dd2_structured-v2_11060","chunk_sha256":"c8e364a3ebc7533d12c1d618245c6dc29bf8cda59534da5ce311b4e11dbf70f0","source_sha256":"81cf2de45ede9aef3de7ce09d65ea9d32f662c483bbf916f6e346292b22f7763","source_uri":"https://raw.githubusercontent.com/usnistgov/oscal-content/refs/tags/v1.3.0/nist.gov/SP800-53/rev5/json/NIST_SP-800-53_rev5_catalog.json","version_id":"ver_f22e7af6a63b7e63846c6dd2"}],"evidence_sufficient":"yes","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"no","restricted":"no","review_required":true,"routing":{"confidence":440,"context":"infrastructure","pii":[1270,370]},"rubric":"field-context-grounded-v3-shared","secret":"no","semantic_role":"unresolved","source_fingerprint":"fec9e437f30a5b67e81214734718c03fd97c02b67b8dc37ba0ff9f93933b014a","st":[54,990,3],"unstructured":"yes","semantic_type_hint":"public_key"} */ pub wireguard_public_key: String,
    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":930,"context":"infrastructure","ip":[10,990],"pii":[560,440]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"fc69e88a5c269081e587d546ccbe78c2192a146439e52a665991fad55bfa41fa","st":[31,960,3],"unstructured":"yes","semantic_type_hint":"ip_address"} */ pub assigned_ip: String,
    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":930,"context":"infrastructure","ip":[20,980],"pii":[330,670]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"e93c9a705c83fa1a2e95e5a4ce5ae93ec2ea09ae639ec88f23747450c9f629b7","st":[31,970,3],"unstructured":"yes","semantic_type_hint":"ip_address"} */ pub selector_ip: String,
    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":840,"context":"infrastructure","ip":[10,990],"pii":[390,590]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"7be82892a3d271a73e74824aa420ed73180bbaa9fa13e478d337d4abc96f8495","st":[57,600,3],"unstructured":"yes","semantic_type_hint":"unknown"} */ #[serde(default, skip_serializing_if = "Option::is_none")]
    pub container_name: Option<String>,
    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":960,"context":"infrastructure","ip":[0,1000],"pii":[60,950]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"configuration","source_fingerprint":"bedbcc660f401f06693ac345beb437ced1ab216d32bb2282bf42bdedccce517b","st":[50,890,3],"unstructured":"yes","semantic_type_hint":"port_number"} */ pub ingress_port: String,
    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":960,"context":"infrastructure","ip":[20,980],"pii":[110,910]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"7bf4a811cddb40a594c88649c26d09c275cb2319121bc6d5d79df6882de2cba6","st":[31,880,3],"unstructured":"yes","semantic_type_hint":"ip_address"} */ pub next_hop: String,
    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":880,"context":"infrastructure","ip":[0,1000],"pii":[80,930]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"a9ccf93057a2442d29b3e34a7c04a978108e6bd334c3ee2c78e95ab7cac47e62","st":[1,1000,3],"unstructured":"no","semantic_type_hint":"boolean_flag"} */ pub enabled: bool,
    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":530,"context":"structural_metadata","ip":[0,1000],"pii":[210,800]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"time","source_fingerprint":"9f10ba0776c1340b651c9178aab6313c17698843cde2700814de494964bdd335","st":[68,960,1],"unstructured":"yes","semantic_type_hint":"timestamp"} */ pub created_at: String,
    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":560,"context":"structural_metadata","ip":[0,1000],"pii":[130,870]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"time","source_fingerprint":"a0e1d14401b4ee3dc41fdc1016c0a7f7eca105052f1127fbce491650e124fab7","st":[68,960,1],"unstructured":"yes","semantic_type_hint":"timestamp"} */ pub updated_at: String,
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
"group#ebc04c0b4515df577a4e6e6a8822b9a25f6e2b02834cfc31d77532231c453c73":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":470,"context":"infrastructure","ip":[40,960],"pii":[790,700]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"ebc04c0b4515df577a4e6e6a8822b9a25f6e2b02834cfc31d77532231c453c73","st":[57,780,3],"unstructured":"yes","targets":["method_result:delete_route#/methods/delete_route/returns/$defs/PrivacyRoute/properties/name","method_result:list_routes#/methods/list_routes/returns/$defs/PrivacyRoute/properties/name"]},
"group#6b00d783b812446d4e1663950b867b4e79747214cce8dbc1ec90c9916c0c00e8":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":570,"context":"infrastructure","ip":[20,990],"pii":[300,710]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"identifier","source_fingerprint":"6b00d783b812446d4e1663950b867b4e79747214cce8dbc1ec90c9916c0c00e8","st":[57,960,3],"unstructured":"yes","targets":["method_result:delete_route#/methods/delete_route/returns/$defs/PrivacyRoute/properties/route_id","method_result:list_routes#/methods/list_routes/returns/$defs/PrivacyRoute/properties/route_id"]},
"group#c2004276906aac4e211d52049220b7b09ccb7f6f96910c10c053fe9bbf5723af":{"direct_pii":"yes","domain":"unresolved","evidence":[{"chunk_id":"chk_ver_f22e7af6a63b7e63846c6dd2_structured-v2_11060","chunk_sha256":"c8e364a3ebc7533d12c1d618245c6dc29bf8cda59534da5ce311b4e11dbf70f0","source_sha256":"81cf2de45ede9aef3de7ce09d65ea9d32f662c483bbf916f6e346292b22f7763","source_uri":"https://raw.githubusercontent.com/usnistgov/oscal-content/refs/tags/v1.3.0/nist.gov/SP800-53/rev5/json/NIST_SP-800-53_rev5_catalog.json","version_id":"ver_f22e7af6a63b7e63846c6dd2"}],"evidence_sufficient":"yes","linkable_pii":"yes","model":"jev-1.16.0","proprietary_ip":"no","restricted":"unresolved","review_required":true,"routing":{"confidence":590,"context":"identity_access"},"rubric":"field-context-grounded-v3-shared","secret":"no","semantic_role":"identity","source_fingerprint":"c2004276906aac4e211d52049220b7b09ccb7f6f96910c10c053fe9bbf5723af","st":[72,960,1],"unstructured":"yes","targets":["method_result:delete_route#/methods/delete_route/returns/$defs/PrivacyRoute/properties/user_id","method_result:list_routes#/methods/list_routes/returns/$defs/PrivacyRoute/properties/user_id"]},
"group#8222410dc03afb5540205f514351b1bd004a72b6d5fdfde152959821793a4dc3":{"direct_pii":"yes","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"yes","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":520,"context":"identity_access","ip":[0,1000]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"identity","source_fingerprint":"8222410dc03afb5540205f514351b1bd004a72b6d5fdfde152959821793a4dc3","st":[18,960,1],"unstructured":"yes","targets":["method_result:delete_route#/methods/delete_route/returns/$defs/PrivacyRoute/properties/email","method_result:list_routes#/methods/list_routes/returns/$defs/PrivacyRoute/properties/email"]},
"group#fec9e437f30a5b67e81214734718c03fd97c02b67b8dc37ba0ff9f93933b014a":{"direct_pii":"no","domain":"network","evidence":[{"chunk_id":"chk_ver_f22e7af6a63b7e63846c6dd2_structured-v2_11060","chunk_sha256":"c8e364a3ebc7533d12c1d618245c6dc29bf8cda59534da5ce311b4e11dbf70f0","source_sha256":"81cf2de45ede9aef3de7ce09d65ea9d32f662c483bbf916f6e346292b22f7763","source_uri":"https://raw.githubusercontent.com/usnistgov/oscal-content/refs/tags/v1.3.0/nist.gov/SP800-53/rev5/json/NIST_SP-800-53_rev5_catalog.json","version_id":"ver_f22e7af6a63b7e63846c6dd2"}],"evidence_sufficient":"yes","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"no","restricted":"no","review_required":true,"routing":{"confidence":440,"context":"infrastructure","pii":[1270,370]},"rubric":"field-context-grounded-v3-shared","secret":"no","semantic_role":"unresolved","source_fingerprint":"fec9e437f30a5b67e81214734718c03fd97c02b67b8dc37ba0ff9f93933b014a","st":[54,990,3],"unstructured":"yes","targets":["method_result:delete_route#/methods/delete_route/returns/$defs/PrivacyRoute/properties/wireguard_public_key","method_result:list_routes#/methods/list_routes/returns/$defs/PrivacyRoute/properties/wireguard_public_key"]},
"group#fc69e88a5c269081e587d546ccbe78c2192a146439e52a665991fad55bfa41fa":{"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":930,"context":"infrastructure","ip":[10,990],"pii":[560,440]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"fc69e88a5c269081e587d546ccbe78c2192a146439e52a665991fad55bfa41fa","st":[31,960,3],"unstructured":"yes","targets":["method_result:delete_route#/methods/delete_route/returns/$defs/PrivacyRoute/properties/assigned_ip","method_result:list_routes#/methods/list_routes/returns/$defs/PrivacyRoute/properties/assigned_ip"]},
"group#e93c9a705c83fa1a2e95e5a4ce5ae93ec2ea09ae639ec88f23747450c9f629b7":{"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":930,"context":"infrastructure","ip":[20,980],"pii":[330,670]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"e93c9a705c83fa1a2e95e5a4ce5ae93ec2ea09ae639ec88f23747450c9f629b7","st":[31,970,3],"unstructured":"yes","targets":["method_result:delete_route#/methods/delete_route/returns/$defs/PrivacyRoute/properties/selector_ip","method_result:list_routes#/methods/list_routes/returns/$defs/PrivacyRoute/properties/selector_ip"]},
"group#7be82892a3d271a73e74824aa420ed73180bbaa9fa13e478d337d4abc96f8495":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":840,"context":"infrastructure","ip":[10,990],"pii":[390,590]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"7be82892a3d271a73e74824aa420ed73180bbaa9fa13e478d337d4abc96f8495","st":[57,600,3],"unstructured":"yes","targets":["method_result:delete_route#/methods/delete_route/returns/$defs/PrivacyRoute/properties/container_name","method_result:list_routes#/methods/list_routes/returns/$defs/PrivacyRoute/properties/container_name"]},
"group#bedbcc660f401f06693ac345beb437ced1ab216d32bb2282bf42bdedccce517b":{"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":960,"context":"infrastructure","ip":[0,1000],"pii":[60,950]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"configuration","source_fingerprint":"bedbcc660f401f06693ac345beb437ced1ab216d32bb2282bf42bdedccce517b","st":[50,890,3],"unstructured":"yes","targets":["method_result:delete_route#/methods/delete_route/returns/$defs/PrivacyRoute/properties/ingress_port","method_result:list_routes#/methods/list_routes/returns/$defs/PrivacyRoute/properties/ingress_port"]},
"group#7bf4a811cddb40a594c88649c26d09c275cb2319121bc6d5d79df6882de2cba6":{"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":960,"context":"infrastructure","ip":[20,980],"pii":[110,910]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"7bf4a811cddb40a594c88649c26d09c275cb2319121bc6d5d79df6882de2cba6","st":[31,880,3],"unstructured":"yes","targets":["method_result:delete_route#/methods/delete_route/returns/$defs/PrivacyRoute/properties/next_hop","method_result:list_routes#/methods/list_routes/returns/$defs/PrivacyRoute/properties/next_hop"]},
"group#a9ccf93057a2442d29b3e34a7c04a978108e6bd334c3ee2c78e95ab7cac47e62":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":880,"context":"infrastructure","ip":[0,1000],"pii":[80,930]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"a9ccf93057a2442d29b3e34a7c04a978108e6bd334c3ee2c78e95ab7cac47e62","st":[1,1000,3],"unstructured":"no","targets":["method_result:delete_route#/methods/delete_route/returns/$defs/PrivacyRoute/properties/enabled","method_result:list_routes#/methods/list_routes/returns/$defs/PrivacyRoute/properties/enabled"]},
"group#9f10ba0776c1340b651c9178aab6313c17698843cde2700814de494964bdd335":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":530,"context":"structural_metadata","ip":[0,1000],"pii":[210,800]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"time","source_fingerprint":"9f10ba0776c1340b651c9178aab6313c17698843cde2700814de494964bdd335","st":[68,960,1],"unstructured":"yes","targets":["method_result:delete_route#/methods/delete_route/returns/$defs/PrivacyRoute/properties/created_at","method_result:list_routes#/methods/list_routes/returns/$defs/PrivacyRoute/properties/created_at"]},
"group#a0e1d14401b4ee3dc41fdc1016c0a7f7eca105052f1127fbce491650e124fab7":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":560,"context":"structural_metadata","ip":[0,1000],"pii":[130,870]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"time","source_fingerprint":"a0e1d14401b4ee3dc41fdc1016c0a7f7eca105052f1127fbce491650e124fab7","st":[68,960,1],"unstructured":"yes","targets":["method_result:delete_route#/methods/delete_route/returns/$defs/PrivacyRoute/properties/updated_at","method_result:list_routes#/methods/list_routes/returns/$defs/PrivacyRoute/properties/updated_at"]},
"group#65ddf8e755de62bfbf84da38796f842aeb987352b35fd0a7596c0398e62ab8a7":{"direct_pii":"no","domain":"unresolved","evidence":[{"chunk_id":"chk_ver_f6780474c73e60d4cb3c9aa6_structured-v3_106","chunk_sha256":"1299269ea94776efcdfb12941fbc444a687e582262e03760569ec1d192d19217","source_sha256":"6bc872788f9237e3687e3434353a233b71ed54d7092ab4502f2dab56d1855ad6","source_uri":"https://pages.nist.gov/OSCAL-Reference/models/v1.2.3/mapping/json-reference/","version_id":"ver_f6780474c73e60d4cb3c9aa6"}],"evidence_sufficient":"yes","linkable_pii":"no","model":"jev-1.16.0","proprietary_ip":"no","restricted":"no","review_required":true,"routing":{"confidence":480,"context":"infrastructure"},"rubric":"field-context-grounded-v3-shared","secret":"no","semantic_role":"identifier","source_fingerprint":"65ddf8e755de62bfbf84da38796f842aeb987352b35fd0a7596c0398e62ab8a7","st":[57,950,3],"unstructured":"yes","targets":["state#/fields/routes/field_type/array/object/name"]},
"group#82d308df28e7c742969e76c934a4c5dbd77161004a8987aa8747f218294e2b9d":{"direct_pii":"no","domain":"unresolved","evidence":[{"chunk_id":"chk_ver_f22e7af6a63b7e63846c6dd2_structured-v2_4724","chunk_sha256":"dd83c1634659029a270ca483a69f985ee0b5615c0222172cf6bd8440ab17895c","source_sha256":"81cf2de45ede9aef3de7ce09d65ea9d32f662c483bbf916f6e346292b22f7763","source_uri":"https://raw.githubusercontent.com/usnistgov/oscal-content/refs/tags/v1.3.0/nist.gov/SP800-53/rev5/json/NIST_SP-800-53_rev5_catalog.json","version_id":"ver_f22e7af6a63b7e63846c6dd2"}],"evidence_sufficient":"yes","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"no","restricted":"no","review_required":true,"routing":{"confidence":580,"context":"infrastructure","pii":[1360,430]},"rubric":"field-context-grounded-v3-shared","secret":"no","semantic_role":"identifier","source_fingerprint":"82d308df28e7c742969e76c934a4c5dbd77161004a8987aa8747f218294e2b9d","st":[57,960,3],"unstructured":"yes","targets":["state#/fields/routes/field_type/array/object/route_id"]},
"group#717f871f533a1a19510ac84da18a3e7903c5affdbb1f92a6ece31332ae2c15ea":{"direct_pii":"unresolved","domain":"privacy_compliance","evidence":[{"chunk_id":"chk_ver_f22e7af6a63b7e63846c6dd2_structured-v2_1236","chunk_sha256":"8244dd360178eadb1033f69ed547774c03c456e12a9acad8bdfcf0818413b8f9","source_sha256":"81cf2de45ede9aef3de7ce09d65ea9d32f662c483bbf916f6e346292b22f7763","source_uri":"https://raw.githubusercontent.com/usnistgov/oscal-content/refs/tags/v1.3.0/nist.gov/SP800-53/rev5/json/NIST_SP-800-53_rev5_catalog.json","version_id":"ver_f22e7af6a63b7e63846c6dd2"}],"evidence_sufficient":"yes","linkable_pii":"yes","model":"jev-1.16.0","proprietary_ip":"no","restricted":"unresolved","review_required":true,"routing":{"confidence":900,"context":"identity_access","pii":[1940,420]},"rubric":"field-context-grounded-v3-shared","secret":"no","semantic_role":"identity","source_fingerprint":"717f871f533a1a19510ac84da18a3e7903c5affdbb1f92a6ece31332ae2c15ea","st":[72,960,1],"unstructured":"yes","targets":["state#/fields/routes/field_type/array/object/user_id"]},
"group#eb8d03943a1e48ff63975b20f2f95675a5fb07706125dfa26f4d2a13c1edc0b4":{"direct_pii":"yes","domain":"unresolved","evidence":[{"chunk_id":"chk_ver_ea67b73902df68053fc810de_structured-v3_3","chunk_sha256":"54a165d85aef51b80057d3944ecf09449d9d782b6a0ba7c5c00a02b41bdac1ba","source_sha256":"1eca2bb40dd3e1a9e30293e24f56bb78c2472605001d918d280d293132fd5b2e","source_uri":"https://raw.githubusercontent.com/oscal-compass/compliance-trestle-demos/55275d2e5b29d672c74d78eefecfd53d2d46d6d5/ssp_author_demo/test_system/au/au-3.md","version_id":"ver_ea67b73902df68053fc810de"}],"evidence_sufficient":"yes","linkable_pii":"yes","model":"jev-1.16.0","proprietary_ip":"no","restricted":"unresolved","review_required":true,"routing":{"confidence":670,"context":"identity_access"},"rubric":"field-context-grounded-v3-shared","secret":"no","semantic_role":"identity","source_fingerprint":"eb8d03943a1e48ff63975b20f2f95675a5fb07706125dfa26f4d2a13c1edc0b4","st":[18,960,1],"unstructured":"yes","targets":["state#/fields/routes/field_type/array/object/email"]},
"group#8d9e6c02cdb90f65a2cfc8ba87534fdb88a69257c82481f943a60a333f8bdd56":{"direct_pii":"no","domain":"unresolved","evidence":[{"chunk_id":"chk_ver_f22e7af6a63b7e63846c6dd2_structured-v2_4730","chunk_sha256":"e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855","source_sha256":"81cf2de45ede9aef3de7ce09d65ea9d32f662c483bbf916f6e346292b22f7763","source_uri":"https://raw.githubusercontent.com/usnistgov/oscal-content/refs/tags/v1.3.0/nist.gov/SP800-53/rev5/json/NIST_SP-800-53_rev5_catalog.json","version_id":"ver_f22e7af6a63b7e63846c6dd2"}],"evidence_sufficient":"yes","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"no","restricted":"no","review_required":true,"routing":{"confidence":810,"context":"identity_access","pii":[1440,390]},"rubric":"field-context-grounded-v3-shared","secret":"no","semantic_role":"unresolved","source_fingerprint":"8d9e6c02cdb90f65a2cfc8ba87534fdb88a69257c82481f943a60a333f8bdd56","st":[54,1000,3],"unstructured":"yes","targets":["state#/fields/routes/field_type/array/object/wireguard_public_key"]},
"group#5e785c77331176b2a1fb73d8b0ed6e6545fb9ecf23aa948d1d68ed6a4fc991e5":{"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":980,"context":"infrastructure","ip":[10,990],"pii":[890,530]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"5e785c77331176b2a1fb73d8b0ed6e6545fb9ecf23aa948d1d68ed6a4fc991e5","st":[31,960,3],"unstructured":"yes","targets":["state#/fields/routes/field_type/array/object/assigned_ip"]},
"group#68e2c99a7c1f8fa1eb204933758219dea0dfd13511528e31bedb938e48552204":{"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":980,"context":"infrastructure","ip":[10,990],"pii":[620,490]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"68e2c99a7c1f8fa1eb204933758219dea0dfd13511528e31bedb938e48552204","st":[31,990,3],"unstructured":"yes","targets":["state#/fields/routes/field_type/array/object/selector_ip"]},
"group#2037932e69352f640f7a7b200ba2e984d601ceedd855cc30a254a9a5a09cd500":{"direct_pii":"unresolved","domain":"compute","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":960,"context":"infrastructure","ip":[10,990],"pii":[490,530]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"2037932e69352f640f7a7b200ba2e984d601ceedd855cc30a254a9a5a09cd500","st":[57,790,3],"unstructured":"yes","targets":["state#/fields/routes/field_type/array/object/container_name"]},
"group#2022e2fe22d69712a32ab61495ddb9abefcde8bf3067675a770c05f04a64ad28":{"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":980,"context":"infrastructure","ip":[10,1000],"pii":[130,870]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"configuration","source_fingerprint":"2022e2fe22d69712a32ab61495ddb9abefcde8bf3067675a770c05f04a64ad28","st":[50,780,3],"unstructured":"yes","targets":["state#/fields/routes/field_type/array/object/ingress_port"]},
"group#107d41c45c0c0dab893030c5e5148cdf5c7de170287213916ce62fac3fc8d2f1":{"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":990,"context":"infrastructure","ip":[10,990],"pii":[230,770]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"107d41c45c0c0dab893030c5e5148cdf5c7de170287213916ce62fac3fc8d2f1","st":[31,530,3],"unstructured":"yes","targets":["state#/fields/routes/field_type/array/object/next_hop"]},
"group#cfd076b848e3a6f09f8803e9df0fcfaeac2feef9145b7bccb76af4607e2a6019":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":940,"context":"infrastructure","ip":[0,1000],"pii":[130,880]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"configuration","source_fingerprint":"cfd076b848e3a6f09f8803e9df0fcfaeac2feef9145b7bccb76af4607e2a6019","st":[1,1000,3],"unstructured":"no","targets":["state#/fields/routes/field_type/array/object/enabled"]},
"group#7b83bce4f084ca241fcabe0a268bd84bac0130e59a406d6fd07059eb23435d77":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":670,"context":"structural_metadata","ip":[0,1000],"pii":[220,780]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"time","source_fingerprint":"7b83bce4f084ca241fcabe0a268bd84bac0130e59a406d6fd07059eb23435d77","st":[68,960,1],"unstructured":"yes","targets":["state#/fields/routes/field_type/array/object/created_at"]},
"group#5a9c1a8022939d74c6e1332a000dac91c7fd79e6608542110400cedf7e3f39b3":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":680,"context":"structural_metadata","ip":[0,1000],"pii":[140,870]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"time","source_fingerprint":"5a9c1a8022939d74c6e1332a000dac91c7fd79e6608542110400cedf7e3f39b3","st":[68,960,1],"unstructured":"yes","targets":["state#/fields/routes/field_type/array/object/updated_at"]},
"group#927157019112447f06f83115d71560f888cce1f96af7481e76e41ea62313362e":{"direct_pii":"unresolved","domain":"privacy_compliance","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":820,"context":"infrastructure","ip":[10,990],"pii":[1430,300]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"container","source_fingerprint":"927157019112447f06f83115d71560f888cce1f96af7481e76e41ea62313362e","st":[3,990,3],"unstructured":"yes","targets":["state#/fields/routes"]},
"group#52f1675ea0b16155bdc108ab4c54c9fe27cf758bc30f82a8e1a64ae0434a3c6d":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":360,"context":"structural_metadata","ip":[10,990],"pii":[790,560]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"container","source_fingerprint":"52f1675ea0b16155bdc108ab4c54c9fe27cf758bc30f82a8e1a64ae0434a3c6d","st":[65,580,3],"unstructured":"yes","targets":["state#/fields/routes/field_type/array"]},
"group#640e9a359d77243fc95144b966746f5322d72907d0331d989acbd211fa71ad1d":{"direct_pii":"unresolved","domain":"privacy_compliance","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":320,"context":"code_schema","ip":[20,980],"pii":[210,790]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"container","source_fingerprint":"640e9a359d77243fc95144b966746f5322d72907d0331d989acbd211fa71ad1d","st":[65,1000,2],"unstructured":"unresolved","targets":["method_input:delete_route#/methods/delete_route/args"]},
"group#acc07ca2f41d481c06f398df72e24fc489c1277170e0db808c70f72dc3a4728e":{"direct_pii":"unresolved","domain":"privacy_compliance","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":540,"context":"infrastructure","ip":[10,990],"pii":[170,820]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"acc07ca2f41d481c06f398df72e24fc489c1277170e0db808c70f72dc3a4728e","st":[57,930,3],"unstructured":"yes","targets":["method_input:delete_route#/methods/delete_route/args/properties/route_id"]},
"group#a5b2e66e825bd4dbe6efd7aba4bfff3f798240bd02cab4ec5208eb92cc512574":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":340,"context":"code_schema","ip":[20,980],"pii":[130,880]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"container","source_fingerprint":"a5b2e66e825bd4dbe6efd7aba4bfff3f798240bd02cab4ec5208eb92cc512574","st":[65,1000,2],"unstructured":"unresolved","targets":["method_result:delete_route#/methods/delete_route/returns"]},
"group#381eb78ac988e30fced04f451f8881975a40f47fa5ffb6138df8886cc5b100ae":{"direct_pii":"unresolved","domain":"privacy_compliance","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":580,"context":"code_schema","ip":[30,980],"pii":[1070,420]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"381eb78ac988e30fced04f451f8881975a40f47fa5ffb6138df8886cc5b100ae","st":[65,970,3],"unstructured":"yes","targets":["method_result:delete_route#/methods/delete_route/returns/$defs/PrivacyRoute","method_result:list_routes#/methods/list_routes/returns/$defs/PrivacyRoute"]},
"group#66ec0da0e0ba3d3aa228b244d28d2762d83b838b58a95a4d16c43d2800b126fb":{"direct_pii":"unresolved","domain":"privacy_compliance","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":500,"context":"infrastructure","ip":[20,990],"pii":[1200,380]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"container","source_fingerprint":"66ec0da0e0ba3d3aa228b244d28d2762d83b838b58a95a4d16c43d2800b126fb","st":[3,990,3],"unstructured":"yes","targets":["method_result:delete_route#/methods/delete_route/returns/properties/routes"]},
"group#494f7bd5ae09dc49c41c47aa47a73dfe08b77a20b8239d2422b4f44c00b0434b":{"direct_pii":"unresolved","domain":"privacy_compliance","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":630,"context":"infrastructure","ip":[20,980],"pii":[1110,480]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"494f7bd5ae09dc49c41c47aa47a73dfe08b77a20b8239d2422b4f44c00b0434b","st":[59,1000,2],"unstructured":"yes","targets":["method_result:delete_route#/methods/delete_route/returns/properties/routes/items"]},
"group#314e9d890fb7e312b1b9b6016dbc2caa415a47510df65f2dcd91593a4bc8ec93":{"direct_pii":"unresolved","domain":"privacy_compliance","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":490,"context":"infrastructure","ip":[20,990],"pii":[730,270]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"314e9d890fb7e312b1b9b6016dbc2caa415a47510df65f2dcd91593a4bc8ec93","st":[65,1000,2],"unstructured":"yes","targets":["method_input:list_routes#/methods/list_routes/args"]},
"group#e67e178c72593bd972fde1b6149f4c922a59631dbbaaa7499815ae03d65a3b48":{"direct_pii":"unresolved","domain":"privacy_compliance","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":460,"context":"infrastructure","ip":[20,980],"pii":[1300,400]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"container","source_fingerprint":"e67e178c72593bd972fde1b6149f4c922a59631dbbaaa7499815ae03d65a3b48","st":[65,1000,2],"unstructured":"yes","targets":["method_result:list_routes#/methods/list_routes/returns"]},
"group#4895340bf63f0e0c633fe1167d5631ffbcb7f460d98069b178033dc25a18c5fb":{"direct_pii":"unresolved","domain":"privacy_compliance","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":730,"context":"infrastructure","ip":[30,980],"pii":[1170,340]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"container","source_fingerprint":"4895340bf63f0e0c633fe1167d5631ffbcb7f460d98069b178033dc25a18c5fb","st":[3,990,3],"unstructured":"yes","targets":["method_result:list_routes#/methods/list_routes/returns/properties/routes"]},
"group#93a97b6eee481dead17c6fce83f3ab10a0693cb002684218317283e46fc6c4b2":{"direct_pii":"unresolved","domain":"privacy_compliance","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":600,"context":"infrastructure","ip":[30,980],"pii":[1210,400]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"93a97b6eee481dead17c6fce83f3ab10a0693cb002684218317283e46fc6c4b2","st":[59,1000,2],"unstructured":"yes","targets":["method_result:list_routes#/methods/list_routes/returns/properties/routes/items"]}
}"####,
    }
}
// End source-owned Jev field context.
