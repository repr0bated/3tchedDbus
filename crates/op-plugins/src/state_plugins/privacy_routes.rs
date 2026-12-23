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
    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":470,"context":"infrastructure","ip":[40,960],"pii":[790,700]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"f36c16dac525d8da8bb92b23e3b805933818b722b2a989adeef0df7a696daf0a","st":[57,780,3],"unstructured":"yes","semantic_type_hint":"resource_identifier"} */ pub name: String,
    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":570,"context":"infrastructure","ip":[20,990],"pii":[300,710]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"identifier","source_fingerprint":"80df3f46ea39ccf09937698c7c65bb9f45a7866500bf582fa1ced88ace19f91f","st":[57,960,3],"unstructured":"yes","semantic_type_hint":"resource_identifier"} */ pub route_id: String,
    /* x-3tched-field-context: {"direct_pii":"yes","domain":"unresolved","evidence":[{"chunk_id":"chk_ver_f22e7af6a63b7e63846c6dd2_structured-v2_11060","chunk_sha256":"c8e364a3ebc7533d12c1d618245c6dc29bf8cda59534da5ce311b4e11dbf70f0","source_sha256":"81cf2de45ede9aef3de7ce09d65ea9d32f662c483bbf916f6e346292b22f7763","source_uri":"https://raw.githubusercontent.com/usnistgov/oscal-content/refs/tags/v1.3.0/nist.gov/SP800-53/rev5/json/NIST_SP-800-53_rev5_catalog.json","version_id":"ver_f22e7af6a63b7e63846c6dd2"}],"evidence_sufficient":"yes","linkable_pii":"yes","model":"jev-1.16.0","proprietary_ip":"no","restricted":"unresolved","review_required":true,"routing":{"confidence":590,"context":"identity_access"},"rubric":"field-context-grounded-v3-shared","secret":"no","semantic_role":"identity","source_fingerprint":"513f925473d1abc2f53e3061ee059c2d0f46ab43aa0dfa3fcf4ef644a5665f52","st":[72,960,1],"unstructured":"yes","semantic_type_hint":"user_identifier"} */ pub user_id: String,
    /* x-3tched-field-context: {"direct_pii":"yes","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"yes","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":520,"context":"identity_access","ip":[0,1000]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"identity","source_fingerprint":"3cd983c37138b77f8c475c8ef1ea460dc974b8e0579e47a9ab500611ef665813","st":[18,960,1],"unstructured":"yes","semantic_type_hint":"email_address"} */ pub email: String,
    /* x-3tched-field-context: {"direct_pii":"no","domain":"network","evidence":[{"chunk_id":"chk_ver_f22e7af6a63b7e63846c6dd2_structured-v2_11060","chunk_sha256":"c8e364a3ebc7533d12c1d618245c6dc29bf8cda59534da5ce311b4e11dbf70f0","source_sha256":"81cf2de45ede9aef3de7ce09d65ea9d32f662c483bbf916f6e346292b22f7763","source_uri":"https://raw.githubusercontent.com/usnistgov/oscal-content/refs/tags/v1.3.0/nist.gov/SP800-53/rev5/json/NIST_SP-800-53_rev5_catalog.json","version_id":"ver_f22e7af6a63b7e63846c6dd2"}],"evidence_sufficient":"yes","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"no","restricted":"no","review_required":true,"routing":{"confidence":440,"context":"infrastructure","pii":[1270,370]},"rubric":"field-context-grounded-v3-shared","secret":"no","semantic_role":"unresolved","source_fingerprint":"9c1ad99e0062b461c7637962cdd7a27883c58f4405002ebc94019911dcf7c6ce","st":[54,990,3],"unstructured":"yes","semantic_type_hint":"public_key"} */ pub wireguard_public_key: String,
    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":930,"context":"infrastructure","ip":[10,990],"pii":[560,440]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"e9e3b1b3bd18f3b0b551719bfad5b2d9db1cb85f913036d50e9c8da500391599","st":[31,960,3],"unstructured":"yes","semantic_type_hint":"ip_address"} */ pub assigned_ip: String,
    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":930,"context":"infrastructure","ip":[20,980],"pii":[330,670]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"a7ac929626155127bdfc1f58cb25d9d4e50a943541571b5dc04cda1d6244bc7e","st":[31,970,3],"unstructured":"yes","semantic_type_hint":"ip_address"} */ pub selector_ip: String,
    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":840,"context":"infrastructure","ip":[10,990],"pii":[390,590]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"40c0818440e4bdc9b65c73d97193c80f5268be3ad52a8d4da3e027b43a41aa2a","st":[57,600,3],"unstructured":"yes","semantic_type_hint":"unknown"} */ #[serde(default, skip_serializing_if = "Option::is_none")]
    pub container_name: Option<String>,
    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":960,"context":"infrastructure","ip":[0,1000],"pii":[60,950]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"configuration","source_fingerprint":"72ac7184301f89d059a2dca5b9af88429979898c26437020e4b0a99d5c09a384","st":[50,890,3],"unstructured":"yes","semantic_type_hint":"port_number"} */ pub ingress_port: String,
    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":960,"context":"infrastructure","ip":[20,980],"pii":[110,910]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"11e103e0d5a40957cdbfd970fa6422c621aba023958f1868d0202c9a2a8788b5","st":[31,880,3],"unstructured":"yes","semantic_type_hint":"ip_address"} */ pub next_hop: String,
    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":880,"context":"infrastructure","ip":[0,1000],"pii":[80,930]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"fad886f2fc0f96dda45fb0cd0f024cb518427a1fb9fb025bb4b6f4ec63981724","st":[1,1000,3],"unstructured":"no","semantic_type_hint":"boolean_flag"} */ pub enabled: bool,
    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":530,"context":"structural_metadata","ip":[0,1000],"pii":[210,800]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"time","source_fingerprint":"635078e85901d4264c979b68905fa4a77af3c66decbcc86eeec9dbd6586a67fc","st":[68,960,1],"unstructured":"yes","semantic_type_hint":"timestamp"} */ pub created_at: String,
    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":560,"context":"structural_metadata","ip":[0,1000],"pii":[130,870]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"time","source_fingerprint":"69494ec702266dcbfbdbede5c3f5e9f9371f1a9c8a0c14db610b17e98b7cff15","st":[68,960,1],"unstructured":"yes","semantic_type_hint":"timestamp"} */ pub updated_at: String,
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
"group#f36c16dac525d8da8bb92b23e3b805933818b722b2a989adeef0df7a696daf0a":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":470,"context":"infrastructure","ip":[40,960],"pii":[790,700]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"f36c16dac525d8da8bb92b23e3b805933818b722b2a989adeef0df7a696daf0a","st":[57,780,3],"unstructured":"yes","targets":["method_result:delete_route#/methods/delete_route/returns/$defs/PrivacyRoute/properties/name","method_result:list_routes#/methods/list_routes/returns/$defs/PrivacyRoute/properties/name"]},
"group#80df3f46ea39ccf09937698c7c65bb9f45a7866500bf582fa1ced88ace19f91f":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":570,"context":"infrastructure","ip":[20,990],"pii":[300,710]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"identifier","source_fingerprint":"80df3f46ea39ccf09937698c7c65bb9f45a7866500bf582fa1ced88ace19f91f","st":[57,960,3],"unstructured":"yes","targets":["method_result:delete_route#/methods/delete_route/returns/$defs/PrivacyRoute/properties/route_id","method_result:list_routes#/methods/list_routes/returns/$defs/PrivacyRoute/properties/route_id"]},
"group#513f925473d1abc2f53e3061ee059c2d0f46ab43aa0dfa3fcf4ef644a5665f52":{"direct_pii":"yes","domain":"unresolved","evidence":[{"chunk_id":"chk_ver_f22e7af6a63b7e63846c6dd2_structured-v2_11060","chunk_sha256":"c8e364a3ebc7533d12c1d618245c6dc29bf8cda59534da5ce311b4e11dbf70f0","source_sha256":"81cf2de45ede9aef3de7ce09d65ea9d32f662c483bbf916f6e346292b22f7763","source_uri":"https://raw.githubusercontent.com/usnistgov/oscal-content/refs/tags/v1.3.0/nist.gov/SP800-53/rev5/json/NIST_SP-800-53_rev5_catalog.json","version_id":"ver_f22e7af6a63b7e63846c6dd2"}],"evidence_sufficient":"yes","linkable_pii":"yes","model":"jev-1.16.0","proprietary_ip":"no","restricted":"unresolved","review_required":true,"routing":{"confidence":590,"context":"identity_access"},"rubric":"field-context-grounded-v3-shared","secret":"no","semantic_role":"identity","source_fingerprint":"513f925473d1abc2f53e3061ee059c2d0f46ab43aa0dfa3fcf4ef644a5665f52","st":[72,960,1],"unstructured":"yes","targets":["method_result:delete_route#/methods/delete_route/returns/$defs/PrivacyRoute/properties/user_id","method_result:list_routes#/methods/list_routes/returns/$defs/PrivacyRoute/properties/user_id"]},
"group#3cd983c37138b77f8c475c8ef1ea460dc974b8e0579e47a9ab500611ef665813":{"direct_pii":"yes","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"yes","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":520,"context":"identity_access","ip":[0,1000]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"identity","source_fingerprint":"3cd983c37138b77f8c475c8ef1ea460dc974b8e0579e47a9ab500611ef665813","st":[18,960,1],"unstructured":"yes","targets":["method_result:delete_route#/methods/delete_route/returns/$defs/PrivacyRoute/properties/email","method_result:list_routes#/methods/list_routes/returns/$defs/PrivacyRoute/properties/email"]},
"group#9c1ad99e0062b461c7637962cdd7a27883c58f4405002ebc94019911dcf7c6ce":{"direct_pii":"no","domain":"network","evidence":[{"chunk_id":"chk_ver_f22e7af6a63b7e63846c6dd2_structured-v2_11060","chunk_sha256":"c8e364a3ebc7533d12c1d618245c6dc29bf8cda59534da5ce311b4e11dbf70f0","source_sha256":"81cf2de45ede9aef3de7ce09d65ea9d32f662c483bbf916f6e346292b22f7763","source_uri":"https://raw.githubusercontent.com/usnistgov/oscal-content/refs/tags/v1.3.0/nist.gov/SP800-53/rev5/json/NIST_SP-800-53_rev5_catalog.json","version_id":"ver_f22e7af6a63b7e63846c6dd2"}],"evidence_sufficient":"yes","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"no","restricted":"no","review_required":true,"routing":{"confidence":440,"context":"infrastructure","pii":[1270,370]},"rubric":"field-context-grounded-v3-shared","secret":"no","semantic_role":"unresolved","source_fingerprint":"9c1ad99e0062b461c7637962cdd7a27883c58f4405002ebc94019911dcf7c6ce","st":[54,990,3],"unstructured":"yes","targets":["method_result:delete_route#/methods/delete_route/returns/$defs/PrivacyRoute/properties/wireguard_public_key","method_result:list_routes#/methods/list_routes/returns/$defs/PrivacyRoute/properties/wireguard_public_key"]},
"group#e9e3b1b3bd18f3b0b551719bfad5b2d9db1cb85f913036d50e9c8da500391599":{"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":930,"context":"infrastructure","ip":[10,990],"pii":[560,440]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"e9e3b1b3bd18f3b0b551719bfad5b2d9db1cb85f913036d50e9c8da500391599","st":[31,960,3],"unstructured":"yes","targets":["method_result:delete_route#/methods/delete_route/returns/$defs/PrivacyRoute/properties/assigned_ip","method_result:list_routes#/methods/list_routes/returns/$defs/PrivacyRoute/properties/assigned_ip"]},
"group#a7ac929626155127bdfc1f58cb25d9d4e50a943541571b5dc04cda1d6244bc7e":{"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":930,"context":"infrastructure","ip":[20,980],"pii":[330,670]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"a7ac929626155127bdfc1f58cb25d9d4e50a943541571b5dc04cda1d6244bc7e","st":[31,970,3],"unstructured":"yes","targets":["method_result:delete_route#/methods/delete_route/returns/$defs/PrivacyRoute/properties/selector_ip","method_result:list_routes#/methods/list_routes/returns/$defs/PrivacyRoute/properties/selector_ip"]},
"group#40c0818440e4bdc9b65c73d97193c80f5268be3ad52a8d4da3e027b43a41aa2a":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":840,"context":"infrastructure","ip":[10,990],"pii":[390,590]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"40c0818440e4bdc9b65c73d97193c80f5268be3ad52a8d4da3e027b43a41aa2a","st":[57,600,3],"unstructured":"yes","targets":["method_result:delete_route#/methods/delete_route/returns/$defs/PrivacyRoute/properties/container_name","method_result:list_routes#/methods/list_routes/returns/$defs/PrivacyRoute/properties/container_name"]},
"group#72ac7184301f89d059a2dca5b9af88429979898c26437020e4b0a99d5c09a384":{"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":960,"context":"infrastructure","ip":[0,1000],"pii":[60,950]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"configuration","source_fingerprint":"72ac7184301f89d059a2dca5b9af88429979898c26437020e4b0a99d5c09a384","st":[50,890,3],"unstructured":"yes","targets":["method_result:delete_route#/methods/delete_route/returns/$defs/PrivacyRoute/properties/ingress_port","method_result:list_routes#/methods/list_routes/returns/$defs/PrivacyRoute/properties/ingress_port"]},
"group#11e103e0d5a40957cdbfd970fa6422c621aba023958f1868d0202c9a2a8788b5":{"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":960,"context":"infrastructure","ip":[20,980],"pii":[110,910]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"11e103e0d5a40957cdbfd970fa6422c621aba023958f1868d0202c9a2a8788b5","st":[31,880,3],"unstructured":"yes","targets":["method_result:delete_route#/methods/delete_route/returns/$defs/PrivacyRoute/properties/next_hop","method_result:list_routes#/methods/list_routes/returns/$defs/PrivacyRoute/properties/next_hop"]},
"group#fad886f2fc0f96dda45fb0cd0f024cb518427a1fb9fb025bb4b6f4ec63981724":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":880,"context":"infrastructure","ip":[0,1000],"pii":[80,930]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"fad886f2fc0f96dda45fb0cd0f024cb518427a1fb9fb025bb4b6f4ec63981724","st":[1,1000,3],"unstructured":"no","targets":["method_result:delete_route#/methods/delete_route/returns/$defs/PrivacyRoute/properties/enabled","method_result:list_routes#/methods/list_routes/returns/$defs/PrivacyRoute/properties/enabled"]},
"group#635078e85901d4264c979b68905fa4a77af3c66decbcc86eeec9dbd6586a67fc":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":530,"context":"structural_metadata","ip":[0,1000],"pii":[210,800]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"time","source_fingerprint":"635078e85901d4264c979b68905fa4a77af3c66decbcc86eeec9dbd6586a67fc","st":[68,960,1],"unstructured":"yes","targets":["method_result:delete_route#/methods/delete_route/returns/$defs/PrivacyRoute/properties/created_at","method_result:list_routes#/methods/list_routes/returns/$defs/PrivacyRoute/properties/created_at"]},
"group#69494ec702266dcbfbdbede5c3f5e9f9371f1a9c8a0c14db610b17e98b7cff15":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":560,"context":"structural_metadata","ip":[0,1000],"pii":[130,870]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"time","source_fingerprint":"69494ec702266dcbfbdbede5c3f5e9f9371f1a9c8a0c14db610b17e98b7cff15","st":[68,960,1],"unstructured":"yes","targets":["method_result:delete_route#/methods/delete_route/returns/$defs/PrivacyRoute/properties/updated_at","method_result:list_routes#/methods/list_routes/returns/$defs/PrivacyRoute/properties/updated_at"]},
"group#6d7d3e674cbac797fac5663f0025a200bc1ed1f8e86717439f4ff4c19035a8a7":{"direct_pii":"no","domain":"unresolved","evidence":[{"chunk_id":"chk_ver_f6780474c73e60d4cb3c9aa6_structured-v3_106","chunk_sha256":"1299269ea94776efcdfb12941fbc444a687e582262e03760569ec1d192d19217","source_sha256":"6bc872788f9237e3687e3434353a233b71ed54d7092ab4502f2dab56d1855ad6","source_uri":"https://pages.nist.gov/OSCAL-Reference/models/v1.2.3/mapping/json-reference/","version_id":"ver_f6780474c73e60d4cb3c9aa6"}],"evidence_sufficient":"yes","linkable_pii":"no","model":"jev-1.16.0","proprietary_ip":"no","restricted":"no","review_required":true,"routing":{"confidence":480,"context":"infrastructure"},"rubric":"field-context-grounded-v3-shared","secret":"no","semantic_role":"identifier","source_fingerprint":"6d7d3e674cbac797fac5663f0025a200bc1ed1f8e86717439f4ff4c19035a8a7","st":[57,950,3],"unstructured":"yes","targets":["state#/fields/routes/field_type/array/object/name"]},
"group#8909ffed1c583c4b48e2bd47d29853a2b9d5fd820ffa539d254ebc25d387b430":{"direct_pii":"no","domain":"unresolved","evidence":[{"chunk_id":"chk_ver_f22e7af6a63b7e63846c6dd2_structured-v2_4724","chunk_sha256":"dd83c1634659029a270ca483a69f985ee0b5615c0222172cf6bd8440ab17895c","source_sha256":"81cf2de45ede9aef3de7ce09d65ea9d32f662c483bbf916f6e346292b22f7763","source_uri":"https://raw.githubusercontent.com/usnistgov/oscal-content/refs/tags/v1.3.0/nist.gov/SP800-53/rev5/json/NIST_SP-800-53_rev5_catalog.json","version_id":"ver_f22e7af6a63b7e63846c6dd2"}],"evidence_sufficient":"yes","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"no","restricted":"no","review_required":true,"routing":{"confidence":580,"context":"infrastructure","pii":[1360,430]},"rubric":"field-context-grounded-v3-shared","secret":"no","semantic_role":"identifier","source_fingerprint":"8909ffed1c583c4b48e2bd47d29853a2b9d5fd820ffa539d254ebc25d387b430","st":[57,960,3],"unstructured":"yes","targets":["state#/fields/routes/field_type/array/object/route_id"]},
"group#80e9a67ad4ede44da17720f085154f82b0117edbe0e17cff4f5938bbbf867501":{"direct_pii":"unresolved","domain":"privacy_compliance","evidence":[{"chunk_id":"chk_ver_f22e7af6a63b7e63846c6dd2_structured-v2_1236","chunk_sha256":"8244dd360178eadb1033f69ed547774c03c456e12a9acad8bdfcf0818413b8f9","source_sha256":"81cf2de45ede9aef3de7ce09d65ea9d32f662c483bbf916f6e346292b22f7763","source_uri":"https://raw.githubusercontent.com/usnistgov/oscal-content/refs/tags/v1.3.0/nist.gov/SP800-53/rev5/json/NIST_SP-800-53_rev5_catalog.json","version_id":"ver_f22e7af6a63b7e63846c6dd2"}],"evidence_sufficient":"yes","linkable_pii":"yes","model":"jev-1.16.0","proprietary_ip":"no","restricted":"unresolved","review_required":true,"routing":{"confidence":900,"context":"identity_access","pii":[1940,420]},"rubric":"field-context-grounded-v3-shared","secret":"no","semantic_role":"identity","source_fingerprint":"80e9a67ad4ede44da17720f085154f82b0117edbe0e17cff4f5938bbbf867501","st":[72,960,1],"unstructured":"yes","targets":["state#/fields/routes/field_type/array/object/user_id"]},
"group#24d08d5ae7eb7da9ddb2e0727b7724157c01732bfe8932c59566309efb4c5c78":{"direct_pii":"yes","domain":"unresolved","evidence":[{"chunk_id":"chk_ver_ea67b73902df68053fc810de_structured-v3_3","chunk_sha256":"54a165d85aef51b80057d3944ecf09449d9d782b6a0ba7c5c00a02b41bdac1ba","source_sha256":"1eca2bb40dd3e1a9e30293e24f56bb78c2472605001d918d280d293132fd5b2e","source_uri":"https://raw.githubusercontent.com/oscal-compass/compliance-trestle-demos/55275d2e5b29d672c74d78eefecfd53d2d46d6d5/ssp_author_demo/test_system/au/au-3.md","version_id":"ver_ea67b73902df68053fc810de"}],"evidence_sufficient":"yes","linkable_pii":"yes","model":"jev-1.16.0","proprietary_ip":"no","restricted":"unresolved","review_required":true,"routing":{"confidence":670,"context":"identity_access"},"rubric":"field-context-grounded-v3-shared","secret":"no","semantic_role":"identity","source_fingerprint":"24d08d5ae7eb7da9ddb2e0727b7724157c01732bfe8932c59566309efb4c5c78","st":[18,960,1],"unstructured":"yes","targets":["state#/fields/routes/field_type/array/object/email"]},
"group#20bc285bef2f841ba1ba43ca014b90097f5ce029d0291eb66564310fec08f151":{"direct_pii":"no","domain":"unresolved","evidence":[{"chunk_id":"chk_ver_f22e7af6a63b7e63846c6dd2_structured-v2_4730","chunk_sha256":"e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855","source_sha256":"81cf2de45ede9aef3de7ce09d65ea9d32f662c483bbf916f6e346292b22f7763","source_uri":"https://raw.githubusercontent.com/usnistgov/oscal-content/refs/tags/v1.3.0/nist.gov/SP800-53/rev5/json/NIST_SP-800-53_rev5_catalog.json","version_id":"ver_f22e7af6a63b7e63846c6dd2"}],"evidence_sufficient":"yes","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"no","restricted":"no","review_required":true,"routing":{"confidence":810,"context":"identity_access","pii":[1440,390]},"rubric":"field-context-grounded-v3-shared","secret":"no","semantic_role":"unresolved","source_fingerprint":"20bc285bef2f841ba1ba43ca014b90097f5ce029d0291eb66564310fec08f151","st":[54,1000,3],"unstructured":"yes","targets":["state#/fields/routes/field_type/array/object/wireguard_public_key"]},
"group#7234d7b51fa859c14f654727b5cd94754a47b1044f19610d96810d1acffbe054":{"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":980,"context":"infrastructure","ip":[10,990],"pii":[890,530]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"7234d7b51fa859c14f654727b5cd94754a47b1044f19610d96810d1acffbe054","st":[31,960,3],"unstructured":"yes","targets":["state#/fields/routes/field_type/array/object/assigned_ip"]},
"group#971baf139d0a91286cddd7c001b1c4f695fd03b2e6f680cabc2da6c8e86fb8a5":{"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":980,"context":"infrastructure","ip":[10,990],"pii":[620,490]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"971baf139d0a91286cddd7c001b1c4f695fd03b2e6f680cabc2da6c8e86fb8a5","st":[31,990,3],"unstructured":"yes","targets":["state#/fields/routes/field_type/array/object/selector_ip"]},
"group#c10f868d378d4ac9af320f85e0ba85fe412d8c5ce81066ccc52c22aac03c70c7":{"direct_pii":"unresolved","domain":"compute","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":960,"context":"infrastructure","ip":[10,990],"pii":[490,530]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"c10f868d378d4ac9af320f85e0ba85fe412d8c5ce81066ccc52c22aac03c70c7","st":[57,790,3],"unstructured":"yes","targets":["state#/fields/routes/field_type/array/object/container_name"]},
"group#079cbfcd0af6752ce57d4db77666a67c52db54fb904c6c6b15dfdf11d429a7f9":{"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":980,"context":"infrastructure","ip":[10,1000],"pii":[130,870]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"configuration","source_fingerprint":"079cbfcd0af6752ce57d4db77666a67c52db54fb904c6c6b15dfdf11d429a7f9","st":[50,780,3],"unstructured":"yes","targets":["state#/fields/routes/field_type/array/object/ingress_port"]},
"group#40c7890dabd837cc86fd2b2e33489c54f5a957593be54a5ee04c7e51d192df4b":{"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":990,"context":"infrastructure","ip":[10,990],"pii":[230,770]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"40c7890dabd837cc86fd2b2e33489c54f5a957593be54a5ee04c7e51d192df4b","st":[31,530,3],"unstructured":"yes","targets":["state#/fields/routes/field_type/array/object/next_hop"]},
"group#2b0d48f34c852b5a1281ff494ad5fdbe1e082e437b7a1e7853a7580a15b84796":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":940,"context":"infrastructure","ip":[0,1000],"pii":[130,880]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"configuration","source_fingerprint":"2b0d48f34c852b5a1281ff494ad5fdbe1e082e437b7a1e7853a7580a15b84796","st":[1,1000,3],"unstructured":"no","targets":["state#/fields/routes/field_type/array/object/enabled"]},
"group#e6bfbf759b491ddaa1fad29f76d487288affc191cc68d3ae03ef9844eac8ca78":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":670,"context":"structural_metadata","ip":[0,1000],"pii":[220,780]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"time","source_fingerprint":"e6bfbf759b491ddaa1fad29f76d487288affc191cc68d3ae03ef9844eac8ca78","st":[68,960,1],"unstructured":"yes","targets":["state#/fields/routes/field_type/array/object/created_at"]},
"group#a9affb7e6b5791a6b7746b88ca190457befc513cf0bed173fcbd566aa308d157":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":680,"context":"structural_metadata","ip":[0,1000],"pii":[140,870]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"time","source_fingerprint":"a9affb7e6b5791a6b7746b88ca190457befc513cf0bed173fcbd566aa308d157","st":[68,960,1],"unstructured":"yes","targets":["state#/fields/routes/field_type/array/object/updated_at"]},
"group#f746d11f885e20c748b5ad17f117c340ee1632bba577a0785f46dcc8959c16f7":{"direct_pii":"unresolved","domain":"privacy_compliance","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":820,"context":"infrastructure","ip":[10,990],"pii":[1430,300]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"container","source_fingerprint":"f746d11f885e20c748b5ad17f117c340ee1632bba577a0785f46dcc8959c16f7","st":[3,990,3],"unstructured":"yes","targets":["state#/fields/routes"]},
"group#e3021756bf877a42827dc17a828c1f396def6dfb1a3a275c3f56ce10211050de":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":360,"context":"structural_metadata","ip":[10,990],"pii":[790,560]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"container","source_fingerprint":"e3021756bf877a42827dc17a828c1f396def6dfb1a3a275c3f56ce10211050de","st":[65,580,3],"unstructured":"yes","targets":["state#/fields/routes/field_type/array"]},
"group#bc07fcd2f358f9198925db2e86c38f2f51045524b069d2e681ba2da38ef44952":{"direct_pii":"unresolved","domain":"privacy_compliance","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":320,"context":"code_schema","ip":[20,980],"pii":[210,790]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"container","source_fingerprint":"bc07fcd2f358f9198925db2e86c38f2f51045524b069d2e681ba2da38ef44952","st":[65,1000,2],"unstructured":"unresolved","targets":["method_input:delete_route#/methods/delete_route/args"]},
"group#1f3305b67bcd058d136cf3ef4088ed1905a17b20ccf7bb8b119683baeb96137a":{"direct_pii":"unresolved","domain":"privacy_compliance","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":540,"context":"infrastructure","ip":[10,990],"pii":[170,820]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"1f3305b67bcd058d136cf3ef4088ed1905a17b20ccf7bb8b119683baeb96137a","st":[57,930,3],"unstructured":"yes","targets":["method_input:delete_route#/methods/delete_route/args/properties/route_id"]},
"group#1d5a9d0f1f055db67d7b4797f1fdb4712d6b772c97256bdaa7a6598d4e97d843":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":340,"context":"code_schema","ip":[20,980],"pii":[130,880]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"container","source_fingerprint":"1d5a9d0f1f055db67d7b4797f1fdb4712d6b772c97256bdaa7a6598d4e97d843","st":[65,1000,2],"unstructured":"unresolved","targets":["method_result:delete_route#/methods/delete_route/returns"]},
"group#62b06af8dad6b26a96e4bb17b06b2e34df61025ecfe7da32453c1617d7508f22":{"direct_pii":"unresolved","domain":"privacy_compliance","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":580,"context":"code_schema","ip":[30,980],"pii":[1070,420]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"62b06af8dad6b26a96e4bb17b06b2e34df61025ecfe7da32453c1617d7508f22","st":[65,970,3],"unstructured":"yes","targets":["method_result:delete_route#/methods/delete_route/returns/$defs/PrivacyRoute","method_result:list_routes#/methods/list_routes/returns/$defs/PrivacyRoute"]},
"group#eed0977fc1456b454c980e5bbe0933731727d5af3dbc43e5b267aad6ca9e92f0":{"direct_pii":"unresolved","domain":"privacy_compliance","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":500,"context":"infrastructure","ip":[20,990],"pii":[1200,380]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"container","source_fingerprint":"eed0977fc1456b454c980e5bbe0933731727d5af3dbc43e5b267aad6ca9e92f0","st":[3,990,3],"unstructured":"yes","targets":["method_result:delete_route#/methods/delete_route/returns/properties/routes"]},
"group#33669bf3203d8dedce2d8c0eaaa85a2617db5f9cdb3b47970327239d782610c7":{"direct_pii":"unresolved","domain":"privacy_compliance","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":630,"context":"infrastructure","ip":[20,980],"pii":[1110,480]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"33669bf3203d8dedce2d8c0eaaa85a2617db5f9cdb3b47970327239d782610c7","st":[59,1000,2],"unstructured":"yes","targets":["method_result:delete_route#/methods/delete_route/returns/properties/routes/items"]},
"group#468c02f9f1acdc408427802b5777dc2982c1c4a58b005abdaacec4b4b203e0f9":{"direct_pii":"unresolved","domain":"privacy_compliance","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":490,"context":"infrastructure","ip":[20,990],"pii":[730,270]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"468c02f9f1acdc408427802b5777dc2982c1c4a58b005abdaacec4b4b203e0f9","st":[65,1000,2],"unstructured":"yes","targets":["method_input:list_routes#/methods/list_routes/args"]},
"group#c52aa80f020eb74fa6074f4ee78fd3f8410b61d9e141b18aa03e543fa685bcc5":{"direct_pii":"unresolved","domain":"privacy_compliance","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":460,"context":"infrastructure","ip":[20,980],"pii":[1300,400]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"container","source_fingerprint":"c52aa80f020eb74fa6074f4ee78fd3f8410b61d9e141b18aa03e543fa685bcc5","st":[65,1000,2],"unstructured":"yes","targets":["method_result:list_routes#/methods/list_routes/returns"]},
"group#0b0d67f6ecf4194b1d903b5516197b985a122bb3d2b222c53b278f8965d9c20c":{"direct_pii":"unresolved","domain":"privacy_compliance","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":730,"context":"infrastructure","ip":[30,980],"pii":[1170,340]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"container","source_fingerprint":"0b0d67f6ecf4194b1d903b5516197b985a122bb3d2b222c53b278f8965d9c20c","st":[3,990,3],"unstructured":"yes","targets":["method_result:list_routes#/methods/list_routes/returns/properties/routes"]},
"group#561f1e97bb3644aad4e0015a9176bee3eb521996215d406ce95a26080eaca1c5":{"direct_pii":"unresolved","domain":"privacy_compliance","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":600,"context":"infrastructure","ip":[30,980],"pii":[1210,400]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"561f1e97bb3644aad4e0015a9176bee3eb521996215d406ce95a26080eaca1c5","st":[59,1000,2],"unstructured":"yes","targets":["method_result:list_routes#/methods/list_routes/returns/properties/routes/items"]}
}"####,
    }
}
// End source-owned Jev field context.
