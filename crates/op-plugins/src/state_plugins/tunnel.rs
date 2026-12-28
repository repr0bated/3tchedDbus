//! The door tunnel: the host door (10.0.0.2:8090) spliced over a shared socket
//! into the door-owning container's own tonic door, where TLS ends.
//!
//! The host bridge owns the mux (crate `op-tunnel-mux`). This plugin is its
//! sealed schema: state and controls are methods visible through 3tchedFS on
//! the host and in the chatbot. The bytes never pass through this plugin or
//! state; they stay on the socket.

use anyhow::Result;
use async_trait::async_trait;
use op_state::{ApplyResult, Checkpoint, DiffMetadata, PluginCapabilities, StateDiff, StatePlugin};
use op_state_store::{CapabilityDecl, PluginSchema, SideEffect};
use serde::{Deserialize, Serialize};
use simd_json::OwnedValue as Value;

/// Observed door state, committed by the bridge after each method.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize, schemars::JsonSchema)]
#[serde(deny_unknown_fields)]
#[schemars(extend("x-oscal-subid" = "sch.software.plugin.tunnel.schema@v1"))]
#[schemars(extend("x-oscal-category" = "network"))]
pub struct TunnelState {
    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":920,"context":"infrastructure","ip":[10,990],"pii":[60,950]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"configuration","source_fingerprint":"2baaa1f7b628308508734d2f7364e529da79b532d8439c6b2bc8d4baa9730322","st":[28,370,3],"unstructured":"yes","semantic_type_hint":"unknown"} */ /// Host door address the mux listens on.
    pub door: String,
    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":940,"context":"infrastructure","ip":[10,990],"pii":[40,970]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"9e9581d44694fc4d1fb3ae48a2e1ad333d3f06b709443dadd41ec2d14cfc3b83","st":[22,900,3],"unstructured":"yes","semantic_type_hint":"file_path"} */ /// Shared door socket bound into the door-owning container.
    pub socket: String,
    /* x-3tched-field-context: {"direct_pii":"no","domain":"network","evidence":[{"chunk_id":"chk_ver_11eba0056d2b055999b0daf4_structured-v2_4298","chunk_sha256":"90d5940538ea672841465eba95117ab4a8c2f72f5f5132f9f232bdcf99a733b0","source_sha256":"4d254976acfcb6b208538c6f859bca516e6e5bf220fbfc8d3bbfb4afb60838ec","source_uri":"https://raw.githubusercontent.com/usnistgov/oscal-content/refs/tags/v1.6.0/nist.gov/SP800-53/rev5/json/NIST_SP-800-53_rev5_MODERATE-baseline-resolved-profile_catalog.json","version_id":"ver_11eba0056d2b055999b0daf4"}],"evidence_sufficient":"yes","linkable_pii":"no","model":"jev-1.16.0","proprietary_ip":"no","restricted":"no","review_required":true,"routing":{"confidence":930,"context":"infrastructure"},"rubric":"field-context-grounded-v3-shared","secret":"no","semantic_role":"unresolved","source_fingerprint":"f19878e0fb033cfa4894e42f061b3a148932a46ef583dc2588684db21a3b7ede","st":[1,1000,3],"unstructured":"no","semantic_type_hint":"boolean_flag"} */ /// Whether new door connections are delivered.
    pub open: bool,
    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":900,"context":"infrastructure","ip":[10,990],"pii":[60,950]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"316c23b7bb16d56cc85491181456a05ca38d6331203025f92292a79b5173173e","st":[3,820,3],"unstructured":"yes","semantic_type_hint":"collection"} */ /// Host uids of containers holding the door (one is the owner).
    pub waiting_uids: Vec<u32>,
    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":960,"context":"infrastructure","ip":[0,1000],"pii":[10,990]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"5a726464082e5d07462a4cb77056841babdf8a75c7ae72aed81fa7871d17e5f9","st":[8,990,3],"unstructured":"no","semantic_type_hint":"count"} */ /// Accepts held open by the owner.
    pub waiting: u32,
    /* x-3tched-field-context: {"direct_pii":"no","domain":"network","evidence":[{"chunk_id":"chk_ver_11eba0056d2b055999b0daf4_structured-v2_4272","chunk_sha256":"fe0c25ade29af19617dbd3ee65021061960224803e3b95272bd4a7b423cf703e","source_sha256":"4d254976acfcb6b208538c6f859bca516e6e5bf220fbfc8d3bbfb4afb60838ec","source_uri":"https://raw.githubusercontent.com/usnistgov/oscal-content/refs/tags/v1.6.0/nist.gov/SP800-53/rev5/json/NIST_SP-800-53_rev5_MODERATE-baseline-resolved-profile_catalog.json","version_id":"ver_11eba0056d2b055999b0daf4"}],"evidence_sufficient":"yes","linkable_pii":"no","model":"jev-1.16.0","proprietary_ip":"no","restricted":"no","review_required":true,"routing":{"confidence":970,"context":"infrastructure"},"rubric":"field-context-grounded-v3-shared","secret":"no","semantic_role":"unresolved","source_fingerprint":"33a9e0a99c93352b3dc4e9ded8f7b7926f33f890214a46d3ab37d6bbad9599bb","st":[8,1000,3],"unstructured":"no","semantic_type_hint":"count"} */ /// Door connections currently spliced.
    pub active: u32,
    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":960,"context":"infrastructure","ip":[0,1000],"pii":[50,960]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"time","source_fingerprint":"d7144982053283b614990197f69d341946253a7152c2845db21f989a9cffc314","st":[68,990,3],"unstructured":"no","semantic_type_hint":"timestamp"} */ /// Unix seconds of the oldest active connection.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub oldest_active_since: Option<i64>,
    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":930,"context":"infrastructure","ip":[0,1000],"pii":[60,950]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"configuration","source_fingerprint":"f6b23df56ee4d9024f44e93507bed08688bfbe4f9a9344d4632511fa860178a3","st":[28,830,3],"unstructured":"yes","semantic_type_hint":"hostname"} */ /// Browser listener host, absent when the browser door is not configured.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[schemars(extend("x-oscal-subid" = "sch.software.plugin.tunnel.browser-door@v1"))]
    pub browser_door: Option<String>,
    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":940,"context":"infrastructure","ip":[0,1000],"pii":[20,990]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"4e7bd72a231bdc1ebc9091b2ccfd3b586c90dc6abed39f991c278dbf2053ddda","st":[1,1000,3],"unstructured":"no","semantic_type_hint":"boolean_flag"} */ /// Whether the browser door delivers new connections.
    #[serde(default)]
    #[schemars(extend("x-oscal-subid" = "sch.software.plugin.tunnel.browser-open@v1"))]
    pub browser_open: bool,
    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":960,"context":"infrastructure","ip":[0,1000],"pii":[10,990]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"c69a240302be1319d33eba0f41aa7f0ffe9f0d326d6ade4c8bfdf0c4610e4593","st":[8,1000,3],"unstructured":"no","semantic_type_hint":"count"} */ /// Total pending browser accepts across all containers.
    #[serde(default)]
    #[schemars(extend("x-oscal-subid" = "sch.software.plugin.tunnel.browser-waiting@v1"))]
    pub browser_waiting: u32,
    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":960,"context":"infrastructure","ip":[0,1000],"pii":[10,990]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"1daa34e041f7b9fc17f4d22766e3bdda74e51bf0a901d3fcf0b6f683a341bafa","st":[8,1000,3],"unstructured":"no","semantic_type_hint":"count"} */ /// Total active browser splices across all containers.
    #[serde(default)]
    #[schemars(extend("x-oscal-subid" = "sch.software.plugin.tunnel.browser-active@v1"))]
    pub browser_active: u32,
}

#[derive(
    Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize, schemars::JsonSchema,
)]
#[serde(rename_all = "lowercase")]
pub enum Door {
    #[default]
    Control,
    Browser,
}

#[derive(Debug, Clone, Serialize, Deserialize, schemars::JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct SetOpenInput {
    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":880,"context":"infrastructure","ip":[0,1000],"pii":[20,990]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"95fd6abfc028f3a41abb206473499e7e97e93ebd8eff13294242b56e2c78d58e","st":[1,1000,3],"unstructured":"no","semantic_type_hint":"boolean_flag"} */ /// true delivers new door connections; false refuses them and drops every
    /// active connection.
    pub open: bool,
    #[serde(default)]
    pub door: Door,
}

#[derive(Debug, Clone, Serialize, Deserialize, schemars::JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct CloseConnectionsInput {
    #[serde(default)]
    pub door: Door,
}

#[derive(Debug, Clone, Serialize, Deserialize, schemars::JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct CloseConnectionsOutput {
    /* x-3tched-field-context: {"direct_pii":"no","domain":"network","evidence":[{"chunk_id":"chk_ver_11eba0056d2b055999b0daf4_structured-v2_1183","chunk_sha256":"174b2aa7bfce49083171ecea904c852a284fd15b66048b0e237d93c5fee2770e","source_sha256":"4d254976acfcb6b208538c6f859bca516e6e5bf220fbfc8d3bbfb4afb60838ec","source_uri":"https://raw.githubusercontent.com/usnistgov/oscal-content/refs/tags/v1.6.0/nist.gov/SP800-53/rev5/json/NIST_SP-800-53_rev5_MODERATE-baseline-resolved-profile_catalog.json","version_id":"ver_11eba0056d2b055999b0daf4"}],"evidence_sufficient":"yes","linkable_pii":"no","model":"jev-1.16.0","proprietary_ip":"no","restricted":"no","review_required":true,"routing":{"confidence":880,"context":"infrastructure"},"rubric":"field-context-grounded-v3-shared","secret":"no","semantic_role":"unresolved","source_fingerprint":"4b2265b32f4dd63f429c3a50eaa8aefd0b573b6eb257c89043f71afdc21ab4bd","st":[8,1000,3],"unstructured":"no","semantic_type_hint":"count"} */ /// Active connections dropped.
    pub closed: u32,
    pub state: TunnelState,
}

pub struct TunnelPlugin;

impl Default for TunnelPlugin {
    fn default() -> Self {
        Self
    }
}

#[async_trait]
impl StatePlugin for TunnelPlugin {
    fn name(&self) -> &str {
        "tunnel"
    }
    fn version(&self) -> &str {
        "1.1.0"
    }
    fn schema(&self) -> Option<PluginSchema> {
        let mut schema = tunnel_schema();
        super::common::oscal::ensure_category_metadata_fields(&mut schema);
        Some(schema.subsidiary(|capability| matches!(capability, "tunnel.read")))
    }
    async fn calculate_diff(&self, _current: &Value, _desired: &Value) -> Result<StateDiff> {
        Ok(StateDiff {
            plugin: self.name().to_string(),
            actions: vec![],
            metadata: DiffMetadata {
                timestamp: chrono::Utc::now().timestamp(),
                current_hash: "observed".into(),
                desired_hash: "observed".into(),
            },
        })
    }
    async fn apply_state(&self, diff: &StateDiff) -> Result<ApplyResult> {
        anyhow::ensure!(
            diff.actions.is_empty(),
            "tunnel state is observed; change it through set_open or close_connections"
        );
        Ok(ApplyResult {
            success: true,
            changes_applied: vec![],
            errors: vec![],
            checkpoint: None,
        })
    }
    async fn verify_state(&self, _desired: &Value) -> Result<bool> {
        Ok(true)
    }
    async fn create_checkpoint(&self) -> Result<Checkpoint> {
        Ok(Checkpoint {
            id: uuid::Uuid::new_v4().to_string(),
            plugin: self.name().to_string(),
            timestamp: chrono::Utc::now().timestamp(),
            state_snapshot: simd_json::serde::to_owned_value(TunnelState::default())?,
            backend_checkpoint: None,
        })
    }
    async fn rollback(&self, _checkpoint: &Checkpoint) -> Result<()> {
        anyhow::bail!("tunnel has no rollback surface; the door state is observed")
    }
    fn capabilities(&self) -> PluginCapabilities {
        PluginCapabilities {
            supports_rollback: false,
            supports_checkpoints: false,
            supports_verification: true,
            atomic_operations: false,
        }
    }
}

pub(crate) fn tunnel_schema() -> PluginSchema {
    use super::plugin_scaffold_helpers::{EmptyInput, method_decl_from_schemars_with_output};
    let root = serde_json::to_value(schemars::schema_for!(TunnelState)).expect("schema serializes");
    let mut schema = super::schemars_adapter::plugin_schema_from_json(
        "tunnel",
        "1.1.0",
        "Control-plane and browser tunnel doors: status and open/close controls only; bytes stay on the sockets",
        &root,
    );
    let example = simd_json::serde::to_owned_value(TunnelState {
        door: "10.0.0.2:8090".into(),
        socket: "/run/opdbus/tunnel/tunnel.sock".into(),
        open: true,
        ..TunnelState::default()
    })
    .expect("state serializes");
    super::schemars_adapter::apply_state_defaults(&mut schema, &example);
    schema.example = Some(example);
    schema.methods.insert(
        "status".into(),
        method_decl_from_schemars_with_output::<EmptyInput, TunnelState>(
            "status",
            SideEffect::Read,
            true,
            "tunnel.read",
            "obs.network.tunnel.status@v1",
        ),
    );
    schema.methods.insert(
        "set_open".into(),
        method_decl_from_schemars_with_output::<SetOpenInput, TunnelState>(
            "set_open",
            SideEffect::Mutation,
            true,
            "tunnel.admin",
            "mut.network.tunnel.set-open@v1",
        ),
    );
    schema.methods.insert(
        "close_connections".into(),
        method_decl_from_schemars_with_output::<CloseConnectionsInput, CloseConnectionsOutput>(
            "close_connections",
            SideEffect::Mutation,
            false,
            "tunnel.admin",
            "mut.network.tunnel.close-connections@v1",
        ),
    );
    for (id, description) in [
        ("tunnel.read", "Read the door tunnel's state."),
        (
            "tunnel.admin",
            "Open or close the door and drop its active connections.",
        ),
    ] {
        schema.capabilities.insert(
            id.into(),
            CapabilityDecl {
                id: id.into(),
                description: description.into(),
            },
        );
    }
    schema
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn declares_status_and_controls_only() {
        let schema = tunnel_schema();
        let mut methods: Vec<&String> = schema.methods.keys().collect();
        methods.sort();
        assert_eq!(methods, ["close_connections", "set_open", "status"]);
        assert_eq!(schema.methods["status"].side_effect, SideEffect::Read);
    }

    #[test]
    fn browser_fields_publish_distinct_subids() {
        let schema = tunnel_schema();
        for field in [
            "browser_door",
            "browser_open",
            "browser_waiting",
            "browser_active",
        ] {
            let subid = format!("sch.software.plugin.tunnel.{}@v1", field.replace('_', "-"));
            assert_eq!(schema.subids.get(field), Some(&subid));
        }
    }

    #[test]
    fn controls_default_to_control_and_reject_unknown_doors() {
        assert_eq!(
            serde_json::from_str::<SetOpenInput>(r#"{"open":true}"#)
                .unwrap()
                .door,
            Door::Control
        );
        assert_eq!(
            serde_json::from_str::<CloseConnectionsInput>("{}")
                .unwrap()
                .door,
            Door::Control
        );
        assert_eq!(
            serde_json::from_str::<CloseConnectionsInput>(r#"{"door":"browser"}"#)
                .unwrap()
                .door,
            Door::Browser
        );
        assert!(serde_json::from_str::<SetOpenInput>(r#"{"door":"other","open":true}"#).is_err());
    }
}

inventory::submit! {
    crate::default_registry::PluginReg::new("tunnel", |_ctx| std::sync::Arc::new(TunnelPlugin))
}

// Source-owned Jev field context. Candidate classifications require review.
inventory::submit! {
    op_blob::field_context::PluginFieldContexts {
        plugin_id: "tunnel",
        contract_sha256: "8cf1658a3d9918f109a5c7a91544291e75e6ff9e42b39fb8384d5e38b3044a01",
        annotations_json: r####"{
"group#2baaa1f7b628308508734d2f7364e529da79b532d8439c6b2bc8d4baa9730322":{"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":920,"context":"infrastructure","ip":[10,990],"pii":[60,950]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"configuration","source_fingerprint":"2baaa1f7b628308508734d2f7364e529da79b532d8439c6b2bc8d4baa9730322","st":[28,370,3],"unstructured":"yes","targets":["method_result:close_connections#/methods/close_connections/returns/$defs/TunnelState/properties/door","method_result:set_open#/methods/set_open/returns/properties/door","method_result:status#/methods/status/returns/properties/door","state#/fields/door"]},
"group#9e9581d44694fc4d1fb3ae48a2e1ad333d3f06b709443dadd41ec2d14cfc3b83":{"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":940,"context":"infrastructure","ip":[10,990],"pii":[40,970]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"9e9581d44694fc4d1fb3ae48a2e1ad333d3f06b709443dadd41ec2d14cfc3b83","st":[22,900,3],"unstructured":"yes","targets":["method_result:close_connections#/methods/close_connections/returns/$defs/TunnelState/properties/socket","method_result:set_open#/methods/set_open/returns/properties/socket","method_result:status#/methods/status/returns/properties/socket","state#/fields/socket"]},
"group#f19878e0fb033cfa4894e42f061b3a148932a46ef583dc2588684db21a3b7ede":{"direct_pii":"no","domain":"network","evidence":[{"chunk_id":"chk_ver_11eba0056d2b055999b0daf4_structured-v2_4298","chunk_sha256":"90d5940538ea672841465eba95117ab4a8c2f72f5f5132f9f232bdcf99a733b0","source_sha256":"4d254976acfcb6b208538c6f859bca516e6e5bf220fbfc8d3bbfb4afb60838ec","source_uri":"https://raw.githubusercontent.com/usnistgov/oscal-content/refs/tags/v1.6.0/nist.gov/SP800-53/rev5/json/NIST_SP-800-53_rev5_MODERATE-baseline-resolved-profile_catalog.json","version_id":"ver_11eba0056d2b055999b0daf4"}],"evidence_sufficient":"yes","linkable_pii":"no","model":"jev-1.16.0","proprietary_ip":"no","restricted":"no","review_required":true,"routing":{"confidence":930,"context":"infrastructure"},"rubric":"field-context-grounded-v3-shared","secret":"no","semantic_role":"unresolved","source_fingerprint":"f19878e0fb033cfa4894e42f061b3a148932a46ef583dc2588684db21a3b7ede","st":[1,1000,3],"unstructured":"no","targets":["method_result:close_connections#/methods/close_connections/returns/$defs/TunnelState/properties/open","method_result:set_open#/methods/set_open/returns/properties/open","method_result:status#/methods/status/returns/properties/open","state#/fields/open"]},
"group#316c23b7bb16d56cc85491181456a05ca38d6331203025f92292a79b5173173e":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":900,"context":"infrastructure","ip":[10,990],"pii":[60,950]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"316c23b7bb16d56cc85491181456a05ca38d6331203025f92292a79b5173173e","st":[3,820,3],"unstructured":"yes","targets":["method_result:close_connections#/methods/close_connections/returns/$defs/TunnelState/properties/waiting_uids","method_result:set_open#/methods/set_open/returns/properties/waiting_uids","method_result:status#/methods/status/returns/properties/waiting_uids","state#/fields/waiting_uids"]},
"group#5a726464082e5d07462a4cb77056841babdf8a75c7ae72aed81fa7871d17e5f9":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":960,"context":"infrastructure","ip":[0,1000],"pii":[10,990]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"5a726464082e5d07462a4cb77056841babdf8a75c7ae72aed81fa7871d17e5f9","st":[8,990,3],"unstructured":"no","targets":["method_result:close_connections#/methods/close_connections/returns/$defs/TunnelState/properties/waiting","method_result:set_open#/methods/set_open/returns/properties/waiting","method_result:status#/methods/status/returns/properties/waiting","state#/fields/waiting"]},
"group#33a9e0a99c93352b3dc4e9ded8f7b7926f33f890214a46d3ab37d6bbad9599bb":{"direct_pii":"no","domain":"network","evidence":[{"chunk_id":"chk_ver_11eba0056d2b055999b0daf4_structured-v2_4272","chunk_sha256":"fe0c25ade29af19617dbd3ee65021061960224803e3b95272bd4a7b423cf703e","source_sha256":"4d254976acfcb6b208538c6f859bca516e6e5bf220fbfc8d3bbfb4afb60838ec","source_uri":"https://raw.githubusercontent.com/usnistgov/oscal-content/refs/tags/v1.6.0/nist.gov/SP800-53/rev5/json/NIST_SP-800-53_rev5_MODERATE-baseline-resolved-profile_catalog.json","version_id":"ver_11eba0056d2b055999b0daf4"}],"evidence_sufficient":"yes","linkable_pii":"no","model":"jev-1.16.0","proprietary_ip":"no","restricted":"no","review_required":true,"routing":{"confidence":970,"context":"infrastructure"},"rubric":"field-context-grounded-v3-shared","secret":"no","semantic_role":"unresolved","source_fingerprint":"33a9e0a99c93352b3dc4e9ded8f7b7926f33f890214a46d3ab37d6bbad9599bb","st":[8,1000,3],"unstructured":"no","targets":["method_result:close_connections#/methods/close_connections/returns/$defs/TunnelState/properties/active","method_result:set_open#/methods/set_open/returns/properties/active","method_result:status#/methods/status/returns/properties/active","state#/fields/active"]},
"group#d7144982053283b614990197f69d341946253a7152c2845db21f989a9cffc314":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":960,"context":"infrastructure","ip":[0,1000],"pii":[50,960]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"time","source_fingerprint":"d7144982053283b614990197f69d341946253a7152c2845db21f989a9cffc314","st":[68,990,3],"unstructured":"no","targets":["method_result:close_connections#/methods/close_connections/returns/$defs/TunnelState/properties/oldest_active_since","method_result:set_open#/methods/set_open/returns/properties/oldest_active_since","method_result:status#/methods/status/returns/properties/oldest_active_since","state#/fields/oldest_active_since"]},
"group#f6b23df56ee4d9024f44e93507bed08688bfbe4f9a9344d4632511fa860178a3":{"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":930,"context":"infrastructure","ip":[0,1000],"pii":[60,950]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"configuration","source_fingerprint":"f6b23df56ee4d9024f44e93507bed08688bfbe4f9a9344d4632511fa860178a3","st":[28,830,3],"unstructured":"yes","targets":["method_result:close_connections#/methods/close_connections/returns/$defs/TunnelState/properties/browser_door","method_result:set_open#/methods/set_open/returns/properties/browser_door","method_result:status#/methods/status/returns/properties/browser_door","state#/fields/browser_door"]},
"group#4e7bd72a231bdc1ebc9091b2ccfd3b586c90dc6abed39f991c278dbf2053ddda":{"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":940,"context":"infrastructure","ip":[0,1000],"pii":[20,990]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"4e7bd72a231bdc1ebc9091b2ccfd3b586c90dc6abed39f991c278dbf2053ddda","st":[1,1000,3],"unstructured":"no","targets":["method_result:close_connections#/methods/close_connections/returns/$defs/TunnelState/properties/browser_open","method_result:set_open#/methods/set_open/returns/properties/browser_open","method_result:status#/methods/status/returns/properties/browser_open","state#/fields/browser_open"]},
"group#c69a240302be1319d33eba0f41aa7f0ffe9f0d326d6ade4c8bfdf0c4610e4593":{"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":960,"context":"infrastructure","ip":[0,1000],"pii":[10,990]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"c69a240302be1319d33eba0f41aa7f0ffe9f0d326d6ade4c8bfdf0c4610e4593","st":[8,1000,3],"unstructured":"no","targets":["method_result:close_connections#/methods/close_connections/returns/$defs/TunnelState/properties/browser_waiting","method_result:set_open#/methods/set_open/returns/properties/browser_waiting","method_result:status#/methods/status/returns/properties/browser_waiting","state#/fields/browser_waiting"]},
"group#1daa34e041f7b9fc17f4d22766e3bdda74e51bf0a901d3fcf0b6f683a341bafa":{"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":960,"context":"infrastructure","ip":[0,1000],"pii":[10,990]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"1daa34e041f7b9fc17f4d22766e3bdda74e51bf0a901d3fcf0b6f683a341bafa","st":[8,1000,3],"unstructured":"no","targets":["method_result:close_connections#/methods/close_connections/returns/$defs/TunnelState/properties/browser_active","method_result:set_open#/methods/set_open/returns/properties/browser_active","method_result:status#/methods/status/returns/properties/browser_active","state#/fields/browser_active"]},
"group#95fd6abfc028f3a41abb206473499e7e97e93ebd8eff13294242b56e2c78d58e":{"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":880,"context":"infrastructure","ip":[0,1000],"pii":[20,990]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"95fd6abfc028f3a41abb206473499e7e97e93ebd8eff13294242b56e2c78d58e","st":[1,1000,3],"unstructured":"no","targets":["method_input:set_open#/methods/set_open/args/properties/open"]},
"group#4b2265b32f4dd63f429c3a50eaa8aefd0b573b6eb257c89043f71afdc21ab4bd":{"direct_pii":"no","domain":"network","evidence":[{"chunk_id":"chk_ver_11eba0056d2b055999b0daf4_structured-v2_1183","chunk_sha256":"174b2aa7bfce49083171ecea904c852a284fd15b66048b0e237d93c5fee2770e","source_sha256":"4d254976acfcb6b208538c6f859bca516e6e5bf220fbfc8d3bbfb4afb60838ec","source_uri":"https://raw.githubusercontent.com/usnistgov/oscal-content/refs/tags/v1.6.0/nist.gov/SP800-53/rev5/json/NIST_SP-800-53_rev5_MODERATE-baseline-resolved-profile_catalog.json","version_id":"ver_11eba0056d2b055999b0daf4"}],"evidence_sufficient":"yes","linkable_pii":"no","model":"jev-1.16.0","proprietary_ip":"no","restricted":"no","review_required":true,"routing":{"confidence":880,"context":"infrastructure"},"rubric":"field-context-grounded-v3-shared","secret":"no","semantic_role":"unresolved","source_fingerprint":"4b2265b32f4dd63f429c3a50eaa8aefd0b573b6eb257c89043f71afdc21ab4bd","st":[8,1000,3],"unstructured":"no","targets":["method_result:close_connections#/methods/close_connections/returns/properties/closed"]},
"group#84471db7eb8d26016e79bc73fa269ebe539a48f8632f828cea314c8cb06cded2":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":720,"context":"infrastructure","ip":[0,1000],"pii":[70,940]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"84471db7eb8d26016e79bc73fa269ebe539a48f8632f828cea314c8cb06cded2","st":[30,510,3],"unstructured":"no","targets":["state#/fields/waiting_uids/field_type/array"]},
"group#e478cc04c60bb3e0639bdee888dca20cdc922b84d468b631f87b6512619244fb":{"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":530,"context":"infrastructure","ip":[10,1000],"pii":[60,940]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"container","source_fingerprint":"e478cc04c60bb3e0639bdee888dca20cdc922b84d468b631f87b6512619244fb","st":[65,1000,2],"unstructured":"unresolved","targets":["method_input:close_connections#/methods/close_connections/args"]},
"group#84fea9d5380f57b2721374506836391bbb968770f45cc89ae61bdb7f24fe2439":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":360,"context":"infrastructure","ip":[10,1000],"pii":[50,960]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"84fea9d5380f57b2721374506836391bbb968770f45cc89ae61bdb7f24fe2439","st":[57,240,3],"unstructured":"yes","targets":["method_input:close_connections#/methods/close_connections/args/$defs/Door","method_input:set_open#/methods/set_open/args/$defs/Door"]},
"group#6ce06387f543845393c8e2cbe4a469978de420a09189f182bdc03c51c4ee9ec2":{"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":400,"context":"code_schema","ip":[10,990],"pii":[30,970]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"6ce06387f543845393c8e2cbe4a469978de420a09189f182bdc03c51c4ee9ec2","st":[58,1000,2],"unstructured":"no","targets":["method_input:close_connections#/methods/close_connections/args/additionalProperties"]},
"group#4bff5b7df8aea98fa162987f3897bae941d86a109d34cb40a1ed56e9c6e8313a":{"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":830,"context":"infrastructure","ip":[10,990],"pii":[30,970]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"4bff5b7df8aea98fa162987f3897bae941d86a109d34cb40a1ed56e9c6e8313a","st":[59,620,3],"unstructured":"yes","targets":["method_input:close_connections#/methods/close_connections/args/properties/door"]},
"group#0ff7d501134e0a47a865b7f99762ca242d84f88c604340a7bf59860c158d7b9c":{"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":620,"context":"infrastructure","ip":[10,990],"pii":[110,900]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"0ff7d501134e0a47a865b7f99762ca242d84f88c604340a7bf59860c158d7b9c","st":[65,1000,2],"unstructured":"unresolved","targets":["method_result:close_connections#/methods/close_connections/returns"]},
"group#05030ee205edff43a320341728582a7c99267822c689b3c9d58d3d1d93611157":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":830,"context":"infrastructure","ip":[10,990],"pii":[60,940]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"observed_state","source_fingerprint":"05030ee205edff43a320341728582a7c99267822c689b3c9d58d3d1d93611157","st":[65,960,3],"unstructured":"no","targets":["method_result:close_connections#/methods/close_connections/returns/$defs/TunnelState"]},
"group#73e7b4057f9114f8d6d77c007842405f773b6ccc09c3dfe1eb44c73d8725079c":{"direct_pii":"unresolved","domain":"software","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":470,"context":"code_schema","ip":[10,990],"pii":[20,980]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"73e7b4057f9114f8d6d77c007842405f773b6ccc09c3dfe1eb44c73d8725079c","st":[58,1000,2],"unstructured":"no","targets":["method_result:close_connections#/methods/close_connections/returns/$defs/TunnelState/additionalProperties"]},
"group#0d14a57ded7289ae9f22910d29fc80189703c48e3d758c5ada519da13dfc00d2":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":660,"context":"infrastructure","ip":[0,1000],"pii":[30,980]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"0d14a57ded7289ae9f22910d29fc80189703c48e3d758c5ada519da13dfc00d2","st":[72,730,3],"unstructured":"no","targets":["method_result:close_connections#/methods/close_connections/returns/$defs/TunnelState/properties/waiting_uids/items"]},
"group#9aa78f5d1762e13d0d5d5b48c3656b66ac329aa209691a276c65d4e3b3f0f8d8":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":460,"context":"code_schema","ip":[10,990],"pii":[20,980]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"9aa78f5d1762e13d0d5d5b48c3656b66ac329aa209691a276c65d4e3b3f0f8d8","st":[58,1000,2],"unstructured":"no","targets":["method_result:close_connections#/methods/close_connections/returns/additionalProperties"]},
"group#c46ee1d8228067aad4085fed48fee17a27f0911888d98966e992efe589cff5aa":{"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":920,"context":"infrastructure","ip":[10,1000],"pii":[40,970]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"observed_state","source_fingerprint":"c46ee1d8228067aad4085fed48fee17a27f0911888d98966e992efe589cff5aa","st":[65,950,3],"unstructured":"no","targets":["method_result:close_connections#/methods/close_connections/returns/properties/state"]},
"group#89f384d55b88054be619963f7cb30ee7ba3d18957cb0f8b1ce085f16ca27de4f":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":660,"context":"infrastructure","ip":[10,990],"pii":[40,970]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"container","source_fingerprint":"89f384d55b88054be619963f7cb30ee7ba3d18957cb0f8b1ce085f16ca27de4f","st":[65,1000,2],"unstructured":"no","targets":["method_input:set_open#/methods/set_open/args"]},
"group#f455b34f880a9c5b16acd5abcdb0d0417e1fc7573862d2307626394e590c5223":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":430,"context":"code_schema","ip":[10,990],"pii":[20,980]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"f455b34f880a9c5b16acd5abcdb0d0417e1fc7573862d2307626394e590c5223","st":[58,1000,2],"unstructured":"no","targets":["method_input:set_open#/methods/set_open/args/additionalProperties"]},
"group#0e9ec2ac8f1b2faa43d0bf917c94178a835de01ec5ab18a5c1d757b71f73f515":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":790,"context":"infrastructure","ip":[10,990],"pii":[30,980]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"0e9ec2ac8f1b2faa43d0bf917c94178a835de01ec5ab18a5c1d757b71f73f515","st":[59,640,3],"unstructured":"unresolved","targets":["method_input:set_open#/methods/set_open/args/properties/door"]},
"group#cbcfda600b201d7cbc5902e63c231be9335c9e74fc6514e1d94da731fd1e3ae6":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":900,"context":"infrastructure","ip":[10,990],"pii":[80,930]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"observed_state","source_fingerprint":"cbcfda600b201d7cbc5902e63c231be9335c9e74fc6514e1d94da731fd1e3ae6","st":[65,1000,2],"unstructured":"no","targets":["method_result:set_open#/methods/set_open/returns"]},
"group#55896d26aa11e074eb3c673b7be77810265fc1222fca474d44287e54383f7d59":{"direct_pii":"unresolved","domain":"software","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":440,"context":"code_schema","ip":[10,990],"pii":[40,960]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"55896d26aa11e074eb3c673b7be77810265fc1222fca474d44287e54383f7d59","st":[58,1000,2],"unstructured":"no","targets":["method_result:set_open#/methods/set_open/returns/additionalProperties"]},
"group#c70e7f1ca1e58d29fd0fdaf42dd8473cb86c3345c1878c0c7444029a4208e800":{"direct_pii":"unresolved","domain":"software","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":770,"context":"infrastructure","ip":[0,1000],"pii":[70,940]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"c70e7f1ca1e58d29fd0fdaf42dd8473cb86c3345c1878c0c7444029a4208e800","st":[72,760,3],"unstructured":"no","targets":["method_result:set_open#/methods/set_open/returns/properties/waiting_uids/items"]},
"group#7b889e87565232472212b65c6228534a65e8a19ea42068fad01a6aed481718f3":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":780,"context":"infrastructure","ip":[10,990],"pii":[30,970]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"container","source_fingerprint":"7b889e87565232472212b65c6228534a65e8a19ea42068fad01a6aed481718f3","st":[65,1000,2],"unstructured":"yes","targets":["method_input:status#/methods/status/args"]},
"group#e6fb4970d28d5755faba00484a0b67f0e8f9a2370073f52fa80174ed01d85ef7":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":890,"context":"infrastructure","ip":[10,990],"pii":[100,910]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"observed_state","source_fingerprint":"e6fb4970d28d5755faba00484a0b67f0e8f9a2370073f52fa80174ed01d85ef7","st":[65,1000,2],"unstructured":"yes","targets":["method_result:status#/methods/status/returns"]},
"group#8eba87cb564b15b803bca432bbd7979fa710d2a436edeb6edac4799dd5eb8949":{"direct_pii":"unresolved","domain":"software","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":330,"context":"structural_metadata","ip":[10,990],"pii":[40,960]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"8eba87cb564b15b803bca432bbd7979fa710d2a436edeb6edac4799dd5eb8949","st":[58,1000,2],"unstructured":"no","targets":["method_result:status#/methods/status/returns/additionalProperties"]},
"group#7c94cdaabf9520a53774d7bcfbc6c005388b4f5fb9eae77dc918ee0f05e23074":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":660,"context":"infrastructure","ip":[0,1000],"pii":[60,950]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"7c94cdaabf9520a53774d7bcfbc6c005388b4f5fb9eae77dc918ee0f05e23074","st":[72,670,3],"unstructured":"no","targets":["method_result:status#/methods/status/returns/properties/waiting_uids/items"]}
}"####,
    }
}
// End source-owned Jev field context.
