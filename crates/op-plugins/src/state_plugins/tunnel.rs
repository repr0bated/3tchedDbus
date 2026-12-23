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
    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":920,"context":"infrastructure","ip":[10,990],"pii":[60,950]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"configuration","source_fingerprint":"efd493022dd3b41a6811440e77055201805169b32cfe281e89b726d0dff72670","unstructured":"yes"} */ /// Host door address the mux listens on.
    pub door: String,
    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":940,"context":"infrastructure","ip":[10,990],"pii":[40,970]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"a9e3021917a546a60cf2ec59805ed02a9b1a25feee835f6438db5e2e304432cb","unstructured":"yes"} */ /// Shared door socket bound into the door-owning container.
    pub socket: String,
    /* x-3tched-field-context: {"direct_pii":"no","domain":"network","evidence":[{"chunk_id":"chk_ver_11eba0056d2b055999b0daf4_structured-v2_4298","chunk_sha256":"90d5940538ea672841465eba95117ab4a8c2f72f5f5132f9f232bdcf99a733b0","source_sha256":"4d254976acfcb6b208538c6f859bca516e6e5bf220fbfc8d3bbfb4afb60838ec","source_uri":"https://raw.githubusercontent.com/usnistgov/oscal-content/refs/tags/v1.6.0/nist.gov/SP800-53/rev5/json/NIST_SP-800-53_rev5_MODERATE-baseline-resolved-profile_catalog.json","version_id":"ver_11eba0056d2b055999b0daf4"}],"evidence_sufficient":"yes","linkable_pii":"no","model":"jev-1.16.0","proprietary_ip":"no","restricted":"no","review_required":true,"routing":{"confidence":930,"context":"infrastructure"},"rubric":"field-context-grounded-v3-shared","secret":"no","semantic_role":"unresolved","source_fingerprint":"890dda92d5b12c9cbe9272e99649a36aff4408a75b7a7086052f91a885922ef0","unstructured":"no"} */ /// Whether new door connections are delivered.
    pub open: bool,
    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":900,"context":"infrastructure","ip":[10,990],"pii":[60,950]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"b02823b8640b8a75cc38d282ca5da4fb4a2b42aba8690873051361e23ef6334a","unstructured":"yes"} */ /// Host uids of containers holding the door (one is the owner).
    pub waiting_uids: Vec<u32>,
    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":960,"context":"infrastructure","ip":[0,1000],"pii":[10,990]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"2cae5a22013c4bafce09ab2824c091e7229381ac21f3a372061d65273a63da44","unstructured":"no"} */ /// Accepts held open by the owner.
    pub waiting: u32,
    /* x-3tched-field-context: {"direct_pii":"no","domain":"network","evidence":[{"chunk_id":"chk_ver_11eba0056d2b055999b0daf4_structured-v2_4272","chunk_sha256":"fe0c25ade29af19617dbd3ee65021061960224803e3b95272bd4a7b423cf703e","source_sha256":"4d254976acfcb6b208538c6f859bca516e6e5bf220fbfc8d3bbfb4afb60838ec","source_uri":"https://raw.githubusercontent.com/usnistgov/oscal-content/refs/tags/v1.6.0/nist.gov/SP800-53/rev5/json/NIST_SP-800-53_rev5_MODERATE-baseline-resolved-profile_catalog.json","version_id":"ver_11eba0056d2b055999b0daf4"}],"evidence_sufficient":"yes","linkable_pii":"no","model":"jev-1.16.0","proprietary_ip":"no","restricted":"no","review_required":true,"routing":{"confidence":970,"context":"infrastructure"},"rubric":"field-context-grounded-v3-shared","secret":"no","semantic_role":"unresolved","source_fingerprint":"12d479e839ad38f8a84d9abf867dd983ae66608546484c7ca2d88cabe8797490","unstructured":"no"} */ /// Door connections currently spliced.
    pub active: u32,
    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":960,"context":"infrastructure","ip":[0,1000],"pii":[50,960]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"time","source_fingerprint":"255d9ca689bcfcbbe9cb856d99f298f54b109c2bfdae5362658cf817b150a5b6","unstructured":"no"} */ /// Unix seconds of the oldest active connection.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub oldest_active_since: Option<i64>,
    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":930,"context":"infrastructure","ip":[0,1000],"pii":[60,950]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"configuration","source_fingerprint":"3070f78d812689445d0296534f12a483a8f9ec59987b54947ec49149c7149834","unstructured":"yes"} */ /// Browser listener host, absent when the browser door is not configured.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[schemars(extend("x-oscal-subid" = "sch.software.plugin.tunnel.browser-door@v1"))]
    pub browser_door: Option<String>,
    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":940,"context":"infrastructure","ip":[0,1000],"pii":[20,990]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"ab0a01547edc6be105de22b86fb181fb01c031e6e2f803bac4ce3f6f4049c81a","unstructured":"no"} */ /// Whether the browser door delivers new connections.
    #[serde(default)]
    #[schemars(extend("x-oscal-subid" = "sch.software.plugin.tunnel.browser-open@v1"))]
    pub browser_open: bool,
    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":960,"context":"infrastructure","ip":[0,1000],"pii":[10,990]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"fc7a929446c8c06c3675538e934a85a430cfdf0afaade8ed2ba1c1c1601311f4","unstructured":"no"} */ /// Total pending browser accepts across all containers.
    #[serde(default)]
    #[schemars(extend("x-oscal-subid" = "sch.software.plugin.tunnel.browser-waiting@v1"))]
    pub browser_waiting: u32,
    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":960,"context":"infrastructure","ip":[0,1000],"pii":[10,990]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"3dc5dd155c9a98d32cacbb24a10c72b43ee131ec6d4c24885f7c6b3d431fbd80","unstructured":"no"} */ /// Total active browser splices across all containers.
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
    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":880,"context":"infrastructure","ip":[0,1000],"pii":[20,990]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"d7bb9327b034f742be5fa772c4813b6f715c8878fc6e94e0d75072a30cb7f360","unstructured":"no"} */ /// true delivers new door connections; false refuses them and drops every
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
    /* x-3tched-field-context: {"direct_pii":"no","domain":"network","evidence":[{"chunk_id":"chk_ver_11eba0056d2b055999b0daf4_structured-v2_1183","chunk_sha256":"174b2aa7bfce49083171ecea904c852a284fd15b66048b0e237d93c5fee2770e","source_sha256":"4d254976acfcb6b208538c6f859bca516e6e5bf220fbfc8d3bbfb4afb60838ec","source_uri":"https://raw.githubusercontent.com/usnistgov/oscal-content/refs/tags/v1.6.0/nist.gov/SP800-53/rev5/json/NIST_SP-800-53_rev5_MODERATE-baseline-resolved-profile_catalog.json","version_id":"ver_11eba0056d2b055999b0daf4"}],"evidence_sufficient":"yes","linkable_pii":"no","model":"jev-1.16.0","proprietary_ip":"no","restricted":"no","review_required":true,"routing":{"confidence":880,"context":"infrastructure"},"rubric":"field-context-grounded-v3-shared","secret":"no","semantic_role":"unresolved","source_fingerprint":"87a8cf7136187681bcec8a8888dcf1c80f375a1ce5eda2c051ad92eb90ebf020","unstructured":"no"} */ /// Active connections dropped.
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
"group#efd493022dd3b41a6811440e77055201805169b32cfe281e89b726d0dff72670":{"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":920,"context":"infrastructure","ip":[10,990],"pii":[60,950]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"configuration","source_fingerprint":"efd493022dd3b41a6811440e77055201805169b32cfe281e89b726d0dff72670","unstructured":"yes","targets":["method_result:close_connections#/methods/close_connections/returns/$defs/TunnelState/properties/door","method_result:set_open#/methods/set_open/returns/properties/door","method_result:status#/methods/status/returns/properties/door","state#/fields/door"]},
"group#a9e3021917a546a60cf2ec59805ed02a9b1a25feee835f6438db5e2e304432cb":{"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":940,"context":"infrastructure","ip":[10,990],"pii":[40,970]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"a9e3021917a546a60cf2ec59805ed02a9b1a25feee835f6438db5e2e304432cb","unstructured":"yes","targets":["method_result:close_connections#/methods/close_connections/returns/$defs/TunnelState/properties/socket","method_result:set_open#/methods/set_open/returns/properties/socket","method_result:status#/methods/status/returns/properties/socket","state#/fields/socket"]},
"group#890dda92d5b12c9cbe9272e99649a36aff4408a75b7a7086052f91a885922ef0":{"direct_pii":"no","domain":"network","evidence":[{"chunk_id":"chk_ver_11eba0056d2b055999b0daf4_structured-v2_4298","chunk_sha256":"90d5940538ea672841465eba95117ab4a8c2f72f5f5132f9f232bdcf99a733b0","source_sha256":"4d254976acfcb6b208538c6f859bca516e6e5bf220fbfc8d3bbfb4afb60838ec","source_uri":"https://raw.githubusercontent.com/usnistgov/oscal-content/refs/tags/v1.6.0/nist.gov/SP800-53/rev5/json/NIST_SP-800-53_rev5_MODERATE-baseline-resolved-profile_catalog.json","version_id":"ver_11eba0056d2b055999b0daf4"}],"evidence_sufficient":"yes","linkable_pii":"no","model":"jev-1.16.0","proprietary_ip":"no","restricted":"no","review_required":true,"routing":{"confidence":930,"context":"infrastructure"},"rubric":"field-context-grounded-v3-shared","secret":"no","semantic_role":"unresolved","source_fingerprint":"890dda92d5b12c9cbe9272e99649a36aff4408a75b7a7086052f91a885922ef0","unstructured":"no","targets":["method_result:close_connections#/methods/close_connections/returns/$defs/TunnelState/properties/open","method_result:set_open#/methods/set_open/returns/properties/open","method_result:status#/methods/status/returns/properties/open","state#/fields/open"]},
"group#b02823b8640b8a75cc38d282ca5da4fb4a2b42aba8690873051361e23ef6334a":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":900,"context":"infrastructure","ip":[10,990],"pii":[60,950]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"b02823b8640b8a75cc38d282ca5da4fb4a2b42aba8690873051361e23ef6334a","unstructured":"yes","targets":["method_result:close_connections#/methods/close_connections/returns/$defs/TunnelState/properties/waiting_uids","method_result:set_open#/methods/set_open/returns/properties/waiting_uids","method_result:status#/methods/status/returns/properties/waiting_uids","state#/fields/waiting_uids"]},
"group#2cae5a22013c4bafce09ab2824c091e7229381ac21f3a372061d65273a63da44":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":960,"context":"infrastructure","ip":[0,1000],"pii":[10,990]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"2cae5a22013c4bafce09ab2824c091e7229381ac21f3a372061d65273a63da44","unstructured":"no","targets":["method_result:close_connections#/methods/close_connections/returns/$defs/TunnelState/properties/waiting","method_result:set_open#/methods/set_open/returns/properties/waiting","method_result:status#/methods/status/returns/properties/waiting","state#/fields/waiting"]},
"group#12d479e839ad38f8a84d9abf867dd983ae66608546484c7ca2d88cabe8797490":{"direct_pii":"no","domain":"network","evidence":[{"chunk_id":"chk_ver_11eba0056d2b055999b0daf4_structured-v2_4272","chunk_sha256":"fe0c25ade29af19617dbd3ee65021061960224803e3b95272bd4a7b423cf703e","source_sha256":"4d254976acfcb6b208538c6f859bca516e6e5bf220fbfc8d3bbfb4afb60838ec","source_uri":"https://raw.githubusercontent.com/usnistgov/oscal-content/refs/tags/v1.6.0/nist.gov/SP800-53/rev5/json/NIST_SP-800-53_rev5_MODERATE-baseline-resolved-profile_catalog.json","version_id":"ver_11eba0056d2b055999b0daf4"}],"evidence_sufficient":"yes","linkable_pii":"no","model":"jev-1.16.0","proprietary_ip":"no","restricted":"no","review_required":true,"routing":{"confidence":970,"context":"infrastructure"},"rubric":"field-context-grounded-v3-shared","secret":"no","semantic_role":"unresolved","source_fingerprint":"12d479e839ad38f8a84d9abf867dd983ae66608546484c7ca2d88cabe8797490","unstructured":"no","targets":["method_result:close_connections#/methods/close_connections/returns/$defs/TunnelState/properties/active","method_result:set_open#/methods/set_open/returns/properties/active","method_result:status#/methods/status/returns/properties/active","state#/fields/active"]},
"group#255d9ca689bcfcbbe9cb856d99f298f54b109c2bfdae5362658cf817b150a5b6":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":960,"context":"infrastructure","ip":[0,1000],"pii":[50,960]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"time","source_fingerprint":"255d9ca689bcfcbbe9cb856d99f298f54b109c2bfdae5362658cf817b150a5b6","unstructured":"no","targets":["method_result:close_connections#/methods/close_connections/returns/$defs/TunnelState/properties/oldest_active_since","method_result:set_open#/methods/set_open/returns/properties/oldest_active_since","method_result:status#/methods/status/returns/properties/oldest_active_since","state#/fields/oldest_active_since"]},
"group#3070f78d812689445d0296534f12a483a8f9ec59987b54947ec49149c7149834":{"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":930,"context":"infrastructure","ip":[0,1000],"pii":[60,950]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"configuration","source_fingerprint":"3070f78d812689445d0296534f12a483a8f9ec59987b54947ec49149c7149834","unstructured":"yes","targets":["method_result:close_connections#/methods/close_connections/returns/$defs/TunnelState/properties/browser_door","method_result:set_open#/methods/set_open/returns/properties/browser_door","method_result:status#/methods/status/returns/properties/browser_door","state#/fields/browser_door"]},
"group#ab0a01547edc6be105de22b86fb181fb01c031e6e2f803bac4ce3f6f4049c81a":{"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":940,"context":"infrastructure","ip":[0,1000],"pii":[20,990]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"ab0a01547edc6be105de22b86fb181fb01c031e6e2f803bac4ce3f6f4049c81a","unstructured":"no","targets":["method_result:close_connections#/methods/close_connections/returns/$defs/TunnelState/properties/browser_open","method_result:set_open#/methods/set_open/returns/properties/browser_open","method_result:status#/methods/status/returns/properties/browser_open","state#/fields/browser_open"]},
"group#fc7a929446c8c06c3675538e934a85a430cfdf0afaade8ed2ba1c1c1601311f4":{"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":960,"context":"infrastructure","ip":[0,1000],"pii":[10,990]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"fc7a929446c8c06c3675538e934a85a430cfdf0afaade8ed2ba1c1c1601311f4","unstructured":"no","targets":["method_result:close_connections#/methods/close_connections/returns/$defs/TunnelState/properties/browser_waiting","method_result:set_open#/methods/set_open/returns/properties/browser_waiting","method_result:status#/methods/status/returns/properties/browser_waiting","state#/fields/browser_waiting"]},
"group#3dc5dd155c9a98d32cacbb24a10c72b43ee131ec6d4c24885f7c6b3d431fbd80":{"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":960,"context":"infrastructure","ip":[0,1000],"pii":[10,990]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"3dc5dd155c9a98d32cacbb24a10c72b43ee131ec6d4c24885f7c6b3d431fbd80","unstructured":"no","targets":["method_result:close_connections#/methods/close_connections/returns/$defs/TunnelState/properties/browser_active","method_result:set_open#/methods/set_open/returns/properties/browser_active","method_result:status#/methods/status/returns/properties/browser_active","state#/fields/browser_active"]},
"group#d7bb9327b034f742be5fa772c4813b6f715c8878fc6e94e0d75072a30cb7f360":{"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":880,"context":"infrastructure","ip":[0,1000],"pii":[20,990]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"d7bb9327b034f742be5fa772c4813b6f715c8878fc6e94e0d75072a30cb7f360","unstructured":"no","targets":["method_input:set_open#/methods/set_open/args/properties/open"]},
"group#87a8cf7136187681bcec8a8888dcf1c80f375a1ce5eda2c051ad92eb90ebf020":{"direct_pii":"no","domain":"network","evidence":[{"chunk_id":"chk_ver_11eba0056d2b055999b0daf4_structured-v2_1183","chunk_sha256":"174b2aa7bfce49083171ecea904c852a284fd15b66048b0e237d93c5fee2770e","source_sha256":"4d254976acfcb6b208538c6f859bca516e6e5bf220fbfc8d3bbfb4afb60838ec","source_uri":"https://raw.githubusercontent.com/usnistgov/oscal-content/refs/tags/v1.6.0/nist.gov/SP800-53/rev5/json/NIST_SP-800-53_rev5_MODERATE-baseline-resolved-profile_catalog.json","version_id":"ver_11eba0056d2b055999b0daf4"}],"evidence_sufficient":"yes","linkable_pii":"no","model":"jev-1.16.0","proprietary_ip":"no","restricted":"no","review_required":true,"routing":{"confidence":880,"context":"infrastructure"},"rubric":"field-context-grounded-v3-shared","secret":"no","semantic_role":"unresolved","source_fingerprint":"87a8cf7136187681bcec8a8888dcf1c80f375a1ce5eda2c051ad92eb90ebf020","unstructured":"no","targets":["method_result:close_connections#/methods/close_connections/returns/properties/closed"]},
"group#eb9398f18b366a82ce143801bee3251584bf8f82c7adf9fc4b456113ccdf36a0":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":720,"context":"infrastructure","ip":[0,1000],"pii":[70,940]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"eb9398f18b366a82ce143801bee3251584bf8f82c7adf9fc4b456113ccdf36a0","unstructured":"no","targets":["state#/fields/waiting_uids/field_type/array"]},
"group#f320e9bef528e1225c8e87f028c7e0488abc75218e4bc3532f5dcb9b60a725ec":{"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":530,"context":"infrastructure","ip":[10,1000],"pii":[60,940]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"container","source_fingerprint":"f320e9bef528e1225c8e87f028c7e0488abc75218e4bc3532f5dcb9b60a725ec","unstructured":"unresolved","targets":["method_input:close_connections#/methods/close_connections/args"]},
"group#bd0658a2758335e91983b2a20f38ef2ca721d3c4273575b9f208270a0d865fe5":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":360,"context":"infrastructure","ip":[10,1000],"pii":[50,960]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"bd0658a2758335e91983b2a20f38ef2ca721d3c4273575b9f208270a0d865fe5","unstructured":"yes","targets":["method_input:close_connections#/methods/close_connections/args/$defs/Door","method_input:set_open#/methods/set_open/args/$defs/Door"]},
"group#bf47d67909030a55deb89a77b023ed94a54cf92109aab1c8e35e378c1c4b78fd":{"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":400,"context":"code_schema","ip":[10,990],"pii":[30,970]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"bf47d67909030a55deb89a77b023ed94a54cf92109aab1c8e35e378c1c4b78fd","unstructured":"no","targets":["method_input:close_connections#/methods/close_connections/args/additionalProperties"]},
"group#f6cd32507b8a748910d5abf4eb51f53ef27a193db765069d81a5617003834cde":{"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":830,"context":"infrastructure","ip":[10,990],"pii":[30,970]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"f6cd32507b8a748910d5abf4eb51f53ef27a193db765069d81a5617003834cde","unstructured":"yes","targets":["method_input:close_connections#/methods/close_connections/args/properties/door"]},
"group#ed7ffec2194b3e5de4d91da8a595f92fdc66bbfaa91fe9d32c5303a7d2cb796b":{"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":620,"context":"infrastructure","ip":[10,990],"pii":[110,900]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"ed7ffec2194b3e5de4d91da8a595f92fdc66bbfaa91fe9d32c5303a7d2cb796b","unstructured":"unresolved","targets":["method_result:close_connections#/methods/close_connections/returns"]},
"group#b0e56ae8527ba1f7b1d3218d6b9280cdfe82ef34934e9ab2052e5ec9a0eac6e0":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":830,"context":"infrastructure","ip":[10,990],"pii":[60,940]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"observed_state","source_fingerprint":"b0e56ae8527ba1f7b1d3218d6b9280cdfe82ef34934e9ab2052e5ec9a0eac6e0","unstructured":"no","targets":["method_result:close_connections#/methods/close_connections/returns/$defs/TunnelState"]},
"group#0ca79026e56844d9b335238edadfb3b40bcbde61bea6f2125e1487d4f35fdc29":{"direct_pii":"unresolved","domain":"software","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":470,"context":"code_schema","ip":[10,990],"pii":[20,980]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"0ca79026e56844d9b335238edadfb3b40bcbde61bea6f2125e1487d4f35fdc29","unstructured":"no","targets":["method_result:close_connections#/methods/close_connections/returns/$defs/TunnelState/additionalProperties"]},
"group#42e2d086b8bf7139dc4bc0cbb1ae9e642c4336e4031da6b4649ad4656552be8c":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":660,"context":"infrastructure","ip":[0,1000],"pii":[30,980]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"42e2d086b8bf7139dc4bc0cbb1ae9e642c4336e4031da6b4649ad4656552be8c","unstructured":"no","targets":["method_result:close_connections#/methods/close_connections/returns/$defs/TunnelState/properties/waiting_uids/items"]},
"group#aa6f394a6486d9932398d4d94471c2e0e8e45e732d69b39f6b081ec177eea989":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":460,"context":"code_schema","ip":[10,990],"pii":[20,980]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"aa6f394a6486d9932398d4d94471c2e0e8e45e732d69b39f6b081ec177eea989","unstructured":"no","targets":["method_result:close_connections#/methods/close_connections/returns/additionalProperties"]},
"group#3dcb7c8851921d3ee7530b8208751db620a5ea5c155ea3084a92277c10d623ff":{"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":920,"context":"infrastructure","ip":[10,1000],"pii":[40,970]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"observed_state","source_fingerprint":"3dcb7c8851921d3ee7530b8208751db620a5ea5c155ea3084a92277c10d623ff","unstructured":"no","targets":["method_result:close_connections#/methods/close_connections/returns/properties/state"]},
"group#99d8311f2e982d31feda253a67f7a1f87fc2e12ade8d1d33a8c58ca1d67c12b9":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":660,"context":"infrastructure","ip":[10,990],"pii":[40,970]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"container","source_fingerprint":"99d8311f2e982d31feda253a67f7a1f87fc2e12ade8d1d33a8c58ca1d67c12b9","unstructured":"no","targets":["method_input:set_open#/methods/set_open/args"]},
"group#ea2857934dfb268d9d76ac8ec80126e2abe85c53c9cd4db083b1125e83e98d7f":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":430,"context":"code_schema","ip":[10,990],"pii":[20,980]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"ea2857934dfb268d9d76ac8ec80126e2abe85c53c9cd4db083b1125e83e98d7f","unstructured":"no","targets":["method_input:set_open#/methods/set_open/args/additionalProperties"]},
"group#ecbe1ec35c2ad0d519f63fffd2044b2f9587b663804bf8a016f85adf6f82a69b":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":790,"context":"infrastructure","ip":[10,990],"pii":[30,980]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"ecbe1ec35c2ad0d519f63fffd2044b2f9587b663804bf8a016f85adf6f82a69b","unstructured":"unresolved","targets":["method_input:set_open#/methods/set_open/args/properties/door"]},
"group#1a7873ef3a2f77de1ad9381c6735927af9906f4dc2d5723b7933e8f14672fc0d":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":900,"context":"infrastructure","ip":[10,990],"pii":[80,930]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"observed_state","source_fingerprint":"1a7873ef3a2f77de1ad9381c6735927af9906f4dc2d5723b7933e8f14672fc0d","unstructured":"no","targets":["method_result:set_open#/methods/set_open/returns"]},
"group#1d29a5eb290acbc5dc06704ec836695161a68cf5ee0b089bb73c11fd8a4c6418":{"direct_pii":"unresolved","domain":"software","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":440,"context":"code_schema","ip":[10,990],"pii":[40,960]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"1d29a5eb290acbc5dc06704ec836695161a68cf5ee0b089bb73c11fd8a4c6418","unstructured":"no","targets":["method_result:set_open#/methods/set_open/returns/additionalProperties"]},
"group#973ceb12e2214074850b888455ca2748e42d9e98358b7e879a9f6aa916df673e":{"direct_pii":"unresolved","domain":"software","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":770,"context":"infrastructure","ip":[0,1000],"pii":[70,940]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"973ceb12e2214074850b888455ca2748e42d9e98358b7e879a9f6aa916df673e","unstructured":"no","targets":["method_result:set_open#/methods/set_open/returns/properties/waiting_uids/items"]},
"group#7f6ce15b7fde8e0f8005f338743e85f752eb7c1d23a94d133f905d24458b40ea":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":780,"context":"infrastructure","ip":[10,990],"pii":[30,970]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"container","source_fingerprint":"7f6ce15b7fde8e0f8005f338743e85f752eb7c1d23a94d133f905d24458b40ea","unstructured":"yes","targets":["method_input:status#/methods/status/args"]},
"group#5ea8a806a3ccdd39ecceb05053694922f4e7482f2cef69d0850496ba0bfd1b29":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":890,"context":"infrastructure","ip":[10,990],"pii":[100,910]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"observed_state","source_fingerprint":"5ea8a806a3ccdd39ecceb05053694922f4e7482f2cef69d0850496ba0bfd1b29","unstructured":"yes","targets":["method_result:status#/methods/status/returns"]},
"group#db3d128d2ed0799a59910c2eb00e5896a84579b00797b7f47cad8e2a2d046445":{"direct_pii":"unresolved","domain":"software","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":330,"context":"structural_metadata","ip":[10,990],"pii":[40,960]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"db3d128d2ed0799a59910c2eb00e5896a84579b00797b7f47cad8e2a2d046445","unstructured":"no","targets":["method_result:status#/methods/status/returns/additionalProperties"]},
"group#823e94cf1b6afe94dddb60a58e4dfef65d1cc8e95cd5c58fc9baa418475dc310":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":660,"context":"infrastructure","ip":[0,1000],"pii":[60,950]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"823e94cf1b6afe94dddb60a58e4dfef65d1cc8e95cd5c58fc9baa418475dc310","unstructured":"no","targets":["method_result:status#/methods/status/returns/properties/waiting_uids/items"]}
}"####,
    }
}
// End source-owned Jev field context.
