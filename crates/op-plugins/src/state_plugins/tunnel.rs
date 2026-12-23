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
    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"configuration","source_fingerprint":"fc2f07266a478ccbb01ed706ebbfaa7cf2b4f30b161deba90a1bf93ede7eef1b","unstructured":"yes"} */ /// Host door address the mux listens on.
    pub door: String,
    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"80dbcd86e14c7f05377846ea90496da5d00d2cdf9cd5479c5a9768c27815c572","unstructured":"yes"} */ /// Shared door socket bound into the door-owning container.
    pub socket: String,
    /* x-3tched-field-context: {"direct_pii":"no","domain":"network","evidence":[{"chunk_id":"chk_ver_11eba0056d2b055999b0daf4_structured-v2_4298","chunk_sha256":"90d5940538ea672841465eba95117ab4a8c2f72f5f5132f9f232bdcf99a733b0","source_sha256":"4d254976acfcb6b208538c6f859bca516e6e5bf220fbfc8d3bbfb4afb60838ec","source_uri":"https://raw.githubusercontent.com/usnistgov/oscal-content/refs/tags/v1.6.0/nist.gov/SP800-53/rev5/json/NIST_SP-800-53_rev5_MODERATE-baseline-resolved-profile_catalog.json","version_id":"ver_11eba0056d2b055999b0daf4"}],"evidence_sufficient":"yes","linkable_pii":"no","model":"jev-1.16.0","proprietary_ip":"no","restricted":"no","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"no","semantic_role":"unresolved","source_fingerprint":"3a2a8174d46f57cbd2c218de3d04783e22bb7b8e26b3f772b8993bf7b8da13ae","unstructured":"no"} */ /// Whether new door connections are delivered.
    pub open: bool,
    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"258365326fea21532c5d27683e5cc500add63a876d645af8db8a210461654904","unstructured":"yes"} */ /// Host uids of containers holding the door (one is the owner).
    pub waiting_uids: Vec<u32>,
    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"decf181a519b643555c053b380bbe621bc8e02113718017792298f03c68ed2bd","unstructured":"no"} */ /// Accepts held open by the owner.
    pub waiting: u32,
    /* x-3tched-field-context: {"direct_pii":"no","domain":"network","evidence":[{"chunk_id":"chk_ver_11eba0056d2b055999b0daf4_structured-v2_4272","chunk_sha256":"fe0c25ade29af19617dbd3ee65021061960224803e3b95272bd4a7b423cf703e","source_sha256":"4d254976acfcb6b208538c6f859bca516e6e5bf220fbfc8d3bbfb4afb60838ec","source_uri":"https://raw.githubusercontent.com/usnistgov/oscal-content/refs/tags/v1.6.0/nist.gov/SP800-53/rev5/json/NIST_SP-800-53_rev5_MODERATE-baseline-resolved-profile_catalog.json","version_id":"ver_11eba0056d2b055999b0daf4"}],"evidence_sufficient":"yes","linkable_pii":"no","model":"jev-1.16.0","proprietary_ip":"no","restricted":"no","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"no","semantic_role":"unresolved","source_fingerprint":"aa8c696c1c198151669ad8029398f1ed51ffb4efe522b3e6562d0ebdba37a836","unstructured":"no"} */ /// Door connections currently spliced.
    pub active: u32,
    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"time","source_fingerprint":"47aed88caf81572d657616ed382c9a6c36b9e3e8d0c1a6ffb750ac5d86da0f96","unstructured":"no"} */ /// Unix seconds of the oldest active connection.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub oldest_active_since: Option<i64>,
    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"configuration","source_fingerprint":"76341c32b8c91d1f28983e71d5eccec59dd9ab2973d60413e5e0d5a2f91e1f8b","unstructured":"yes"} */ /// Browser listener host, absent when the browser door is not configured.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[schemars(extend("x-oscal-subid" = "sch.software.plugin.tunnel.browser-door@v1"))]
    pub browser_door: Option<String>,
    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"b34f2c8d47733f4d0addf7c4635c379b3a69b327ca96c389f6e9673d43038627","unstructured":"no"} */ /// Whether the browser door delivers new connections.
    #[serde(default)]
    #[schemars(extend("x-oscal-subid" = "sch.software.plugin.tunnel.browser-open@v1"))]
    pub browser_open: bool,
    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"3af2dc935ff8525f14ddbb2c3adcceb4642b2e1bb7be4a83571ac9b8fd296123","unstructured":"no"} */ /// Total pending browser accepts across all containers.
    #[serde(default)]
    #[schemars(extend("x-oscal-subid" = "sch.software.plugin.tunnel.browser-waiting@v1"))]
    pub browser_waiting: u32,
    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"2bae67dd1a2a1d8673cc687a1f4f6bb812010fdd14eac78625052819a08d51c9","unstructured":"no"} */ /// Total active browser splices across all containers.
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
    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"42b51f96074b10940d6963ed94443bedce69327bbdf42f605bd12127aa270b8d","unstructured":"no"} */ /// true delivers new door connections; false refuses them and drops every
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
    /* x-3tched-field-context: {"direct_pii":"no","domain":"network","evidence":[{"chunk_id":"chk_ver_11eba0056d2b055999b0daf4_structured-v2_1183","chunk_sha256":"174b2aa7bfce49083171ecea904c852a284fd15b66048b0e237d93c5fee2770e","source_sha256":"4d254976acfcb6b208538c6f859bca516e6e5bf220fbfc8d3bbfb4afb60838ec","source_uri":"https://raw.githubusercontent.com/usnistgov/oscal-content/refs/tags/v1.6.0/nist.gov/SP800-53/rev5/json/NIST_SP-800-53_rev5_MODERATE-baseline-resolved-profile_catalog.json","version_id":"ver_11eba0056d2b055999b0daf4"}],"evidence_sufficient":"yes","linkable_pii":"no","model":"jev-1.16.0","proprietary_ip":"no","restricted":"no","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"no","semantic_role":"unresolved","source_fingerprint":"694bc0b1662b69063b1a344704287dc221f8749ad9a674a346b850014ad033ce","unstructured":"no"} */ /// Active connections dropped.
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
"group#fc2f07266a478ccbb01ed706ebbfaa7cf2b4f30b161deba90a1bf93ede7eef1b":{"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"configuration","source_fingerprint":"fc2f07266a478ccbb01ed706ebbfaa7cf2b4f30b161deba90a1bf93ede7eef1b","unstructured":"yes","targets":["method_result:close_connections#/methods/close_connections/returns/$defs/TunnelState/properties/door","method_result:set_open#/methods/set_open/returns/properties/door","method_result:status#/methods/status/returns/properties/door","state#/fields/door"]},
"group#80dbcd86e14c7f05377846ea90496da5d00d2cdf9cd5479c5a9768c27815c572":{"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"80dbcd86e14c7f05377846ea90496da5d00d2cdf9cd5479c5a9768c27815c572","unstructured":"yes","targets":["method_result:close_connections#/methods/close_connections/returns/$defs/TunnelState/properties/socket","method_result:set_open#/methods/set_open/returns/properties/socket","method_result:status#/methods/status/returns/properties/socket","state#/fields/socket"]},
"group#3a2a8174d46f57cbd2c218de3d04783e22bb7b8e26b3f772b8993bf7b8da13ae":{"direct_pii":"no","domain":"network","evidence":[{"chunk_id":"chk_ver_11eba0056d2b055999b0daf4_structured-v2_4298","chunk_sha256":"90d5940538ea672841465eba95117ab4a8c2f72f5f5132f9f232bdcf99a733b0","source_sha256":"4d254976acfcb6b208538c6f859bca516e6e5bf220fbfc8d3bbfb4afb60838ec","source_uri":"https://raw.githubusercontent.com/usnistgov/oscal-content/refs/tags/v1.6.0/nist.gov/SP800-53/rev5/json/NIST_SP-800-53_rev5_MODERATE-baseline-resolved-profile_catalog.json","version_id":"ver_11eba0056d2b055999b0daf4"}],"evidence_sufficient":"yes","linkable_pii":"no","model":"jev-1.16.0","proprietary_ip":"no","restricted":"no","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"no","semantic_role":"unresolved","source_fingerprint":"3a2a8174d46f57cbd2c218de3d04783e22bb7b8e26b3f772b8993bf7b8da13ae","unstructured":"no","targets":["method_result:close_connections#/methods/close_connections/returns/$defs/TunnelState/properties/open","method_result:set_open#/methods/set_open/returns/properties/open","method_result:status#/methods/status/returns/properties/open","state#/fields/open"]},
"group#258365326fea21532c5d27683e5cc500add63a876d645af8db8a210461654904":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"258365326fea21532c5d27683e5cc500add63a876d645af8db8a210461654904","unstructured":"yes","targets":["method_result:close_connections#/methods/close_connections/returns/$defs/TunnelState/properties/waiting_uids","method_result:set_open#/methods/set_open/returns/properties/waiting_uids","method_result:status#/methods/status/returns/properties/waiting_uids","state#/fields/waiting_uids"]},
"group#decf181a519b643555c053b380bbe621bc8e02113718017792298f03c68ed2bd":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"decf181a519b643555c053b380bbe621bc8e02113718017792298f03c68ed2bd","unstructured":"no","targets":["method_result:close_connections#/methods/close_connections/returns/$defs/TunnelState/properties/waiting","method_result:set_open#/methods/set_open/returns/properties/waiting","method_result:status#/methods/status/returns/properties/waiting","state#/fields/waiting"]},
"group#aa8c696c1c198151669ad8029398f1ed51ffb4efe522b3e6562d0ebdba37a836":{"direct_pii":"no","domain":"network","evidence":[{"chunk_id":"chk_ver_11eba0056d2b055999b0daf4_structured-v2_4272","chunk_sha256":"fe0c25ade29af19617dbd3ee65021061960224803e3b95272bd4a7b423cf703e","source_sha256":"4d254976acfcb6b208538c6f859bca516e6e5bf220fbfc8d3bbfb4afb60838ec","source_uri":"https://raw.githubusercontent.com/usnistgov/oscal-content/refs/tags/v1.6.0/nist.gov/SP800-53/rev5/json/NIST_SP-800-53_rev5_MODERATE-baseline-resolved-profile_catalog.json","version_id":"ver_11eba0056d2b055999b0daf4"}],"evidence_sufficient":"yes","linkable_pii":"no","model":"jev-1.16.0","proprietary_ip":"no","restricted":"no","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"no","semantic_role":"unresolved","source_fingerprint":"aa8c696c1c198151669ad8029398f1ed51ffb4efe522b3e6562d0ebdba37a836","unstructured":"no","targets":["method_result:close_connections#/methods/close_connections/returns/$defs/TunnelState/properties/active","method_result:set_open#/methods/set_open/returns/properties/active","method_result:status#/methods/status/returns/properties/active","state#/fields/active"]},
"group#47aed88caf81572d657616ed382c9a6c36b9e3e8d0c1a6ffb750ac5d86da0f96":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"time","source_fingerprint":"47aed88caf81572d657616ed382c9a6c36b9e3e8d0c1a6ffb750ac5d86da0f96","unstructured":"no","targets":["method_result:close_connections#/methods/close_connections/returns/$defs/TunnelState/properties/oldest_active_since","method_result:set_open#/methods/set_open/returns/properties/oldest_active_since","method_result:status#/methods/status/returns/properties/oldest_active_since","state#/fields/oldest_active_since"]},
"group#76341c32b8c91d1f28983e71d5eccec59dd9ab2973d60413e5e0d5a2f91e1f8b":{"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"configuration","source_fingerprint":"76341c32b8c91d1f28983e71d5eccec59dd9ab2973d60413e5e0d5a2f91e1f8b","unstructured":"yes","targets":["method_result:close_connections#/methods/close_connections/returns/$defs/TunnelState/properties/browser_door","method_result:set_open#/methods/set_open/returns/properties/browser_door","method_result:status#/methods/status/returns/properties/browser_door","state#/fields/browser_door"]},
"group#b34f2c8d47733f4d0addf7c4635c379b3a69b327ca96c389f6e9673d43038627":{"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"b34f2c8d47733f4d0addf7c4635c379b3a69b327ca96c389f6e9673d43038627","unstructured":"no","targets":["method_result:close_connections#/methods/close_connections/returns/$defs/TunnelState/properties/browser_open","method_result:set_open#/methods/set_open/returns/properties/browser_open","method_result:status#/methods/status/returns/properties/browser_open","state#/fields/browser_open"]},
"group#3af2dc935ff8525f14ddbb2c3adcceb4642b2e1bb7be4a83571ac9b8fd296123":{"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"3af2dc935ff8525f14ddbb2c3adcceb4642b2e1bb7be4a83571ac9b8fd296123","unstructured":"no","targets":["method_result:close_connections#/methods/close_connections/returns/$defs/TunnelState/properties/browser_waiting","method_result:set_open#/methods/set_open/returns/properties/browser_waiting","method_result:status#/methods/status/returns/properties/browser_waiting","state#/fields/browser_waiting"]},
"group#2bae67dd1a2a1d8673cc687a1f4f6bb812010fdd14eac78625052819a08d51c9":{"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"2bae67dd1a2a1d8673cc687a1f4f6bb812010fdd14eac78625052819a08d51c9","unstructured":"no","targets":["method_result:close_connections#/methods/close_connections/returns/$defs/TunnelState/properties/browser_active","method_result:set_open#/methods/set_open/returns/properties/browser_active","method_result:status#/methods/status/returns/properties/browser_active","state#/fields/browser_active"]},
"group#42b51f96074b10940d6963ed94443bedce69327bbdf42f605bd12127aa270b8d":{"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"42b51f96074b10940d6963ed94443bedce69327bbdf42f605bd12127aa270b8d","unstructured":"no","targets":["method_input:set_open#/methods/set_open/args/properties/open"]},
"group#694bc0b1662b69063b1a344704287dc221f8749ad9a674a346b850014ad033ce":{"direct_pii":"no","domain":"network","evidence":[{"chunk_id":"chk_ver_11eba0056d2b055999b0daf4_structured-v2_1183","chunk_sha256":"174b2aa7bfce49083171ecea904c852a284fd15b66048b0e237d93c5fee2770e","source_sha256":"4d254976acfcb6b208538c6f859bca516e6e5bf220fbfc8d3bbfb4afb60838ec","source_uri":"https://raw.githubusercontent.com/usnistgov/oscal-content/refs/tags/v1.6.0/nist.gov/SP800-53/rev5/json/NIST_SP-800-53_rev5_MODERATE-baseline-resolved-profile_catalog.json","version_id":"ver_11eba0056d2b055999b0daf4"}],"evidence_sufficient":"yes","linkable_pii":"no","model":"jev-1.16.0","proprietary_ip":"no","restricted":"no","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"no","semantic_role":"unresolved","source_fingerprint":"694bc0b1662b69063b1a344704287dc221f8749ad9a674a346b850014ad033ce","unstructured":"no","targets":["method_result:close_connections#/methods/close_connections/returns/properties/closed"]},
"group#cab5e0bae9690078d8d8c486215d31b79a871b089e0b2cc180684cb09a4c5ffe":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"cab5e0bae9690078d8d8c486215d31b79a871b089e0b2cc180684cb09a4c5ffe","unstructured":"no","targets":["state#/fields/waiting_uids/field_type/array"]},
"group#19b32a4ef15567c87a4f78797382443db9de107741679ef4ccf0452c8cee8a8a":{"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"container","source_fingerprint":"19b32a4ef15567c87a4f78797382443db9de107741679ef4ccf0452c8cee8a8a","unstructured":"unresolved","targets":["method_input:close_connections#/methods/close_connections/args"]},
"group#46d79d9268e7e5276b608d47af2b01bceb776f6c6241ceb3643b2ceb64c38956":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"46d79d9268e7e5276b608d47af2b01bceb776f6c6241ceb3643b2ceb64c38956","unstructured":"yes","targets":["method_input:close_connections#/methods/close_connections/args/$defs/Door","method_input:set_open#/methods/set_open/args/$defs/Door"]},
"group#95bcc0707fdec041fed82e5eed781145c2b8e6def0eb68e8008dbc527f4f56e1":{"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"95bcc0707fdec041fed82e5eed781145c2b8e6def0eb68e8008dbc527f4f56e1","unstructured":"no","targets":["method_input:close_connections#/methods/close_connections/args/additionalProperties"]},
"group#c3fdde3a9392ea1eed7b0982c1142ff730fccde2b83be1dfeb6f222454f5a6e8":{"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"c3fdde3a9392ea1eed7b0982c1142ff730fccde2b83be1dfeb6f222454f5a6e8","unstructured":"yes","targets":["method_input:close_connections#/methods/close_connections/args/properties/door"]},
"group#80c1a3185e98a61b431e2641c9b5f248a5b90f3176a23af4188764a39565464d":{"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"80c1a3185e98a61b431e2641c9b5f248a5b90f3176a23af4188764a39565464d","unstructured":"unresolved","targets":["method_result:close_connections#/methods/close_connections/returns"]},
"group#92421111b7538f737faa00832f2c55215541acb814b9666e36fd1d0fd8fa77df":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"observed_state","source_fingerprint":"92421111b7538f737faa00832f2c55215541acb814b9666e36fd1d0fd8fa77df","unstructured":"no","targets":["method_result:close_connections#/methods/close_connections/returns/$defs/TunnelState"]},
"group#c3d6d0a589a381a8793d84b9f5713c8401dca6e11193ec5aee6ee92ec4f334aa":{"direct_pii":"unresolved","domain":"software","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"c3d6d0a589a381a8793d84b9f5713c8401dca6e11193ec5aee6ee92ec4f334aa","unstructured":"no","targets":["method_result:close_connections#/methods/close_connections/returns/$defs/TunnelState/additionalProperties"]},
"group#a76c645053f4c2a6bf34b565de238a57a835d2d5bb98211b8c59fc639bed6010":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"a76c645053f4c2a6bf34b565de238a57a835d2d5bb98211b8c59fc639bed6010","unstructured":"no","targets":["method_result:close_connections#/methods/close_connections/returns/$defs/TunnelState/properties/waiting_uids/items"]},
"group#84727ba0be4a77604fdedafd5972a7eb915afc4bf91526b874ee6bf890849b03":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"84727ba0be4a77604fdedafd5972a7eb915afc4bf91526b874ee6bf890849b03","unstructured":"no","targets":["method_result:close_connections#/methods/close_connections/returns/additionalProperties"]},
"group#4c45624cb0a37eb9ba62285cf487511e79a04efa29f27c344a570a044217b246":{"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"observed_state","source_fingerprint":"4c45624cb0a37eb9ba62285cf487511e79a04efa29f27c344a570a044217b246","unstructured":"no","targets":["method_result:close_connections#/methods/close_connections/returns/properties/state"]},
"group#3eab4eb2ab122a9ff21eb9f4e30bda189832aa7bb2b345693101797a0d18e8ea":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"container","source_fingerprint":"3eab4eb2ab122a9ff21eb9f4e30bda189832aa7bb2b345693101797a0d18e8ea","unstructured":"no","targets":["method_input:set_open#/methods/set_open/args"]},
"group#030a97709794e134ee1145371cebc4e24e2cb41c745bd2e24dec19aa8e3d25c6":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"030a97709794e134ee1145371cebc4e24e2cb41c745bd2e24dec19aa8e3d25c6","unstructured":"no","targets":["method_input:set_open#/methods/set_open/args/additionalProperties"]},
"group#97f55a530c3969da6cf93f4bb135dd35e7f5ca4d8d19380aaede360760d337e6":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"97f55a530c3969da6cf93f4bb135dd35e7f5ca4d8d19380aaede360760d337e6","unstructured":"unresolved","targets":["method_input:set_open#/methods/set_open/args/properties/door"]},
"group#58144496c4253c9136a518a8c3703f4761685778fabeec619bdbde64595455e1":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"observed_state","source_fingerprint":"58144496c4253c9136a518a8c3703f4761685778fabeec619bdbde64595455e1","unstructured":"no","targets":["method_result:set_open#/methods/set_open/returns"]},
"group#4c5db4f33bb83dbd6449499b246cbea800b060aa3e1a2e1be8d662dbe93c5ece":{"direct_pii":"unresolved","domain":"software","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"4c5db4f33bb83dbd6449499b246cbea800b060aa3e1a2e1be8d662dbe93c5ece","unstructured":"no","targets":["method_result:set_open#/methods/set_open/returns/additionalProperties"]},
"group#c5411ab5509b8544f5b9bd19c6221e92a54c708e324a1a16e0d2dc829786901d":{"direct_pii":"unresolved","domain":"software","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"c5411ab5509b8544f5b9bd19c6221e92a54c708e324a1a16e0d2dc829786901d","unstructured":"no","targets":["method_result:set_open#/methods/set_open/returns/properties/waiting_uids/items"]},
"group#103f3ea1a549c824d395f1b672eeebe1f3ea583fabbdba041deb5f10d433ccfe":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"container","source_fingerprint":"103f3ea1a549c824d395f1b672eeebe1f3ea583fabbdba041deb5f10d433ccfe","unstructured":"yes","targets":["method_input:status#/methods/status/args"]},
"group#ea3d06913aa9adfca47f2b9804dc8c588f5f0dee114cd5faf07af1f23b11f19a":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"observed_state","source_fingerprint":"ea3d06913aa9adfca47f2b9804dc8c588f5f0dee114cd5faf07af1f23b11f19a","unstructured":"yes","targets":["method_result:status#/methods/status/returns"]},
"group#88f29aea76324fa2daef7aa592aecb56c203f5c5fdb7ac0a970f6dfb432ec50d":{"direct_pii":"unresolved","domain":"software","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"88f29aea76324fa2daef7aa592aecb56c203f5c5fdb7ac0a970f6dfb432ec50d","unstructured":"no","targets":["method_result:status#/methods/status/returns/additionalProperties"]},
"group#97391feaeca832d774dc52b3b42d0be0dcf446933c7d01c15101d173c510a7b0":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"97391feaeca832d774dc52b3b42d0be0dcf446933c7d01c15101d173c510a7b0","unstructured":"no","targets":["method_result:status#/methods/status/returns/properties/waiting_uids/items"]}
}"####,
    }
}
// End source-owned Jev field context.
