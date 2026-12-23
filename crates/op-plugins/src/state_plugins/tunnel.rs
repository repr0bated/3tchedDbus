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
    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":920,"context":"infrastructure","ip":[10,990],"pii":[60,950]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"configuration","source_fingerprint":"0e39b57d7f9234e402abf7df20eca71f520ec261d4e3511eb684f00a8b132e47","st":[28,370,3],"unstructured":"yes","semantic_type_hint":"unknown"} */ /// Host door address the mux listens on.
    pub door: String,
    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":940,"context":"infrastructure","ip":[10,990],"pii":[40,970]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"abc3f2f5015159d795092c5011dffb63fc5270664ba0f353410b651f298f1b52","st":[22,900,3],"unstructured":"yes","semantic_type_hint":"file_path"} */ /// Shared door socket bound into the door-owning container.
    pub socket: String,
    /* x-3tched-field-context: {"direct_pii":"no","domain":"network","evidence":[{"chunk_id":"chk_ver_11eba0056d2b055999b0daf4_structured-v2_4298","chunk_sha256":"90d5940538ea672841465eba95117ab4a8c2f72f5f5132f9f232bdcf99a733b0","source_sha256":"4d254976acfcb6b208538c6f859bca516e6e5bf220fbfc8d3bbfb4afb60838ec","source_uri":"https://raw.githubusercontent.com/usnistgov/oscal-content/refs/tags/v1.6.0/nist.gov/SP800-53/rev5/json/NIST_SP-800-53_rev5_MODERATE-baseline-resolved-profile_catalog.json","version_id":"ver_11eba0056d2b055999b0daf4"}],"evidence_sufficient":"yes","linkable_pii":"no","model":"jev-1.16.0","proprietary_ip":"no","restricted":"no","review_required":true,"routing":{"confidence":930,"context":"infrastructure"},"rubric":"field-context-grounded-v3-shared","secret":"no","semantic_role":"unresolved","source_fingerprint":"a7fc75735c6157bab5c73a0c043cca822bc338626b6c97c232750fa6c2714aaa","st":[1,1000,3],"unstructured":"no","semantic_type_hint":"boolean_flag"} */ /// Whether new door connections are delivered.
    pub open: bool,
    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":900,"context":"infrastructure","ip":[10,990],"pii":[60,950]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"15bd0d60c5eed31abfbc3eee6593707c95c56be5051aa8b7becd61e6d634f675","st":[3,820,3],"unstructured":"yes","semantic_type_hint":"collection"} */ /// Host uids of containers holding the door (one is the owner).
    pub waiting_uids: Vec<u32>,
    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":960,"context":"infrastructure","ip":[0,1000],"pii":[10,990]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"34cc97970d72bfeab97c99939a55f9dfec581b67db83144606a963047a3f4062","st":[8,990,3],"unstructured":"no","semantic_type_hint":"count"} */ /// Accepts held open by the owner.
    pub waiting: u32,
    /* x-3tched-field-context: {"direct_pii":"no","domain":"network","evidence":[{"chunk_id":"chk_ver_11eba0056d2b055999b0daf4_structured-v2_4272","chunk_sha256":"fe0c25ade29af19617dbd3ee65021061960224803e3b95272bd4a7b423cf703e","source_sha256":"4d254976acfcb6b208538c6f859bca516e6e5bf220fbfc8d3bbfb4afb60838ec","source_uri":"https://raw.githubusercontent.com/usnistgov/oscal-content/refs/tags/v1.6.0/nist.gov/SP800-53/rev5/json/NIST_SP-800-53_rev5_MODERATE-baseline-resolved-profile_catalog.json","version_id":"ver_11eba0056d2b055999b0daf4"}],"evidence_sufficient":"yes","linkable_pii":"no","model":"jev-1.16.0","proprietary_ip":"no","restricted":"no","review_required":true,"routing":{"confidence":970,"context":"infrastructure"},"rubric":"field-context-grounded-v3-shared","secret":"no","semantic_role":"unresolved","source_fingerprint":"7bc54a6971daa7d8a4602b77ab215471e29705d3d424f4db468b9c85bf3cd9ea","st":[8,1000,3],"unstructured":"no","semantic_type_hint":"count"} */ /// Door connections currently spliced.
    pub active: u32,
    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":960,"context":"infrastructure","ip":[0,1000],"pii":[50,960]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"time","source_fingerprint":"251abdffa761351b90fe92830af7fcca89ada2b63bc534114901e24de13ea23e","st":[68,990,3],"unstructured":"no","semantic_type_hint":"timestamp"} */ /// Unix seconds of the oldest active connection.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub oldest_active_since: Option<i64>,
    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":930,"context":"infrastructure","ip":[0,1000],"pii":[60,950]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"configuration","source_fingerprint":"eccd0eebcc7bae16ec2937541e2127d1906d4cb101a7818b83975b66e507d594","st":[28,830,3],"unstructured":"yes","semantic_type_hint":"hostname"} */ /// Browser listener host, absent when the browser door is not configured.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[schemars(extend("x-oscal-subid" = "sch.software.plugin.tunnel.browser-door@v1"))]
    pub browser_door: Option<String>,
    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":940,"context":"infrastructure","ip":[0,1000],"pii":[20,990]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"b74f7250e718046b3cecb500f15f3126d2ca4ff62ddae015ba559d6910a307a7","st":[1,1000,3],"unstructured":"no","semantic_type_hint":"boolean_flag"} */ /// Whether the browser door delivers new connections.
    #[serde(default)]
    #[schemars(extend("x-oscal-subid" = "sch.software.plugin.tunnel.browser-open@v1"))]
    pub browser_open: bool,
    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":960,"context":"infrastructure","ip":[0,1000],"pii":[10,990]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"0b479180284927ea0fd2d54b9078a0598190d37dabcdfd230142d780abd436be","st":[8,1000,3],"unstructured":"no","semantic_type_hint":"count"} */ /// Total pending browser accepts across all containers.
    #[serde(default)]
    #[schemars(extend("x-oscal-subid" = "sch.software.plugin.tunnel.browser-waiting@v1"))]
    pub browser_waiting: u32,
    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":960,"context":"infrastructure","ip":[0,1000],"pii":[10,990]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"c40f07a7b9e95efbbff1f7ba918076530b8369e3963ee0d653e5a7cb5beec9c7","st":[8,1000,3],"unstructured":"no","semantic_type_hint":"count"} */ /// Total active browser splices across all containers.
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
    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":880,"context":"infrastructure","ip":[0,1000],"pii":[20,990]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"56360945ad480701884af782fd3f43b250e3500ce1e87f5c29d0eb471dd35a83","st":[1,1000,3],"unstructured":"no","semantic_type_hint":"boolean_flag"} */ /// true delivers new door connections; false refuses them and drops every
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
    /* x-3tched-field-context: {"direct_pii":"no","domain":"network","evidence":[{"chunk_id":"chk_ver_11eba0056d2b055999b0daf4_structured-v2_1183","chunk_sha256":"174b2aa7bfce49083171ecea904c852a284fd15b66048b0e237d93c5fee2770e","source_sha256":"4d254976acfcb6b208538c6f859bca516e6e5bf220fbfc8d3bbfb4afb60838ec","source_uri":"https://raw.githubusercontent.com/usnistgov/oscal-content/refs/tags/v1.6.0/nist.gov/SP800-53/rev5/json/NIST_SP-800-53_rev5_MODERATE-baseline-resolved-profile_catalog.json","version_id":"ver_11eba0056d2b055999b0daf4"}],"evidence_sufficient":"yes","linkable_pii":"no","model":"jev-1.16.0","proprietary_ip":"no","restricted":"no","review_required":true,"routing":{"confidence":880,"context":"infrastructure"},"rubric":"field-context-grounded-v3-shared","secret":"no","semantic_role":"unresolved","source_fingerprint":"fc9ef0875ed9cae42b86f6de0ec11794cba7154b4721c689103c421b6e3786c2","st":[8,1000,3],"unstructured":"no","semantic_type_hint":"count"} */ /// Active connections dropped.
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
"group#0e39b57d7f9234e402abf7df20eca71f520ec261d4e3511eb684f00a8b132e47":{"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":920,"context":"infrastructure","ip":[10,990],"pii":[60,950]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"configuration","source_fingerprint":"0e39b57d7f9234e402abf7df20eca71f520ec261d4e3511eb684f00a8b132e47","st":[28,370,3],"unstructured":"yes","targets":["method_result:close_connections#/methods/close_connections/returns/$defs/TunnelState/properties/door","method_result:set_open#/methods/set_open/returns/properties/door","method_result:status#/methods/status/returns/properties/door","state#/fields/door"]},
"group#abc3f2f5015159d795092c5011dffb63fc5270664ba0f353410b651f298f1b52":{"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":940,"context":"infrastructure","ip":[10,990],"pii":[40,970]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"abc3f2f5015159d795092c5011dffb63fc5270664ba0f353410b651f298f1b52","st":[22,900,3],"unstructured":"yes","targets":["method_result:close_connections#/methods/close_connections/returns/$defs/TunnelState/properties/socket","method_result:set_open#/methods/set_open/returns/properties/socket","method_result:status#/methods/status/returns/properties/socket","state#/fields/socket"]},
"group#a7fc75735c6157bab5c73a0c043cca822bc338626b6c97c232750fa6c2714aaa":{"direct_pii":"no","domain":"network","evidence":[{"chunk_id":"chk_ver_11eba0056d2b055999b0daf4_structured-v2_4298","chunk_sha256":"90d5940538ea672841465eba95117ab4a8c2f72f5f5132f9f232bdcf99a733b0","source_sha256":"4d254976acfcb6b208538c6f859bca516e6e5bf220fbfc8d3bbfb4afb60838ec","source_uri":"https://raw.githubusercontent.com/usnistgov/oscal-content/refs/tags/v1.6.0/nist.gov/SP800-53/rev5/json/NIST_SP-800-53_rev5_MODERATE-baseline-resolved-profile_catalog.json","version_id":"ver_11eba0056d2b055999b0daf4"}],"evidence_sufficient":"yes","linkable_pii":"no","model":"jev-1.16.0","proprietary_ip":"no","restricted":"no","review_required":true,"routing":{"confidence":930,"context":"infrastructure"},"rubric":"field-context-grounded-v3-shared","secret":"no","semantic_role":"unresolved","source_fingerprint":"a7fc75735c6157bab5c73a0c043cca822bc338626b6c97c232750fa6c2714aaa","st":[1,1000,3],"unstructured":"no","targets":["method_result:close_connections#/methods/close_connections/returns/$defs/TunnelState/properties/open","method_result:set_open#/methods/set_open/returns/properties/open","method_result:status#/methods/status/returns/properties/open","state#/fields/open"]},
"group#15bd0d60c5eed31abfbc3eee6593707c95c56be5051aa8b7becd61e6d634f675":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":900,"context":"infrastructure","ip":[10,990],"pii":[60,950]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"15bd0d60c5eed31abfbc3eee6593707c95c56be5051aa8b7becd61e6d634f675","st":[3,820,3],"unstructured":"yes","targets":["method_result:close_connections#/methods/close_connections/returns/$defs/TunnelState/properties/waiting_uids","method_result:set_open#/methods/set_open/returns/properties/waiting_uids","method_result:status#/methods/status/returns/properties/waiting_uids","state#/fields/waiting_uids"]},
"group#34cc97970d72bfeab97c99939a55f9dfec581b67db83144606a963047a3f4062":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":960,"context":"infrastructure","ip":[0,1000],"pii":[10,990]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"34cc97970d72bfeab97c99939a55f9dfec581b67db83144606a963047a3f4062","st":[8,990,3],"unstructured":"no","targets":["method_result:close_connections#/methods/close_connections/returns/$defs/TunnelState/properties/waiting","method_result:set_open#/methods/set_open/returns/properties/waiting","method_result:status#/methods/status/returns/properties/waiting","state#/fields/waiting"]},
"group#7bc54a6971daa7d8a4602b77ab215471e29705d3d424f4db468b9c85bf3cd9ea":{"direct_pii":"no","domain":"network","evidence":[{"chunk_id":"chk_ver_11eba0056d2b055999b0daf4_structured-v2_4272","chunk_sha256":"fe0c25ade29af19617dbd3ee65021061960224803e3b95272bd4a7b423cf703e","source_sha256":"4d254976acfcb6b208538c6f859bca516e6e5bf220fbfc8d3bbfb4afb60838ec","source_uri":"https://raw.githubusercontent.com/usnistgov/oscal-content/refs/tags/v1.6.0/nist.gov/SP800-53/rev5/json/NIST_SP-800-53_rev5_MODERATE-baseline-resolved-profile_catalog.json","version_id":"ver_11eba0056d2b055999b0daf4"}],"evidence_sufficient":"yes","linkable_pii":"no","model":"jev-1.16.0","proprietary_ip":"no","restricted":"no","review_required":true,"routing":{"confidence":970,"context":"infrastructure"},"rubric":"field-context-grounded-v3-shared","secret":"no","semantic_role":"unresolved","source_fingerprint":"7bc54a6971daa7d8a4602b77ab215471e29705d3d424f4db468b9c85bf3cd9ea","st":[8,1000,3],"unstructured":"no","targets":["method_result:close_connections#/methods/close_connections/returns/$defs/TunnelState/properties/active","method_result:set_open#/methods/set_open/returns/properties/active","method_result:status#/methods/status/returns/properties/active","state#/fields/active"]},
"group#251abdffa761351b90fe92830af7fcca89ada2b63bc534114901e24de13ea23e":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":960,"context":"infrastructure","ip":[0,1000],"pii":[50,960]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"time","source_fingerprint":"251abdffa761351b90fe92830af7fcca89ada2b63bc534114901e24de13ea23e","st":[68,990,3],"unstructured":"no","targets":["method_result:close_connections#/methods/close_connections/returns/$defs/TunnelState/properties/oldest_active_since","method_result:set_open#/methods/set_open/returns/properties/oldest_active_since","method_result:status#/methods/status/returns/properties/oldest_active_since","state#/fields/oldest_active_since"]},
"group#eccd0eebcc7bae16ec2937541e2127d1906d4cb101a7818b83975b66e507d594":{"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":930,"context":"infrastructure","ip":[0,1000],"pii":[60,950]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"configuration","source_fingerprint":"eccd0eebcc7bae16ec2937541e2127d1906d4cb101a7818b83975b66e507d594","st":[28,830,3],"unstructured":"yes","targets":["method_result:close_connections#/methods/close_connections/returns/$defs/TunnelState/properties/browser_door","method_result:set_open#/methods/set_open/returns/properties/browser_door","method_result:status#/methods/status/returns/properties/browser_door","state#/fields/browser_door"]},
"group#b74f7250e718046b3cecb500f15f3126d2ca4ff62ddae015ba559d6910a307a7":{"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":940,"context":"infrastructure","ip":[0,1000],"pii":[20,990]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"b74f7250e718046b3cecb500f15f3126d2ca4ff62ddae015ba559d6910a307a7","st":[1,1000,3],"unstructured":"no","targets":["method_result:close_connections#/methods/close_connections/returns/$defs/TunnelState/properties/browser_open","method_result:set_open#/methods/set_open/returns/properties/browser_open","method_result:status#/methods/status/returns/properties/browser_open","state#/fields/browser_open"]},
"group#0b479180284927ea0fd2d54b9078a0598190d37dabcdfd230142d780abd436be":{"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":960,"context":"infrastructure","ip":[0,1000],"pii":[10,990]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"0b479180284927ea0fd2d54b9078a0598190d37dabcdfd230142d780abd436be","st":[8,1000,3],"unstructured":"no","targets":["method_result:close_connections#/methods/close_connections/returns/$defs/TunnelState/properties/browser_waiting","method_result:set_open#/methods/set_open/returns/properties/browser_waiting","method_result:status#/methods/status/returns/properties/browser_waiting","state#/fields/browser_waiting"]},
"group#c40f07a7b9e95efbbff1f7ba918076530b8369e3963ee0d653e5a7cb5beec9c7":{"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":960,"context":"infrastructure","ip":[0,1000],"pii":[10,990]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"c40f07a7b9e95efbbff1f7ba918076530b8369e3963ee0d653e5a7cb5beec9c7","st":[8,1000,3],"unstructured":"no","targets":["method_result:close_connections#/methods/close_connections/returns/$defs/TunnelState/properties/browser_active","method_result:set_open#/methods/set_open/returns/properties/browser_active","method_result:status#/methods/status/returns/properties/browser_active","state#/fields/browser_active"]},
"group#56360945ad480701884af782fd3f43b250e3500ce1e87f5c29d0eb471dd35a83":{"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":880,"context":"infrastructure","ip":[0,1000],"pii":[20,990]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"56360945ad480701884af782fd3f43b250e3500ce1e87f5c29d0eb471dd35a83","st":[1,1000,3],"unstructured":"no","targets":["method_input:set_open#/methods/set_open/args/properties/open"]},
"group#fc9ef0875ed9cae42b86f6de0ec11794cba7154b4721c689103c421b6e3786c2":{"direct_pii":"no","domain":"network","evidence":[{"chunk_id":"chk_ver_11eba0056d2b055999b0daf4_structured-v2_1183","chunk_sha256":"174b2aa7bfce49083171ecea904c852a284fd15b66048b0e237d93c5fee2770e","source_sha256":"4d254976acfcb6b208538c6f859bca516e6e5bf220fbfc8d3bbfb4afb60838ec","source_uri":"https://raw.githubusercontent.com/usnistgov/oscal-content/refs/tags/v1.6.0/nist.gov/SP800-53/rev5/json/NIST_SP-800-53_rev5_MODERATE-baseline-resolved-profile_catalog.json","version_id":"ver_11eba0056d2b055999b0daf4"}],"evidence_sufficient":"yes","linkable_pii":"no","model":"jev-1.16.0","proprietary_ip":"no","restricted":"no","review_required":true,"routing":{"confidence":880,"context":"infrastructure"},"rubric":"field-context-grounded-v3-shared","secret":"no","semantic_role":"unresolved","source_fingerprint":"fc9ef0875ed9cae42b86f6de0ec11794cba7154b4721c689103c421b6e3786c2","st":[8,1000,3],"unstructured":"no","targets":["method_result:close_connections#/methods/close_connections/returns/properties/closed"]},
"group#5ab1e7660f9dae2fc7bdaba2d2b1da4f194a3c9b89c624a990621d0ed33101fd":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":720,"context":"infrastructure","ip":[0,1000],"pii":[70,940]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"5ab1e7660f9dae2fc7bdaba2d2b1da4f194a3c9b89c624a990621d0ed33101fd","st":[30,510,3],"unstructured":"no","targets":["state#/fields/waiting_uids/field_type/array"]},
"group#a8430e438af94ca4efbecbfeb5b7455912b65e7a5014b034e48dfdb6cf16c988":{"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":530,"context":"infrastructure","ip":[10,1000],"pii":[60,940]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"container","source_fingerprint":"a8430e438af94ca4efbecbfeb5b7455912b65e7a5014b034e48dfdb6cf16c988","st":[65,1000,2],"unstructured":"unresolved","targets":["method_input:close_connections#/methods/close_connections/args"]},
"group#9129133b23cb6e17a4aca9414653b848cdbbed7b8d97d6089d23c460f30df9f2":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":360,"context":"infrastructure","ip":[10,1000],"pii":[50,960]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"9129133b23cb6e17a4aca9414653b848cdbbed7b8d97d6089d23c460f30df9f2","st":[57,240,3],"unstructured":"yes","targets":["method_input:close_connections#/methods/close_connections/args/$defs/Door","method_input:set_open#/methods/set_open/args/$defs/Door"]},
"group#7107a831d705b3a882b76771e67ece9e4b944f0e27d3143ce039d4ced32a5975":{"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":400,"context":"code_schema","ip":[10,990],"pii":[30,970]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"7107a831d705b3a882b76771e67ece9e4b944f0e27d3143ce039d4ced32a5975","st":[58,1000,2],"unstructured":"no","targets":["method_input:close_connections#/methods/close_connections/args/additionalProperties"]},
"group#43caf5427c00057fb530bda184e152451595fd573e081c2b78a018c79110a9c6":{"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":830,"context":"infrastructure","ip":[10,990],"pii":[30,970]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"43caf5427c00057fb530bda184e152451595fd573e081c2b78a018c79110a9c6","st":[59,620,3],"unstructured":"yes","targets":["method_input:close_connections#/methods/close_connections/args/properties/door"]},
"group#a75908673b61701e1d15fc59a7a5019e0e66215a43e5e371792c8f2db9eedfaf":{"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":620,"context":"infrastructure","ip":[10,990],"pii":[110,900]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"a75908673b61701e1d15fc59a7a5019e0e66215a43e5e371792c8f2db9eedfaf","st":[65,1000,2],"unstructured":"unresolved","targets":["method_result:close_connections#/methods/close_connections/returns"]},
"group#8c17a59292ace8965d60cc1ecf471ee33497c5bcab7db62ab0126385117b3fc7":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":830,"context":"infrastructure","ip":[10,990],"pii":[60,940]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"observed_state","source_fingerprint":"8c17a59292ace8965d60cc1ecf471ee33497c5bcab7db62ab0126385117b3fc7","st":[65,960,3],"unstructured":"no","targets":["method_result:close_connections#/methods/close_connections/returns/$defs/TunnelState"]},
"group#1f77d11b856e9f004016e2661143034cffbd83f9a17532f9998ea5816c4841fc":{"direct_pii":"unresolved","domain":"software","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":470,"context":"code_schema","ip":[10,990],"pii":[20,980]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"1f77d11b856e9f004016e2661143034cffbd83f9a17532f9998ea5816c4841fc","st":[58,1000,2],"unstructured":"no","targets":["method_result:close_connections#/methods/close_connections/returns/$defs/TunnelState/additionalProperties"]},
"group#15b5b7a2cc70417ec173459d1895767a698ff22da869cd047c3d83992d960d09":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":660,"context":"infrastructure","ip":[0,1000],"pii":[30,980]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"15b5b7a2cc70417ec173459d1895767a698ff22da869cd047c3d83992d960d09","st":[72,730,3],"unstructured":"no","targets":["method_result:close_connections#/methods/close_connections/returns/$defs/TunnelState/properties/waiting_uids/items"]},
"group#5d9e61fd63debb6695e8126e0c7d615af7fd988da98f939197db7a39fe3fe5f3":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":460,"context":"code_schema","ip":[10,990],"pii":[20,980]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"5d9e61fd63debb6695e8126e0c7d615af7fd988da98f939197db7a39fe3fe5f3","st":[58,1000,2],"unstructured":"no","targets":["method_result:close_connections#/methods/close_connections/returns/additionalProperties"]},
"group#5412dd27158e018116c031719efd6dfb48117fc165b9e5f90678dd396918b1f4":{"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":920,"context":"infrastructure","ip":[10,1000],"pii":[40,970]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"observed_state","source_fingerprint":"5412dd27158e018116c031719efd6dfb48117fc165b9e5f90678dd396918b1f4","st":[65,950,3],"unstructured":"no","targets":["method_result:close_connections#/methods/close_connections/returns/properties/state"]},
"group#1e66ae3885c77fae7f498cba06b1b9f437105fb4dd3e089f6c3d9685bb977a94":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":660,"context":"infrastructure","ip":[10,990],"pii":[40,970]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"container","source_fingerprint":"1e66ae3885c77fae7f498cba06b1b9f437105fb4dd3e089f6c3d9685bb977a94","st":[65,1000,2],"unstructured":"no","targets":["method_input:set_open#/methods/set_open/args"]},
"group#35d153e3785a5573c7476c69b951aa5b1189b8ab331109731cec3d881c45298f":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":430,"context":"code_schema","ip":[10,990],"pii":[20,980]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"35d153e3785a5573c7476c69b951aa5b1189b8ab331109731cec3d881c45298f","st":[58,1000,2],"unstructured":"no","targets":["method_input:set_open#/methods/set_open/args/additionalProperties"]},
"group#50e0e61ddfb4d8fae709b73fdec989d526a80bea37766b58405a1f7ad03c0f14":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":790,"context":"infrastructure","ip":[10,990],"pii":[30,980]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"50e0e61ddfb4d8fae709b73fdec989d526a80bea37766b58405a1f7ad03c0f14","st":[59,640,3],"unstructured":"unresolved","targets":["method_input:set_open#/methods/set_open/args/properties/door"]},
"group#ff8f9fa3520a545022d59701ad853675eaedd9bcf55c898a55392cadab66f4d7":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":900,"context":"infrastructure","ip":[10,990],"pii":[80,930]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"observed_state","source_fingerprint":"ff8f9fa3520a545022d59701ad853675eaedd9bcf55c898a55392cadab66f4d7","st":[65,1000,2],"unstructured":"no","targets":["method_result:set_open#/methods/set_open/returns"]},
"group#3e019ce646a96c562e7c0cfd3a0344be29b0f66d70da821e2188a87371a6addf":{"direct_pii":"unresolved","domain":"software","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":440,"context":"code_schema","ip":[10,990],"pii":[40,960]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"3e019ce646a96c562e7c0cfd3a0344be29b0f66d70da821e2188a87371a6addf","st":[58,1000,2],"unstructured":"no","targets":["method_result:set_open#/methods/set_open/returns/additionalProperties"]},
"group#0ef717783b60f31e1a8eae781b85e79f27176b76dc04544a07731eec80f4a21f":{"direct_pii":"unresolved","domain":"software","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":770,"context":"infrastructure","ip":[0,1000],"pii":[70,940]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"0ef717783b60f31e1a8eae781b85e79f27176b76dc04544a07731eec80f4a21f","st":[72,760,3],"unstructured":"no","targets":["method_result:set_open#/methods/set_open/returns/properties/waiting_uids/items"]},
"group#1ffe5cb854390fb9af050502ee1e4c3bab2ec5c5ebb1d7d1f6788a06425478eb":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":780,"context":"infrastructure","ip":[10,990],"pii":[30,970]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"container","source_fingerprint":"1ffe5cb854390fb9af050502ee1e4c3bab2ec5c5ebb1d7d1f6788a06425478eb","st":[65,1000,2],"unstructured":"yes","targets":["method_input:status#/methods/status/args"]},
"group#df76c1ff14804618ed105f88cdc57c3cada73192e0092334d3ba17a00b0b57be":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":890,"context":"infrastructure","ip":[10,990],"pii":[100,910]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"observed_state","source_fingerprint":"df76c1ff14804618ed105f88cdc57c3cada73192e0092334d3ba17a00b0b57be","st":[65,1000,2],"unstructured":"yes","targets":["method_result:status#/methods/status/returns"]},
"group#b89084d0f81003a813e29d13fb7f2fec77828baf6251cda604c448538ffc4c82":{"direct_pii":"unresolved","domain":"software","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":330,"context":"structural_metadata","ip":[10,990],"pii":[40,960]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"b89084d0f81003a813e29d13fb7f2fec77828baf6251cda604c448538ffc4c82","st":[58,1000,2],"unstructured":"no","targets":["method_result:status#/methods/status/returns/additionalProperties"]},
"group#a45bd8abfaa0a104705603359a9c6bf948610d8bf3b47f9cb57ec47f0258f482":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":660,"context":"infrastructure","ip":[0,1000],"pii":[60,950]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"a45bd8abfaa0a104705603359a9c6bf948610d8bf3b47f9cb57ec47f0258f482","st":[72,670,3],"unstructured":"no","targets":["method_result:status#/methods/status/returns/properties/waiting_uids/items"]}
}"####,
    }
}
// End source-owned Jev field context.
