//! OpenFlow Traffic Obfuscation Plugin
//!
//! Legacy proposals for three levels of traffic obfuscation:
//! - Level 1: Basic security (drop invalid, rate limiting, connection tracking)
//! - Level 2: Pattern hiding (TTL normalization, packet padding, timing jitter)
//! - Level 3: Advanced obfuscation (protocol mimicry, decoy traffic, morphing)
//!
//! Version 2 methods install explicit TTL-normalization flows through the
//! canonical native controller with compare/readback receipts. Historical
//! levels below remain test-only proposals, not advertised privacy effects.

#![allow(clippy::vec_init_then_push)]

use anyhow::Result;
use async_trait::async_trait;
use op_state::{
    ApplyResult, Checkpoint, DiffMetadata, PluginCapabilities, StateAction, StateDiff, StatePlugin,
};
use op_state_store::{PluginSchema, SideEffect};
use serde::{Deserialize, Serialize};
use simd_json::prelude::*;
use simd_json::{OwnedValue as Value, json};

/// OpenFlow obfuscation configuration
#[derive(Debug, Clone, Serialize, Deserialize, schemars::JsonSchema)]
#[schemars(extend("x-oscal-subid" = "sch.network.openflow-obfuscation.schema@v1"))]
#[schemars(extend("x-oscal-category" = "network"))]
pub struct OpenFlowObfuscationConfig {
    /// OVS bridge to apply flows to
    #[serde(default)]
    #[schemars(extend("x-oscal-subid" = "mut.network.openflow-obfuscation.bridge-name@v1"))]
    pub bridge_name: String,

    /// Obfuscation level (0-3)
    #[serde(default)]
    #[schemars(extend("x-oscal-subid" = "mut.network.openflow-obfuscation.level@v1"))]
    pub obfuscation_level: u8,

    /// Enable security flows (always recommended)
    #[serde(default)]
    #[schemars(extend("x-oscal-subid" = "obs.network.openflow-obfuscation.security-flows@v1"))]
    pub enable_security_flows: bool,

    /// Privacy socket ports for the tunnel chain
    #[serde(default)]
    #[schemars(extend("x-oscal-subid" = "exp.network.openflow-obfuscation.privacy-ports@v1"))]
    pub privacy_ports: Vec<String>,

    /// Additional custom flows
    #[serde(default)]
    #[schemars(extend("x-oscal-subid" = "exp.network.openflow-obfuscation.custom-flows@v1"))]
    pub custom_flows: Vec<OpenFlowRule>,
}

#[derive(Debug, Clone, Serialize, Deserialize, schemars::JsonSchema)]
#[schemars(extend("x-oscal-subid" = "sch.network.openflow-obfuscation.rule.schema@v1"))]
pub struct OpenFlowRule {
    /// Flow table (0-254)
    #[schemars(extend("x-oscal-subid" = "obs.network.openflow-obfuscation.rule.table@v1"))]
    pub table: u8,

    /// Priority (0-65535)
    #[schemars(extend("x-oscal-subid" = "obs.network.openflow-obfuscation.rule.priority@v1"))]
    pub priority: u16,

    /// Match criteria (e.g., "in_port=1,ip,tcp_dst=80")
    #[schemars(extend("x-oscal-subid" = "exp.network.openflow-obfuscation.rule.match@v1"))]
    pub match_spec: String,

    /// Actions (e.g., "output:2,mod_nw_ttl:64")
    #[schemars(extend("x-oscal-subid" = "exp.network.openflow-obfuscation.rule.actions@v1"))]
    pub actions: String,

    /// Description
    #[schemars(extend("x-oscal-subid" = "exp.network.openflow-obfuscation.rule.description@v1"))]
    pub description: String,
}

impl Default for OpenFlowObfuscationConfig {
    fn default() -> Self {
        Self {
            bridge_name: "ovs-br0".to_string(),
            obfuscation_level: 2,
            enable_security_flows: true,
            privacy_ports: vec![
                "gbr_wg".to_string(),
                "gbr_warp".to_string(),
                "gbr_xray".to_string(),
            ],
            custom_flows: vec![],
        }
    }
}

pub struct OpenFlowObfuscationPlugin {
    config: OpenFlowObfuscationConfig,
}

impl OpenFlowObfuscationPlugin {
    pub fn new(config: OpenFlowObfuscationConfig) -> Self {
        Self { config }
    }
}

#[cfg(test)]
impl OpenFlowObfuscationPlugin {
    /// Generate Level 1 flows: Basic security
    fn generate_level1_flows(&self) -> Vec<OpenFlowRule> {
        let mut flows = vec![];

        // Table 0: Security screening (11 flows)

        // 1. Drop invalid TCP flags
        flows.push(OpenFlowRule {
            table: 0,
            priority: 500,
            match_spec: "tcp,tcp_flags=+syn+fin".to_string(),
            actions: "drop".to_string(),
            description: "Drop SYN+FIN packets (invalid)".to_string(),
        });

        // 2. Drop NULL scan packets
        flows.push(OpenFlowRule {
            table: 0,
            priority: 500,
            match_spec: "tcp,tcp_flags=0".to_string(),
            actions: "drop".to_string(),
            description: "Drop NULL scan packets".to_string(),
        });

        // 3. Drop XMAS scan packets
        flows.push(OpenFlowRule {
            table: 0,
            priority: 500,
            match_spec: "tcp,tcp_flags=+fin+urg+psh".to_string(),
            actions: "drop".to_string(),
            description: "Drop XMAS scan packets".to_string(),
        });

        // 4. Drop fragmented packets (potential evasion)
        flows.push(OpenFlowRule {
            table: 0,
            priority: 490,
            match_spec: "ip,ip_frag=first".to_string(),
            actions: "drop".to_string(),
            description: "Drop fragmented packets".to_string(),
        });

        // 5. Rate limit ICMP (DDoS protection)
        flows.push(OpenFlowRule {
            table: 0,
            priority: 480,
            match_spec: "icmp".to_string(),
            actions: "meter:1,resubmit(,10)".to_string(),
            description: "Rate limit ICMP to 100pps".to_string(),
        });

        // 6. Rate limit DNS (DDoS protection)
        flows.push(OpenFlowRule {
            table: 0,
            priority: 480,
            match_spec: "udp,tp_dst=53".to_string(),
            actions: "meter:2,resubmit(,10)".to_string(),
            description: "Rate limit DNS queries to 1000pps".to_string(),
        });

        // 7. Connection tracking for stateful filtering
        flows.push(OpenFlowRule {
            table: 0,
            priority: 470,
            match_spec: "ip".to_string(),
            actions: "ct(table=10)".to_string(),
            description: "Connection tracking for stateful filtering".to_string(),
        });

        // 8. Drop invalid connection states
        flows.push(OpenFlowRule {
            table: 10,
            priority: 500,
            match_spec: "ct_state=-trk".to_string(),
            actions: "drop".to_string(),
            description: "Drop untracked connections".to_string(),
        });

        flows.push(OpenFlowRule {
            table: 10,
            priority: 500,
            match_spec: "ct_state=+inv".to_string(),
            actions: "drop".to_string(),
            description: "Drop invalid connection states".to_string(),
        });

        // 9. Allow established connections
        flows.push(OpenFlowRule {
            table: 10,
            priority: 400,
            match_spec: "ct_state=+est".to_string(),
            actions: "resubmit(,20)".to_string(),
            description: "Allow established connections".to_string(),
        });

        // 10. Allow new connections
        flows.push(OpenFlowRule {
            table: 10,
            priority: 390,
            match_spec: "ct_state=+new".to_string(),
            actions: "resubmit(,20)".to_string(),
            description: "Allow new connections".to_string(),
        });

        // 11. Default drop for table 0
        flows.push(OpenFlowRule {
            table: 0,
            priority: 1,
            match_spec: "".to_string(),
            actions: "drop".to_string(),
            description: "Default drop for security".to_string(),
        });

        flows
    }

    /// Generate Level 2 flows: Pattern hiding
    fn generate_level2_flows(&self) -> Vec<OpenFlowRule> {
        let mut flows = vec![];

        // Table 20: Pattern obfuscation (3 flows)

        // 1. TTL normalization - set all outbound packets to TTL 64
        flows.push(OpenFlowRule {
            table: 20,
            priority: 300,
            match_spec: "ip".to_string(),
            actions: "mod_nw_ttl:64,resubmit(,30)".to_string(),
            description: "TTL normalization (set to 64)".to_string(),
        });

        // 2. Packet size padding - pad small packets to reduce size-based fingerprinting
        // Note: OVS doesn't directly support padding, but we can use meters with burst
        // to introduce timing variations that achieve similar anti-fingerprinting
        flows.push(OpenFlowRule {
            table: 20,
            priority: 290,
            match_spec: "tcp".to_string(),
            actions: "meter:3,resubmit(,30)".to_string(),
            description: "Timing jitter for TCP (anti-fingerprinting)".to_string(),
        });

        // 3. Window size normalization for TCP
        flows.push(OpenFlowRule {
            table: 20,
            priority: 280,
            match_spec: "tcp".to_string(),
            actions: "mod_tp_src:0x1234,resubmit(,30)".to_string(),
            description: "TCP source port randomization".to_string(),
        });

        flows
    }

    /// Generate Level 3 flows: Advanced obfuscation
    fn generate_level3_flows(&self) -> Vec<OpenFlowRule> {
        let mut flows = vec![];

        // Table 30: Advanced obfuscation (4 flows)

        // 1. Protocol mimicry - make VPN traffic look like HTTPS
        flows.push(OpenFlowRule {
            table: 30,
            priority: 200,
            match_spec: "udp,tp_dst=51820".to_string(),
            actions: "mod_tp_dst:443,resubmit(,40)".to_string(),
            description: "WireGuard port mimicry (51820→443)".to_string(),
        });

        // 2. Decoy traffic generation trigger
        // This flow matches low-traffic periods and triggers decoy generation
        flows.push(OpenFlowRule {
            table: 30,
            priority: 190,
            match_spec: "ip".to_string(),
            actions: "meter:4,resubmit(,40)".to_string(),
            description: "Decoy traffic trigger (low bandwidth detection)".to_string(),
        });

        // 3. Traffic morphing - randomize packet ordering
        flows.push(OpenFlowRule {
            table: 30,
            priority: 180,
            match_spec: "tcp".to_string(),
            actions: "meter:5,resubmit(,40)".to_string(),
            description: "Packet timing randomization (morphing)".to_string(),
        });

        // 4. Deep packet inspection evasion - fragment large packets
        flows.push(OpenFlowRule {
            table: 30,
            priority: 170,
            match_spec: "tcp,dl_vlan=100".to_string(),
            actions: "strip_vlan,resubmit(,40)".to_string(),
            description: "DPI evasion (VLAN stripping)".to_string(),
        });

        flows
    }

    /// Generate forwarding flows for privacy tunnel
    fn generate_forwarding_flows(&self) -> Vec<OpenFlowRule> {
        let mut flows = vec![];

        // Table 40: Final forwarding

        // Forward through privacy chain: gbr_wg → gbr_warp → gbr_xray
        for (idx, port) in self.config.privacy_ports.iter().enumerate() {
            if idx < self.config.privacy_ports.len() - 1 {
                let next_port = &self.config.privacy_ports[idx + 1];
                flows.push(OpenFlowRule {
                    table: 40,
                    priority: 100,
                    match_spec: format!("in_port={}", port),
                    actions: format!("output:{}", next_port),
                    description: format!("Forward {} → {}", port, next_port),
                });
            }
        }

        // Return path: gbr_xray → gbr_warp → gbr_wg
        let ports: Vec<_> = self.config.privacy_ports.iter().collect();
        for (idx, port) in ports.into_iter().enumerate().rev() {
            if idx > 0 {
                let prev_port = &self.config.privacy_ports[idx - 1];
                flows.push(OpenFlowRule {
                    table: 40,
                    priority: 100,
                    match_spec: format!("in_port={}", port),
                    actions: format!("output:{}", prev_port),
                    description: format!("Return {} → {}", port, prev_port),
                });
            }
        }

        // Normal forwarding for non-privacy ports
        flows.push(OpenFlowRule {
            table: 40,
            priority: 1,
            match_spec: "".to_string(),
            actions: "NORMAL".to_string(),
            description: "Normal L2/L3 forwarding".to_string(),
        });

        flows
    }

    /// Generate all flows based on obfuscation level
    fn generate_all_flows(&self) -> Vec<OpenFlowRule> {
        let mut all_flows = vec![];

        // Always include forwarding flows
        all_flows.extend(self.generate_forwarding_flows());

        // Add security flows if enabled (Level 1+)
        if self.config.enable_security_flows && self.config.obfuscation_level >= 1 {
            all_flows.extend(self.generate_level1_flows());
        }

        // Add pattern hiding flows (Level 2+)
        if self.config.obfuscation_level >= 2 {
            all_flows.extend(self.generate_level2_flows());
        }

        // Add advanced obfuscation flows (Level 3)
        if self.config.obfuscation_level >= 3 {
            all_flows.extend(self.generate_level3_flows());
        }

        // Add custom flows
        all_flows.extend(self.config.custom_flows.clone());

        all_flows
    }

    /// Convert OpenFlowRule to ovs-ofctl command
    fn flow_to_command(&self, flow: &OpenFlowRule) -> String {
        let mut cmd = format!("table={},priority={}", flow.table, flow.priority);

        if !flow.match_spec.is_empty() {
            cmd.push_str(&format!(",{}", flow.match_spec));
        }

        cmd.push_str(&format!(" actions={}", flow.actions));

        cmd
    }
}

#[async_trait]
impl StatePlugin for OpenFlowObfuscationPlugin {
    fn name(&self) -> &'static str {
        "openflow_obfuscation"
    }

    fn version(&self) -> &str {
        "2.0.0"
    }

    fn schema(&self) -> Option<PluginSchema> {
        let root = serde_json::to_value(schemars::schema_for!(ObfuscationState))
            .expect("schemars schema serializes to JSON");
        let mut schema = super::schemars_adapter::plugin_schema_from_json(
            "openflow_obfuscation",
            "2.0.0",
            "Explicit TTL-normalization flows with native switch readback and exact removal",
            &root,
        );

        // Add D-Bus methods for OpenFlow obfuscation - https://www.opennetworking.org/wp-content/uploads/2014/10/of_spec_1_0.pdf
        schema.methods.insert(
            "obfuscate_flow".to_string(),
            super::plugin_scaffold_helpers::method_decl_from_schemars_with_output::<
                ObfuscateFlowInput,
                ObfuscationOutput,
            >(
                "ObfuscateFlow",
                SideEffect::Mutation,
                false,
                "openflow_obfuscation.write",
                "mut.network.openflow.obfuscation.obfuscate@v1",
            ),
        );
        schema.methods.insert(
            "deobfuscate_flow".to_string(),
            super::plugin_scaffold_helpers::method_decl_from_schemars_with_output::<
                DeobfuscateFlowInput,
                ObfuscationOutput,
            >(
                "DeobfuscateFlow",
                SideEffect::Mutation,
                false,
                "openflow_obfuscation.write",
                "mut.network.openflow.obfuscation.deobfuscate@v1",
            ),
        );

        Some(schema.subsidiary(|_| false))
    }

    fn capabilities(&self) -> PluginCapabilities {
        PluginCapabilities {
            supports_rollback: false,
            supports_checkpoints: false,
            supports_verification: false,
            atomic_operations: false,
        }
    }

    async fn calculate_diff(&self, current: &Value, desired: &Value) -> Result<StateDiff> {
        let mut actions = Vec::new();

        let current_config = current.get("config");
        let desired_config = desired.get("config");

        if current_config != desired_config {
            actions.push(StateAction::Modify {
                resource: format!("openflow_flows_{}", self.config.bridge_name),
                changes: desired.clone(),
            });
        }

        Ok(StateDiff {
            plugin: self.name().to_string(),
            actions,
            metadata: DiffMetadata {
                timestamp: std::time::SystemTime::now()
                    .duration_since(std::time::UNIX_EPOCH)?
                    .as_secs() as i64,
                current_hash: format!("{:x}", md5::compute(simd_json::to_string(current)?)),
                desired_hash: format!("{:x}", md5::compute(simd_json::to_string(desired)?)),
            },
        })
    }

    async fn apply_state(&self, _diff: &StateDiff) -> Result<ApplyResult> {
        // This plugin has no controller binding.  The generated strings are
        // planning output only: applying them would claim an OVS mutation
        // without sending anything to the real openflow owner.  Keep the
        // state reconciliation contract honest until the typed controller can
        // represent and install this plugin's rules.
        anyhow::bail!(
            "openflow_obfuscation cannot apply state: no canonical OpenFlow backend supports its generated rules"
        )
    }

    async fn verify_state(&self, _desired: &Value) -> Result<bool> {
        anyhow::bail!(
            "openflow_obfuscation cannot verify state: no canonical backend reports installed obfuscation rules"
        )
    }

    async fn create_checkpoint(&self) -> Result<Checkpoint> {
        anyhow::bail!(
            "openflow_obfuscation cannot checkpoint state: no canonical backend checkpoint exists"
        )
    }

    async fn rollback(&self, _checkpoint: &Checkpoint) -> Result<()> {
        anyhow::bail!(
            "openflow_obfuscation cannot roll back state: no canonical backend checkpoint exists"
        )
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_level0_no_obfuscation() {
        let config = OpenFlowObfuscationConfig {
            obfuscation_level: 0,
            enable_security_flows: false,
            ..Default::default()
        };
        let plugin = OpenFlowObfuscationPlugin::new(config);
        let flows = plugin.generate_all_flows();

        // Should only have forwarding flows
        assert_eq!(flows.len(), 5); // 2*2 + 1 for default NORMAL
    }

    #[test]
    fn test_level1_security() {
        let config = OpenFlowObfuscationConfig {
            obfuscation_level: 1,
            enable_security_flows: true,
            ..Default::default()
        };
        let plugin = OpenFlowObfuscationPlugin::new(config);
        let flows = plugin.generate_all_flows();

        // Should have forwarding + security flows
        assert!(flows.len() >= 11 + 5);
    }

    #[test]
    fn test_level2_pattern_hiding() {
        let config = OpenFlowObfuscationConfig {
            obfuscation_level: 2,
            enable_security_flows: true,
            ..Default::default()
        };
        let plugin = OpenFlowObfuscationPlugin::new(config);
        let flows = plugin.generate_all_flows();

        // Should have forwarding + security + pattern hiding
        assert!(flows.len() >= 11 + 3 + 5);
    }

    #[test]
    fn test_level3_advanced() {
        let config = OpenFlowObfuscationConfig {
            obfuscation_level: 3,
            enable_security_flows: true,
            ..Default::default()
        };
        let plugin = OpenFlowObfuscationPlugin::new(config);
        let flows = plugin.generate_all_flows();

        // Should have all flow types
        assert!(flows.len() >= 11 + 3 + 4 + 5);
    }

    #[test]
    fn test_flow_command_generation() {
        let plugin = OpenFlowObfuscationPlugin::new(Default::default());
        let flow = OpenFlowRule {
            table: 0,
            priority: 500,
            match_spec: "tcp,tcp_dst=80".to_string(),
            actions: "output:1".to_string(),
            description: "Test flow".to_string(),
        };

        let cmd = plugin.flow_to_command(&flow);
        assert!(cmd.contains("table=0"));
        assert!(cmd.contains("priority=500"));
        assert!(cmd.contains("tcp,tcp_dst=80"));
        assert!(cmd.contains("actions=output:1"));
    }

    #[tokio::test]
    async fn lifecycle_rejects_without_a_canonical_backend() {
        let plugin = OpenFlowObfuscationPlugin::new(Default::default());
        let diff = StateDiff {
            plugin: "openflow_obfuscation".to_string(),
            actions: vec![],
            metadata: DiffMetadata {
                timestamp: 0,
                current_hash: String::new(),
                desired_hash: String::new(),
            },
        };

        for error in [
            plugin.apply_state(&diff).await.unwrap_err(),
            plugin
                .verify_state(&simd_json::json!(null))
                .await
                .unwrap_err(),
            plugin.create_checkpoint().await.unwrap_err(),
        ] {
            assert!(error.to_string().contains("no canonical"));
        }
        let checkpoint = Checkpoint {
            id: "test".to_string(),
            plugin: "openflow_obfuscation".to_string(),
            timestamp: 0,
            state_snapshot: simd_json::json!(null),
            backend_checkpoint: None,
        };
        assert!(
            plugin
                .rollback(&checkpoint)
                .await
                .unwrap_err()
                .to_string()
                .contains("no canonical backend")
        );
    }
}

/// Input struct for ObfuscateFlow method
/// D-Bus method spec: https://www.opennetworking.org/wp-content/uploads/2014/10/of_spec_1_0.pdf
#[derive(Debug, Clone, Serialize, Deserialize, schemars::JsonSchema)]
pub struct ObfuscateFlowInput {
    /// Bridge name
    pub bridge: String,
    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":920,"context":"infrastructure","ip":[50,960],"pii":[170,830]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"b5368654732106878fdc21587e8687e04723c88a69d92263af1361f243c284cd","unstructured":"yes"} */ /// Explicit match and forwarding actions. The entry must be absent; the
    /// owner assigns its cookie and prepends TTL normalization. No padding,
    /// timing jitter or protocol mimicry is claimed.
    pub flow: super::openflow::FlowEntry,
    #[schemars(range(min = 1, max = 255))]
    pub ttl: u8,
    pub expected_revision: u64,
}

/// Input struct for DeobfuscateFlow method
/// D-Bus method spec: https://www.opennetworking.org/wp-content/uploads/2014/10/of_spec_1_0.pdf
#[derive(Debug, Clone, Serialize, Deserialize, schemars::JsonSchema)]
pub struct DeobfuscateFlowInput {
    /// Bridge name
    pub bridge: String,
    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":700,"context":"infrastructure","ip":[10,990],"pii":[40,960]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"36e1a0625d0976c6a9b4e13af8de9e6bcf9e17b03722f18c235b5cae8acfecfb","unstructured":"yes"} */ /// Receipt ID from obfuscate_flow. Only that exact installed entry may be removed.
    pub flow_id: String,
    pub expected_revision: u64,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize, schemars::JsonSchema)]
pub struct ObfuscationState {
    pub revision: u64,
    #[schemars(extend("x-opdbus-exact-json-schema" = true))]
    pub flows: std::collections::BTreeMap<String, ObfuscationRecord>,
}

#[derive(Debug, Clone, Serialize, Deserialize, schemars::JsonSchema)]
pub struct ObfuscationRecord {
    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":900,"context":"infrastructure","ip":[20,980],"pii":[40,960]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"4f42755747f62cc93057e77f270d2552dd915b2f3ff6e8181ddcfe73e29ed887","unstructured":"yes"} */ pub bridge: String,
    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":900,"context":"infrastructure","ip":[70,940],"pii":[100,910]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"ebf1f51fbba76bbc8a33e19070fd45543a5ddfa9c13d1c66fe31f91780e06805","unstructured":"yes"} */ pub flow: super::openflow::FlowEntry,
    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":900,"context":"infrastructure","ip":[0,1000],"pii":[20,990]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"time","source_fingerprint":"b2f379069a217ca82dc09df2aa3d68086f48b968fdf4b9601e10f4e09f7bff8c","unstructured":"no"} */ pub ttl: u8,
}

#[derive(Debug, Clone, Serialize, Deserialize, schemars::JsonSchema)]
pub struct ObfuscationOutput {
    pub flow_id: String,
    pub revision: u64,
    pub installed: bool,
    pub record: ObfuscationRecord,
}

// Self-registration: the plugin registry discovers this via inventory
// (single source of the catalog; no central dispatch list).
inventory::submit! {
    crate::default_registry::PluginReg::new("openflow_obfuscation", |_ctx| std::sync::Arc::new(OpenFlowObfuscationPlugin::new(Default::default())))
}

// Source-owned Jev field context. Candidate classifications require review.
inventory::submit! {
    op_blob::field_context::PluginFieldContexts {
        plugin_id: "openflow_obfuscation",
        contract_sha256: "bd7e6170e1c1483751294249d7d0f4be4fefa47c0c608747febce19ea19d107b",
        annotations_json: r####"{
"group#880fe593ddc1ae28949049704fed86e620407436223f1a628bd10656744f942c":{"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":940,"context":"infrastructure","ip":[0,1000],"pii":[10,990]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"880fe593ddc1ae28949049704fed86e620407436223f1a628bd10656744f942c","unstructured":"no","targets":["method_input:obfuscate_flow#/methods/obfuscate_flow/args/$defs/FlowEntry/properties/table","method_result:deobfuscate_flow#/methods/deobfuscate_flow/returns/$defs/FlowEntry/properties/table","method_result:obfuscate_flow#/methods/obfuscate_flow/returns/$defs/FlowEntry/properties/table","state#/fields/flows/field_type/json_schema/$defs/FlowEntry/properties/table"]},
"group#c91c59e9c85eb782c05593d1cc7c8f04df71b4f4955f4de9109caad38cf43fff":{"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":940,"context":"infrastructure","ip":[0,1000],"pii":[10,990]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"c91c59e9c85eb782c05593d1cc7c8f04df71b4f4955f4de9109caad38cf43fff","unstructured":"no","targets":["method_input:obfuscate_flow#/methods/obfuscate_flow/args/$defs/FlowEntry/properties/priority","method_result:deobfuscate_flow#/methods/deobfuscate_flow/returns/$defs/FlowEntry/properties/priority","method_result:obfuscate_flow#/methods/obfuscate_flow/returns/$defs/FlowEntry/properties/priority","state#/fields/flows/field_type/json_schema/$defs/FlowEntry/properties/priority"]},
"group#ed36c5d9e1c8cde7bc87e7a1e98e440ec44bf6757a97f35c7bec79a14acf742b":{"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":940,"context":"infrastructure","ip":[90,920],"pii":[540,520]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"ed36c5d9e1c8cde7bc87e7a1e98e440ec44bf6757a97f35c7bec79a14acf742b","unstructured":"yes","targets":["method_input:obfuscate_flow#/methods/obfuscate_flow/args/$defs/FlowEntry/properties/match_fields","method_result:deobfuscate_flow#/methods/deobfuscate_flow/returns/$defs/FlowEntry/properties/match_fields","method_result:obfuscate_flow#/methods/obfuscate_flow/returns/$defs/FlowEntry/properties/match_fields","state#/fields/flows/field_type/json_schema/$defs/FlowEntry/properties/match_fields"]},
"group#ff9c2369a11b2ae111063933ebff1a3264d5b0514b696e6b65906c1f984c371d":{"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":970,"context":"infrastructure","ip":[20,980],"pii":[40,960]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"action","source_fingerprint":"ff9c2369a11b2ae111063933ebff1a3264d5b0514b696e6b65906c1f984c371d","unstructured":"yes","targets":["method_input:obfuscate_flow#/methods/obfuscate_flow/args/$defs/FlowEntry/properties/actions","method_result:deobfuscate_flow#/methods/deobfuscate_flow/returns/$defs/FlowEntry/properties/actions","method_result:obfuscate_flow#/methods/obfuscate_flow/returns/$defs/FlowEntry/properties/actions","state#/fields/flows/field_type/json_schema/$defs/FlowEntry/properties/actions"]},
"group#e7ac27e5e099d6cdf74d4f90b4b2e06181d98f36dd256ad5bb3b912d6d44de8f":{"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":900,"context":"infrastructure","ip":[10,990],"pii":[40,970]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"identifier","source_fingerprint":"e7ac27e5e099d6cdf74d4f90b4b2e06181d98f36dd256ad5bb3b912d6d44de8f","unstructured":"unresolved","targets":["method_input:obfuscate_flow#/methods/obfuscate_flow/args/$defs/FlowEntry/properties/cookie","method_result:deobfuscate_flow#/methods/deobfuscate_flow/returns/$defs/FlowEntry/properties/cookie","method_result:obfuscate_flow#/methods/obfuscate_flow/returns/$defs/FlowEntry/properties/cookie","state#/fields/flows/field_type/json_schema/$defs/FlowEntry/properties/cookie"]},
"group#99b4ee79c757347db1460bc18451f646670e078e6d4eac767599aed35c1f3dd0":{"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":930,"context":"infrastructure","ip":[0,1000],"pii":[20,990]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"time","source_fingerprint":"99b4ee79c757347db1460bc18451f646670e078e6d4eac767599aed35c1f3dd0","unstructured":"no","targets":["method_input:obfuscate_flow#/methods/obfuscate_flow/args/$defs/FlowEntry/properties/idle_timeout","method_result:deobfuscate_flow#/methods/deobfuscate_flow/returns/$defs/FlowEntry/properties/idle_timeout","method_result:obfuscate_flow#/methods/obfuscate_flow/returns/$defs/FlowEntry/properties/idle_timeout","state#/fields/flows/field_type/json_schema/$defs/FlowEntry/properties/idle_timeout"]},
"group#72828e6ce7f299a60d1d00b7f0c9da080a006d780a345fab495d3fb0f9f2b9b5":{"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":920,"context":"infrastructure","ip":[0,1000],"pii":[20,990]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"time","source_fingerprint":"72828e6ce7f299a60d1d00b7f0c9da080a006d780a345fab495d3fb0f9f2b9b5","unstructured":"no","targets":["method_input:obfuscate_flow#/methods/obfuscate_flow/args/$defs/FlowEntry/properties/hard_timeout","method_result:deobfuscate_flow#/methods/deobfuscate_flow/returns/$defs/FlowEntry/properties/hard_timeout","method_result:obfuscate_flow#/methods/obfuscate_flow/returns/$defs/FlowEntry/properties/hard_timeout","state#/fields/flows/field_type/json_schema/$defs/FlowEntry/properties/hard_timeout"]},
"group#b5368654732106878fdc21587e8687e04723c88a69d92263af1361f243c284cd":{"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":920,"context":"infrastructure","ip":[50,960],"pii":[170,830]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"b5368654732106878fdc21587e8687e04723c88a69d92263af1361f243c284cd","unstructured":"yes","targets":["method_input:obfuscate_flow#/methods/obfuscate_flow/args/properties/flow"]},
"group#36e1a0625d0976c6a9b4e13af8de9e6bcf9e17b03722f18c235b5cae8acfecfb":{"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":700,"context":"infrastructure","ip":[10,990],"pii":[40,960]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"36e1a0625d0976c6a9b4e13af8de9e6bcf9e17b03722f18c235b5cae8acfecfb","unstructured":"yes","targets":["method_input:deobfuscate_flow#/methods/deobfuscate_flow/args/properties/flow_id"]},
"group#4f42755747f62cc93057e77f270d2552dd915b2f3ff6e8181ddcfe73e29ed887":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":900,"context":"infrastructure","ip":[20,980],"pii":[40,960]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"4f42755747f62cc93057e77f270d2552dd915b2f3ff6e8181ddcfe73e29ed887","unstructured":"yes","targets":["method_result:deobfuscate_flow#/methods/deobfuscate_flow/returns/$defs/ObfuscationRecord/properties/bridge","method_result:obfuscate_flow#/methods/obfuscate_flow/returns/$defs/ObfuscationRecord/properties/bridge","state#/fields/flows/field_type/json_schema/$defs/ObfuscationRecord/properties/bridge"]},
"group#ebf1f51fbba76bbc8a33e19070fd45543a5ddfa9c13d1c66fe31f91780e06805":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":900,"context":"infrastructure","ip":[70,940],"pii":[100,910]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"ebf1f51fbba76bbc8a33e19070fd45543a5ddfa9c13d1c66fe31f91780e06805","unstructured":"yes","targets":["method_result:deobfuscate_flow#/methods/deobfuscate_flow/returns/$defs/ObfuscationRecord/properties/flow","method_result:obfuscate_flow#/methods/obfuscate_flow/returns/$defs/ObfuscationRecord/properties/flow","state#/fields/flows/field_type/json_schema/$defs/ObfuscationRecord/properties/flow"]},
"group#b2f379069a217ca82dc09df2aa3d68086f48b968fdf4b9601e10f4e09f7bff8c":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":900,"context":"infrastructure","ip":[0,1000],"pii":[20,990]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"time","source_fingerprint":"b2f379069a217ca82dc09df2aa3d68086f48b968fdf4b9601e10f4e09f7bff8c","unstructured":"no","targets":["method_result:deobfuscate_flow#/methods/deobfuscate_flow/returns/$defs/ObfuscationRecord/properties/ttl","method_result:obfuscate_flow#/methods/obfuscate_flow/returns/$defs/ObfuscationRecord/properties/ttl","state#/fields/flows/field_type/json_schema/$defs/ObfuscationRecord/properties/ttl"]},
"group#9b4819c8da0f862cbf90fdfb398c09d2d85e5c81d069ee71a7d987bfaff3d05c":{"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":620,"context":"infrastructure","ip":[50,960],"pii":[40,960]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"9b4819c8da0f862cbf90fdfb398c09d2d85e5c81d069ee71a7d987bfaff3d05c","unstructured":"yes","targets":["state#/fields/flows"]},
"group#bb4e6727bda08ad627812daf1c1ba2203aca05cb0eda6d8f435f139f316cae20":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":830,"context":"code_schema","ip":[50,960],"pii":[40,970]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"container","source_fingerprint":"bb4e6727bda08ad627812daf1c1ba2203aca05cb0eda6d8f435f139f316cae20","unstructured":"unresolved","targets":["state#/fields/flows/field_type/json_schema"]},
"group#9b279752ec9c2c0b0225ffddd77f021af6220a89f8270ff462c878d9fe8b62fd":{"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":710,"context":"code_schema","ip":[30,970],"pii":[20,980]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"9b279752ec9c2c0b0225ffddd77f021af6220a89f8270ff462c878d9fe8b62fd","unstructured":"no","targets":["method_input:obfuscate_flow#/methods/obfuscate_flow/args/$defs/FlowAction","method_result:deobfuscate_flow#/methods/deobfuscate_flow/returns/$defs/FlowAction","method_result:obfuscate_flow#/methods/obfuscate_flow/returns/$defs/FlowAction","state#/fields/flows/field_type/json_schema/$defs/FlowAction"]},
"group#3a84c52ab1472b3a921e3a5c329958e0e4242a62c7900c7e340db79fc33c96ed":{"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":440,"context":"code_schema","ip":[20,980],"pii":[20,980]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"3a84c52ab1472b3a921e3a5c329958e0e4242a62c7900c7e340db79fc33c96ed","unstructured":"no","targets":["method_input:obfuscate_flow#/methods/obfuscate_flow/args/$defs/FlowAction/oneOf/0","method_result:deobfuscate_flow#/methods/deobfuscate_flow/returns/$defs/FlowAction/oneOf/0","method_result:obfuscate_flow#/methods/obfuscate_flow/returns/$defs/FlowAction/oneOf/0","state#/fields/flows/field_type/json_schema/$defs/FlowAction/oneOf/0"]},
"group#150a17c7628c8cabe3a1d761573a7e2474229100ba0e51f76b67ea6008846021":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":610,"context":"code_schema","ip":[20,990],"pii":[20,980]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"150a17c7628c8cabe3a1d761573a7e2474229100ba0e51f76b67ea6008846021","unstructured":"no","targets":["method_input:obfuscate_flow#/methods/obfuscate_flow/args/$defs/FlowAction/oneOf/0/additionalProperties","method_result:deobfuscate_flow#/methods/deobfuscate_flow/returns/$defs/FlowAction/oneOf/0/additionalProperties","method_result:obfuscate_flow#/methods/obfuscate_flow/returns/$defs/FlowAction/oneOf/0/additionalProperties","state#/fields/flows/field_type/json_schema/$defs/FlowAction/oneOf/0/additionalProperties"]},
"group#75e486bbc5cfb2994f89cf5cbb3492868d483277b4b564e6371ed82168cbd0e2":{"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":700,"context":"infrastructure","ip":[10,990],"pii":[20,990]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"75e486bbc5cfb2994f89cf5cbb3492868d483277b4b564e6371ed82168cbd0e2","unstructured":"yes","targets":["method_input:obfuscate_flow#/methods/obfuscate_flow/args/$defs/FlowAction/oneOf/0/properties/port","method_result:deobfuscate_flow#/methods/deobfuscate_flow/returns/$defs/FlowAction/oneOf/0/properties/port","method_result:obfuscate_flow#/methods/obfuscate_flow/returns/$defs/FlowAction/oneOf/0/properties/port","state#/fields/flows/field_type/json_schema/$defs/FlowAction/oneOf/0/properties/port"]},
"group#38495655681c75911b69cba582cff62811a5d7861598a98439b160bd1bff2d7e":{"direct_pii":"unresolved","domain":"software","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":410,"context":"infrastructure","ip":[10,990],"pii":[20,990]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"action","source_fingerprint":"38495655681c75911b69cba582cff62811a5d7861598a98439b160bd1bff2d7e","unstructured":"yes","targets":["method_input:obfuscate_flow#/methods/obfuscate_flow/args/$defs/FlowAction/oneOf/0/properties/type","method_result:deobfuscate_flow#/methods/deobfuscate_flow/returns/$defs/FlowAction/oneOf/0/properties/type","method_result:obfuscate_flow#/methods/obfuscate_flow/returns/$defs/FlowAction/oneOf/0/properties/type","state#/fields/flows/field_type/json_schema/$defs/FlowAction/oneOf/0/properties/type"]},
"group#f6824601b89f3bf186421478cc8ba5b2b082dc437c22c7b1ec1694d0b486ca49":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":420,"context":"infrastructure","ip":[20,990],"pii":[20,980]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"action","source_fingerprint":"f6824601b89f3bf186421478cc8ba5b2b082dc437c22c7b1ec1694d0b486ca49","unstructured":"no","targets":["method_input:obfuscate_flow#/methods/obfuscate_flow/args/$defs/FlowAction/oneOf/1","method_result:deobfuscate_flow#/methods/deobfuscate_flow/returns/$defs/FlowAction/oneOf/1","method_result:obfuscate_flow#/methods/obfuscate_flow/returns/$defs/FlowAction/oneOf/1","state#/fields/flows/field_type/json_schema/$defs/FlowAction/oneOf/1"]},
"group#1b8779db8a7163e90d7b040e07ab6f21e2d3c2e060776c35bea719e998c2893a":{"direct_pii":"unresolved","domain":"software","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":660,"context":"code_schema","ip":[20,990],"pii":[10,990]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"1b8779db8a7163e90d7b040e07ab6f21e2d3c2e060776c35bea719e998c2893a","unstructured":"no","targets":["method_input:obfuscate_flow#/methods/obfuscate_flow/args/$defs/FlowAction/oneOf/1/additionalProperties","method_result:deobfuscate_flow#/methods/deobfuscate_flow/returns/$defs/FlowAction/oneOf/1/additionalProperties","method_result:obfuscate_flow#/methods/obfuscate_flow/returns/$defs/FlowAction/oneOf/1/additionalProperties","state#/fields/flows/field_type/json_schema/$defs/FlowAction/oneOf/1/additionalProperties"]},
"group#44895fe0188e2157fedd1351afe5de00bfca259544bd78ffa8064113b671a842":{"direct_pii":"unresolved","domain":"software","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":440,"context":"code_schema","ip":[10,990],"pii":[20,980]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"44895fe0188e2157fedd1351afe5de00bfca259544bd78ffa8064113b671a842","unstructured":"no","targets":["method_input:obfuscate_flow#/methods/obfuscate_flow/args/$defs/FlowAction/oneOf/1/properties/register","method_result:deobfuscate_flow#/methods/deobfuscate_flow/returns/$defs/FlowAction/oneOf/1/properties/register","method_result:obfuscate_flow#/methods/obfuscate_flow/returns/$defs/FlowAction/oneOf/1/properties/register","state#/fields/flows/field_type/json_schema/$defs/FlowAction/oneOf/1/properties/register"]},
"group#0495d37b30bb35ed7343aec9ab8d8acc77e2707fac1fba83338d4040d1ce4577":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":310,"context":"infrastructure","ip":[10,990],"pii":[20,980]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"action","source_fingerprint":"0495d37b30bb35ed7343aec9ab8d8acc77e2707fac1fba83338d4040d1ce4577","unstructured":"unresolved","targets":["method_input:obfuscate_flow#/methods/obfuscate_flow/args/$defs/FlowAction/oneOf/1/properties/type","method_result:deobfuscate_flow#/methods/deobfuscate_flow/returns/$defs/FlowAction/oneOf/1/properties/type","method_result:obfuscate_flow#/methods/obfuscate_flow/returns/$defs/FlowAction/oneOf/1/properties/type","state#/fields/flows/field_type/json_schema/$defs/FlowAction/oneOf/1/properties/type"]},
"group#80a0c41a9321169a3b81cdfbefbc87eeb17cfba112b20d0822ba8a466a308afd":{"direct_pii":"unresolved","domain":"software","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":600,"context":"infrastructure","ip":[10,990],"pii":[30,970]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"content","source_fingerprint":"80a0c41a9321169a3b81cdfbefbc87eeb17cfba112b20d0822ba8a466a308afd","unstructured":"no","targets":["method_input:obfuscate_flow#/methods/obfuscate_flow/args/$defs/FlowAction/oneOf/1/properties/value","method_result:deobfuscate_flow#/methods/deobfuscate_flow/returns/$defs/FlowAction/oneOf/1/properties/value","method_result:obfuscate_flow#/methods/obfuscate_flow/returns/$defs/FlowAction/oneOf/1/properties/value","state#/fields/flows/field_type/json_schema/$defs/FlowAction/oneOf/1/properties/value"]},
"group#7f5574c3ee9e04dea50797b393ee14363f2adc2c4d971a737481a260457bb169":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":560,"context":"code_schema","ip":[20,980],"pii":[20,980]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"action","source_fingerprint":"7f5574c3ee9e04dea50797b393ee14363f2adc2c4d971a737481a260457bb169","unstructured":"no","targets":["method_input:obfuscate_flow#/methods/obfuscate_flow/args/$defs/FlowAction/oneOf/2","method_result:deobfuscate_flow#/methods/deobfuscate_flow/returns/$defs/FlowAction/oneOf/2","method_result:obfuscate_flow#/methods/obfuscate_flow/returns/$defs/FlowAction/oneOf/2","state#/fields/flows/field_type/json_schema/$defs/FlowAction/oneOf/2"]},
"group#65eb89327697a879a318fc5f27afe1fcd210baf18d2990b3268e27d5bba2be52":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":690,"context":"code_schema","ip":[50,950],"pii":[340,670]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"65eb89327697a879a318fc5f27afe1fcd210baf18d2990b3268e27d5bba2be52","unstructured":"no","targets":["method_input:obfuscate_flow#/methods/obfuscate_flow/args/$defs/FlowAction/oneOf/2/additionalProperties","method_result:deobfuscate_flow#/methods/deobfuscate_flow/returns/$defs/FlowAction/oneOf/2/additionalProperties","method_result:obfuscate_flow#/methods/obfuscate_flow/returns/$defs/FlowAction/oneOf/2/additionalProperties","state#/fields/flows/field_type/json_schema/$defs/FlowAction/oneOf/2/additionalProperties"]},
"group#abae94e15d97afd485c78906cfc3903a9032536c925d3dde91440f2384a6e5d1":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":500,"context":"infrastructure","ip":[20,980],"pii":[40,960]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"reference","source_fingerprint":"abae94e15d97afd485c78906cfc3903a9032536c925d3dde91440f2384a6e5d1","unstructured":"no","targets":["method_input:obfuscate_flow#/methods/obfuscate_flow/args/$defs/FlowAction/oneOf/2/properties/table","method_result:deobfuscate_flow#/methods/deobfuscate_flow/returns/$defs/FlowAction/oneOf/2/properties/table","method_result:obfuscate_flow#/methods/obfuscate_flow/returns/$defs/FlowAction/oneOf/2/properties/table","state#/fields/flows/field_type/json_schema/$defs/FlowAction/oneOf/2/properties/table"]},
"group#4d9036ce1804ac11805528496741a2340b305d8d831f81ed56ee588f4e2257df":{"direct_pii":"unresolved","domain":"software","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":370,"context":"code_schema","ip":[60,950],"pii":[130,880]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"action","source_fingerprint":"4d9036ce1804ac11805528496741a2340b305d8d831f81ed56ee588f4e2257df","unstructured":"unresolved","targets":["method_input:obfuscate_flow#/methods/obfuscate_flow/args/$defs/FlowAction/oneOf/2/properties/type","method_result:deobfuscate_flow#/methods/deobfuscate_flow/returns/$defs/FlowAction/oneOf/2/properties/type","method_result:obfuscate_flow#/methods/obfuscate_flow/returns/$defs/FlowAction/oneOf/2/properties/type","state#/fields/flows/field_type/json_schema/$defs/FlowAction/oneOf/2/properties/type"]},
"group#3984adcd0663ab4d93f008364bc1906acac5a95b10b618288b29eaf0270b7eb3":{"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":530,"context":"code_schema","ip":[100,910],"pii":[340,670]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"action","source_fingerprint":"3984adcd0663ab4d93f008364bc1906acac5a95b10b618288b29eaf0270b7eb3","unstructured":"yes","targets":["method_input:obfuscate_flow#/methods/obfuscate_flow/args/$defs/FlowAction/oneOf/3","method_result:deobfuscate_flow#/methods/deobfuscate_flow/returns/$defs/FlowAction/oneOf/3","method_result:obfuscate_flow#/methods/obfuscate_flow/returns/$defs/FlowAction/oneOf/3","state#/fields/flows/field_type/json_schema/$defs/FlowAction/oneOf/3"]},
"group#3c969ecc038ddfa9518955b73e08f62652e8b6048309f7600cccd8914268254b":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":590,"context":"code_schema","ip":[40,970],"pii":[240,760]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"3c969ecc038ddfa9518955b73e08f62652e8b6048309f7600cccd8914268254b","unstructured":"no","targets":["method_input:obfuscate_flow#/methods/obfuscate_flow/args/$defs/FlowAction/oneOf/3/additionalProperties","method_result:deobfuscate_flow#/methods/deobfuscate_flow/returns/$defs/FlowAction/oneOf/3/additionalProperties","method_result:obfuscate_flow#/methods/obfuscate_flow/returns/$defs/FlowAction/oneOf/3/additionalProperties","state#/fields/flows/field_type/json_schema/$defs/FlowAction/oneOf/3/additionalProperties"]},
"group#2bc08df876da9f61d0e799e01796674b71e301f87177bad7a5920bfa1508a937":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":610,"context":"infrastructure","ip":[90,920],"pii":[350,650]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"2bc08df876da9f61d0e799e01796674b71e301f87177bad7a5920bfa1508a937","unstructured":"yes","targets":["method_input:obfuscate_flow#/methods/obfuscate_flow/args/$defs/FlowAction/oneOf/3/properties/field","method_result:deobfuscate_flow#/methods/deobfuscate_flow/returns/$defs/FlowAction/oneOf/3/properties/field","method_result:obfuscate_flow#/methods/obfuscate_flow/returns/$defs/FlowAction/oneOf/3/properties/field","state#/fields/flows/field_type/json_schema/$defs/FlowAction/oneOf/3/properties/field"]},
"group#92d5ffb1166e185aa8de57c9096f53cad2a21f68eb556b65275370cf655fd3b4":{"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":400,"context":"infrastructure","ip":[40,970],"pii":[140,870]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"action","source_fingerprint":"92d5ffb1166e185aa8de57c9096f53cad2a21f68eb556b65275370cf655fd3b4","unstructured":"yes","targets":["method_input:obfuscate_flow#/methods/obfuscate_flow/args/$defs/FlowAction/oneOf/3/properties/type","method_result:deobfuscate_flow#/methods/deobfuscate_flow/returns/$defs/FlowAction/oneOf/3/properties/type","method_result:obfuscate_flow#/methods/obfuscate_flow/returns/$defs/FlowAction/oneOf/3/properties/type","state#/fields/flows/field_type/json_schema/$defs/FlowAction/oneOf/3/properties/type"]},
"group#9a2396ee55b7c3543a5759ef34135453e0c0786bdbc8dfba1fdfd0f8c4908346":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":700,"context":"infrastructure","ip":[110,900],"pii":[440,570]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"9a2396ee55b7c3543a5759ef34135453e0c0786bdbc8dfba1fdfd0f8c4908346","unstructured":"yes","targets":["method_input:obfuscate_flow#/methods/obfuscate_flow/args/$defs/FlowAction/oneOf/3/properties/value","method_result:deobfuscate_flow#/methods/deobfuscate_flow/returns/$defs/FlowAction/oneOf/3/properties/value","method_result:obfuscate_flow#/methods/obfuscate_flow/returns/$defs/FlowAction/oneOf/3/properties/value","state#/fields/flows/field_type/json_schema/$defs/FlowAction/oneOf/3/properties/value"]},
"group#9e5f5041ebbe623a68c40c523407ecf195ae9cebe1126e6d34d927ab26c3b740":{"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":430,"context":"code_schema","ip":[40,970],"pii":[110,900]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"action","source_fingerprint":"9e5f5041ebbe623a68c40c523407ecf195ae9cebe1126e6d34d927ab26c3b740","unstructured":"no","targets":["method_input:obfuscate_flow#/methods/obfuscate_flow/args/$defs/FlowAction/oneOf/4","method_result:deobfuscate_flow#/methods/deobfuscate_flow/returns/$defs/FlowAction/oneOf/4","method_result:obfuscate_flow#/methods/obfuscate_flow/returns/$defs/FlowAction/oneOf/4","state#/fields/flows/field_type/json_schema/$defs/FlowAction/oneOf/4"]},
"group#a8013fac867d93b2b09c58caca701b1286327cb19f1612bebfda73c950fb6a52":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":680,"context":"code_schema","ip":[60,940],"pii":[100,900]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"a8013fac867d93b2b09c58caca701b1286327cb19f1612bebfda73c950fb6a52","unstructured":"no","targets":["method_input:obfuscate_flow#/methods/obfuscate_flow/args/$defs/FlowAction/oneOf/4/additionalProperties","method_result:deobfuscate_flow#/methods/deobfuscate_flow/returns/$defs/FlowAction/oneOf/4/additionalProperties","method_result:obfuscate_flow#/methods/obfuscate_flow/returns/$defs/FlowAction/oneOf/4/additionalProperties","state#/fields/flows/field_type/json_schema/$defs/FlowAction/oneOf/4/additionalProperties"]},
"group#fe76409fb69ead287d5d50ecfa632bfa290b0d23bdd46218042e55f6e671552d":{"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":340,"context":"infrastructure","ip":[20,980],"pii":[70,940]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"action","source_fingerprint":"fe76409fb69ead287d5d50ecfa632bfa290b0d23bdd46218042e55f6e671552d","unstructured":"yes","targets":["method_input:obfuscate_flow#/methods/obfuscate_flow/args/$defs/FlowAction/oneOf/4/properties/type","method_result:deobfuscate_flow#/methods/deobfuscate_flow/returns/$defs/FlowAction/oneOf/4/properties/type","method_result:obfuscate_flow#/methods/obfuscate_flow/returns/$defs/FlowAction/oneOf/4/properties/type","state#/fields/flows/field_type/json_schema/$defs/FlowAction/oneOf/4/properties/type"]},
"group#29fab1ee3bbe18f8bc703a99b2590cef259f225b13a3354520fc70f3ffbfaf71":{"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":510,"context":"code_schema","ip":[20,990],"pii":[50,960]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"action","source_fingerprint":"29fab1ee3bbe18f8bc703a99b2590cef259f225b13a3354520fc70f3ffbfaf71","unstructured":"no","targets":["method_input:obfuscate_flow#/methods/obfuscate_flow/args/$defs/FlowAction/oneOf/5","method_result:deobfuscate_flow#/methods/deobfuscate_flow/returns/$defs/FlowAction/oneOf/5","method_result:obfuscate_flow#/methods/obfuscate_flow/returns/$defs/FlowAction/oneOf/5","state#/fields/flows/field_type/json_schema/$defs/FlowAction/oneOf/5"]},
"group#51c387da3e1530ea36517fb08e70d0563669b189413a48e19c1396956c644e03":{"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":620,"context":"code_schema","ip":[30,980],"pii":[70,940]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"container","source_fingerprint":"51c387da3e1530ea36517fb08e70d0563669b189413a48e19c1396956c644e03","unstructured":"no","targets":["method_input:obfuscate_flow#/methods/obfuscate_flow/args/$defs/FlowAction/oneOf/5/additionalProperties","method_result:deobfuscate_flow#/methods/deobfuscate_flow/returns/$defs/FlowAction/oneOf/5/additionalProperties","method_result:obfuscate_flow#/methods/obfuscate_flow/returns/$defs/FlowAction/oneOf/5/additionalProperties","state#/fields/flows/field_type/json_schema/$defs/FlowAction/oneOf/5/additionalProperties"]},
"group#a6f5e356dc0a482adb4a508cf435077b2243f5eaa917102cc211bc2ef7d3aba1":{"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":420,"context":"infrastructure","ip":[20,980],"pii":[60,950]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"action","source_fingerprint":"a6f5e356dc0a482adb4a508cf435077b2243f5eaa917102cc211bc2ef7d3aba1","unstructured":"yes","targets":["method_input:obfuscate_flow#/methods/obfuscate_flow/args/$defs/FlowAction/oneOf/5/properties/type","method_result:deobfuscate_flow#/methods/deobfuscate_flow/returns/$defs/FlowAction/oneOf/5/properties/type","method_result:obfuscate_flow#/methods/obfuscate_flow/returns/$defs/FlowAction/oneOf/5/properties/type","state#/fields/flows/field_type/json_schema/$defs/FlowAction/oneOf/5/properties/type"]},
"group#3d980a56b94c1c3cda29d8064b0c3a59a562a28ab5f36c5bba71d2c3ab942018":{"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":530,"context":"infrastructure","ip":[20,980],"pii":[60,950]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"action","source_fingerprint":"3d980a56b94c1c3cda29d8064b0c3a59a562a28ab5f36c5bba71d2c3ab942018","unstructured":"unresolved","targets":["method_input:obfuscate_flow#/methods/obfuscate_flow/args/$defs/FlowAction/oneOf/6","method_result:deobfuscate_flow#/methods/deobfuscate_flow/returns/$defs/FlowAction/oneOf/6","method_result:obfuscate_flow#/methods/obfuscate_flow/returns/$defs/FlowAction/oneOf/6","state#/fields/flows/field_type/json_schema/$defs/FlowAction/oneOf/6"]},
"group#4098a6ececb6b879b6e3de9bcff5e9818a904af23f1f80f2d37de60f1d4937bc":{"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":640,"context":"code_schema","ip":[20,980],"pii":[50,950]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"4098a6ececb6b879b6e3de9bcff5e9818a904af23f1f80f2d37de60f1d4937bc","unstructured":"no","targets":["method_input:obfuscate_flow#/methods/obfuscate_flow/args/$defs/FlowAction/oneOf/6/additionalProperties","method_result:deobfuscate_flow#/methods/deobfuscate_flow/returns/$defs/FlowAction/oneOf/6/additionalProperties","method_result:obfuscate_flow#/methods/obfuscate_flow/returns/$defs/FlowAction/oneOf/6/additionalProperties","state#/fields/flows/field_type/json_schema/$defs/FlowAction/oneOf/6/additionalProperties"]},
"group#54ddaa23d69c8b4be36c79817ef12df7bec770f00bca8e54a732d4d6c03425f0":{"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":590,"context":"infrastructure","ip":[10,1000],"pii":[20,980]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"54ddaa23d69c8b4be36c79817ef12df7bec770f00bca8e54a732d4d6c03425f0","unstructured":"no","targets":["method_input:obfuscate_flow#/methods/obfuscate_flow/args/$defs/FlowAction/oneOf/6/properties/max_len","method_result:deobfuscate_flow#/methods/deobfuscate_flow/returns/$defs/FlowAction/oneOf/6/properties/max_len","method_result:obfuscate_flow#/methods/obfuscate_flow/returns/$defs/FlowAction/oneOf/6/properties/max_len","state#/fields/flows/field_type/json_schema/$defs/FlowAction/oneOf/6/properties/max_len"]},
"group#7f7b4c46335b85f45663a8cfeb4315e4e4e6760007e83d7fc926e9737ccd3ff7":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":460,"context":"infrastructure","ip":[20,990],"pii":[40,970]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"action","source_fingerprint":"7f7b4c46335b85f45663a8cfeb4315e4e4e6760007e83d7fc926e9737ccd3ff7","unstructured":"yes","targets":["method_input:obfuscate_flow#/methods/obfuscate_flow/args/$defs/FlowAction/oneOf/6/properties/type","method_result:deobfuscate_flow#/methods/deobfuscate_flow/returns/$defs/FlowAction/oneOf/6/properties/type","method_result:obfuscate_flow#/methods/obfuscate_flow/returns/$defs/FlowAction/oneOf/6/properties/type","state#/fields/flows/field_type/json_schema/$defs/FlowAction/oneOf/6/properties/type"]},
"group#9ddf862ce0779b9ae128d783b556015dba312c56a77f4c5d16a9c36fffb6a011":{"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":530,"context":"infrastructure","ip":[20,990],"pii":[200,800]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"action","source_fingerprint":"9ddf862ce0779b9ae128d783b556015dba312c56a77f4c5d16a9c36fffb6a011","unstructured":"no","targets":["method_input:obfuscate_flow#/methods/obfuscate_flow/args/$defs/FlowAction/oneOf/7","method_result:deobfuscate_flow#/methods/deobfuscate_flow/returns/$defs/FlowAction/oneOf/7","method_result:obfuscate_flow#/methods/obfuscate_flow/returns/$defs/FlowAction/oneOf/7","state#/fields/flows/field_type/json_schema/$defs/FlowAction/oneOf/7"]},
"group#9d119aadfb225a07eb590fac995fd27436e2747bd3f9d30f4c7f949e660feb2d":{"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":380,"context":"code_schema","ip":[20,980],"pii":[80,930]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"9d119aadfb225a07eb590fac995fd27436e2747bd3f9d30f4c7f949e660feb2d","unstructured":"no","targets":["method_input:obfuscate_flow#/methods/obfuscate_flow/args/$defs/FlowAction/oneOf/7/additionalProperties","method_result:deobfuscate_flow#/methods/deobfuscate_flow/returns/$defs/FlowAction/oneOf/7/additionalProperties","method_result:obfuscate_flow#/methods/obfuscate_flow/returns/$defs/FlowAction/oneOf/7/additionalProperties","state#/fields/flows/field_type/json_schema/$defs/FlowAction/oneOf/7/additionalProperties"]},
"group#f3566f6645617debab84f0c42bdf48e2614c179d4d799192bb5f68fe5f73faeb":{"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":810,"context":"infrastructure","ip":[10,990],"pii":[630,530]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"f3566f6645617debab84f0c42bdf48e2614c179d4d799192bb5f68fe5f73faeb","unstructured":"yes","targets":["method_input:obfuscate_flow#/methods/obfuscate_flow/args/$defs/FlowAction/oneOf/7/properties/ip","method_result:deobfuscate_flow#/methods/deobfuscate_flow/returns/$defs/FlowAction/oneOf/7/properties/ip","method_result:obfuscate_flow#/methods/obfuscate_flow/returns/$defs/FlowAction/oneOf/7/properties/ip","state#/fields/flows/field_type/json_schema/$defs/FlowAction/oneOf/7/properties/ip"]},
"group#dfa88f6544fa2bb4ed177f396c16e2bce991831567bd54b462e445fba2f38fb9":{"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":810,"context":"infrastructure","ip":[10,990],"pii":[560,450]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"dfa88f6544fa2bb4ed177f396c16e2bce991831567bd54b462e445fba2f38fb9","unstructured":"yes","targets":["method_input:obfuscate_flow#/methods/obfuscate_flow/args/$defs/FlowAction/oneOf/7/properties/mac","method_result:deobfuscate_flow#/methods/deobfuscate_flow/returns/$defs/FlowAction/oneOf/7/properties/mac","method_result:obfuscate_flow#/methods/obfuscate_flow/returns/$defs/FlowAction/oneOf/7/properties/mac","state#/fields/flows/field_type/json_schema/$defs/FlowAction/oneOf/7/properties/mac"]},
"group#0cc44ccba657de92026d5b12ffbbad8f01cf6b89b91059172f7355ccb1e4dc7a":{"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":620,"context":"infrastructure","ip":[10,990],"pii":[70,940]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"action","source_fingerprint":"0cc44ccba657de92026d5b12ffbbad8f01cf6b89b91059172f7355ccb1e4dc7a","unstructured":"yes","targets":["method_input:obfuscate_flow#/methods/obfuscate_flow/args/$defs/FlowAction/oneOf/7/properties/type","method_result:deobfuscate_flow#/methods/deobfuscate_flow/returns/$defs/FlowAction/oneOf/7/properties/type","method_result:obfuscate_flow#/methods/obfuscate_flow/returns/$defs/FlowAction/oneOf/7/properties/type","state#/fields/flows/field_type/json_schema/$defs/FlowAction/oneOf/7/properties/type"]},
"group#31320818bea159fc5442d05be24fd481ae05e45b9dee89da14ba5ae2f7107cd3":{"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":570,"context":"code_schema","ip":[30,980],"pii":[130,890]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"container","source_fingerprint":"31320818bea159fc5442d05be24fd481ae05e45b9dee89da14ba5ae2f7107cd3","unstructured":"unresolved","targets":["method_input:obfuscate_flow#/methods/obfuscate_flow/args/$defs/FlowEntry","method_result:deobfuscate_flow#/methods/deobfuscate_flow/returns/$defs/FlowEntry","method_result:obfuscate_flow#/methods/obfuscate_flow/returns/$defs/FlowEntry","state#/fields/flows/field_type/json_schema/$defs/FlowEntry"]},
"group#8fa051e4a012728748cc0fd3192b2940b4adf083e57bf60176d8803593c8e0d7":{"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":620,"context":"code_schema","ip":[20,980],"pii":[70,930]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"8fa051e4a012728748cc0fd3192b2940b4adf083e57bf60176d8803593c8e0d7","unstructured":"no","targets":["method_input:obfuscate_flow#/methods/obfuscate_flow/args/$defs/FlowEntry/additionalProperties","method_result:deobfuscate_flow#/methods/deobfuscate_flow/returns/$defs/FlowEntry/additionalProperties","method_result:obfuscate_flow#/methods/obfuscate_flow/returns/$defs/FlowEntry/additionalProperties","state#/fields/flows/field_type/json_schema/$defs/FlowEntry/additionalProperties"]},
"group#e3f258245da363ef66303635e2a880cef7e00073d4324d0dd6def118de1accf2":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":400,"context":"infrastructure","ip":[20,990],"pii":[70,940]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"e3f258245da363ef66303635e2a880cef7e00073d4324d0dd6def118de1accf2","unstructured":"yes","targets":["method_input:obfuscate_flow#/methods/obfuscate_flow/args/$defs/FlowEntry/properties/actions/items","method_result:deobfuscate_flow#/methods/deobfuscate_flow/returns/$defs/FlowEntry/properties/actions/items","method_result:obfuscate_flow#/methods/obfuscate_flow/returns/$defs/FlowEntry/properties/actions/items","state#/fields/flows/field_type/json_schema/$defs/FlowEntry/properties/actions/items"]},
"group#102e03f359949e9542bb4320133d7fb81afb22538dc3278c10d393a2893d626d":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":430,"context":"infrastructure","ip":[20,980],"pii":[290,710]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"102e03f359949e9542bb4320133d7fb81afb22538dc3278c10d393a2893d626d","unstructured":"yes","targets":["method_input:obfuscate_flow#/methods/obfuscate_flow/args/$defs/FlowEntry/properties/match_fields/additionalProperties","method_result:deobfuscate_flow#/methods/deobfuscate_flow/returns/$defs/FlowEntry/properties/match_fields/additionalProperties","method_result:obfuscate_flow#/methods/obfuscate_flow/returns/$defs/FlowEntry/properties/match_fields/additionalProperties","state#/fields/flows/field_type/json_schema/$defs/FlowEntry/properties/match_fields/additionalProperties"]},
"group#e470c28257fb446e6449c058068d32d22d270913699ddf24ee4d5b0c75715d98":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":780,"context":"code_schema","ip":[30,970],"pii":[140,870]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"container","source_fingerprint":"e470c28257fb446e6449c058068d32d22d270913699ddf24ee4d5b0c75715d98","unstructured":"yes","targets":["method_result:deobfuscate_flow#/methods/deobfuscate_flow/returns/$defs/ObfuscationRecord","method_result:obfuscate_flow#/methods/obfuscate_flow/returns/$defs/ObfuscationRecord","state#/fields/flows/field_type/json_schema/$defs/ObfuscationRecord"]},
"group#0e3de1906b9e6e9246874e23a27c3155f384b63285a540ce3d747cb447cc333e":{"direct_pii":"unresolved","domain":"software","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":500,"context":"code_schema","ip":[30,970],"pii":[60,950]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"0e3de1906b9e6e9246874e23a27c3155f384b63285a540ce3d747cb447cc333e","unstructured":"yes","targets":["state#/fields/flows/field_type/json_schema/additionalProperties"]},
"group#077cbaae4bd827c6d1410d9c4a22bdf1ef9225bb1890df63cae5badfc3d5fc72":{"direct_pii":"unresolved","domain":"software","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":670,"context":"structural_metadata","ip":[0,1000],"pii":[10,990]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"077cbaae4bd827c6d1410d9c4a22bdf1ef9225bb1890df63cae5badfc3d5fc72","unstructured":"no","targets":["state#/fields/revision"]},
"group#e88d9ea34f6e9e5636e22f4c9e804e072a4bf597df4bcd23f21d913148ff5667":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":760,"context":"code_schema","ip":[40,970],"pii":[30,970]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"container","source_fingerprint":"e88d9ea34f6e9e5636e22f4c9e804e072a4bf597df4bcd23f21d913148ff5667","unstructured":"yes","targets":["method_input:deobfuscate_flow#/methods/deobfuscate_flow/args"]},
"group#826e2911f314b4d6c62e3b8d3938c90d673c2e1f53ca7806bc72d55a608b4452":{"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":740,"context":"infrastructure","ip":[10,990],"pii":[40,960]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"826e2911f314b4d6c62e3b8d3938c90d673c2e1f53ca7806bc72d55a608b4452","unstructured":"yes","targets":["method_input:deobfuscate_flow#/methods/deobfuscate_flow/args/properties/bridge"]},
"group#239651e7337fe5cfa8de4bd6127db3616bad9988c581457f676063882268bfae":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":330,"context":"infrastructure","ip":[10,1000],"pii":[20,990]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"239651e7337fe5cfa8de4bd6127db3616bad9988c581457f676063882268bfae","unstructured":"no","targets":["method_input:deobfuscate_flow#/methods/deobfuscate_flow/args/properties/expected_revision"]},
"group#8c025a9f2b7a675f1c3a9481c957a904c23b9ba34385abe00de36b115010d171":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":580,"context":"code_schema","ip":[20,980],"pii":[50,950]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"container","source_fingerprint":"8c025a9f2b7a675f1c3a9481c957a904c23b9ba34385abe00de36b115010d171","unstructured":"yes","targets":["method_result:deobfuscate_flow#/methods/deobfuscate_flow/returns"]},
"group#fedf68cd6aa30e44c1c220d7e2f2ca1466a5a21b37f89ec6f18ec0f02d7c8bbd":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":400,"context":"infrastructure","ip":[10,990],"pii":[30,980]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"fedf68cd6aa30e44c1c220d7e2f2ca1466a5a21b37f89ec6f18ec0f02d7c8bbd","unstructured":"yes","targets":["method_result:deobfuscate_flow#/methods/deobfuscate_flow/returns/properties/flow_id"]},
"group#2e89fe69a2dfcbfcbe1023f533ca8ec8a669f792823d20c635ac52661890b5e8":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":630,"context":"infrastructure","ip":[0,1000],"pii":[10,990]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"2e89fe69a2dfcbfcbe1023f533ca8ec8a669f792823d20c635ac52661890b5e8","unstructured":"no","targets":["method_result:deobfuscate_flow#/methods/deobfuscate_flow/returns/properties/installed"]},
"group#1fe9ce5d004ca4c32c8481eea2f29a3a5f6f2e4bc1e7e10bd0ee98da77839e5b":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":480,"context":"infrastructure","ip":[20,980],"pii":[80,920]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"1fe9ce5d004ca4c32c8481eea2f29a3a5f6f2e4bc1e7e10bd0ee98da77839e5b","unstructured":"yes","targets":["method_result:deobfuscate_flow#/methods/deobfuscate_flow/returns/properties/record"]},
"group#0376dd14e4fb9a88795968384ac5a3b9b0ceaf9bc0eda36e92749319b52aec76":{"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":310,"context":"structural_metadata","ip":[0,1000],"pii":[10,990]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"0376dd14e4fb9a88795968384ac5a3b9b0ceaf9bc0eda36e92749319b52aec76","unstructured":"no","targets":["method_result:deobfuscate_flow#/methods/deobfuscate_flow/returns/properties/revision"]},
"group#12bcb0d86c316aa0b708854546ec0512fbe35923d4dcd50bc048658401548603":{"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":590,"context":"code_schema","ip":[30,970],"pii":[50,950]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"container","source_fingerprint":"12bcb0d86c316aa0b708854546ec0512fbe35923d4dcd50bc048658401548603","unstructured":"yes","targets":["method_input:obfuscate_flow#/methods/obfuscate_flow/args"]},
"group#592082b43986b37706640b2fd845cc242b137a42dfa10242a0c359537ab21716":{"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":700,"context":"infrastructure","ip":[10,990],"pii":[50,960]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"592082b43986b37706640b2fd845cc242b137a42dfa10242a0c359537ab21716","unstructured":"yes","targets":["method_input:obfuscate_flow#/methods/obfuscate_flow/args/properties/bridge"]},
"group#fbc0f85189c919fd035e7db04aa49fcd8758514f91c9b82ec32439d26bb9a9a7":{"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":400,"context":"infrastructure","ip":[10,1000],"pii":[20,990]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"fbc0f85189c919fd035e7db04aa49fcd8758514f91c9b82ec32439d26bb9a9a7","unstructured":"no","targets":["method_input:obfuscate_flow#/methods/obfuscate_flow/args/properties/expected_revision"]},
"group#5d48a376cc686f1de76b90defe45054dcc62ea50ba26cfe1986d879c49dc2fe2":{"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":830,"context":"infrastructure","ip":[0,1000],"pii":[10,990]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"time","source_fingerprint":"5d48a376cc686f1de76b90defe45054dcc62ea50ba26cfe1986d879c49dc2fe2","unstructured":"no","targets":["method_input:obfuscate_flow#/methods/obfuscate_flow/args/properties/ttl"]},
"group#eb9e1d60d1c84f32ef84e4d6790bc15b0ebd80601b4085db2b5c116e2b12578c":{"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":580,"context":"code_schema","ip":[30,980],"pii":[70,930]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"container","source_fingerprint":"eb9e1d60d1c84f32ef84e4d6790bc15b0ebd80601b4085db2b5c116e2b12578c","unstructured":"yes","targets":["method_result:obfuscate_flow#/methods/obfuscate_flow/returns"]},
"group#eca9c430779bf2f1b7e8125378916b2cb0867674167f565e4bc746cd29c2f8d7":{"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":430,"context":"infrastructure","ip":[20,990],"pii":[50,960]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"eca9c430779bf2f1b7e8125378916b2cb0867674167f565e4bc746cd29c2f8d7","unstructured":"yes","targets":["method_result:obfuscate_flow#/methods/obfuscate_flow/returns/properties/flow_id"]},
"group#d643cb3dc669c5bf7c1e460463a236ad64aee2568f587d2dd3e0ddd36d1d28f2":{"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":530,"context":"infrastructure","ip":[10,1000],"pii":[20,990]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"outcome","source_fingerprint":"d643cb3dc669c5bf7c1e460463a236ad64aee2568f587d2dd3e0ddd36d1d28f2","unstructured":"no","targets":["method_result:obfuscate_flow#/methods/obfuscate_flow/returns/properties/installed"]},
"group#1ede515009c05c10156d064be273e7cd3a67aa235148cf82caa0b9c92f39a9e7":{"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":460,"context":"infrastructure","ip":[60,950],"pii":[210,800]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"reference","source_fingerprint":"1ede515009c05c10156d064be273e7cd3a67aa235148cf82caa0b9c92f39a9e7","unstructured":"yes","targets":["method_result:obfuscate_flow#/methods/obfuscate_flow/returns/properties/record"]},
"group#a38a3adff9f6abdf9cfdd8e40ecfeeab8187bd6719201c7f1d7076d78d05f784":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":320,"context":"structural_metadata","ip":[10,990],"pii":[20,990]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"a38a3adff9f6abdf9cfdd8e40ecfeeab8187bd6719201c7f1d7076d78d05f784","unstructured":"no","targets":["method_result:obfuscate_flow#/methods/obfuscate_flow/returns/properties/revision"]}
}"####,
    }
}
// End source-owned Jev field context.
