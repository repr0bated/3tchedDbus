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
    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"5bc6d3be4398230f6442beb1bd406fa6200cf0961b883db52bd97ede32a31cfc","unstructured":"yes"} */ /// Explicit match and forwarding actions. The entry must be absent; the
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
    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"82477b772f17d2c064fc36bcdceb57e00b4eadebc7b013bfe14fb3dd5dd9a1d0","unstructured":"yes"} */ /// Receipt ID from obfuscate_flow. Only that exact installed entry may be removed.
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
    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"51a4fea817d9d884f4f647a87fd7d7c3d41a6000241069b9252e102f3c66ddf7","unstructured":"yes"} */ pub bridge: String,
    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"e09533b832fde3112adbea7f5f775ded90da35f4ea6b06b9ddf176260d5258e1","unstructured":"yes"} */ pub flow: super::openflow::FlowEntry,
    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"time","source_fingerprint":"7f19a90507a901e6adb4aadaa98b6af46e97d33abc2d75e5db87db72be4179f5","unstructured":"no"} */ pub ttl: u8,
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
"group#de23972fde14f29bdd0decf8da4942cf44912fed257d2b6d0003763c52bbcb8b":{"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"de23972fde14f29bdd0decf8da4942cf44912fed257d2b6d0003763c52bbcb8b","unstructured":"no","targets":["method_input:obfuscate_flow#/methods/obfuscate_flow/args/$defs/FlowEntry/properties/table","method_result:deobfuscate_flow#/methods/deobfuscate_flow/returns/$defs/FlowEntry/properties/table","method_result:obfuscate_flow#/methods/obfuscate_flow/returns/$defs/FlowEntry/properties/table","state#/fields/flows/field_type/json_schema/$defs/FlowEntry/properties/table"]},
"group#c9705fa359fd83af178c5595fcebc6bb615ce6b9fe9a9f7ac994761e2395ae6d":{"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"c9705fa359fd83af178c5595fcebc6bb615ce6b9fe9a9f7ac994761e2395ae6d","unstructured":"no","targets":["method_input:obfuscate_flow#/methods/obfuscate_flow/args/$defs/FlowEntry/properties/priority","method_result:deobfuscate_flow#/methods/deobfuscate_flow/returns/$defs/FlowEntry/properties/priority","method_result:obfuscate_flow#/methods/obfuscate_flow/returns/$defs/FlowEntry/properties/priority","state#/fields/flows/field_type/json_schema/$defs/FlowEntry/properties/priority"]},
"group#5a5fd65df1b51fba7e7549398b062a672928352982935d7f6ec0476a9a8db475":{"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"5a5fd65df1b51fba7e7549398b062a672928352982935d7f6ec0476a9a8db475","unstructured":"yes","targets":["method_input:obfuscate_flow#/methods/obfuscate_flow/args/$defs/FlowEntry/properties/match_fields","method_result:deobfuscate_flow#/methods/deobfuscate_flow/returns/$defs/FlowEntry/properties/match_fields","method_result:obfuscate_flow#/methods/obfuscate_flow/returns/$defs/FlowEntry/properties/match_fields","state#/fields/flows/field_type/json_schema/$defs/FlowEntry/properties/match_fields"]},
"group#dbf92dcaa81145332f19d54b6e39aade2639c76721921d7c60dd972d2a71b1b5":{"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"action","source_fingerprint":"dbf92dcaa81145332f19d54b6e39aade2639c76721921d7c60dd972d2a71b1b5","unstructured":"yes","targets":["method_input:obfuscate_flow#/methods/obfuscate_flow/args/$defs/FlowEntry/properties/actions","method_result:deobfuscate_flow#/methods/deobfuscate_flow/returns/$defs/FlowEntry/properties/actions","method_result:obfuscate_flow#/methods/obfuscate_flow/returns/$defs/FlowEntry/properties/actions","state#/fields/flows/field_type/json_schema/$defs/FlowEntry/properties/actions"]},
"group#ad98c24cb7878bcb8b0bb05f382cb24196e34741e84cf9c012b988ffffa118dc":{"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"identifier","source_fingerprint":"ad98c24cb7878bcb8b0bb05f382cb24196e34741e84cf9c012b988ffffa118dc","unstructured":"unresolved","targets":["method_input:obfuscate_flow#/methods/obfuscate_flow/args/$defs/FlowEntry/properties/cookie","method_result:deobfuscate_flow#/methods/deobfuscate_flow/returns/$defs/FlowEntry/properties/cookie","method_result:obfuscate_flow#/methods/obfuscate_flow/returns/$defs/FlowEntry/properties/cookie","state#/fields/flows/field_type/json_schema/$defs/FlowEntry/properties/cookie"]},
"group#2ca3c3fcd71fa0e95f42741e5c58054d95be674ac389684646d3d1a968b070ac":{"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"time","source_fingerprint":"2ca3c3fcd71fa0e95f42741e5c58054d95be674ac389684646d3d1a968b070ac","unstructured":"no","targets":["method_input:obfuscate_flow#/methods/obfuscate_flow/args/$defs/FlowEntry/properties/idle_timeout","method_result:deobfuscate_flow#/methods/deobfuscate_flow/returns/$defs/FlowEntry/properties/idle_timeout","method_result:obfuscate_flow#/methods/obfuscate_flow/returns/$defs/FlowEntry/properties/idle_timeout","state#/fields/flows/field_type/json_schema/$defs/FlowEntry/properties/idle_timeout"]},
"group#8cf75f82aeaa56a827b675cc9767d1fce8ece2d44f6220be8136ed81f1cc0e09":{"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"time","source_fingerprint":"8cf75f82aeaa56a827b675cc9767d1fce8ece2d44f6220be8136ed81f1cc0e09","unstructured":"no","targets":["method_input:obfuscate_flow#/methods/obfuscate_flow/args/$defs/FlowEntry/properties/hard_timeout","method_result:deobfuscate_flow#/methods/deobfuscate_flow/returns/$defs/FlowEntry/properties/hard_timeout","method_result:obfuscate_flow#/methods/obfuscate_flow/returns/$defs/FlowEntry/properties/hard_timeout","state#/fields/flows/field_type/json_schema/$defs/FlowEntry/properties/hard_timeout"]},
"group#5bc6d3be4398230f6442beb1bd406fa6200cf0961b883db52bd97ede32a31cfc":{"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"5bc6d3be4398230f6442beb1bd406fa6200cf0961b883db52bd97ede32a31cfc","unstructured":"yes","targets":["method_input:obfuscate_flow#/methods/obfuscate_flow/args/properties/flow"]},
"group#82477b772f17d2c064fc36bcdceb57e00b4eadebc7b013bfe14fb3dd5dd9a1d0":{"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"82477b772f17d2c064fc36bcdceb57e00b4eadebc7b013bfe14fb3dd5dd9a1d0","unstructured":"yes","targets":["method_input:deobfuscate_flow#/methods/deobfuscate_flow/args/properties/flow_id"]},
"group#51a4fea817d9d884f4f647a87fd7d7c3d41a6000241069b9252e102f3c66ddf7":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"51a4fea817d9d884f4f647a87fd7d7c3d41a6000241069b9252e102f3c66ddf7","unstructured":"yes","targets":["method_result:deobfuscate_flow#/methods/deobfuscate_flow/returns/$defs/ObfuscationRecord/properties/bridge","method_result:obfuscate_flow#/methods/obfuscate_flow/returns/$defs/ObfuscationRecord/properties/bridge","state#/fields/flows/field_type/json_schema/$defs/ObfuscationRecord/properties/bridge"]},
"group#e09533b832fde3112adbea7f5f775ded90da35f4ea6b06b9ddf176260d5258e1":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"e09533b832fde3112adbea7f5f775ded90da35f4ea6b06b9ddf176260d5258e1","unstructured":"yes","targets":["method_result:deobfuscate_flow#/methods/deobfuscate_flow/returns/$defs/ObfuscationRecord/properties/flow","method_result:obfuscate_flow#/methods/obfuscate_flow/returns/$defs/ObfuscationRecord/properties/flow","state#/fields/flows/field_type/json_schema/$defs/ObfuscationRecord/properties/flow"]},
"group#7f19a90507a901e6adb4aadaa98b6af46e97d33abc2d75e5db87db72be4179f5":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"time","source_fingerprint":"7f19a90507a901e6adb4aadaa98b6af46e97d33abc2d75e5db87db72be4179f5","unstructured":"no","targets":["method_result:deobfuscate_flow#/methods/deobfuscate_flow/returns/$defs/ObfuscationRecord/properties/ttl","method_result:obfuscate_flow#/methods/obfuscate_flow/returns/$defs/ObfuscationRecord/properties/ttl","state#/fields/flows/field_type/json_schema/$defs/ObfuscationRecord/properties/ttl"]},
"group#a608f2a6fb79ce94f2d1485ff2f27aba742482f052bf74bd421c5942126cb7bb":{"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"a608f2a6fb79ce94f2d1485ff2f27aba742482f052bf74bd421c5942126cb7bb","unstructured":"yes","targets":["state#/fields/flows"]},
"group#3a553cc358e8ad591c7776f9ee221c7022aa7ddeb1a17bb6144a9944f294c825":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"container","source_fingerprint":"3a553cc358e8ad591c7776f9ee221c7022aa7ddeb1a17bb6144a9944f294c825","unstructured":"unresolved","targets":["state#/fields/flows/field_type/json_schema"]},
"group#589bfedafec93f19a7ccf1ef655a976c801af9033d785a8742fbb82fc03ab87c":{"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"589bfedafec93f19a7ccf1ef655a976c801af9033d785a8742fbb82fc03ab87c","unstructured":"no","targets":["method_input:obfuscate_flow#/methods/obfuscate_flow/args/$defs/FlowAction","method_result:deobfuscate_flow#/methods/deobfuscate_flow/returns/$defs/FlowAction","method_result:obfuscate_flow#/methods/obfuscate_flow/returns/$defs/FlowAction","state#/fields/flows/field_type/json_schema/$defs/FlowAction"]},
"group#5d34b7c3c79d983059dc0b08419d003930d1c66839e561258c872d86f75a9bfa":{"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"5d34b7c3c79d983059dc0b08419d003930d1c66839e561258c872d86f75a9bfa","unstructured":"no","targets":["method_input:obfuscate_flow#/methods/obfuscate_flow/args/$defs/FlowAction/oneOf/0","method_result:deobfuscate_flow#/methods/deobfuscate_flow/returns/$defs/FlowAction/oneOf/0","method_result:obfuscate_flow#/methods/obfuscate_flow/returns/$defs/FlowAction/oneOf/0","state#/fields/flows/field_type/json_schema/$defs/FlowAction/oneOf/0"]},
"group#a577f10d0ebe8ab8bc3580687577c010ad58ed7adf3127a09582c1a07fbcd474":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"a577f10d0ebe8ab8bc3580687577c010ad58ed7adf3127a09582c1a07fbcd474","unstructured":"no","targets":["method_input:obfuscate_flow#/methods/obfuscate_flow/args/$defs/FlowAction/oneOf/0/additionalProperties","method_result:deobfuscate_flow#/methods/deobfuscate_flow/returns/$defs/FlowAction/oneOf/0/additionalProperties","method_result:obfuscate_flow#/methods/obfuscate_flow/returns/$defs/FlowAction/oneOf/0/additionalProperties","state#/fields/flows/field_type/json_schema/$defs/FlowAction/oneOf/0/additionalProperties"]},
"group#3fa12a16ccc4f372b66ae6924bcc6cbde79cd26f2621961d884fbfb1d7c174a3":{"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"3fa12a16ccc4f372b66ae6924bcc6cbde79cd26f2621961d884fbfb1d7c174a3","unstructured":"yes","targets":["method_input:obfuscate_flow#/methods/obfuscate_flow/args/$defs/FlowAction/oneOf/0/properties/port","method_result:deobfuscate_flow#/methods/deobfuscate_flow/returns/$defs/FlowAction/oneOf/0/properties/port","method_result:obfuscate_flow#/methods/obfuscate_flow/returns/$defs/FlowAction/oneOf/0/properties/port","state#/fields/flows/field_type/json_schema/$defs/FlowAction/oneOf/0/properties/port"]},
"group#c8a1ac7821b1ba832c3ea12f0d81668f83ef5c57d50422bdbfa5c4d435417add":{"direct_pii":"unresolved","domain":"software","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"action","source_fingerprint":"c8a1ac7821b1ba832c3ea12f0d81668f83ef5c57d50422bdbfa5c4d435417add","unstructured":"yes","targets":["method_input:obfuscate_flow#/methods/obfuscate_flow/args/$defs/FlowAction/oneOf/0/properties/type","method_result:deobfuscate_flow#/methods/deobfuscate_flow/returns/$defs/FlowAction/oneOf/0/properties/type","method_result:obfuscate_flow#/methods/obfuscate_flow/returns/$defs/FlowAction/oneOf/0/properties/type","state#/fields/flows/field_type/json_schema/$defs/FlowAction/oneOf/0/properties/type"]},
"group#52863c23f7565a086c836fde4206845d7ab33eb90dc85b0b1b25fd548f84d0a7":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"action","source_fingerprint":"52863c23f7565a086c836fde4206845d7ab33eb90dc85b0b1b25fd548f84d0a7","unstructured":"no","targets":["method_input:obfuscate_flow#/methods/obfuscate_flow/args/$defs/FlowAction/oneOf/1","method_result:deobfuscate_flow#/methods/deobfuscate_flow/returns/$defs/FlowAction/oneOf/1","method_result:obfuscate_flow#/methods/obfuscate_flow/returns/$defs/FlowAction/oneOf/1","state#/fields/flows/field_type/json_schema/$defs/FlowAction/oneOf/1"]},
"group#595ba6c083b88b9f9be36be4580a6c78768a4f3f6dcad4083829f232dfccc2b4":{"direct_pii":"unresolved","domain":"software","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"595ba6c083b88b9f9be36be4580a6c78768a4f3f6dcad4083829f232dfccc2b4","unstructured":"no","targets":["method_input:obfuscate_flow#/methods/obfuscate_flow/args/$defs/FlowAction/oneOf/1/additionalProperties","method_result:deobfuscate_flow#/methods/deobfuscate_flow/returns/$defs/FlowAction/oneOf/1/additionalProperties","method_result:obfuscate_flow#/methods/obfuscate_flow/returns/$defs/FlowAction/oneOf/1/additionalProperties","state#/fields/flows/field_type/json_schema/$defs/FlowAction/oneOf/1/additionalProperties"]},
"group#c145b6a2d25725fb9f9b2a9e31c7fc1a9419e395d00d362324be67498fa9aee7":{"direct_pii":"unresolved","domain":"software","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"c145b6a2d25725fb9f9b2a9e31c7fc1a9419e395d00d362324be67498fa9aee7","unstructured":"no","targets":["method_input:obfuscate_flow#/methods/obfuscate_flow/args/$defs/FlowAction/oneOf/1/properties/register","method_result:deobfuscate_flow#/methods/deobfuscate_flow/returns/$defs/FlowAction/oneOf/1/properties/register","method_result:obfuscate_flow#/methods/obfuscate_flow/returns/$defs/FlowAction/oneOf/1/properties/register","state#/fields/flows/field_type/json_schema/$defs/FlowAction/oneOf/1/properties/register"]},
"group#450b2ff5906b19bdbd581f8e56c5ccbcc6402249e7deaf77bf1e2ba9119e91c9":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"action","source_fingerprint":"450b2ff5906b19bdbd581f8e56c5ccbcc6402249e7deaf77bf1e2ba9119e91c9","unstructured":"unresolved","targets":["method_input:obfuscate_flow#/methods/obfuscate_flow/args/$defs/FlowAction/oneOf/1/properties/type","method_result:deobfuscate_flow#/methods/deobfuscate_flow/returns/$defs/FlowAction/oneOf/1/properties/type","method_result:obfuscate_flow#/methods/obfuscate_flow/returns/$defs/FlowAction/oneOf/1/properties/type","state#/fields/flows/field_type/json_schema/$defs/FlowAction/oneOf/1/properties/type"]},
"group#0db85a0a04a3eee6289eeeb6d566f202c6861347804a755a558c03d92d8d4d3d":{"direct_pii":"unresolved","domain":"software","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"content","source_fingerprint":"0db85a0a04a3eee6289eeeb6d566f202c6861347804a755a558c03d92d8d4d3d","unstructured":"no","targets":["method_input:obfuscate_flow#/methods/obfuscate_flow/args/$defs/FlowAction/oneOf/1/properties/value","method_result:deobfuscate_flow#/methods/deobfuscate_flow/returns/$defs/FlowAction/oneOf/1/properties/value","method_result:obfuscate_flow#/methods/obfuscate_flow/returns/$defs/FlowAction/oneOf/1/properties/value","state#/fields/flows/field_type/json_schema/$defs/FlowAction/oneOf/1/properties/value"]},
"group#23137b96aec21068783b0709039b73907064311046c8ea325b81d273a6d21cb5":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"action","source_fingerprint":"23137b96aec21068783b0709039b73907064311046c8ea325b81d273a6d21cb5","unstructured":"no","targets":["method_input:obfuscate_flow#/methods/obfuscate_flow/args/$defs/FlowAction/oneOf/2","method_result:deobfuscate_flow#/methods/deobfuscate_flow/returns/$defs/FlowAction/oneOf/2","method_result:obfuscate_flow#/methods/obfuscate_flow/returns/$defs/FlowAction/oneOf/2","state#/fields/flows/field_type/json_schema/$defs/FlowAction/oneOf/2"]},
"group#f49e54984602df3833d955181ce7cf0b19be772d0056491fa5b2bbc6da6b396c":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"f49e54984602df3833d955181ce7cf0b19be772d0056491fa5b2bbc6da6b396c","unstructured":"no","targets":["method_input:obfuscate_flow#/methods/obfuscate_flow/args/$defs/FlowAction/oneOf/2/additionalProperties","method_result:deobfuscate_flow#/methods/deobfuscate_flow/returns/$defs/FlowAction/oneOf/2/additionalProperties","method_result:obfuscate_flow#/methods/obfuscate_flow/returns/$defs/FlowAction/oneOf/2/additionalProperties","state#/fields/flows/field_type/json_schema/$defs/FlowAction/oneOf/2/additionalProperties"]},
"group#78f9dca70aee5c9fdcd9c0c6d8140872a423eb220e391c1f350a44530da4b124":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"reference","source_fingerprint":"78f9dca70aee5c9fdcd9c0c6d8140872a423eb220e391c1f350a44530da4b124","unstructured":"no","targets":["method_input:obfuscate_flow#/methods/obfuscate_flow/args/$defs/FlowAction/oneOf/2/properties/table","method_result:deobfuscate_flow#/methods/deobfuscate_flow/returns/$defs/FlowAction/oneOf/2/properties/table","method_result:obfuscate_flow#/methods/obfuscate_flow/returns/$defs/FlowAction/oneOf/2/properties/table","state#/fields/flows/field_type/json_schema/$defs/FlowAction/oneOf/2/properties/table"]},
"group#95b713ba64967c3439fc86755f5e9f542a14eca63e6cd1465f4846a36d493ff4":{"direct_pii":"unresolved","domain":"software","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"action","source_fingerprint":"95b713ba64967c3439fc86755f5e9f542a14eca63e6cd1465f4846a36d493ff4","unstructured":"unresolved","targets":["method_input:obfuscate_flow#/methods/obfuscate_flow/args/$defs/FlowAction/oneOf/2/properties/type","method_result:deobfuscate_flow#/methods/deobfuscate_flow/returns/$defs/FlowAction/oneOf/2/properties/type","method_result:obfuscate_flow#/methods/obfuscate_flow/returns/$defs/FlowAction/oneOf/2/properties/type","state#/fields/flows/field_type/json_schema/$defs/FlowAction/oneOf/2/properties/type"]},
"group#7d47372ff97d4afd572062fe0947efce9e80d28a4c4b42fe6418e9398136086f":{"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"action","source_fingerprint":"7d47372ff97d4afd572062fe0947efce9e80d28a4c4b42fe6418e9398136086f","unstructured":"yes","targets":["method_input:obfuscate_flow#/methods/obfuscate_flow/args/$defs/FlowAction/oneOf/3","method_result:deobfuscate_flow#/methods/deobfuscate_flow/returns/$defs/FlowAction/oneOf/3","method_result:obfuscate_flow#/methods/obfuscate_flow/returns/$defs/FlowAction/oneOf/3","state#/fields/flows/field_type/json_schema/$defs/FlowAction/oneOf/3"]},
"group#84826720dd08b70dae9b5ded22658d3637257db85a2c2501ce492d0f9750ab5f":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"84826720dd08b70dae9b5ded22658d3637257db85a2c2501ce492d0f9750ab5f","unstructured":"no","targets":["method_input:obfuscate_flow#/methods/obfuscate_flow/args/$defs/FlowAction/oneOf/3/additionalProperties","method_result:deobfuscate_flow#/methods/deobfuscate_flow/returns/$defs/FlowAction/oneOf/3/additionalProperties","method_result:obfuscate_flow#/methods/obfuscate_flow/returns/$defs/FlowAction/oneOf/3/additionalProperties","state#/fields/flows/field_type/json_schema/$defs/FlowAction/oneOf/3/additionalProperties"]},
"group#371452127f3f123c9b94cf0a92653af59099425656eef146742ba0f89010349d":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"371452127f3f123c9b94cf0a92653af59099425656eef146742ba0f89010349d","unstructured":"yes","targets":["method_input:obfuscate_flow#/methods/obfuscate_flow/args/$defs/FlowAction/oneOf/3/properties/field","method_result:deobfuscate_flow#/methods/deobfuscate_flow/returns/$defs/FlowAction/oneOf/3/properties/field","method_result:obfuscate_flow#/methods/obfuscate_flow/returns/$defs/FlowAction/oneOf/3/properties/field","state#/fields/flows/field_type/json_schema/$defs/FlowAction/oneOf/3/properties/field"]},
"group#856660fc0cfec1fad716c4bc6f200984c39a8b0a3585479beebc5555e4136fa1":{"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"action","source_fingerprint":"856660fc0cfec1fad716c4bc6f200984c39a8b0a3585479beebc5555e4136fa1","unstructured":"yes","targets":["method_input:obfuscate_flow#/methods/obfuscate_flow/args/$defs/FlowAction/oneOf/3/properties/type","method_result:deobfuscate_flow#/methods/deobfuscate_flow/returns/$defs/FlowAction/oneOf/3/properties/type","method_result:obfuscate_flow#/methods/obfuscate_flow/returns/$defs/FlowAction/oneOf/3/properties/type","state#/fields/flows/field_type/json_schema/$defs/FlowAction/oneOf/3/properties/type"]},
"group#0806c5b6637d6fcb1ce52e95086c2bb85fd0428183320e62b4a5039bb585b6ef":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"0806c5b6637d6fcb1ce52e95086c2bb85fd0428183320e62b4a5039bb585b6ef","unstructured":"yes","targets":["method_input:obfuscate_flow#/methods/obfuscate_flow/args/$defs/FlowAction/oneOf/3/properties/value","method_result:deobfuscate_flow#/methods/deobfuscate_flow/returns/$defs/FlowAction/oneOf/3/properties/value","method_result:obfuscate_flow#/methods/obfuscate_flow/returns/$defs/FlowAction/oneOf/3/properties/value","state#/fields/flows/field_type/json_schema/$defs/FlowAction/oneOf/3/properties/value"]},
"group#0d92040d858a7039ee19502c8ce927bc79d3828706ac0715a8f8216d7c9ca8be":{"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"action","source_fingerprint":"0d92040d858a7039ee19502c8ce927bc79d3828706ac0715a8f8216d7c9ca8be","unstructured":"no","targets":["method_input:obfuscate_flow#/methods/obfuscate_flow/args/$defs/FlowAction/oneOf/4","method_result:deobfuscate_flow#/methods/deobfuscate_flow/returns/$defs/FlowAction/oneOf/4","method_result:obfuscate_flow#/methods/obfuscate_flow/returns/$defs/FlowAction/oneOf/4","state#/fields/flows/field_type/json_schema/$defs/FlowAction/oneOf/4"]},
"group#826eaf450992f8fa23c9550b9061cd1f8ce25d11e193a28afb13ced4cd8ca4d3":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"826eaf450992f8fa23c9550b9061cd1f8ce25d11e193a28afb13ced4cd8ca4d3","unstructured":"no","targets":["method_input:obfuscate_flow#/methods/obfuscate_flow/args/$defs/FlowAction/oneOf/4/additionalProperties","method_result:deobfuscate_flow#/methods/deobfuscate_flow/returns/$defs/FlowAction/oneOf/4/additionalProperties","method_result:obfuscate_flow#/methods/obfuscate_flow/returns/$defs/FlowAction/oneOf/4/additionalProperties","state#/fields/flows/field_type/json_schema/$defs/FlowAction/oneOf/4/additionalProperties"]},
"group#76aa05486d33a99747ae1cdb873fd3ac12f5ef5c72395e111d5b9ccc9b592c39":{"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"action","source_fingerprint":"76aa05486d33a99747ae1cdb873fd3ac12f5ef5c72395e111d5b9ccc9b592c39","unstructured":"yes","targets":["method_input:obfuscate_flow#/methods/obfuscate_flow/args/$defs/FlowAction/oneOf/4/properties/type","method_result:deobfuscate_flow#/methods/deobfuscate_flow/returns/$defs/FlowAction/oneOf/4/properties/type","method_result:obfuscate_flow#/methods/obfuscate_flow/returns/$defs/FlowAction/oneOf/4/properties/type","state#/fields/flows/field_type/json_schema/$defs/FlowAction/oneOf/4/properties/type"]},
"group#5a7e69cd4be7d5e5545e973219a2a9687d9f001b0581eb6618b6124c1f358df5":{"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"action","source_fingerprint":"5a7e69cd4be7d5e5545e973219a2a9687d9f001b0581eb6618b6124c1f358df5","unstructured":"no","targets":["method_input:obfuscate_flow#/methods/obfuscate_flow/args/$defs/FlowAction/oneOf/5","method_result:deobfuscate_flow#/methods/deobfuscate_flow/returns/$defs/FlowAction/oneOf/5","method_result:obfuscate_flow#/methods/obfuscate_flow/returns/$defs/FlowAction/oneOf/5","state#/fields/flows/field_type/json_schema/$defs/FlowAction/oneOf/5"]},
"group#ee5abaeabf954c73d72cdb8d78c522cdae03ff4304cae3c656b855aff1aa6c4c":{"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"container","source_fingerprint":"ee5abaeabf954c73d72cdb8d78c522cdae03ff4304cae3c656b855aff1aa6c4c","unstructured":"no","targets":["method_input:obfuscate_flow#/methods/obfuscate_flow/args/$defs/FlowAction/oneOf/5/additionalProperties","method_result:deobfuscate_flow#/methods/deobfuscate_flow/returns/$defs/FlowAction/oneOf/5/additionalProperties","method_result:obfuscate_flow#/methods/obfuscate_flow/returns/$defs/FlowAction/oneOf/5/additionalProperties","state#/fields/flows/field_type/json_schema/$defs/FlowAction/oneOf/5/additionalProperties"]},
"group#18718cb53f790ea745a1b189ab595300ee9f4baf082a578ba2dc286b25a5bb98":{"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"action","source_fingerprint":"18718cb53f790ea745a1b189ab595300ee9f4baf082a578ba2dc286b25a5bb98","unstructured":"yes","targets":["method_input:obfuscate_flow#/methods/obfuscate_flow/args/$defs/FlowAction/oneOf/5/properties/type","method_result:deobfuscate_flow#/methods/deobfuscate_flow/returns/$defs/FlowAction/oneOf/5/properties/type","method_result:obfuscate_flow#/methods/obfuscate_flow/returns/$defs/FlowAction/oneOf/5/properties/type","state#/fields/flows/field_type/json_schema/$defs/FlowAction/oneOf/5/properties/type"]},
"group#36fc6224886f8a54bf4f0c412523eea930158d7af53d079d69647e06914cc5ed":{"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"action","source_fingerprint":"36fc6224886f8a54bf4f0c412523eea930158d7af53d079d69647e06914cc5ed","unstructured":"unresolved","targets":["method_input:obfuscate_flow#/methods/obfuscate_flow/args/$defs/FlowAction/oneOf/6","method_result:deobfuscate_flow#/methods/deobfuscate_flow/returns/$defs/FlowAction/oneOf/6","method_result:obfuscate_flow#/methods/obfuscate_flow/returns/$defs/FlowAction/oneOf/6","state#/fields/flows/field_type/json_schema/$defs/FlowAction/oneOf/6"]},
"group#02f3a4a850ff95e554078b30f45ea9dff5c1b7689bd06f112720f9ea3cbe9afb":{"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"02f3a4a850ff95e554078b30f45ea9dff5c1b7689bd06f112720f9ea3cbe9afb","unstructured":"no","targets":["method_input:obfuscate_flow#/methods/obfuscate_flow/args/$defs/FlowAction/oneOf/6/additionalProperties","method_result:deobfuscate_flow#/methods/deobfuscate_flow/returns/$defs/FlowAction/oneOf/6/additionalProperties","method_result:obfuscate_flow#/methods/obfuscate_flow/returns/$defs/FlowAction/oneOf/6/additionalProperties","state#/fields/flows/field_type/json_schema/$defs/FlowAction/oneOf/6/additionalProperties"]},
"group#40c8517c5be4d04f2021bf8886995c47cc015d222803f12353aca1684838544c":{"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"40c8517c5be4d04f2021bf8886995c47cc015d222803f12353aca1684838544c","unstructured":"no","targets":["method_input:obfuscate_flow#/methods/obfuscate_flow/args/$defs/FlowAction/oneOf/6/properties/max_len","method_result:deobfuscate_flow#/methods/deobfuscate_flow/returns/$defs/FlowAction/oneOf/6/properties/max_len","method_result:obfuscate_flow#/methods/obfuscate_flow/returns/$defs/FlowAction/oneOf/6/properties/max_len","state#/fields/flows/field_type/json_schema/$defs/FlowAction/oneOf/6/properties/max_len"]},
"group#6cc185ac1468bf2bd558f3571a7896431707e515ba322e555c4aa4bfe7dbab0e":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"action","source_fingerprint":"6cc185ac1468bf2bd558f3571a7896431707e515ba322e555c4aa4bfe7dbab0e","unstructured":"yes","targets":["method_input:obfuscate_flow#/methods/obfuscate_flow/args/$defs/FlowAction/oneOf/6/properties/type","method_result:deobfuscate_flow#/methods/deobfuscate_flow/returns/$defs/FlowAction/oneOf/6/properties/type","method_result:obfuscate_flow#/methods/obfuscate_flow/returns/$defs/FlowAction/oneOf/6/properties/type","state#/fields/flows/field_type/json_schema/$defs/FlowAction/oneOf/6/properties/type"]},
"group#b2a83258e7c7d6b45bd666e3c9ea933da2c71c94920223b6dfc9cdee5ea16961":{"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"action","source_fingerprint":"b2a83258e7c7d6b45bd666e3c9ea933da2c71c94920223b6dfc9cdee5ea16961","unstructured":"no","targets":["method_input:obfuscate_flow#/methods/obfuscate_flow/args/$defs/FlowAction/oneOf/7","method_result:deobfuscate_flow#/methods/deobfuscate_flow/returns/$defs/FlowAction/oneOf/7","method_result:obfuscate_flow#/methods/obfuscate_flow/returns/$defs/FlowAction/oneOf/7","state#/fields/flows/field_type/json_schema/$defs/FlowAction/oneOf/7"]},
"group#4574c9c7d14cca308c1f213b466433ff61a691fbf524c96c603dd0afbfd1b1ed":{"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"4574c9c7d14cca308c1f213b466433ff61a691fbf524c96c603dd0afbfd1b1ed","unstructured":"no","targets":["method_input:obfuscate_flow#/methods/obfuscate_flow/args/$defs/FlowAction/oneOf/7/additionalProperties","method_result:deobfuscate_flow#/methods/deobfuscate_flow/returns/$defs/FlowAction/oneOf/7/additionalProperties","method_result:obfuscate_flow#/methods/obfuscate_flow/returns/$defs/FlowAction/oneOf/7/additionalProperties","state#/fields/flows/field_type/json_schema/$defs/FlowAction/oneOf/7/additionalProperties"]},
"group#3e1eb3a56596db88bc4824800b8d2b1ad627ebe0679de243ad2d513bff89a0ab":{"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"3e1eb3a56596db88bc4824800b8d2b1ad627ebe0679de243ad2d513bff89a0ab","unstructured":"yes","targets":["method_input:obfuscate_flow#/methods/obfuscate_flow/args/$defs/FlowAction/oneOf/7/properties/ip","method_result:deobfuscate_flow#/methods/deobfuscate_flow/returns/$defs/FlowAction/oneOf/7/properties/ip","method_result:obfuscate_flow#/methods/obfuscate_flow/returns/$defs/FlowAction/oneOf/7/properties/ip","state#/fields/flows/field_type/json_schema/$defs/FlowAction/oneOf/7/properties/ip"]},
"group#845dbb958658943b9b3cdbbd83b665a1b075ab359346ad0d5cbcb2c446fb6001":{"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"845dbb958658943b9b3cdbbd83b665a1b075ab359346ad0d5cbcb2c446fb6001","unstructured":"yes","targets":["method_input:obfuscate_flow#/methods/obfuscate_flow/args/$defs/FlowAction/oneOf/7/properties/mac","method_result:deobfuscate_flow#/methods/deobfuscate_flow/returns/$defs/FlowAction/oneOf/7/properties/mac","method_result:obfuscate_flow#/methods/obfuscate_flow/returns/$defs/FlowAction/oneOf/7/properties/mac","state#/fields/flows/field_type/json_schema/$defs/FlowAction/oneOf/7/properties/mac"]},
"group#e9a47f57bfde47aa4f2d56a7167e3187d3377b0eb472d7bbe0e53c2f279bf739":{"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"action","source_fingerprint":"e9a47f57bfde47aa4f2d56a7167e3187d3377b0eb472d7bbe0e53c2f279bf739","unstructured":"yes","targets":["method_input:obfuscate_flow#/methods/obfuscate_flow/args/$defs/FlowAction/oneOf/7/properties/type","method_result:deobfuscate_flow#/methods/deobfuscate_flow/returns/$defs/FlowAction/oneOf/7/properties/type","method_result:obfuscate_flow#/methods/obfuscate_flow/returns/$defs/FlowAction/oneOf/7/properties/type","state#/fields/flows/field_type/json_schema/$defs/FlowAction/oneOf/7/properties/type"]},
"group#65e32844d3cc33ec8de7b5aff33e6647f130d2aac341d8f0756dc1ba6ed84d10":{"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"container","source_fingerprint":"65e32844d3cc33ec8de7b5aff33e6647f130d2aac341d8f0756dc1ba6ed84d10","unstructured":"unresolved","targets":["method_input:obfuscate_flow#/methods/obfuscate_flow/args/$defs/FlowEntry","method_result:deobfuscate_flow#/methods/deobfuscate_flow/returns/$defs/FlowEntry","method_result:obfuscate_flow#/methods/obfuscate_flow/returns/$defs/FlowEntry","state#/fields/flows/field_type/json_schema/$defs/FlowEntry"]},
"group#9e0b701942f0abf96f2fdbc4cc91f660db6d2c9e101678cd4a9b235e4c8ca3b5":{"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"9e0b701942f0abf96f2fdbc4cc91f660db6d2c9e101678cd4a9b235e4c8ca3b5","unstructured":"no","targets":["method_input:obfuscate_flow#/methods/obfuscate_flow/args/$defs/FlowEntry/additionalProperties","method_result:deobfuscate_flow#/methods/deobfuscate_flow/returns/$defs/FlowEntry/additionalProperties","method_result:obfuscate_flow#/methods/obfuscate_flow/returns/$defs/FlowEntry/additionalProperties","state#/fields/flows/field_type/json_schema/$defs/FlowEntry/additionalProperties"]},
"group#48e0c92bd996007575d05bf95603857b627bb255fe18c8ec2ad2ae0ff61572c7":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"48e0c92bd996007575d05bf95603857b627bb255fe18c8ec2ad2ae0ff61572c7","unstructured":"yes","targets":["method_input:obfuscate_flow#/methods/obfuscate_flow/args/$defs/FlowEntry/properties/actions/items","method_result:deobfuscate_flow#/methods/deobfuscate_flow/returns/$defs/FlowEntry/properties/actions/items","method_result:obfuscate_flow#/methods/obfuscate_flow/returns/$defs/FlowEntry/properties/actions/items","state#/fields/flows/field_type/json_schema/$defs/FlowEntry/properties/actions/items"]},
"group#f79b93d414e7b4108bdcfb019ca4e307f1d5725fa02fb4ff97b636da6ac8f230":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"f79b93d414e7b4108bdcfb019ca4e307f1d5725fa02fb4ff97b636da6ac8f230","unstructured":"yes","targets":["method_input:obfuscate_flow#/methods/obfuscate_flow/args/$defs/FlowEntry/properties/match_fields/additionalProperties","method_result:deobfuscate_flow#/methods/deobfuscate_flow/returns/$defs/FlowEntry/properties/match_fields/additionalProperties","method_result:obfuscate_flow#/methods/obfuscate_flow/returns/$defs/FlowEntry/properties/match_fields/additionalProperties","state#/fields/flows/field_type/json_schema/$defs/FlowEntry/properties/match_fields/additionalProperties"]},
"group#0920fcd79aa40fd501b72fd27ba77ea8d1853be2fd4297522fd1cf3d8980d332":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"container","source_fingerprint":"0920fcd79aa40fd501b72fd27ba77ea8d1853be2fd4297522fd1cf3d8980d332","unstructured":"yes","targets":["method_result:deobfuscate_flow#/methods/deobfuscate_flow/returns/$defs/ObfuscationRecord","method_result:obfuscate_flow#/methods/obfuscate_flow/returns/$defs/ObfuscationRecord","state#/fields/flows/field_type/json_schema/$defs/ObfuscationRecord"]},
"group#f13256e9e4d498bfed55935cac8ac44137a38e0e3d9cab1f828cfb3943d42c96":{"direct_pii":"unresolved","domain":"software","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"f13256e9e4d498bfed55935cac8ac44137a38e0e3d9cab1f828cfb3943d42c96","unstructured":"yes","targets":["state#/fields/flows/field_type/json_schema/additionalProperties"]},
"group#d0aeaa9bf5c2a655046d98e8fd2c40c407b73fb7337f7e3fba5069267d6ba613":{"direct_pii":"unresolved","domain":"software","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"d0aeaa9bf5c2a655046d98e8fd2c40c407b73fb7337f7e3fba5069267d6ba613","unstructured":"no","targets":["state#/fields/revision"]},
"group#2958f4b618c05321d0379bf043a98126aa6bc86b6618f53db306f5edc9c892be":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"container","source_fingerprint":"2958f4b618c05321d0379bf043a98126aa6bc86b6618f53db306f5edc9c892be","unstructured":"yes","targets":["method_input:deobfuscate_flow#/methods/deobfuscate_flow/args"]},
"group#7e034befcb4aebe1e6cd5116198dd4a570aa5b98a76a8521bb46635483dd3295":{"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"7e034befcb4aebe1e6cd5116198dd4a570aa5b98a76a8521bb46635483dd3295","unstructured":"yes","targets":["method_input:deobfuscate_flow#/methods/deobfuscate_flow/args/properties/bridge"]},
"group#ee35181503aadbe709c940bfd0496773344c1bc83197342f6e30e3978559be99":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"ee35181503aadbe709c940bfd0496773344c1bc83197342f6e30e3978559be99","unstructured":"no","targets":["method_input:deobfuscate_flow#/methods/deobfuscate_flow/args/properties/expected_revision"]},
"group#7535db53588f477411b2e58e245092b9d3066b03ed4b0604f3b71c0008be44e7":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"container","source_fingerprint":"7535db53588f477411b2e58e245092b9d3066b03ed4b0604f3b71c0008be44e7","unstructured":"yes","targets":["method_result:deobfuscate_flow#/methods/deobfuscate_flow/returns"]},
"group#e32c534c243ac1eba45dbda11e86b1c332d47bb4838e6fe33668a2421a2ce838":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"e32c534c243ac1eba45dbda11e86b1c332d47bb4838e6fe33668a2421a2ce838","unstructured":"yes","targets":["method_result:deobfuscate_flow#/methods/deobfuscate_flow/returns/properties/flow_id"]},
"group#33a6007775491688fd3c1c223953601afd0d9a990d46f9728bde5c6473f33f17":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"33a6007775491688fd3c1c223953601afd0d9a990d46f9728bde5c6473f33f17","unstructured":"no","targets":["method_result:deobfuscate_flow#/methods/deobfuscate_flow/returns/properties/installed"]},
"group#291273eac234f86e8aca82cab9f02a83784b558b7aac401b8bd9faf0dc1bf70b":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"291273eac234f86e8aca82cab9f02a83784b558b7aac401b8bd9faf0dc1bf70b","unstructured":"yes","targets":["method_result:deobfuscate_flow#/methods/deobfuscate_flow/returns/properties/record"]},
"group#e4476402d3729a896bffab0c87812726cd6ef77b434a7d62381a0e930a37c23a":{"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"e4476402d3729a896bffab0c87812726cd6ef77b434a7d62381a0e930a37c23a","unstructured":"no","targets":["method_result:deobfuscate_flow#/methods/deobfuscate_flow/returns/properties/revision"]},
"group#6b324ebd741ed08bfb97e378e9ebddc805911cbe76cd5354a2a8294718655b5e":{"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"container","source_fingerprint":"6b324ebd741ed08bfb97e378e9ebddc805911cbe76cd5354a2a8294718655b5e","unstructured":"yes","targets":["method_input:obfuscate_flow#/methods/obfuscate_flow/args"]},
"group#2d08023aeaa54b5069a50d2c8f845276ee7f5a53b444dc0a01111430618776b7":{"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"2d08023aeaa54b5069a50d2c8f845276ee7f5a53b444dc0a01111430618776b7","unstructured":"yes","targets":["method_input:obfuscate_flow#/methods/obfuscate_flow/args/properties/bridge"]},
"group#93650b7a7229e85afa3bca7ed9c6142e2044d0e9d525af840d722c85b21c97ef":{"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"93650b7a7229e85afa3bca7ed9c6142e2044d0e9d525af840d722c85b21c97ef","unstructured":"no","targets":["method_input:obfuscate_flow#/methods/obfuscate_flow/args/properties/expected_revision"]},
"group#91d9fcbbeb25b9abf0e9da6002632533d6d07c7a63fac991360a73ed6fe315c1":{"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"time","source_fingerprint":"91d9fcbbeb25b9abf0e9da6002632533d6d07c7a63fac991360a73ed6fe315c1","unstructured":"no","targets":["method_input:obfuscate_flow#/methods/obfuscate_flow/args/properties/ttl"]},
"group#ea301debbdc636a6182669d7e7496184ea3d0ef2ae972c60b7921adb06d683f8":{"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"container","source_fingerprint":"ea301debbdc636a6182669d7e7496184ea3d0ef2ae972c60b7921adb06d683f8","unstructured":"yes","targets":["method_result:obfuscate_flow#/methods/obfuscate_flow/returns"]},
"group#55b33c2fae898bf53e549f2aeabe00a880fd05342e32ee7e61287f1349e7d334":{"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"55b33c2fae898bf53e549f2aeabe00a880fd05342e32ee7e61287f1349e7d334","unstructured":"yes","targets":["method_result:obfuscate_flow#/methods/obfuscate_flow/returns/properties/flow_id"]},
"group#f697966b47b854d52b049e72766007d8502d1f4c009c2334a1d0c7243df73ea0":{"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"outcome","source_fingerprint":"f697966b47b854d52b049e72766007d8502d1f4c009c2334a1d0c7243df73ea0","unstructured":"no","targets":["method_result:obfuscate_flow#/methods/obfuscate_flow/returns/properties/installed"]},
"group#e07988bf30916761ebfeef9a745ca259cac57b5350114e24f2a70e0f42cbbe43":{"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"reference","source_fingerprint":"e07988bf30916761ebfeef9a745ca259cac57b5350114e24f2a70e0f42cbbe43","unstructured":"yes","targets":["method_result:obfuscate_flow#/methods/obfuscate_flow/returns/properties/record"]},
"group#4f65ecf213829c86ea5b27778ff3fea971714cd9895bb9b97ac470712439ffa2":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"4f65ecf213829c86ea5b27778ff3fea971714cd9895bb9b97ac470712439ffa2","unstructured":"no","targets":["method_result:obfuscate_flow#/methods/obfuscate_flow/returns/properties/revision"]}
}"####,
    }
}
// End source-owned Jev field context.
