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
    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":920,"context":"infrastructure","ip":[50,960],"pii":[170,830]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"af2d02e159f083db3ab2d96b3983dc2a867800bcffc8515fb0865f1b87f811d3","st":[65,820,3],"unstructured":"yes","semantic_type_hint":"structured_record"} */ /// Explicit match and forwarding actions. The entry must be absent; the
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
    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":700,"context":"infrastructure","ip":[10,990],"pii":[40,960]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"55dc65fb06cd55126df9ded6c683dcce3dd13d23dce62e95b9ce3934bb1bc8fa","st":[57,920,3],"unstructured":"yes","semantic_type_hint":"resource_identifier"} */ /// Receipt ID from obfuscate_flow. Only that exact installed entry may be removed.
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
    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":900,"context":"infrastructure","ip":[20,980],"pii":[40,960]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"e7a287748f103d8d04c9f22aec3507a8cbf59030630f1707f039aa0a954ec737","st":[57,430,3],"unstructured":"yes","semantic_type_hint":"unknown"} */ pub bridge: String,
    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":900,"context":"infrastructure","ip":[70,940],"pii":[100,910]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"01d961a8c072b8a51602faca08b536b27782989512c621ab602bdbc1c1cf0588","st":[65,890,3],"unstructured":"yes","semantic_type_hint":"structured_record"} */ pub flow: super::openflow::FlowEntry,
    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":900,"context":"infrastructure","ip":[0,1000],"pii":[20,990]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"time","source_fingerprint":"411627e9c6db5c5c443efbee7633bea7457f5c85ebb3fae03c9cf2b4fb955450","st":[30,450,3],"unstructured":"no","semantic_type_hint":"unknown"} */ pub ttl: u8,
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
"group#6b777947a6abc49a86e45c008209f2e58d93efe337e56a71161db3fd6e23bc43":{"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":940,"context":"infrastructure","ip":[0,1000],"pii":[10,990]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"6b777947a6abc49a86e45c008209f2e58d93efe337e56a71161db3fd6e23bc43","st":[29,630,3],"unstructured":"no","targets":["method_input:obfuscate_flow#/methods/obfuscate_flow/args/$defs/FlowEntry/properties/table","method_result:deobfuscate_flow#/methods/deobfuscate_flow/returns/$defs/FlowEntry/properties/table","method_result:obfuscate_flow#/methods/obfuscate_flow/returns/$defs/FlowEntry/properties/table","state#/fields/flows/field_type/json_schema/$defs/FlowEntry/properties/table"]},
"group#7ad5bae187cadd0257297f8561fa220e0f9416a04c5178a705d560f9a69f2cc1":{"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":940,"context":"infrastructure","ip":[0,1000],"pii":[10,990]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"7ad5bae187cadd0257297f8561fa220e0f9416a04c5178a705d560f9a69f2cc1","st":[30,900,3],"unstructured":"no","targets":["method_input:obfuscate_flow#/methods/obfuscate_flow/args/$defs/FlowEntry/properties/priority","method_result:deobfuscate_flow#/methods/deobfuscate_flow/returns/$defs/FlowEntry/properties/priority","method_result:obfuscate_flow#/methods/obfuscate_flow/returns/$defs/FlowEntry/properties/priority","state#/fields/flows/field_type/json_schema/$defs/FlowEntry/properties/priority"]},
"group#82f2857d2638a1cceb4359e18637058dd55c7ce3c7dcfcd87751a29140f0f079":{"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":940,"context":"infrastructure","ip":[90,920],"pii":[540,520]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"82f2857d2638a1cceb4359e18637058dd55c7ce3c7dcfcd87751a29140f0f079","st":[35,520,3],"unstructured":"yes","targets":["method_input:obfuscate_flow#/methods/obfuscate_flow/args/$defs/FlowEntry/properties/match_fields","method_result:deobfuscate_flow#/methods/deobfuscate_flow/returns/$defs/FlowEntry/properties/match_fields","method_result:obfuscate_flow#/methods/obfuscate_flow/returns/$defs/FlowEntry/properties/match_fields","state#/fields/flows/field_type/json_schema/$defs/FlowEntry/properties/match_fields"]},
"group#c8e02b81bb6c3c035f32e5a8365a901bbdc62057e355e3542472b7ff09125f69":{"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":970,"context":"infrastructure","ip":[20,980],"pii":[40,960]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"action","source_fingerprint":"c8e02b81bb6c3c035f32e5a8365a901bbdc62057e355e3542472b7ff09125f69","st":[3,680,3],"unstructured":"yes","targets":["method_input:obfuscate_flow#/methods/obfuscate_flow/args/$defs/FlowEntry/properties/actions","method_result:deobfuscate_flow#/methods/deobfuscate_flow/returns/$defs/FlowEntry/properties/actions","method_result:obfuscate_flow#/methods/obfuscate_flow/returns/$defs/FlowEntry/properties/actions","state#/fields/flows/field_type/json_schema/$defs/FlowEntry/properties/actions"]},
"group#c1e3ee1358a96508ce1155d277996eceaeaa00364faad2ef0158f388de3dfe36":{"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":900,"context":"infrastructure","ip":[10,990],"pii":[40,970]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"identifier","source_fingerprint":"c1e3ee1358a96508ce1155d277996eceaeaa00364faad2ef0158f388de3dfe36","st":[57,850,3],"unstructured":"unresolved","targets":["method_input:obfuscate_flow#/methods/obfuscate_flow/args/$defs/FlowEntry/properties/cookie","method_result:deobfuscate_flow#/methods/deobfuscate_flow/returns/$defs/FlowEntry/properties/cookie","method_result:obfuscate_flow#/methods/obfuscate_flow/returns/$defs/FlowEntry/properties/cookie","state#/fields/flows/field_type/json_schema/$defs/FlowEntry/properties/cookie"]},
"group#300ae92bc91b8bd08dc80816dcea025c43a5cb885ac065ad5dd64ad9f6e084fd":{"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":930,"context":"infrastructure","ip":[0,1000],"pii":[20,990]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"time","source_fingerprint":"300ae92bc91b8bd08dc80816dcea025c43a5cb885ac065ad5dd64ad9f6e084fd","st":[17,1000,3],"unstructured":"no","targets":["method_input:obfuscate_flow#/methods/obfuscate_flow/args/$defs/FlowEntry/properties/idle_timeout","method_result:deobfuscate_flow#/methods/deobfuscate_flow/returns/$defs/FlowEntry/properties/idle_timeout","method_result:obfuscate_flow#/methods/obfuscate_flow/returns/$defs/FlowEntry/properties/idle_timeout","state#/fields/flows/field_type/json_schema/$defs/FlowEntry/properties/idle_timeout"]},
"group#8b00999455793db0d506a89de86e96bfaa9fa331d9d2beb5c7d61dc2858c8ce7":{"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":920,"context":"infrastructure","ip":[0,1000],"pii":[20,990]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"time","source_fingerprint":"8b00999455793db0d506a89de86e96bfaa9fa331d9d2beb5c7d61dc2858c8ce7","st":[17,1000,3],"unstructured":"no","targets":["method_input:obfuscate_flow#/methods/obfuscate_flow/args/$defs/FlowEntry/properties/hard_timeout","method_result:deobfuscate_flow#/methods/deobfuscate_flow/returns/$defs/FlowEntry/properties/hard_timeout","method_result:obfuscate_flow#/methods/obfuscate_flow/returns/$defs/FlowEntry/properties/hard_timeout","state#/fields/flows/field_type/json_schema/$defs/FlowEntry/properties/hard_timeout"]},
"group#af2d02e159f083db3ab2d96b3983dc2a867800bcffc8515fb0865f1b87f811d3":{"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":920,"context":"infrastructure","ip":[50,960],"pii":[170,830]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"af2d02e159f083db3ab2d96b3983dc2a867800bcffc8515fb0865f1b87f811d3","st":[65,820,3],"unstructured":"yes","targets":["method_input:obfuscate_flow#/methods/obfuscate_flow/args/properties/flow"]},
"group#55dc65fb06cd55126df9ded6c683dcce3dd13d23dce62e95b9ce3934bb1bc8fa":{"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":700,"context":"infrastructure","ip":[10,990],"pii":[40,960]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"55dc65fb06cd55126df9ded6c683dcce3dd13d23dce62e95b9ce3934bb1bc8fa","st":[57,920,3],"unstructured":"yes","targets":["method_input:deobfuscate_flow#/methods/deobfuscate_flow/args/properties/flow_id"]},
"group#e7a287748f103d8d04c9f22aec3507a8cbf59030630f1707f039aa0a954ec737":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":900,"context":"infrastructure","ip":[20,980],"pii":[40,960]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"e7a287748f103d8d04c9f22aec3507a8cbf59030630f1707f039aa0a954ec737","st":[57,430,3],"unstructured":"yes","targets":["method_result:deobfuscate_flow#/methods/deobfuscate_flow/returns/$defs/ObfuscationRecord/properties/bridge","method_result:obfuscate_flow#/methods/obfuscate_flow/returns/$defs/ObfuscationRecord/properties/bridge","state#/fields/flows/field_type/json_schema/$defs/ObfuscationRecord/properties/bridge"]},
"group#01d961a8c072b8a51602faca08b536b27782989512c621ab602bdbc1c1cf0588":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":900,"context":"infrastructure","ip":[70,940],"pii":[100,910]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"01d961a8c072b8a51602faca08b536b27782989512c621ab602bdbc1c1cf0588","st":[65,890,3],"unstructured":"yes","targets":["method_result:deobfuscate_flow#/methods/deobfuscate_flow/returns/$defs/ObfuscationRecord/properties/flow","method_result:obfuscate_flow#/methods/obfuscate_flow/returns/$defs/ObfuscationRecord/properties/flow","state#/fields/flows/field_type/json_schema/$defs/ObfuscationRecord/properties/flow"]},
"group#411627e9c6db5c5c443efbee7633bea7457f5c85ebb3fae03c9cf2b4fb955450":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":900,"context":"infrastructure","ip":[0,1000],"pii":[20,990]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"time","source_fingerprint":"411627e9c6db5c5c443efbee7633bea7457f5c85ebb3fae03c9cf2b4fb955450","st":[30,450,3],"unstructured":"no","targets":["method_result:deobfuscate_flow#/methods/deobfuscate_flow/returns/$defs/ObfuscationRecord/properties/ttl","method_result:obfuscate_flow#/methods/obfuscate_flow/returns/$defs/ObfuscationRecord/properties/ttl","state#/fields/flows/field_type/json_schema/$defs/ObfuscationRecord/properties/ttl"]},
"group#f2256796ecfbf2ef74717d0642349b4a07c9f84138bd8a77cc7f4097a4d68270":{"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":620,"context":"infrastructure","ip":[50,960],"pii":[40,960]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"f2256796ecfbf2ef74717d0642349b4a07c9f84138bd8a77cc7f4097a4d68270","st":[65,280,3],"unstructured":"yes","targets":["state#/fields/flows"]},
"group#751d07441402f584d4f7ef99c2880a5f1025da27017ee926f83c5451f4b5c818":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":830,"context":"code_schema","ip":[50,960],"pii":[40,970]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"container","source_fingerprint":"751d07441402f584d4f7ef99c2880a5f1025da27017ee926f83c5451f4b5c818","st":[65,470,3],"unstructured":"unresolved","targets":["state#/fields/flows/field_type/json_schema"]},
"group#53809266f192fad2f2446bb2a3be81ddb569e6883bf7e8cbe7d6be7c11778a39":{"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":710,"context":"code_schema","ip":[30,970],"pii":[20,980]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"53809266f192fad2f2446bb2a3be81ddb569e6883bf7e8cbe7d6be7c11778a39","st":[65,650,3],"unstructured":"no","targets":["method_input:obfuscate_flow#/methods/obfuscate_flow/args/$defs/FlowAction","method_result:deobfuscate_flow#/methods/deobfuscate_flow/returns/$defs/FlowAction","method_result:obfuscate_flow#/methods/obfuscate_flow/returns/$defs/FlowAction","state#/fields/flows/field_type/json_schema/$defs/FlowAction"]},
"group#9f0e574a0f25e10010d423ca9094b14ca7c92bab47d231739f4982900cff06eb":{"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":440,"context":"code_schema","ip":[20,980],"pii":[20,980]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"9f0e574a0f25e10010d423ca9094b14ca7c92bab47d231739f4982900cff06eb","st":[65,1000,2],"unstructured":"no","targets":["method_input:obfuscate_flow#/methods/obfuscate_flow/args/$defs/FlowAction/oneOf/0","method_result:deobfuscate_flow#/methods/deobfuscate_flow/returns/$defs/FlowAction/oneOf/0","method_result:obfuscate_flow#/methods/obfuscate_flow/returns/$defs/FlowAction/oneOf/0","state#/fields/flows/field_type/json_schema/$defs/FlowAction/oneOf/0"]},
"group#026715b288efeaf62f201ef9722fdfb8bdddf0baf1bdc8c2b6f3d8fade0a2dee":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":610,"context":"code_schema","ip":[20,990],"pii":[20,980]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"026715b288efeaf62f201ef9722fdfb8bdddf0baf1bdc8c2b6f3d8fade0a2dee","st":[58,1000,2],"unstructured":"no","targets":["method_input:obfuscate_flow#/methods/obfuscate_flow/args/$defs/FlowAction/oneOf/0/additionalProperties","method_result:deobfuscate_flow#/methods/deobfuscate_flow/returns/$defs/FlowAction/oneOf/0/additionalProperties","method_result:obfuscate_flow#/methods/obfuscate_flow/returns/$defs/FlowAction/oneOf/0/additionalProperties","state#/fields/flows/field_type/json_schema/$defs/FlowAction/oneOf/0/additionalProperties"]},
"group#4a3e7b1e858321a4c1e6517243b3a43bd61f0ecb632dd9855d88dc6ffa88730c":{"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":700,"context":"infrastructure","ip":[10,990],"pii":[20,990]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"4a3e7b1e858321a4c1e6517243b3a43bd61f0ecb632dd9855d88dc6ffa88730c","st":[50,850,3],"unstructured":"yes","targets":["method_input:obfuscate_flow#/methods/obfuscate_flow/args/$defs/FlowAction/oneOf/0/properties/port","method_result:deobfuscate_flow#/methods/deobfuscate_flow/returns/$defs/FlowAction/oneOf/0/properties/port","method_result:obfuscate_flow#/methods/obfuscate_flow/returns/$defs/FlowAction/oneOf/0/properties/port","state#/fields/flows/field_type/json_schema/$defs/FlowAction/oneOf/0/properties/port"]},
"group#ad5000c993da269cdfde5a7390586aa1086ac7d7934e377a2f54472199cf7dd2":{"direct_pii":"unresolved","domain":"software","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":410,"context":"infrastructure","ip":[10,990],"pii":[20,990]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"action","source_fingerprint":"ad5000c993da269cdfde5a7390586aa1086ac7d7934e377a2f54472199cf7dd2","st":[19,940,3],"unstructured":"yes","targets":["method_input:obfuscate_flow#/methods/obfuscate_flow/args/$defs/FlowAction/oneOf/0/properties/type","method_result:deobfuscate_flow#/methods/deobfuscate_flow/returns/$defs/FlowAction/oneOf/0/properties/type","method_result:obfuscate_flow#/methods/obfuscate_flow/returns/$defs/FlowAction/oneOf/0/properties/type","state#/fields/flows/field_type/json_schema/$defs/FlowAction/oneOf/0/properties/type"]},
"group#4e34a0786b8c611c7ef773c658a1d3bb88c7e51768653d07e5946c002cc21a37":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":420,"context":"infrastructure","ip":[20,990],"pii":[20,980]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"action","source_fingerprint":"4e34a0786b8c611c7ef773c658a1d3bb88c7e51768653d07e5946c002cc21a37","st":[65,1000,2],"unstructured":"no","targets":["method_input:obfuscate_flow#/methods/obfuscate_flow/args/$defs/FlowAction/oneOf/1","method_result:deobfuscate_flow#/methods/deobfuscate_flow/returns/$defs/FlowAction/oneOf/1","method_result:obfuscate_flow#/methods/obfuscate_flow/returns/$defs/FlowAction/oneOf/1","state#/fields/flows/field_type/json_schema/$defs/FlowAction/oneOf/1"]},
"group#7092577c8a126ca2ba7a968a8ded5fc7bccb428c09c73aa17f9ecdb00b5cfbc9":{"direct_pii":"unresolved","domain":"software","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":660,"context":"code_schema","ip":[20,990],"pii":[10,990]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"7092577c8a126ca2ba7a968a8ded5fc7bccb428c09c73aa17f9ecdb00b5cfbc9","st":[58,1000,2],"unstructured":"no","targets":["method_input:obfuscate_flow#/methods/obfuscate_flow/args/$defs/FlowAction/oneOf/1/additionalProperties","method_result:deobfuscate_flow#/methods/deobfuscate_flow/returns/$defs/FlowAction/oneOf/1/additionalProperties","method_result:obfuscate_flow#/methods/obfuscate_flow/returns/$defs/FlowAction/oneOf/1/additionalProperties","state#/fields/flows/field_type/json_schema/$defs/FlowAction/oneOf/1/additionalProperties"]},
"group#68d089a68bfaff35c11bea48c7612a949b36b4c21e955e23c3e0b6cae2b042b6":{"direct_pii":"unresolved","domain":"software","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":440,"context":"code_schema","ip":[10,990],"pii":[20,980]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"68d089a68bfaff35c11bea48c7612a949b36b4c21e955e23c3e0b6cae2b042b6","st":[30,700,3],"unstructured":"no","targets":["method_input:obfuscate_flow#/methods/obfuscate_flow/args/$defs/FlowAction/oneOf/1/properties/register","method_result:deobfuscate_flow#/methods/deobfuscate_flow/returns/$defs/FlowAction/oneOf/1/properties/register","method_result:obfuscate_flow#/methods/obfuscate_flow/returns/$defs/FlowAction/oneOf/1/properties/register","state#/fields/flows/field_type/json_schema/$defs/FlowAction/oneOf/1/properties/register"]},
"group#efbfe1766fba7cdb3332f3f1d8b61e0a382016109e5c8f088479b914fa180af9":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":310,"context":"infrastructure","ip":[10,990],"pii":[20,980]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"action","source_fingerprint":"efbfe1766fba7cdb3332f3f1d8b61e0a382016109e5c8f088479b914fa180af9","st":[19,920,3],"unstructured":"unresolved","targets":["method_input:obfuscate_flow#/methods/obfuscate_flow/args/$defs/FlowAction/oneOf/1/properties/type","method_result:deobfuscate_flow#/methods/deobfuscate_flow/returns/$defs/FlowAction/oneOf/1/properties/type","method_result:obfuscate_flow#/methods/obfuscate_flow/returns/$defs/FlowAction/oneOf/1/properties/type","state#/fields/flows/field_type/json_schema/$defs/FlowAction/oneOf/1/properties/type"]},
"group#e05a42503f2edd5aec86a2f8e66ca8b7d00731424b96c2ce001a5a78e4b93448":{"direct_pii":"unresolved","domain":"software","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":600,"context":"infrastructure","ip":[10,990],"pii":[30,970]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"content","source_fingerprint":"e05a42503f2edd5aec86a2f8e66ca8b7d00731424b96c2ce001a5a78e4b93448","st":[30,980,3],"unstructured":"no","targets":["method_input:obfuscate_flow#/methods/obfuscate_flow/args/$defs/FlowAction/oneOf/1/properties/value","method_result:deobfuscate_flow#/methods/deobfuscate_flow/returns/$defs/FlowAction/oneOf/1/properties/value","method_result:obfuscate_flow#/methods/obfuscate_flow/returns/$defs/FlowAction/oneOf/1/properties/value","state#/fields/flows/field_type/json_schema/$defs/FlowAction/oneOf/1/properties/value"]},
"group#184dd72e358c78018bbdc6fe03baa0d789ea29ae9e1178adcf33f80894ee2d7b":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":560,"context":"code_schema","ip":[20,980],"pii":[20,980]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"action","source_fingerprint":"184dd72e358c78018bbdc6fe03baa0d789ea29ae9e1178adcf33f80894ee2d7b","st":[65,1000,2],"unstructured":"no","targets":["method_input:obfuscate_flow#/methods/obfuscate_flow/args/$defs/FlowAction/oneOf/2","method_result:deobfuscate_flow#/methods/deobfuscate_flow/returns/$defs/FlowAction/oneOf/2","method_result:obfuscate_flow#/methods/obfuscate_flow/returns/$defs/FlowAction/oneOf/2","state#/fields/flows/field_type/json_schema/$defs/FlowAction/oneOf/2"]},
"group#3d1718ff2211c2cd03e1356eb5997d980b399658f84ab07c75fd773bafd630de":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":690,"context":"code_schema","ip":[50,950],"pii":[340,670]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"3d1718ff2211c2cd03e1356eb5997d980b399658f84ab07c75fd773bafd630de","st":[58,1000,2],"unstructured":"no","targets":["method_input:obfuscate_flow#/methods/obfuscate_flow/args/$defs/FlowAction/oneOf/2/additionalProperties","method_result:deobfuscate_flow#/methods/deobfuscate_flow/returns/$defs/FlowAction/oneOf/2/additionalProperties","method_result:obfuscate_flow#/methods/obfuscate_flow/returns/$defs/FlowAction/oneOf/2/additionalProperties","state#/fields/flows/field_type/json_schema/$defs/FlowAction/oneOf/2/additionalProperties"]},
"group#67deb0d6fc9b7d21ad4a596bdd05192bdea7d04e1bdae7f1d26c1f130ade53bd":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":500,"context":"infrastructure","ip":[20,980],"pii":[40,960]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"reference","source_fingerprint":"67deb0d6fc9b7d21ad4a596bdd05192bdea7d04e1bdae7f1d26c1f130ade53bd","st":[30,410,3],"unstructured":"no","targets":["method_input:obfuscate_flow#/methods/obfuscate_flow/args/$defs/FlowAction/oneOf/2/properties/table","method_result:deobfuscate_flow#/methods/deobfuscate_flow/returns/$defs/FlowAction/oneOf/2/properties/table","method_result:obfuscate_flow#/methods/obfuscate_flow/returns/$defs/FlowAction/oneOf/2/properties/table","state#/fields/flows/field_type/json_schema/$defs/FlowAction/oneOf/2/properties/table"]},
"group#9d8bfd1a8de926843eea37cda26c5932f4308dce6bc0fe5a53345312e843ba08":{"direct_pii":"unresolved","domain":"software","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":370,"context":"code_schema","ip":[60,950],"pii":[130,880]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"action","source_fingerprint":"9d8bfd1a8de926843eea37cda26c5932f4308dce6bc0fe5a53345312e843ba08","st":[19,940,3],"unstructured":"unresolved","targets":["method_input:obfuscate_flow#/methods/obfuscate_flow/args/$defs/FlowAction/oneOf/2/properties/type","method_result:deobfuscate_flow#/methods/deobfuscate_flow/returns/$defs/FlowAction/oneOf/2/properties/type","method_result:obfuscate_flow#/methods/obfuscate_flow/returns/$defs/FlowAction/oneOf/2/properties/type","state#/fields/flows/field_type/json_schema/$defs/FlowAction/oneOf/2/properties/type"]},
"group#c5a32689fde99a71e2a723872c8092a7a62086712fed47c6f0c5130c552ba361":{"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":530,"context":"code_schema","ip":[100,910],"pii":[340,670]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"action","source_fingerprint":"c5a32689fde99a71e2a723872c8092a7a62086712fed47c6f0c5130c552ba361","st":[65,1000,2],"unstructured":"yes","targets":["method_input:obfuscate_flow#/methods/obfuscate_flow/args/$defs/FlowAction/oneOf/3","method_result:deobfuscate_flow#/methods/deobfuscate_flow/returns/$defs/FlowAction/oneOf/3","method_result:obfuscate_flow#/methods/obfuscate_flow/returns/$defs/FlowAction/oneOf/3","state#/fields/flows/field_type/json_schema/$defs/FlowAction/oneOf/3"]},
"group#c8e769970a3bca9326877590c4f8dd3089a39fc1fc03d014e5aa032f918030e9":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":590,"context":"code_schema","ip":[40,970],"pii":[240,760]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"c8e769970a3bca9326877590c4f8dd3089a39fc1fc03d014e5aa032f918030e9","st":[58,1000,2],"unstructured":"no","targets":["method_input:obfuscate_flow#/methods/obfuscate_flow/args/$defs/FlowAction/oneOf/3/additionalProperties","method_result:deobfuscate_flow#/methods/deobfuscate_flow/returns/$defs/FlowAction/oneOf/3/additionalProperties","method_result:obfuscate_flow#/methods/obfuscate_flow/returns/$defs/FlowAction/oneOf/3/additionalProperties","state#/fields/flows/field_type/json_schema/$defs/FlowAction/oneOf/3/additionalProperties"]},
"group#b4044797dda335b47f7208c38e76bc9fc98c9bb4edc08cc261162ad4792d095e":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":610,"context":"infrastructure","ip":[90,920],"pii":[350,650]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"b4044797dda335b47f7208c38e76bc9fc98c9bb4edc08cc261162ad4792d095e","st":[66,410,3],"unstructured":"yes","targets":["method_input:obfuscate_flow#/methods/obfuscate_flow/args/$defs/FlowAction/oneOf/3/properties/field","method_result:deobfuscate_flow#/methods/deobfuscate_flow/returns/$defs/FlowAction/oneOf/3/properties/field","method_result:obfuscate_flow#/methods/obfuscate_flow/returns/$defs/FlowAction/oneOf/3/properties/field","state#/fields/flows/field_type/json_schema/$defs/FlowAction/oneOf/3/properties/field"]},
"group#061f444049d362995d72b3e464e4740626580a801d659f785876af2ce0a8696a":{"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":400,"context":"infrastructure","ip":[40,970],"pii":[140,870]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"action","source_fingerprint":"061f444049d362995d72b3e464e4740626580a801d659f785876af2ce0a8696a","st":[19,900,3],"unstructured":"yes","targets":["method_input:obfuscate_flow#/methods/obfuscate_flow/args/$defs/FlowAction/oneOf/3/properties/type","method_result:deobfuscate_flow#/methods/deobfuscate_flow/returns/$defs/FlowAction/oneOf/3/properties/type","method_result:obfuscate_flow#/methods/obfuscate_flow/returns/$defs/FlowAction/oneOf/3/properties/type","state#/fields/flows/field_type/json_schema/$defs/FlowAction/oneOf/3/properties/type"]},
"group#127cac659555d3db1f94181546a01c9b055ac1239e1e803360c4d1621141b0a0":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":700,"context":"infrastructure","ip":[110,900],"pii":[440,570]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"127cac659555d3db1f94181546a01c9b055ac1239e1e803360c4d1621141b0a0","st":[66,640,3],"unstructured":"yes","targets":["method_input:obfuscate_flow#/methods/obfuscate_flow/args/$defs/FlowAction/oneOf/3/properties/value","method_result:deobfuscate_flow#/methods/deobfuscate_flow/returns/$defs/FlowAction/oneOf/3/properties/value","method_result:obfuscate_flow#/methods/obfuscate_flow/returns/$defs/FlowAction/oneOf/3/properties/value","state#/fields/flows/field_type/json_schema/$defs/FlowAction/oneOf/3/properties/value"]},
"group#9346ccdf39bbf699686ae0996ddd8c3465c83e05403be382a219751d290d434b":{"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":430,"context":"code_schema","ip":[40,970],"pii":[110,900]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"action","source_fingerprint":"9346ccdf39bbf699686ae0996ddd8c3465c83e05403be382a219751d290d434b","st":[65,1000,2],"unstructured":"no","targets":["method_input:obfuscate_flow#/methods/obfuscate_flow/args/$defs/FlowAction/oneOf/4","method_result:deobfuscate_flow#/methods/deobfuscate_flow/returns/$defs/FlowAction/oneOf/4","method_result:obfuscate_flow#/methods/obfuscate_flow/returns/$defs/FlowAction/oneOf/4","state#/fields/flows/field_type/json_schema/$defs/FlowAction/oneOf/4"]},
"group#84aec3b8c467d1cad897c5d39c4cd7697d6079530d9b4bf97cb0dc4514f33d33":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":680,"context":"code_schema","ip":[60,940],"pii":[100,900]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"84aec3b8c467d1cad897c5d39c4cd7697d6079530d9b4bf97cb0dc4514f33d33","st":[58,1000,2],"unstructured":"no","targets":["method_input:obfuscate_flow#/methods/obfuscate_flow/args/$defs/FlowAction/oneOf/4/additionalProperties","method_result:deobfuscate_flow#/methods/deobfuscate_flow/returns/$defs/FlowAction/oneOf/4/additionalProperties","method_result:obfuscate_flow#/methods/obfuscate_flow/returns/$defs/FlowAction/oneOf/4/additionalProperties","state#/fields/flows/field_type/json_schema/$defs/FlowAction/oneOf/4/additionalProperties"]},
"group#bd2c8b14f7455a88eb0dafd01b4cde18ae97538a0943983a3946cafc53ea6351":{"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":340,"context":"infrastructure","ip":[20,980],"pii":[70,940]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"action","source_fingerprint":"bd2c8b14f7455a88eb0dafd01b4cde18ae97538a0943983a3946cafc53ea6351","st":[19,960,3],"unstructured":"yes","targets":["method_input:obfuscate_flow#/methods/obfuscate_flow/args/$defs/FlowAction/oneOf/4/properties/type","method_result:deobfuscate_flow#/methods/deobfuscate_flow/returns/$defs/FlowAction/oneOf/4/properties/type","method_result:obfuscate_flow#/methods/obfuscate_flow/returns/$defs/FlowAction/oneOf/4/properties/type","state#/fields/flows/field_type/json_schema/$defs/FlowAction/oneOf/4/properties/type"]},
"group#9eff55be748cf52c4e8a7cc9e43b3bc64664de7da0bbe19b4e5273535652ab24":{"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":510,"context":"code_schema","ip":[20,990],"pii":[50,960]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"action","source_fingerprint":"9eff55be748cf52c4e8a7cc9e43b3bc64664de7da0bbe19b4e5273535652ab24","st":[65,1000,2],"unstructured":"no","targets":["method_input:obfuscate_flow#/methods/obfuscate_flow/args/$defs/FlowAction/oneOf/5","method_result:deobfuscate_flow#/methods/deobfuscate_flow/returns/$defs/FlowAction/oneOf/5","method_result:obfuscate_flow#/methods/obfuscate_flow/returns/$defs/FlowAction/oneOf/5","state#/fields/flows/field_type/json_schema/$defs/FlowAction/oneOf/5"]},
"group#7aabee5345632c76a0a8f5bc1f5ede5825df364503c5e71d854c2140f1033a51":{"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":620,"context":"code_schema","ip":[30,980],"pii":[70,940]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"container","source_fingerprint":"7aabee5345632c76a0a8f5bc1f5ede5825df364503c5e71d854c2140f1033a51","st":[58,1000,2],"unstructured":"no","targets":["method_input:obfuscate_flow#/methods/obfuscate_flow/args/$defs/FlowAction/oneOf/5/additionalProperties","method_result:deobfuscate_flow#/methods/deobfuscate_flow/returns/$defs/FlowAction/oneOf/5/additionalProperties","method_result:obfuscate_flow#/methods/obfuscate_flow/returns/$defs/FlowAction/oneOf/5/additionalProperties","state#/fields/flows/field_type/json_schema/$defs/FlowAction/oneOf/5/additionalProperties"]},
"group#e362b7d1f39ad20a67c91a4152ead30a27e603030ee98b7895ef5da1dc42ccae":{"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":420,"context":"infrastructure","ip":[20,980],"pii":[60,950]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"action","source_fingerprint":"e362b7d1f39ad20a67c91a4152ead30a27e603030ee98b7895ef5da1dc42ccae","st":[19,980,3],"unstructured":"yes","targets":["method_input:obfuscate_flow#/methods/obfuscate_flow/args/$defs/FlowAction/oneOf/5/properties/type","method_result:deobfuscate_flow#/methods/deobfuscate_flow/returns/$defs/FlowAction/oneOf/5/properties/type","method_result:obfuscate_flow#/methods/obfuscate_flow/returns/$defs/FlowAction/oneOf/5/properties/type","state#/fields/flows/field_type/json_schema/$defs/FlowAction/oneOf/5/properties/type"]},
"group#b0d52f46d2b7859620639e5ce56b621a269582585be690eea83ce0c5e390f085":{"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":530,"context":"infrastructure","ip":[20,980],"pii":[60,950]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"action","source_fingerprint":"b0d52f46d2b7859620639e5ce56b621a269582585be690eea83ce0c5e390f085","st":[65,1000,2],"unstructured":"unresolved","targets":["method_input:obfuscate_flow#/methods/obfuscate_flow/args/$defs/FlowAction/oneOf/6","method_result:deobfuscate_flow#/methods/deobfuscate_flow/returns/$defs/FlowAction/oneOf/6","method_result:obfuscate_flow#/methods/obfuscate_flow/returns/$defs/FlowAction/oneOf/6","state#/fields/flows/field_type/json_schema/$defs/FlowAction/oneOf/6"]},
"group#4b841da45b8f3cae16e08bb4be741a58124fbbcdf42c577cbada3bf065406a20":{"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":640,"context":"code_schema","ip":[20,980],"pii":[50,950]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"4b841da45b8f3cae16e08bb4be741a58124fbbcdf42c577cbada3bf065406a20","st":[58,1000,2],"unstructured":"no","targets":["method_input:obfuscate_flow#/methods/obfuscate_flow/args/$defs/FlowAction/oneOf/6/additionalProperties","method_result:deobfuscate_flow#/methods/deobfuscate_flow/returns/$defs/FlowAction/oneOf/6/additionalProperties","method_result:obfuscate_flow#/methods/obfuscate_flow/returns/$defs/FlowAction/oneOf/6/additionalProperties","state#/fields/flows/field_type/json_schema/$defs/FlowAction/oneOf/6/additionalProperties"]},
"group#bea67f66c11f4911e21d32d66247c662383a23af32cb9c16f5e718e0fb524a1d":{"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":590,"context":"infrastructure","ip":[10,1000],"pii":[20,980]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"bea67f66c11f4911e21d32d66247c662383a23af32cb9c16f5e718e0fb524a1d","st":[62,900,3],"unstructured":"no","targets":["method_input:obfuscate_flow#/methods/obfuscate_flow/args/$defs/FlowAction/oneOf/6/properties/max_len","method_result:deobfuscate_flow#/methods/deobfuscate_flow/returns/$defs/FlowAction/oneOf/6/properties/max_len","method_result:obfuscate_flow#/methods/obfuscate_flow/returns/$defs/FlowAction/oneOf/6/properties/max_len","state#/fields/flows/field_type/json_schema/$defs/FlowAction/oneOf/6/properties/max_len"]},
"group#7feedcae767422418a25fc42e5befb022f4dc1f517c5116cd4ecb81ed7a718d2":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":460,"context":"infrastructure","ip":[20,990],"pii":[40,970]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"action","source_fingerprint":"7feedcae767422418a25fc42e5befb022f4dc1f517c5116cd4ecb81ed7a718d2","st":[19,970,3],"unstructured":"yes","targets":["method_input:obfuscate_flow#/methods/obfuscate_flow/args/$defs/FlowAction/oneOf/6/properties/type","method_result:deobfuscate_flow#/methods/deobfuscate_flow/returns/$defs/FlowAction/oneOf/6/properties/type","method_result:obfuscate_flow#/methods/obfuscate_flow/returns/$defs/FlowAction/oneOf/6/properties/type","state#/fields/flows/field_type/json_schema/$defs/FlowAction/oneOf/6/properties/type"]},
"group#7b4564f194567545fd23e251c1e22a524d47c299b7b166457db6e1ca4b9c53a7":{"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":530,"context":"infrastructure","ip":[20,990],"pii":[200,800]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"action","source_fingerprint":"7b4564f194567545fd23e251c1e22a524d47c299b7b166457db6e1ca4b9c53a7","st":[65,1000,2],"unstructured":"no","targets":["method_input:obfuscate_flow#/methods/obfuscate_flow/args/$defs/FlowAction/oneOf/7","method_result:deobfuscate_flow#/methods/deobfuscate_flow/returns/$defs/FlowAction/oneOf/7","method_result:obfuscate_flow#/methods/obfuscate_flow/returns/$defs/FlowAction/oneOf/7","state#/fields/flows/field_type/json_schema/$defs/FlowAction/oneOf/7"]},
"group#a57ab8670c287ddacec696c6b18a0e0dc4ef2446fc9da399fadeb7a0eef23d0e":{"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":380,"context":"code_schema","ip":[20,980],"pii":[80,930]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"a57ab8670c287ddacec696c6b18a0e0dc4ef2446fc9da399fadeb7a0eef23d0e","st":[58,1000,2],"unstructured":"no","targets":["method_input:obfuscate_flow#/methods/obfuscate_flow/args/$defs/FlowAction/oneOf/7/additionalProperties","method_result:deobfuscate_flow#/methods/deobfuscate_flow/returns/$defs/FlowAction/oneOf/7/additionalProperties","method_result:obfuscate_flow#/methods/obfuscate_flow/returns/$defs/FlowAction/oneOf/7/additionalProperties","state#/fields/flows/field_type/json_schema/$defs/FlowAction/oneOf/7/additionalProperties"]},
"group#7acfbf69150a184f47cca7ea9a320cd66fe4245280f651e8d6670470577c4b4a":{"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":810,"context":"infrastructure","ip":[10,990],"pii":[630,530]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"7acfbf69150a184f47cca7ea9a320cd66fe4245280f651e8d6670470577c4b4a","st":[31,980,3],"unstructured":"yes","targets":["method_input:obfuscate_flow#/methods/obfuscate_flow/args/$defs/FlowAction/oneOf/7/properties/ip","method_result:deobfuscate_flow#/methods/deobfuscate_flow/returns/$defs/FlowAction/oneOf/7/properties/ip","method_result:obfuscate_flow#/methods/obfuscate_flow/returns/$defs/FlowAction/oneOf/7/properties/ip","state#/fields/flows/field_type/json_schema/$defs/FlowAction/oneOf/7/properties/ip"]},
"group#52394d807632830600e45139198cf983c2fe45997b32c3691fae2eb84f5f9b26":{"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":810,"context":"infrastructure","ip":[10,990],"pii":[560,450]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"52394d807632830600e45139198cf983c2fe45997b32c3691fae2eb84f5f9b26","st":[34,1000,3],"unstructured":"yes","targets":["method_input:obfuscate_flow#/methods/obfuscate_flow/args/$defs/FlowAction/oneOf/7/properties/mac","method_result:deobfuscate_flow#/methods/deobfuscate_flow/returns/$defs/FlowAction/oneOf/7/properties/mac","method_result:obfuscate_flow#/methods/obfuscate_flow/returns/$defs/FlowAction/oneOf/7/properties/mac","state#/fields/flows/field_type/json_schema/$defs/FlowAction/oneOf/7/properties/mac"]},
"group#e7efa4ab5e86fed8b72339f81313e883048dfa361ba418499e51734bfb5172d8":{"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":620,"context":"infrastructure","ip":[10,990],"pii":[70,940]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"action","source_fingerprint":"e7efa4ab5e86fed8b72339f81313e883048dfa361ba418499e51734bfb5172d8","st":[19,960,3],"unstructured":"yes","targets":["method_input:obfuscate_flow#/methods/obfuscate_flow/args/$defs/FlowAction/oneOf/7/properties/type","method_result:deobfuscate_flow#/methods/deobfuscate_flow/returns/$defs/FlowAction/oneOf/7/properties/type","method_result:obfuscate_flow#/methods/obfuscate_flow/returns/$defs/FlowAction/oneOf/7/properties/type","state#/fields/flows/field_type/json_schema/$defs/FlowAction/oneOf/7/properties/type"]},
"group#1fd902de57437e730070d798600bdf1fe8a912fe5724e8071903c09812d6137a":{"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":570,"context":"code_schema","ip":[30,980],"pii":[130,890]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"container","source_fingerprint":"1fd902de57437e730070d798600bdf1fe8a912fe5724e8071903c09812d6137a","st":[65,950,3],"unstructured":"unresolved","targets":["method_input:obfuscate_flow#/methods/obfuscate_flow/args/$defs/FlowEntry","method_result:deobfuscate_flow#/methods/deobfuscate_flow/returns/$defs/FlowEntry","method_result:obfuscate_flow#/methods/obfuscate_flow/returns/$defs/FlowEntry","state#/fields/flows/field_type/json_schema/$defs/FlowEntry"]},
"group#ee1fe10c601e8062696a3605b5d9541db411fadd0dfe58c85a9bb48519bacb4b":{"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":620,"context":"code_schema","ip":[20,980],"pii":[70,930]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"ee1fe10c601e8062696a3605b5d9541db411fadd0dfe58c85a9bb48519bacb4b","st":[58,1000,2],"unstructured":"no","targets":["method_input:obfuscate_flow#/methods/obfuscate_flow/args/$defs/FlowEntry/additionalProperties","method_result:deobfuscate_flow#/methods/deobfuscate_flow/returns/$defs/FlowEntry/additionalProperties","method_result:obfuscate_flow#/methods/obfuscate_flow/returns/$defs/FlowEntry/additionalProperties","state#/fields/flows/field_type/json_schema/$defs/FlowEntry/additionalProperties"]},
"group#2c56a6fe5a8717e17255369a98fa6d32b253e503b9a256f8f5ef87a6bcfd48bc":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":400,"context":"infrastructure","ip":[20,990],"pii":[70,940]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"2c56a6fe5a8717e17255369a98fa6d32b253e503b9a256f8f5ef87a6bcfd48bc","st":[59,1000,2],"unstructured":"yes","targets":["method_input:obfuscate_flow#/methods/obfuscate_flow/args/$defs/FlowEntry/properties/actions/items","method_result:deobfuscate_flow#/methods/deobfuscate_flow/returns/$defs/FlowEntry/properties/actions/items","method_result:obfuscate_flow#/methods/obfuscate_flow/returns/$defs/FlowEntry/properties/actions/items","state#/fields/flows/field_type/json_schema/$defs/FlowEntry/properties/actions/items"]},
"group#5f7699ce84faae5d5b5cb87886496879ab576e62275702d0a754f27fde926dbf":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":430,"context":"infrastructure","ip":[20,980],"pii":[290,710]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"5f7699ce84faae5d5b5cb87886496879ab576e62275702d0a754f27fde926dbf","st":[66,710,3],"unstructured":"yes","targets":["method_input:obfuscate_flow#/methods/obfuscate_flow/args/$defs/FlowEntry/properties/match_fields/additionalProperties","method_result:deobfuscate_flow#/methods/deobfuscate_flow/returns/$defs/FlowEntry/properties/match_fields/additionalProperties","method_result:obfuscate_flow#/methods/obfuscate_flow/returns/$defs/FlowEntry/properties/match_fields/additionalProperties","state#/fields/flows/field_type/json_schema/$defs/FlowEntry/properties/match_fields/additionalProperties"]},
"group#71ba82b4ecbd3a4902d203f3c67524183933abc80653e919d024225cc8426460":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":780,"context":"code_schema","ip":[30,970],"pii":[140,870]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"container","source_fingerprint":"71ba82b4ecbd3a4902d203f3c67524183933abc80653e919d024225cc8426460","st":[65,900,3],"unstructured":"yes","targets":["method_result:deobfuscate_flow#/methods/deobfuscate_flow/returns/$defs/ObfuscationRecord","method_result:obfuscate_flow#/methods/obfuscate_flow/returns/$defs/ObfuscationRecord","state#/fields/flows/field_type/json_schema/$defs/ObfuscationRecord"]},
"group#de1f154d0957998cbf8a38a17b706c9f4ed369d3c8564a383d6fb6c6e95eccfe":{"direct_pii":"unresolved","domain":"software","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":500,"context":"code_schema","ip":[30,970],"pii":[60,950]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"de1f154d0957998cbf8a38a17b706c9f4ed369d3c8564a383d6fb6c6e95eccfe","st":[59,1000,2],"unstructured":"yes","targets":["state#/fields/flows/field_type/json_schema/additionalProperties"]},
"group#335827c67d39c41aeee91d17815b73f32e92c5804af0fc290acecd6be55e8921":{"direct_pii":"unresolved","domain":"software","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":670,"context":"structural_metadata","ip":[0,1000],"pii":[10,990]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"335827c67d39c41aeee91d17815b73f32e92c5804af0fc290acecd6be55e8921","st":[76,870,3],"unstructured":"no","targets":["state#/fields/revision"]},
"group#88bd29a18d4aa888192d2d2e82dbc91300974224840afe096f4afbd72a781615":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":760,"context":"code_schema","ip":[40,970],"pii":[30,970]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"container","source_fingerprint":"88bd29a18d4aa888192d2d2e82dbc91300974224840afe096f4afbd72a781615","st":[65,1000,2],"unstructured":"yes","targets":["method_input:deobfuscate_flow#/methods/deobfuscate_flow/args"]},
"group#5b63c0339cdde4cac7d9c5ca4c51fc6af9c1018037ad8e11a75594728493dc50":{"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":740,"context":"infrastructure","ip":[10,990],"pii":[40,960]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"5b63c0339cdde4cac7d9c5ca4c51fc6af9c1018037ad8e11a75594728493dc50","st":[57,620,3],"unstructured":"yes","targets":["method_input:deobfuscate_flow#/methods/deobfuscate_flow/args/properties/bridge"]},
"group#2d4ab6812d309378d74b625e8378a6c8d0bfe06ef124d55dd8cd4baa1423d9f1":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":330,"context":"infrastructure","ip":[10,1000],"pii":[20,990]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"2d4ab6812d309378d74b625e8378a6c8d0bfe06ef124d55dd8cd4baa1423d9f1","st":[76,760,3],"unstructured":"no","targets":["method_input:deobfuscate_flow#/methods/deobfuscate_flow/args/properties/expected_revision"]},
"group#dd393fdee882bede5ebc3185f94941a5eb4116a49047257f9a4e2efcfb4f3be7":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":580,"context":"code_schema","ip":[20,980],"pii":[50,950]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"container","source_fingerprint":"dd393fdee882bede5ebc3185f94941a5eb4116a49047257f9a4e2efcfb4f3be7","st":[65,1000,2],"unstructured":"yes","targets":["method_result:deobfuscate_flow#/methods/deobfuscate_flow/returns"]},
"group#65446cc3c657df5f4dc974f6b5780a74c8f8a85feb13a59b9cfa28029d5200ca":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":400,"context":"infrastructure","ip":[10,990],"pii":[30,980]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"65446cc3c657df5f4dc974f6b5780a74c8f8a85feb13a59b9cfa28029d5200ca","st":[57,810,3],"unstructured":"yes","targets":["method_result:deobfuscate_flow#/methods/deobfuscate_flow/returns/properties/flow_id"]},
"group#23d36893fb7c3e5adb65989c3b56907d4729469e545417bcebe5b7f095cc1dae":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":630,"context":"infrastructure","ip":[0,1000],"pii":[10,990]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"23d36893fb7c3e5adb65989c3b56907d4729469e545417bcebe5b7f095cc1dae","st":[1,1000,3],"unstructured":"no","targets":["method_result:deobfuscate_flow#/methods/deobfuscate_flow/returns/properties/installed"]},
"group#5d1001931bf46fc62360180dc4f46b2d198ac396502e849994904adf8daa5074":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":480,"context":"infrastructure","ip":[20,980],"pii":[80,920]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"5d1001931bf46fc62360180dc4f46b2d198ac396502e849994904adf8daa5074","st":[65,510,3],"unstructured":"yes","targets":["method_result:deobfuscate_flow#/methods/deobfuscate_flow/returns/properties/record"]},
"group#980b2924f496f5ba5884372c279bd8ee6e03e0d5c850590d4aee970207d7581f":{"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":310,"context":"structural_metadata","ip":[0,1000],"pii":[10,990]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"980b2924f496f5ba5884372c279bd8ee6e03e0d5c850590d4aee970207d7581f","st":[76,910,3],"unstructured":"no","targets":["method_result:deobfuscate_flow#/methods/deobfuscate_flow/returns/properties/revision"]},
"group#8ca62033f74c44cab7c6c98f63beff29a3b2eeb12d2f13d2ba13723ffefff4d9":{"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":590,"context":"code_schema","ip":[30,970],"pii":[50,950]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"container","source_fingerprint":"8ca62033f74c44cab7c6c98f63beff29a3b2eeb12d2f13d2ba13723ffefff4d9","st":[65,1000,2],"unstructured":"yes","targets":["method_input:obfuscate_flow#/methods/obfuscate_flow/args"]},
"group#b7c8cca403ce62f4466bdf9e91aca1609fc69bde6a1d8ccbb0e43c252f802279":{"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":700,"context":"infrastructure","ip":[10,990],"pii":[50,960]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"b7c8cca403ce62f4466bdf9e91aca1609fc69bde6a1d8ccbb0e43c252f802279","st":[57,550,3],"unstructured":"yes","targets":["method_input:obfuscate_flow#/methods/obfuscate_flow/args/properties/bridge"]},
"group#61ca3ce173adb9c821f32b550d5f1196531f7a8b113d496af80863c9fee59a6e":{"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":400,"context":"infrastructure","ip":[10,1000],"pii":[20,990]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"61ca3ce173adb9c821f32b550d5f1196531f7a8b113d496af80863c9fee59a6e","st":[76,850,3],"unstructured":"no","targets":["method_input:obfuscate_flow#/methods/obfuscate_flow/args/properties/expected_revision"]},
"group#0d34243d21ff82b504e5f877284c019d8e70ead78fb4652b7e6f159767d68546":{"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":830,"context":"infrastructure","ip":[0,1000],"pii":[10,990]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"time","source_fingerprint":"0d34243d21ff82b504e5f877284c019d8e70ead78fb4652b7e6f159767d68546","st":[17,740,3],"unstructured":"no","targets":["method_input:obfuscate_flow#/methods/obfuscate_flow/args/properties/ttl"]},
"group#143f9ff218fa64677d1e32ae64740339c5eaa7858277ca6ed581be155858f78f":{"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":580,"context":"code_schema","ip":[30,980],"pii":[70,930]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"container","source_fingerprint":"143f9ff218fa64677d1e32ae64740339c5eaa7858277ca6ed581be155858f78f","st":[65,1000,2],"unstructured":"yes","targets":["method_result:obfuscate_flow#/methods/obfuscate_flow/returns"]},
"group#8fdd666e0153637b94510856ddd7fd4bd49d715fce8377755aebfe4bba2cac5e":{"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":430,"context":"infrastructure","ip":[20,990],"pii":[50,960]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"8fdd666e0153637b94510856ddd7fd4bd49d715fce8377755aebfe4bba2cac5e","st":[57,890,3],"unstructured":"yes","targets":["method_result:obfuscate_flow#/methods/obfuscate_flow/returns/properties/flow_id"]},
"group#1b013fd75ecaaeb07f7b59e4dc817af791959c503b2d0b85548142e6c06420c0":{"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":530,"context":"infrastructure","ip":[10,1000],"pii":[20,990]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"outcome","source_fingerprint":"1b013fd75ecaaeb07f7b59e4dc817af791959c503b2d0b85548142e6c06420c0","st":[1,1000,3],"unstructured":"no","targets":["method_result:obfuscate_flow#/methods/obfuscate_flow/returns/properties/installed"]},
"group#95f473021108cf242bbcfc76e9cad6a83a2343c4ca0849b7b1491fd9456211c6":{"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":460,"context":"infrastructure","ip":[60,950],"pii":[210,800]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"reference","source_fingerprint":"95f473021108cf242bbcfc76e9cad6a83a2343c4ca0849b7b1491fd9456211c6","st":[65,710,3],"unstructured":"yes","targets":["method_result:obfuscate_flow#/methods/obfuscate_flow/returns/properties/record"]},
"group#0921417de494834550deac4bc10a183892e73b419968d957309aeca1a7149c67":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":320,"context":"structural_metadata","ip":[10,990],"pii":[20,990]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"0921417de494834550deac4bc10a183892e73b419968d957309aeca1a7149c67","st":[76,890,3],"unstructured":"no","targets":["method_result:obfuscate_flow#/methods/obfuscate_flow/returns/properties/revision"]}
}"####,
    }
}
// End source-owned Jev field context.
