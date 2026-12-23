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
    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":920,"context":"infrastructure","ip":[50,960],"pii":[170,830]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"57588b901de5e124c1600829f2fb322724f35b5b4944e174ba966b548a56e43d","st":[65,820,3],"unstructured":"yes","semantic_type_hint":"structured_record"} */ /// Explicit match and forwarding actions. The entry must be absent; the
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
    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":700,"context":"infrastructure","ip":[10,990],"pii":[40,960]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"a9693b0ea4f5ffb53916a44c77dbcb3197ff0bf24fd9825a8983ef6919af1084","st":[57,920,3],"unstructured":"yes","semantic_type_hint":"resource_identifier"} */ /// Receipt ID from obfuscate_flow. Only that exact installed entry may be removed.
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
    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":900,"context":"infrastructure","ip":[20,980],"pii":[40,960]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"2974de9cdbe7671586c2886b63d0f07059ea8fef546d27a9ca2e578c52e10ef7","st":[57,430,3],"unstructured":"yes","semantic_type_hint":"unknown"} */ pub bridge: String,
    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":900,"context":"infrastructure","ip":[70,940],"pii":[100,910]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"d62b1328b46f8a1755dc10f17a7fc69f7541dad5a2e62feaba52fbba070fe193","st":[65,890,3],"unstructured":"yes","semantic_type_hint":"structured_record"} */ pub flow: super::openflow::FlowEntry,
    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":900,"context":"infrastructure","ip":[0,1000],"pii":[20,990]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"time","source_fingerprint":"22c82a296b7f904c90db15b79afa7ebb26cf51ea1f7d4a17ecddfef47738cc3d","st":[30,450,3],"unstructured":"no","semantic_type_hint":"unknown"} */ pub ttl: u8,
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
"group#fd245302461ba3a272e4988953387dd23b9aa2bb820725c933a25ea9da6249f3":{"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":940,"context":"infrastructure","ip":[0,1000],"pii":[10,990]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"fd245302461ba3a272e4988953387dd23b9aa2bb820725c933a25ea9da6249f3","st":[29,630,3],"unstructured":"no","targets":["method_input:obfuscate_flow#/methods/obfuscate_flow/args/$defs/FlowEntry/properties/table","method_result:deobfuscate_flow#/methods/deobfuscate_flow/returns/$defs/FlowEntry/properties/table","method_result:obfuscate_flow#/methods/obfuscate_flow/returns/$defs/FlowEntry/properties/table","state#/fields/flows/field_type/json_schema/$defs/FlowEntry/properties/table"]},
"group#4c053271aab0b78813aded85ea93c0baea73be77bb06531e2c370a7c0d672fd9":{"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":940,"context":"infrastructure","ip":[0,1000],"pii":[10,990]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"4c053271aab0b78813aded85ea93c0baea73be77bb06531e2c370a7c0d672fd9","st":[30,900,3],"unstructured":"no","targets":["method_input:obfuscate_flow#/methods/obfuscate_flow/args/$defs/FlowEntry/properties/priority","method_result:deobfuscate_flow#/methods/deobfuscate_flow/returns/$defs/FlowEntry/properties/priority","method_result:obfuscate_flow#/methods/obfuscate_flow/returns/$defs/FlowEntry/properties/priority","state#/fields/flows/field_type/json_schema/$defs/FlowEntry/properties/priority"]},
"group#73806fc09cefd74ac23be5e6cfdb51709a5fa6e3dc703741101f2a76ce2206c2":{"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":940,"context":"infrastructure","ip":[90,920],"pii":[540,520]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"73806fc09cefd74ac23be5e6cfdb51709a5fa6e3dc703741101f2a76ce2206c2","st":[35,520,3],"unstructured":"yes","targets":["method_input:obfuscate_flow#/methods/obfuscate_flow/args/$defs/FlowEntry/properties/match_fields","method_result:deobfuscate_flow#/methods/deobfuscate_flow/returns/$defs/FlowEntry/properties/match_fields","method_result:obfuscate_flow#/methods/obfuscate_flow/returns/$defs/FlowEntry/properties/match_fields","state#/fields/flows/field_type/json_schema/$defs/FlowEntry/properties/match_fields"]},
"group#8a523eeae45b79255f81bff62eae0909918d203160b6e62512d13ebb71071b17":{"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":970,"context":"infrastructure","ip":[20,980],"pii":[40,960]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"action","source_fingerprint":"8a523eeae45b79255f81bff62eae0909918d203160b6e62512d13ebb71071b17","st":[3,680,3],"unstructured":"yes","targets":["method_input:obfuscate_flow#/methods/obfuscate_flow/args/$defs/FlowEntry/properties/actions","method_result:deobfuscate_flow#/methods/deobfuscate_flow/returns/$defs/FlowEntry/properties/actions","method_result:obfuscate_flow#/methods/obfuscate_flow/returns/$defs/FlowEntry/properties/actions","state#/fields/flows/field_type/json_schema/$defs/FlowEntry/properties/actions"]},
"group#3edf6bb7144c4ad2d5f9bb7851b7cee17aa8bc409774eb9759fd2430e2bd3411":{"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":900,"context":"infrastructure","ip":[10,990],"pii":[40,970]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"identifier","source_fingerprint":"3edf6bb7144c4ad2d5f9bb7851b7cee17aa8bc409774eb9759fd2430e2bd3411","st":[57,850,3],"unstructured":"unresolved","targets":["method_input:obfuscate_flow#/methods/obfuscate_flow/args/$defs/FlowEntry/properties/cookie","method_result:deobfuscate_flow#/methods/deobfuscate_flow/returns/$defs/FlowEntry/properties/cookie","method_result:obfuscate_flow#/methods/obfuscate_flow/returns/$defs/FlowEntry/properties/cookie","state#/fields/flows/field_type/json_schema/$defs/FlowEntry/properties/cookie"]},
"group#654790d187d33a39a99e558395a2fe33ce371b3eaddb9a57315e911fbe8bb014":{"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":930,"context":"infrastructure","ip":[0,1000],"pii":[20,990]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"time","source_fingerprint":"654790d187d33a39a99e558395a2fe33ce371b3eaddb9a57315e911fbe8bb014","st":[17,1000,3],"unstructured":"no","targets":["method_input:obfuscate_flow#/methods/obfuscate_flow/args/$defs/FlowEntry/properties/idle_timeout","method_result:deobfuscate_flow#/methods/deobfuscate_flow/returns/$defs/FlowEntry/properties/idle_timeout","method_result:obfuscate_flow#/methods/obfuscate_flow/returns/$defs/FlowEntry/properties/idle_timeout","state#/fields/flows/field_type/json_schema/$defs/FlowEntry/properties/idle_timeout"]},
"group#0202a3664b85492fa6c8095f0ff0686c77e7c116f096c4628ee909198368c8ae":{"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":920,"context":"infrastructure","ip":[0,1000],"pii":[20,990]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"time","source_fingerprint":"0202a3664b85492fa6c8095f0ff0686c77e7c116f096c4628ee909198368c8ae","st":[17,1000,3],"unstructured":"no","targets":["method_input:obfuscate_flow#/methods/obfuscate_flow/args/$defs/FlowEntry/properties/hard_timeout","method_result:deobfuscate_flow#/methods/deobfuscate_flow/returns/$defs/FlowEntry/properties/hard_timeout","method_result:obfuscate_flow#/methods/obfuscate_flow/returns/$defs/FlowEntry/properties/hard_timeout","state#/fields/flows/field_type/json_schema/$defs/FlowEntry/properties/hard_timeout"]},
"group#57588b901de5e124c1600829f2fb322724f35b5b4944e174ba966b548a56e43d":{"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":920,"context":"infrastructure","ip":[50,960],"pii":[170,830]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"57588b901de5e124c1600829f2fb322724f35b5b4944e174ba966b548a56e43d","st":[65,820,3],"unstructured":"yes","targets":["method_input:obfuscate_flow#/methods/obfuscate_flow/args/properties/flow"]},
"group#a9693b0ea4f5ffb53916a44c77dbcb3197ff0bf24fd9825a8983ef6919af1084":{"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":700,"context":"infrastructure","ip":[10,990],"pii":[40,960]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"a9693b0ea4f5ffb53916a44c77dbcb3197ff0bf24fd9825a8983ef6919af1084","st":[57,920,3],"unstructured":"yes","targets":["method_input:deobfuscate_flow#/methods/deobfuscate_flow/args/properties/flow_id"]},
"group#2974de9cdbe7671586c2886b63d0f07059ea8fef546d27a9ca2e578c52e10ef7":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":900,"context":"infrastructure","ip":[20,980],"pii":[40,960]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"2974de9cdbe7671586c2886b63d0f07059ea8fef546d27a9ca2e578c52e10ef7","st":[57,430,3],"unstructured":"yes","targets":["method_result:deobfuscate_flow#/methods/deobfuscate_flow/returns/$defs/ObfuscationRecord/properties/bridge","method_result:obfuscate_flow#/methods/obfuscate_flow/returns/$defs/ObfuscationRecord/properties/bridge","state#/fields/flows/field_type/json_schema/$defs/ObfuscationRecord/properties/bridge"]},
"group#d62b1328b46f8a1755dc10f17a7fc69f7541dad5a2e62feaba52fbba070fe193":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":900,"context":"infrastructure","ip":[70,940],"pii":[100,910]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"d62b1328b46f8a1755dc10f17a7fc69f7541dad5a2e62feaba52fbba070fe193","st":[65,890,3],"unstructured":"yes","targets":["method_result:deobfuscate_flow#/methods/deobfuscate_flow/returns/$defs/ObfuscationRecord/properties/flow","method_result:obfuscate_flow#/methods/obfuscate_flow/returns/$defs/ObfuscationRecord/properties/flow","state#/fields/flows/field_type/json_schema/$defs/ObfuscationRecord/properties/flow"]},
"group#22c82a296b7f904c90db15b79afa7ebb26cf51ea1f7d4a17ecddfef47738cc3d":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":900,"context":"infrastructure","ip":[0,1000],"pii":[20,990]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"time","source_fingerprint":"22c82a296b7f904c90db15b79afa7ebb26cf51ea1f7d4a17ecddfef47738cc3d","st":[30,450,3],"unstructured":"no","targets":["method_result:deobfuscate_flow#/methods/deobfuscate_flow/returns/$defs/ObfuscationRecord/properties/ttl","method_result:obfuscate_flow#/methods/obfuscate_flow/returns/$defs/ObfuscationRecord/properties/ttl","state#/fields/flows/field_type/json_schema/$defs/ObfuscationRecord/properties/ttl"]},
"group#718f894726f8e821a7475029d138f2debe62d7d3bd8d853e9672df0aa55f897b":{"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":620,"context":"infrastructure","ip":[50,960],"pii":[40,960]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"718f894726f8e821a7475029d138f2debe62d7d3bd8d853e9672df0aa55f897b","st":[65,280,3],"unstructured":"yes","targets":["state#/fields/flows"]},
"group#8f2121659659a052736a768e01fbbce17e14ec3dc88a89a1bc3cd1040792995f":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":830,"context":"code_schema","ip":[50,960],"pii":[40,970]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"container","source_fingerprint":"8f2121659659a052736a768e01fbbce17e14ec3dc88a89a1bc3cd1040792995f","st":[65,470,3],"unstructured":"unresolved","targets":["state#/fields/flows/field_type/json_schema"]},
"group#182e13fe4654507c8e57bd7cf26c1f4ac28a652947ea48b6dda01d7da7ab0aea":{"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":710,"context":"code_schema","ip":[30,970],"pii":[20,980]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"182e13fe4654507c8e57bd7cf26c1f4ac28a652947ea48b6dda01d7da7ab0aea","st":[65,650,3],"unstructured":"no","targets":["method_input:obfuscate_flow#/methods/obfuscate_flow/args/$defs/FlowAction","method_result:deobfuscate_flow#/methods/deobfuscate_flow/returns/$defs/FlowAction","method_result:obfuscate_flow#/methods/obfuscate_flow/returns/$defs/FlowAction","state#/fields/flows/field_type/json_schema/$defs/FlowAction"]},
"group#3af9de8b97baecfd6e3a25328f417ea658c9b27f119e30d928d40246bf91c4eb":{"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":440,"context":"code_schema","ip":[20,980],"pii":[20,980]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"3af9de8b97baecfd6e3a25328f417ea658c9b27f119e30d928d40246bf91c4eb","st":[65,1000,2],"unstructured":"no","targets":["method_input:obfuscate_flow#/methods/obfuscate_flow/args/$defs/FlowAction/oneOf/0","method_result:deobfuscate_flow#/methods/deobfuscate_flow/returns/$defs/FlowAction/oneOf/0","method_result:obfuscate_flow#/methods/obfuscate_flow/returns/$defs/FlowAction/oneOf/0","state#/fields/flows/field_type/json_schema/$defs/FlowAction/oneOf/0"]},
"group#e5b90a0a378587835d91ee306240ba8b0b9478651b5192a67a689bd0c1e702b6":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":610,"context":"code_schema","ip":[20,990],"pii":[20,980]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"e5b90a0a378587835d91ee306240ba8b0b9478651b5192a67a689bd0c1e702b6","st":[58,1000,2],"unstructured":"no","targets":["method_input:obfuscate_flow#/methods/obfuscate_flow/args/$defs/FlowAction/oneOf/0/additionalProperties","method_result:deobfuscate_flow#/methods/deobfuscate_flow/returns/$defs/FlowAction/oneOf/0/additionalProperties","method_result:obfuscate_flow#/methods/obfuscate_flow/returns/$defs/FlowAction/oneOf/0/additionalProperties","state#/fields/flows/field_type/json_schema/$defs/FlowAction/oneOf/0/additionalProperties"]},
"group#08a789ad14583155d87b1c71e4ce4edaf4176702e0a6842e286096fd7f8a4d2f":{"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":700,"context":"infrastructure","ip":[10,990],"pii":[20,990]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"08a789ad14583155d87b1c71e4ce4edaf4176702e0a6842e286096fd7f8a4d2f","st":[50,850,3],"unstructured":"yes","targets":["method_input:obfuscate_flow#/methods/obfuscate_flow/args/$defs/FlowAction/oneOf/0/properties/port","method_result:deobfuscate_flow#/methods/deobfuscate_flow/returns/$defs/FlowAction/oneOf/0/properties/port","method_result:obfuscate_flow#/methods/obfuscate_flow/returns/$defs/FlowAction/oneOf/0/properties/port","state#/fields/flows/field_type/json_schema/$defs/FlowAction/oneOf/0/properties/port"]},
"group#315ca6c664bde51a2b281a08181e8ad7ded9755e4d73af9b4df603db51a0c66b":{"direct_pii":"unresolved","domain":"software","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":410,"context":"infrastructure","ip":[10,990],"pii":[20,990]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"action","source_fingerprint":"315ca6c664bde51a2b281a08181e8ad7ded9755e4d73af9b4df603db51a0c66b","st":[19,940,3],"unstructured":"yes","targets":["method_input:obfuscate_flow#/methods/obfuscate_flow/args/$defs/FlowAction/oneOf/0/properties/type","method_result:deobfuscate_flow#/methods/deobfuscate_flow/returns/$defs/FlowAction/oneOf/0/properties/type","method_result:obfuscate_flow#/methods/obfuscate_flow/returns/$defs/FlowAction/oneOf/0/properties/type","state#/fields/flows/field_type/json_schema/$defs/FlowAction/oneOf/0/properties/type"]},
"group#157fa8b81a9c00edfd6c2301181d41585a7cd01ae613b5d544b23ae85c4fd855":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":420,"context":"infrastructure","ip":[20,990],"pii":[20,980]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"action","source_fingerprint":"157fa8b81a9c00edfd6c2301181d41585a7cd01ae613b5d544b23ae85c4fd855","st":[65,1000,2],"unstructured":"no","targets":["method_input:obfuscate_flow#/methods/obfuscate_flow/args/$defs/FlowAction/oneOf/1","method_result:deobfuscate_flow#/methods/deobfuscate_flow/returns/$defs/FlowAction/oneOf/1","method_result:obfuscate_flow#/methods/obfuscate_flow/returns/$defs/FlowAction/oneOf/1","state#/fields/flows/field_type/json_schema/$defs/FlowAction/oneOf/1"]},
"group#7045175969f461c8a6abf2fd54935cce64756ef52d2597903dde0a1f7ec4c87d":{"direct_pii":"unresolved","domain":"software","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":660,"context":"code_schema","ip":[20,990],"pii":[10,990]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"7045175969f461c8a6abf2fd54935cce64756ef52d2597903dde0a1f7ec4c87d","st":[58,1000,2],"unstructured":"no","targets":["method_input:obfuscate_flow#/methods/obfuscate_flow/args/$defs/FlowAction/oneOf/1/additionalProperties","method_result:deobfuscate_flow#/methods/deobfuscate_flow/returns/$defs/FlowAction/oneOf/1/additionalProperties","method_result:obfuscate_flow#/methods/obfuscate_flow/returns/$defs/FlowAction/oneOf/1/additionalProperties","state#/fields/flows/field_type/json_schema/$defs/FlowAction/oneOf/1/additionalProperties"]},
"group#475c8ae465c1b4c76d94f5bfad0d8a6effa7dd096993f954a81d563f7fc41624":{"direct_pii":"unresolved","domain":"software","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":440,"context":"code_schema","ip":[10,990],"pii":[20,980]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"475c8ae465c1b4c76d94f5bfad0d8a6effa7dd096993f954a81d563f7fc41624","st":[30,700,3],"unstructured":"no","targets":["method_input:obfuscate_flow#/methods/obfuscate_flow/args/$defs/FlowAction/oneOf/1/properties/register","method_result:deobfuscate_flow#/methods/deobfuscate_flow/returns/$defs/FlowAction/oneOf/1/properties/register","method_result:obfuscate_flow#/methods/obfuscate_flow/returns/$defs/FlowAction/oneOf/1/properties/register","state#/fields/flows/field_type/json_schema/$defs/FlowAction/oneOf/1/properties/register"]},
"group#6322be35181dbed9330ea89abdc2e097bf5f21d8189d1858e2a3941fbcb56c76":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":310,"context":"infrastructure","ip":[10,990],"pii":[20,980]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"action","source_fingerprint":"6322be35181dbed9330ea89abdc2e097bf5f21d8189d1858e2a3941fbcb56c76","st":[19,920,3],"unstructured":"unresolved","targets":["method_input:obfuscate_flow#/methods/obfuscate_flow/args/$defs/FlowAction/oneOf/1/properties/type","method_result:deobfuscate_flow#/methods/deobfuscate_flow/returns/$defs/FlowAction/oneOf/1/properties/type","method_result:obfuscate_flow#/methods/obfuscate_flow/returns/$defs/FlowAction/oneOf/1/properties/type","state#/fields/flows/field_type/json_schema/$defs/FlowAction/oneOf/1/properties/type"]},
"group#46f9d9a807cbfea0a263c98f4f41d213101a9a4215d4e0169aca94ea4882b109":{"direct_pii":"unresolved","domain":"software","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":600,"context":"infrastructure","ip":[10,990],"pii":[30,970]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"content","source_fingerprint":"46f9d9a807cbfea0a263c98f4f41d213101a9a4215d4e0169aca94ea4882b109","st":[30,980,3],"unstructured":"no","targets":["method_input:obfuscate_flow#/methods/obfuscate_flow/args/$defs/FlowAction/oneOf/1/properties/value","method_result:deobfuscate_flow#/methods/deobfuscate_flow/returns/$defs/FlowAction/oneOf/1/properties/value","method_result:obfuscate_flow#/methods/obfuscate_flow/returns/$defs/FlowAction/oneOf/1/properties/value","state#/fields/flows/field_type/json_schema/$defs/FlowAction/oneOf/1/properties/value"]},
"group#f74ba72b46985e85bdae77f6a2c14c32355f726ad90094b2d40c51522d69f4ac":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":560,"context":"code_schema","ip":[20,980],"pii":[20,980]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"action","source_fingerprint":"f74ba72b46985e85bdae77f6a2c14c32355f726ad90094b2d40c51522d69f4ac","st":[65,1000,2],"unstructured":"no","targets":["method_input:obfuscate_flow#/methods/obfuscate_flow/args/$defs/FlowAction/oneOf/2","method_result:deobfuscate_flow#/methods/deobfuscate_flow/returns/$defs/FlowAction/oneOf/2","method_result:obfuscate_flow#/methods/obfuscate_flow/returns/$defs/FlowAction/oneOf/2","state#/fields/flows/field_type/json_schema/$defs/FlowAction/oneOf/2"]},
"group#87a187eb50c9d5f4eaaadb0cae49a5573436a1114a35f7c562d6fe1d31ca797f":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":690,"context":"code_schema","ip":[50,950],"pii":[340,670]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"87a187eb50c9d5f4eaaadb0cae49a5573436a1114a35f7c562d6fe1d31ca797f","st":[58,1000,2],"unstructured":"no","targets":["method_input:obfuscate_flow#/methods/obfuscate_flow/args/$defs/FlowAction/oneOf/2/additionalProperties","method_result:deobfuscate_flow#/methods/deobfuscate_flow/returns/$defs/FlowAction/oneOf/2/additionalProperties","method_result:obfuscate_flow#/methods/obfuscate_flow/returns/$defs/FlowAction/oneOf/2/additionalProperties","state#/fields/flows/field_type/json_schema/$defs/FlowAction/oneOf/2/additionalProperties"]},
"group#605bfea1cd4dde238356e211e8ccb79d00c51ec4e931543183c94ca7cd316070":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":500,"context":"infrastructure","ip":[20,980],"pii":[40,960]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"reference","source_fingerprint":"605bfea1cd4dde238356e211e8ccb79d00c51ec4e931543183c94ca7cd316070","st":[30,410,3],"unstructured":"no","targets":["method_input:obfuscate_flow#/methods/obfuscate_flow/args/$defs/FlowAction/oneOf/2/properties/table","method_result:deobfuscate_flow#/methods/deobfuscate_flow/returns/$defs/FlowAction/oneOf/2/properties/table","method_result:obfuscate_flow#/methods/obfuscate_flow/returns/$defs/FlowAction/oneOf/2/properties/table","state#/fields/flows/field_type/json_schema/$defs/FlowAction/oneOf/2/properties/table"]},
"group#bbdbe3b5d79a8f774d487680d3ca7756f8e40b06f3258e447bb79e55345705b8":{"direct_pii":"unresolved","domain":"software","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":370,"context":"code_schema","ip":[60,950],"pii":[130,880]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"action","source_fingerprint":"bbdbe3b5d79a8f774d487680d3ca7756f8e40b06f3258e447bb79e55345705b8","st":[19,940,3],"unstructured":"unresolved","targets":["method_input:obfuscate_flow#/methods/obfuscate_flow/args/$defs/FlowAction/oneOf/2/properties/type","method_result:deobfuscate_flow#/methods/deobfuscate_flow/returns/$defs/FlowAction/oneOf/2/properties/type","method_result:obfuscate_flow#/methods/obfuscate_flow/returns/$defs/FlowAction/oneOf/2/properties/type","state#/fields/flows/field_type/json_schema/$defs/FlowAction/oneOf/2/properties/type"]},
"group#32c1c5b756068112bb914225ef42813ea29d699f6a16ca5d259d31aa823e5d20":{"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":530,"context":"code_schema","ip":[100,910],"pii":[340,670]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"action","source_fingerprint":"32c1c5b756068112bb914225ef42813ea29d699f6a16ca5d259d31aa823e5d20","st":[65,1000,2],"unstructured":"yes","targets":["method_input:obfuscate_flow#/methods/obfuscate_flow/args/$defs/FlowAction/oneOf/3","method_result:deobfuscate_flow#/methods/deobfuscate_flow/returns/$defs/FlowAction/oneOf/3","method_result:obfuscate_flow#/methods/obfuscate_flow/returns/$defs/FlowAction/oneOf/3","state#/fields/flows/field_type/json_schema/$defs/FlowAction/oneOf/3"]},
"group#ad5e9af27ea9c0ecc2ed6b9971c47ef50a1b3c35b695e800078a9039d80cacbe":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":590,"context":"code_schema","ip":[40,970],"pii":[240,760]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"ad5e9af27ea9c0ecc2ed6b9971c47ef50a1b3c35b695e800078a9039d80cacbe","st":[58,1000,2],"unstructured":"no","targets":["method_input:obfuscate_flow#/methods/obfuscate_flow/args/$defs/FlowAction/oneOf/3/additionalProperties","method_result:deobfuscate_flow#/methods/deobfuscate_flow/returns/$defs/FlowAction/oneOf/3/additionalProperties","method_result:obfuscate_flow#/methods/obfuscate_flow/returns/$defs/FlowAction/oneOf/3/additionalProperties","state#/fields/flows/field_type/json_schema/$defs/FlowAction/oneOf/3/additionalProperties"]},
"group#e63441c8c443a9e50430ae2888dde9019bb754cb3a3c36999d78b4e7d002132f":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":610,"context":"infrastructure","ip":[90,920],"pii":[350,650]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"e63441c8c443a9e50430ae2888dde9019bb754cb3a3c36999d78b4e7d002132f","st":[66,410,3],"unstructured":"yes","targets":["method_input:obfuscate_flow#/methods/obfuscate_flow/args/$defs/FlowAction/oneOf/3/properties/field","method_result:deobfuscate_flow#/methods/deobfuscate_flow/returns/$defs/FlowAction/oneOf/3/properties/field","method_result:obfuscate_flow#/methods/obfuscate_flow/returns/$defs/FlowAction/oneOf/3/properties/field","state#/fields/flows/field_type/json_schema/$defs/FlowAction/oneOf/3/properties/field"]},
"group#c394d36e28c673457a89a68e39775f4d05404e297a5d66b070caba58f3bc39e0":{"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":400,"context":"infrastructure","ip":[40,970],"pii":[140,870]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"action","source_fingerprint":"c394d36e28c673457a89a68e39775f4d05404e297a5d66b070caba58f3bc39e0","st":[19,900,3],"unstructured":"yes","targets":["method_input:obfuscate_flow#/methods/obfuscate_flow/args/$defs/FlowAction/oneOf/3/properties/type","method_result:deobfuscate_flow#/methods/deobfuscate_flow/returns/$defs/FlowAction/oneOf/3/properties/type","method_result:obfuscate_flow#/methods/obfuscate_flow/returns/$defs/FlowAction/oneOf/3/properties/type","state#/fields/flows/field_type/json_schema/$defs/FlowAction/oneOf/3/properties/type"]},
"group#4ed5545b89f56327c376a14aff422d33d48d916e4363078c10a4aed2850f2130":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":700,"context":"infrastructure","ip":[110,900],"pii":[440,570]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"4ed5545b89f56327c376a14aff422d33d48d916e4363078c10a4aed2850f2130","st":[66,640,3],"unstructured":"yes","targets":["method_input:obfuscate_flow#/methods/obfuscate_flow/args/$defs/FlowAction/oneOf/3/properties/value","method_result:deobfuscate_flow#/methods/deobfuscate_flow/returns/$defs/FlowAction/oneOf/3/properties/value","method_result:obfuscate_flow#/methods/obfuscate_flow/returns/$defs/FlowAction/oneOf/3/properties/value","state#/fields/flows/field_type/json_schema/$defs/FlowAction/oneOf/3/properties/value"]},
"group#fe9dbdec88e0e0f5a2398961f213a400401369e23ca3fc82affe08aba22bf3fc":{"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":430,"context":"code_schema","ip":[40,970],"pii":[110,900]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"action","source_fingerprint":"fe9dbdec88e0e0f5a2398961f213a400401369e23ca3fc82affe08aba22bf3fc","st":[65,1000,2],"unstructured":"no","targets":["method_input:obfuscate_flow#/methods/obfuscate_flow/args/$defs/FlowAction/oneOf/4","method_result:deobfuscate_flow#/methods/deobfuscate_flow/returns/$defs/FlowAction/oneOf/4","method_result:obfuscate_flow#/methods/obfuscate_flow/returns/$defs/FlowAction/oneOf/4","state#/fields/flows/field_type/json_schema/$defs/FlowAction/oneOf/4"]},
"group#85c8c62afb6a81c33907b0706a777093da4a826192a47d63d786c31de009e02e":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":680,"context":"code_schema","ip":[60,940],"pii":[100,900]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"85c8c62afb6a81c33907b0706a777093da4a826192a47d63d786c31de009e02e","st":[58,1000,2],"unstructured":"no","targets":["method_input:obfuscate_flow#/methods/obfuscate_flow/args/$defs/FlowAction/oneOf/4/additionalProperties","method_result:deobfuscate_flow#/methods/deobfuscate_flow/returns/$defs/FlowAction/oneOf/4/additionalProperties","method_result:obfuscate_flow#/methods/obfuscate_flow/returns/$defs/FlowAction/oneOf/4/additionalProperties","state#/fields/flows/field_type/json_schema/$defs/FlowAction/oneOf/4/additionalProperties"]},
"group#644b548720906a35aa82f0d9436df50ab2d53ddc69840bfa2a51edeecf75bf57":{"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":340,"context":"infrastructure","ip":[20,980],"pii":[70,940]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"action","source_fingerprint":"644b548720906a35aa82f0d9436df50ab2d53ddc69840bfa2a51edeecf75bf57","st":[19,960,3],"unstructured":"yes","targets":["method_input:obfuscate_flow#/methods/obfuscate_flow/args/$defs/FlowAction/oneOf/4/properties/type","method_result:deobfuscate_flow#/methods/deobfuscate_flow/returns/$defs/FlowAction/oneOf/4/properties/type","method_result:obfuscate_flow#/methods/obfuscate_flow/returns/$defs/FlowAction/oneOf/4/properties/type","state#/fields/flows/field_type/json_schema/$defs/FlowAction/oneOf/4/properties/type"]},
"group#deec5f504397925886b94b5fce1e203396eaedab1043a4f081e11c57f61df4c1":{"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":510,"context":"code_schema","ip":[20,990],"pii":[50,960]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"action","source_fingerprint":"deec5f504397925886b94b5fce1e203396eaedab1043a4f081e11c57f61df4c1","st":[65,1000,2],"unstructured":"no","targets":["method_input:obfuscate_flow#/methods/obfuscate_flow/args/$defs/FlowAction/oneOf/5","method_result:deobfuscate_flow#/methods/deobfuscate_flow/returns/$defs/FlowAction/oneOf/5","method_result:obfuscate_flow#/methods/obfuscate_flow/returns/$defs/FlowAction/oneOf/5","state#/fields/flows/field_type/json_schema/$defs/FlowAction/oneOf/5"]},
"group#4b6d69a40eabd20c29765327e9b0602dc0ea2f100839a4fda73fd8d1457b3ca7":{"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":620,"context":"code_schema","ip":[30,980],"pii":[70,940]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"container","source_fingerprint":"4b6d69a40eabd20c29765327e9b0602dc0ea2f100839a4fda73fd8d1457b3ca7","st":[58,1000,2],"unstructured":"no","targets":["method_input:obfuscate_flow#/methods/obfuscate_flow/args/$defs/FlowAction/oneOf/5/additionalProperties","method_result:deobfuscate_flow#/methods/deobfuscate_flow/returns/$defs/FlowAction/oneOf/5/additionalProperties","method_result:obfuscate_flow#/methods/obfuscate_flow/returns/$defs/FlowAction/oneOf/5/additionalProperties","state#/fields/flows/field_type/json_schema/$defs/FlowAction/oneOf/5/additionalProperties"]},
"group#d497c0439e5f474d54958bad6c6f2890c8070c09b7d1aa758176ce256ef51321":{"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":420,"context":"infrastructure","ip":[20,980],"pii":[60,950]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"action","source_fingerprint":"d497c0439e5f474d54958bad6c6f2890c8070c09b7d1aa758176ce256ef51321","st":[19,980,3],"unstructured":"yes","targets":["method_input:obfuscate_flow#/methods/obfuscate_flow/args/$defs/FlowAction/oneOf/5/properties/type","method_result:deobfuscate_flow#/methods/deobfuscate_flow/returns/$defs/FlowAction/oneOf/5/properties/type","method_result:obfuscate_flow#/methods/obfuscate_flow/returns/$defs/FlowAction/oneOf/5/properties/type","state#/fields/flows/field_type/json_schema/$defs/FlowAction/oneOf/5/properties/type"]},
"group#2b2089945a2f500fb1de79d2430b76b1e4a5457684c8e1285ec03d3b8edb5df1":{"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":530,"context":"infrastructure","ip":[20,980],"pii":[60,950]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"action","source_fingerprint":"2b2089945a2f500fb1de79d2430b76b1e4a5457684c8e1285ec03d3b8edb5df1","st":[65,1000,2],"unstructured":"unresolved","targets":["method_input:obfuscate_flow#/methods/obfuscate_flow/args/$defs/FlowAction/oneOf/6","method_result:deobfuscate_flow#/methods/deobfuscate_flow/returns/$defs/FlowAction/oneOf/6","method_result:obfuscate_flow#/methods/obfuscate_flow/returns/$defs/FlowAction/oneOf/6","state#/fields/flows/field_type/json_schema/$defs/FlowAction/oneOf/6"]},
"group#fe7ce3853019a896dff83b75351ac60166dc259fe1d16c139932b11b310c53d3":{"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":640,"context":"code_schema","ip":[20,980],"pii":[50,950]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"fe7ce3853019a896dff83b75351ac60166dc259fe1d16c139932b11b310c53d3","st":[58,1000,2],"unstructured":"no","targets":["method_input:obfuscate_flow#/methods/obfuscate_flow/args/$defs/FlowAction/oneOf/6/additionalProperties","method_result:deobfuscate_flow#/methods/deobfuscate_flow/returns/$defs/FlowAction/oneOf/6/additionalProperties","method_result:obfuscate_flow#/methods/obfuscate_flow/returns/$defs/FlowAction/oneOf/6/additionalProperties","state#/fields/flows/field_type/json_schema/$defs/FlowAction/oneOf/6/additionalProperties"]},
"group#3a0bc487411f9e01714a3711d614976de90005b530f1f010332ba38734a1c9ed":{"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":590,"context":"infrastructure","ip":[10,1000],"pii":[20,980]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"3a0bc487411f9e01714a3711d614976de90005b530f1f010332ba38734a1c9ed","st":[62,900,3],"unstructured":"no","targets":["method_input:obfuscate_flow#/methods/obfuscate_flow/args/$defs/FlowAction/oneOf/6/properties/max_len","method_result:deobfuscate_flow#/methods/deobfuscate_flow/returns/$defs/FlowAction/oneOf/6/properties/max_len","method_result:obfuscate_flow#/methods/obfuscate_flow/returns/$defs/FlowAction/oneOf/6/properties/max_len","state#/fields/flows/field_type/json_schema/$defs/FlowAction/oneOf/6/properties/max_len"]},
"group#cedc1d6282172e9334984d0ee2d04e84e0b9329029bd86efe6e5be6e7459174d":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":460,"context":"infrastructure","ip":[20,990],"pii":[40,970]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"action","source_fingerprint":"cedc1d6282172e9334984d0ee2d04e84e0b9329029bd86efe6e5be6e7459174d","st":[19,970,3],"unstructured":"yes","targets":["method_input:obfuscate_flow#/methods/obfuscate_flow/args/$defs/FlowAction/oneOf/6/properties/type","method_result:deobfuscate_flow#/methods/deobfuscate_flow/returns/$defs/FlowAction/oneOf/6/properties/type","method_result:obfuscate_flow#/methods/obfuscate_flow/returns/$defs/FlowAction/oneOf/6/properties/type","state#/fields/flows/field_type/json_schema/$defs/FlowAction/oneOf/6/properties/type"]},
"group#b1f9170f2e93bcabb6479514e54523e7c27733f94f839c78de2a7f066f9a037c":{"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":530,"context":"infrastructure","ip":[20,990],"pii":[200,800]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"action","source_fingerprint":"b1f9170f2e93bcabb6479514e54523e7c27733f94f839c78de2a7f066f9a037c","st":[65,1000,2],"unstructured":"no","targets":["method_input:obfuscate_flow#/methods/obfuscate_flow/args/$defs/FlowAction/oneOf/7","method_result:deobfuscate_flow#/methods/deobfuscate_flow/returns/$defs/FlowAction/oneOf/7","method_result:obfuscate_flow#/methods/obfuscate_flow/returns/$defs/FlowAction/oneOf/7","state#/fields/flows/field_type/json_schema/$defs/FlowAction/oneOf/7"]},
"group#61d9b63bf7e4dac0b813e2df53a4ae83a6f6f3174d39f408ebd30c069a115e1d":{"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":380,"context":"code_schema","ip":[20,980],"pii":[80,930]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"61d9b63bf7e4dac0b813e2df53a4ae83a6f6f3174d39f408ebd30c069a115e1d","st":[58,1000,2],"unstructured":"no","targets":["method_input:obfuscate_flow#/methods/obfuscate_flow/args/$defs/FlowAction/oneOf/7/additionalProperties","method_result:deobfuscate_flow#/methods/deobfuscate_flow/returns/$defs/FlowAction/oneOf/7/additionalProperties","method_result:obfuscate_flow#/methods/obfuscate_flow/returns/$defs/FlowAction/oneOf/7/additionalProperties","state#/fields/flows/field_type/json_schema/$defs/FlowAction/oneOf/7/additionalProperties"]},
"group#d72a10e3319685ddf2a2b61e1a940accd1e234e4c580b5ef58eba10159b1c638":{"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":810,"context":"infrastructure","ip":[10,990],"pii":[630,530]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"d72a10e3319685ddf2a2b61e1a940accd1e234e4c580b5ef58eba10159b1c638","st":[31,980,3],"unstructured":"yes","targets":["method_input:obfuscate_flow#/methods/obfuscate_flow/args/$defs/FlowAction/oneOf/7/properties/ip","method_result:deobfuscate_flow#/methods/deobfuscate_flow/returns/$defs/FlowAction/oneOf/7/properties/ip","method_result:obfuscate_flow#/methods/obfuscate_flow/returns/$defs/FlowAction/oneOf/7/properties/ip","state#/fields/flows/field_type/json_schema/$defs/FlowAction/oneOf/7/properties/ip"]},
"group#73783b1b53e0bf98784322b575c36be1e13df3b4ab4ee9451daf7cf8d711aa1f":{"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":810,"context":"infrastructure","ip":[10,990],"pii":[560,450]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"73783b1b53e0bf98784322b575c36be1e13df3b4ab4ee9451daf7cf8d711aa1f","st":[34,1000,3],"unstructured":"yes","targets":["method_input:obfuscate_flow#/methods/obfuscate_flow/args/$defs/FlowAction/oneOf/7/properties/mac","method_result:deobfuscate_flow#/methods/deobfuscate_flow/returns/$defs/FlowAction/oneOf/7/properties/mac","method_result:obfuscate_flow#/methods/obfuscate_flow/returns/$defs/FlowAction/oneOf/7/properties/mac","state#/fields/flows/field_type/json_schema/$defs/FlowAction/oneOf/7/properties/mac"]},
"group#578339681a16353373e89b1deddf6d745fdfdc60f92116b0c9a07cdc4ebe26bf":{"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":620,"context":"infrastructure","ip":[10,990],"pii":[70,940]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"action","source_fingerprint":"578339681a16353373e89b1deddf6d745fdfdc60f92116b0c9a07cdc4ebe26bf","st":[19,960,3],"unstructured":"yes","targets":["method_input:obfuscate_flow#/methods/obfuscate_flow/args/$defs/FlowAction/oneOf/7/properties/type","method_result:deobfuscate_flow#/methods/deobfuscate_flow/returns/$defs/FlowAction/oneOf/7/properties/type","method_result:obfuscate_flow#/methods/obfuscate_flow/returns/$defs/FlowAction/oneOf/7/properties/type","state#/fields/flows/field_type/json_schema/$defs/FlowAction/oneOf/7/properties/type"]},
"group#4c33ae891ec4478a60d741460946e0a57c360060e06ec3e1b1ff058fe2f9a4bc":{"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":570,"context":"code_schema","ip":[30,980],"pii":[130,890]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"container","source_fingerprint":"4c33ae891ec4478a60d741460946e0a57c360060e06ec3e1b1ff058fe2f9a4bc","st":[65,950,3],"unstructured":"unresolved","targets":["method_input:obfuscate_flow#/methods/obfuscate_flow/args/$defs/FlowEntry","method_result:deobfuscate_flow#/methods/deobfuscate_flow/returns/$defs/FlowEntry","method_result:obfuscate_flow#/methods/obfuscate_flow/returns/$defs/FlowEntry","state#/fields/flows/field_type/json_schema/$defs/FlowEntry"]},
"group#c9c832331dff98e771a0806958d0c8aa51d9d2f2b66ca4c7bb65349a51853abf":{"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":620,"context":"code_schema","ip":[20,980],"pii":[70,930]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"c9c832331dff98e771a0806958d0c8aa51d9d2f2b66ca4c7bb65349a51853abf","st":[58,1000,2],"unstructured":"no","targets":["method_input:obfuscate_flow#/methods/obfuscate_flow/args/$defs/FlowEntry/additionalProperties","method_result:deobfuscate_flow#/methods/deobfuscate_flow/returns/$defs/FlowEntry/additionalProperties","method_result:obfuscate_flow#/methods/obfuscate_flow/returns/$defs/FlowEntry/additionalProperties","state#/fields/flows/field_type/json_schema/$defs/FlowEntry/additionalProperties"]},
"group#ce1d81585e662b37bcc10e383ba4492a7a38968a7c1e15557c70408394d88bac":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":400,"context":"infrastructure","ip":[20,990],"pii":[70,940]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"ce1d81585e662b37bcc10e383ba4492a7a38968a7c1e15557c70408394d88bac","st":[59,1000,2],"unstructured":"yes","targets":["method_input:obfuscate_flow#/methods/obfuscate_flow/args/$defs/FlowEntry/properties/actions/items","method_result:deobfuscate_flow#/methods/deobfuscate_flow/returns/$defs/FlowEntry/properties/actions/items","method_result:obfuscate_flow#/methods/obfuscate_flow/returns/$defs/FlowEntry/properties/actions/items","state#/fields/flows/field_type/json_schema/$defs/FlowEntry/properties/actions/items"]},
"group#2ac7a23214ff78505785d8082c7165281030471749b26b8f0fb04e3fb5876d69":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":430,"context":"infrastructure","ip":[20,980],"pii":[290,710]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"2ac7a23214ff78505785d8082c7165281030471749b26b8f0fb04e3fb5876d69","st":[66,710,3],"unstructured":"yes","targets":["method_input:obfuscate_flow#/methods/obfuscate_flow/args/$defs/FlowEntry/properties/match_fields/additionalProperties","method_result:deobfuscate_flow#/methods/deobfuscate_flow/returns/$defs/FlowEntry/properties/match_fields/additionalProperties","method_result:obfuscate_flow#/methods/obfuscate_flow/returns/$defs/FlowEntry/properties/match_fields/additionalProperties","state#/fields/flows/field_type/json_schema/$defs/FlowEntry/properties/match_fields/additionalProperties"]},
"group#77209706e5d025efb0b61cb66b2498896720988233579d04f9f13d0a9138e5df":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":780,"context":"code_schema","ip":[30,970],"pii":[140,870]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"container","source_fingerprint":"77209706e5d025efb0b61cb66b2498896720988233579d04f9f13d0a9138e5df","st":[65,900,3],"unstructured":"yes","targets":["method_result:deobfuscate_flow#/methods/deobfuscate_flow/returns/$defs/ObfuscationRecord","method_result:obfuscate_flow#/methods/obfuscate_flow/returns/$defs/ObfuscationRecord","state#/fields/flows/field_type/json_schema/$defs/ObfuscationRecord"]},
"group#6952d2122666a564afa738c9899eeef7d514187bfbab65e5908ea3b4a3279ab3":{"direct_pii":"unresolved","domain":"software","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":500,"context":"code_schema","ip":[30,970],"pii":[60,950]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"6952d2122666a564afa738c9899eeef7d514187bfbab65e5908ea3b4a3279ab3","st":[59,1000,2],"unstructured":"yes","targets":["state#/fields/flows/field_type/json_schema/additionalProperties"]},
"group#011d7500bc662bfcfeb2c1dbfc76496a206cf9d7bf19107f3f55704b1d6f5a96":{"direct_pii":"unresolved","domain":"software","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":670,"context":"structural_metadata","ip":[0,1000],"pii":[10,990]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"011d7500bc662bfcfeb2c1dbfc76496a206cf9d7bf19107f3f55704b1d6f5a96","st":[76,870,3],"unstructured":"no","targets":["state#/fields/revision"]},
"group#ae62436720d9ad7dcfe26384287e3f695c57fb29af67a514a642075bf75d107b":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":760,"context":"code_schema","ip":[40,970],"pii":[30,970]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"container","source_fingerprint":"ae62436720d9ad7dcfe26384287e3f695c57fb29af67a514a642075bf75d107b","st":[65,1000,2],"unstructured":"yes","targets":["method_input:deobfuscate_flow#/methods/deobfuscate_flow/args"]},
"group#ce4b1fac707aadf7be7dfe1811227f8d989a7f76e0f236036553814f9bd667b2":{"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":740,"context":"infrastructure","ip":[10,990],"pii":[40,960]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"ce4b1fac707aadf7be7dfe1811227f8d989a7f76e0f236036553814f9bd667b2","st":[57,620,3],"unstructured":"yes","targets":["method_input:deobfuscate_flow#/methods/deobfuscate_flow/args/properties/bridge"]},
"group#a6dd33dd2bdac472d2d37dab993f7f7bc9bce0ea0c80299764588eed95abb7be":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":330,"context":"infrastructure","ip":[10,1000],"pii":[20,990]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"a6dd33dd2bdac472d2d37dab993f7f7bc9bce0ea0c80299764588eed95abb7be","st":[76,760,3],"unstructured":"no","targets":["method_input:deobfuscate_flow#/methods/deobfuscate_flow/args/properties/expected_revision"]},
"group#1c53cdb415b0a392855e1b6424a0a96303d753767fee0135c8f2f57295bd08c5":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":580,"context":"code_schema","ip":[20,980],"pii":[50,950]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"container","source_fingerprint":"1c53cdb415b0a392855e1b6424a0a96303d753767fee0135c8f2f57295bd08c5","st":[65,1000,2],"unstructured":"yes","targets":["method_result:deobfuscate_flow#/methods/deobfuscate_flow/returns"]},
"group#0aeacb6c41ca313ed8b9199720d6334c750fc855f06969629b0854b2d9e89e93":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":400,"context":"infrastructure","ip":[10,990],"pii":[30,980]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"0aeacb6c41ca313ed8b9199720d6334c750fc855f06969629b0854b2d9e89e93","st":[57,810,3],"unstructured":"yes","targets":["method_result:deobfuscate_flow#/methods/deobfuscate_flow/returns/properties/flow_id"]},
"group#6ac5df5ed3bc534ae174f28077f03fbd2a1dc860c0157643ced807235f575336":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":630,"context":"infrastructure","ip":[0,1000],"pii":[10,990]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"6ac5df5ed3bc534ae174f28077f03fbd2a1dc860c0157643ced807235f575336","st":[1,1000,3],"unstructured":"no","targets":["method_result:deobfuscate_flow#/methods/deobfuscate_flow/returns/properties/installed"]},
"group#a574aa7dc4ee4f8af9400541a6a6a80cffba01e62df39f0d31726287fc0034ec":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":480,"context":"infrastructure","ip":[20,980],"pii":[80,920]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"a574aa7dc4ee4f8af9400541a6a6a80cffba01e62df39f0d31726287fc0034ec","st":[65,510,3],"unstructured":"yes","targets":["method_result:deobfuscate_flow#/methods/deobfuscate_flow/returns/properties/record"]},
"group#622ab118a2bdbba1edcb1d089e67304bc3a8fed59dbcf452de67f70cff30975e":{"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":310,"context":"structural_metadata","ip":[0,1000],"pii":[10,990]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"622ab118a2bdbba1edcb1d089e67304bc3a8fed59dbcf452de67f70cff30975e","st":[76,910,3],"unstructured":"no","targets":["method_result:deobfuscate_flow#/methods/deobfuscate_flow/returns/properties/revision"]},
"group#801beca9e848270c3b8fa5493e1ea241783f2ea6955931a3c0ba28eac4813a7a":{"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":590,"context":"code_schema","ip":[30,970],"pii":[50,950]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"container","source_fingerprint":"801beca9e848270c3b8fa5493e1ea241783f2ea6955931a3c0ba28eac4813a7a","st":[65,1000,2],"unstructured":"yes","targets":["method_input:obfuscate_flow#/methods/obfuscate_flow/args"]},
"group#aa81f209f874bd0f59d745753b793e8ce2c67663b6dd2a320d940f32d51195dc":{"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":700,"context":"infrastructure","ip":[10,990],"pii":[50,960]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"aa81f209f874bd0f59d745753b793e8ce2c67663b6dd2a320d940f32d51195dc","st":[57,550,3],"unstructured":"yes","targets":["method_input:obfuscate_flow#/methods/obfuscate_flow/args/properties/bridge"]},
"group#0f2c2f93eb4dec1936f7a0707b5ff7bd73686ef1920b9ff35ce1f8208df5add8":{"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":400,"context":"infrastructure","ip":[10,1000],"pii":[20,990]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"0f2c2f93eb4dec1936f7a0707b5ff7bd73686ef1920b9ff35ce1f8208df5add8","st":[76,850,3],"unstructured":"no","targets":["method_input:obfuscate_flow#/methods/obfuscate_flow/args/properties/expected_revision"]},
"group#85b407492d4e8573a45990b13d655c6b0ba606efa45d4bb377552d20f7584d2e":{"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":830,"context":"infrastructure","ip":[0,1000],"pii":[10,990]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"time","source_fingerprint":"85b407492d4e8573a45990b13d655c6b0ba606efa45d4bb377552d20f7584d2e","st":[17,740,3],"unstructured":"no","targets":["method_input:obfuscate_flow#/methods/obfuscate_flow/args/properties/ttl"]},
"group#9fcbe4f9b79f1b698d680ad8f80962f85f6e6d3759b9732c99c6a144a99f0105":{"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":580,"context":"code_schema","ip":[30,980],"pii":[70,930]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"container","source_fingerprint":"9fcbe4f9b79f1b698d680ad8f80962f85f6e6d3759b9732c99c6a144a99f0105","st":[65,1000,2],"unstructured":"yes","targets":["method_result:obfuscate_flow#/methods/obfuscate_flow/returns"]},
"group#f43dbefc7937707bc80196b70fa9726daedc3293f93d4507c8c1b3314c837df6":{"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":430,"context":"infrastructure","ip":[20,990],"pii":[50,960]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"f43dbefc7937707bc80196b70fa9726daedc3293f93d4507c8c1b3314c837df6","st":[57,890,3],"unstructured":"yes","targets":["method_result:obfuscate_flow#/methods/obfuscate_flow/returns/properties/flow_id"]},
"group#a483f05db942db7f3a1a7cef241e99e8c5708ed1d04d132dd6b16ba8c23a72e0":{"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":530,"context":"infrastructure","ip":[10,1000],"pii":[20,990]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"outcome","source_fingerprint":"a483f05db942db7f3a1a7cef241e99e8c5708ed1d04d132dd6b16ba8c23a72e0","st":[1,1000,3],"unstructured":"no","targets":["method_result:obfuscate_flow#/methods/obfuscate_flow/returns/properties/installed"]},
"group#226cfba68cc00da729655067d6c02fb88ba2910fe77c75237c24936041a90e19":{"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":460,"context":"infrastructure","ip":[60,950],"pii":[210,800]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"reference","source_fingerprint":"226cfba68cc00da729655067d6c02fb88ba2910fe77c75237c24936041a90e19","st":[65,710,3],"unstructured":"yes","targets":["method_result:obfuscate_flow#/methods/obfuscate_flow/returns/properties/record"]},
"group#c1b9c7b834d52a78272b59fe5fa5978c4afe456310a2b9b2e798ca52c7a2152b":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":320,"context":"structural_metadata","ip":[10,990],"pii":[20,990]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"c1b9c7b834d52a78272b59fe5fa5978c4afe456310a2b9b2e798ca52c7a2152b","st":[76,890,3],"unstructured":"no","targets":["method_result:obfuscate_flow#/methods/obfuscate_flow/returns/properties/revision"]}
}"####,
    }
}
// End source-owned Jev field context.
