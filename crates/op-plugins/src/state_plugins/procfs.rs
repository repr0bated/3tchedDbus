//! Procfs state plugin.
//!
//! This turns procfs-derived host state into a `PluginSchema`-backed plugin so
//! JSON rendering, D-Bus projection, and tool generation all consume the same
//! schema authority instead of ad-hoc `/proc` tools.

use anyhow::{Result, bail};
use async_trait::async_trait;
use op_state::{
    ApplyResult, Checkpoint, DiffMetadata, PluginCapabilities, StateAction, StateDiff, StatePlugin,
};
use op_state_store::PluginSchema;
use serde::{Deserialize, Serialize};
use simd_json::OwnedValue as Value;
use sysinfo::{CpuRefreshKind, Networks, Pid, ProcessRefreshKind, System};

/// Runtime procfs state, derived from `/proc` files.
#[derive(Debug, Clone, Default, Serialize, Deserialize, schemars::JsonSchema)]
#[schemars(
    extend("x-oscal-subid" = "sch.software.plugin.procfs.schema@v2"),
    extend("x-immutable-paths" = [
        "/memory",
        "/loadavg",
        "/uptime",
        "/cpuinfo",
        "/stat",
        "/net_dev",
        "/mounts",
        "/kernel",
        "/vmstat",
        "/diskstats"
    ])
)]
#[schemars(extend("x-oscal-category" = "service"))]
pub struct ProcfsState {
    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"compute","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":1000,"context":"infrastructure","ip":[0,1000],"pii":[40,960]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"b711d7573c08ac821ac4351d3c983f1b5e6af40afd51116c2eeb5b81b877edcc","st":[65,840,3],"unstructured":"yes","semantic_type_hint":"structured_record"} */ /// Parsed /proc/meminfo values.
    #[serde(default)]
    #[schemars(
        description = "Parsed /proc/meminfo values.",
        extend("readOnly" = true),
        extend("x-oscal-subid" = "obs.service.procfs.memory.query@v2")
    )]
    pub memory: MemInfo,
    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":1000,"context":"infrastructure","ip":[0,1000],"pii":[30,980]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"d50b64a75b5c1ffdf31d8580250a22146ee51348e70f39883ed025c8af06c44b","st":[65,820,3],"unstructured":"unresolved","semantic_type_hint":"structured_record"} */ /// Parsed /proc/loadavg values.
    #[serde(default)]
    #[schemars(
        description = "Parsed /proc/loadavg values.",
        extend("readOnly" = true),
        extend("x-oscal-subid" = "obs.service.procfs.loadavg.query@v1")
    )]
    pub loadavg: LoadAvg,
    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":990,"context":"infrastructure","ip":[0,1000],"pii":[40,970]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"08bf27d6f429b72452744cbafaae8b7313cc14c7f3b409cf4d9fb4e4a81990fe","st":[65,860,3],"unstructured":"yes","semantic_type_hint":"structured_record"} */ /// Parsed /proc/uptime values.
    #[serde(default)]
    #[schemars(
        description = "Parsed /proc/uptime values.",
        extend("readOnly" = true),
        extend("x-oscal-subid" = "obs.service.procfs.uptime.query@v1")
    )]
    pub uptime: Uptime,
    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"compute","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":1000,"context":"infrastructure","ip":[0,1000],"pii":[30,980]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"observed_state","source_fingerprint":"5ca71b6726739adcc5528b4bb4bb6f151d85aa1214000e32c5697e8d3f493bb7","st":[70,580,3],"unstructured":"yes","semantic_type_hint":"unknown"} */ /// Parsed CPU inventory from /proc/cpuinfo.
    #[serde(default)]
    #[schemars(
        description = "Parsed CPU inventory from /proc/cpuinfo.",
        with = "serde_json::Value",
        extend("readOnly" = true),
        extend("x-oscal-subid" = "obs.service.procfs.cpuinfo.query@v1")
    )]
    pub cpuinfo: Value,
    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"compute","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":1000,"context":"infrastructure","ip":[0,1000],"pii":[40,950]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"fd06b3f928db8ac11a49bbffe6f7fd599b2ad8e3eb2773ca0bf891fcb5b8b045","st":[70,550,3],"unstructured":"yes","semantic_type_hint":"unknown"} */ /// Parsed /proc/stat values.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[schemars(
        description = "Parsed /proc/stat values.",
        with = "serde_json::Value",
        extend("readOnly" = true),
        extend("x-oscal-subid" = "obs.service.procfs.stat.query@v1")
    )]
    pub stat: Option<Value>,
    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":1000,"context":"infrastructure","ip":[0,1000],"pii":[60,950]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"a0202d33dd4bb6ed53affdaf9d66ec3e82a252c8cb51411389e2dbf1804dd77d","st":[65,670,3],"unstructured":"yes","semantic_type_hint":"structured_record"} */ /// Parsed /proc/net/dev counters.
    #[serde(default)]
    #[schemars(
        description = "Parsed /proc/net/dev counters.",
        extend("readOnly" = true),
        extend("x-oscal-subid" = "obs.service.procfs.net-dev.query@v1")
    )]
    pub net_dev: NetDev,
    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"storage","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":1000,"context":"infrastructure","ip":[0,1000],"pii":[110,890]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"observed_state","source_fingerprint":"4c759aa24dce8458076482bcb202144c3c95a9eab06c60bd587f1671444baab9","st":[3,990,3],"unstructured":"yes","semantic_type_hint":"collection"} */ /// Parsed /proc/mounts entries.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[schemars(
        description = "Parsed /proc/mounts entries.",
        extend("readOnly" = true),
        extend("x-oscal-subid" = "obs.service.procfs.mounts.query@v1")
    )]
    pub mounts: Option<Vec<MountEntry>>,
    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":1000,"context":"infrastructure","ip":[0,1000],"pii":[50,930]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"7cd28a259c0eeb8c679888c4798340624ac4729a578a58220fe56811f13b9ef0","st":[76,880,3],"unstructured":"yes","semantic_type_hint":"version"} */ /// Kernel version from /proc/version.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[schemars(
        description = "Kernel version from /proc/version.",
        with = "serde_json::Value",
        extend("readOnly" = true),
        extend("x-oscal-subid" = "obs.service.procfs.kernel.query@v1")
    )]
    pub kernel: Option<Value>,
    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":1000,"context":"infrastructure","ip":[0,1000],"pii":[20,990]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"74004c115920f5cd26f8088167d9aad19ff745ab15459d32e8823ae1f17f5e8d","st":[70,530,3],"unstructured":"yes","semantic_type_hint":"unknown"} */ /// Parsed /proc/vmstat values.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[schemars(
        description = "Parsed /proc/vmstat values.",
        with = "serde_json::Value",
        extend("readOnly" = true),
        extend("x-oscal-subid" = "obs.service.procfs.vmstat.query@v1")
    )]
    pub vmstat: Option<Value>,
    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"storage","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":990,"context":"infrastructure","ip":[0,1000],"pii":[30,970]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"4343ef45fbcbe31c572ba0c240f893e29e8a91605af9f39f2f21141f3c00c959","st":[70,470,3],"unstructured":"yes","semantic_type_hint":"unknown"} */ /// Parsed /proc/diskstats rows.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[schemars(
        description = "Parsed /proc/diskstats rows.",
        with = "serde_json::Value",
        extend("readOnly" = true),
        extend("x-oscal-subid" = "obs.service.procfs.diskstats.query@v1")
    )]
    pub diskstats: Option<Value>,
}

/// Memory counters reported by the same native snapshot as method output.
#[derive(Debug, Clone, Default, Serialize, Deserialize, schemars::JsonSchema)]
pub struct MemInfo {
    pub total_kb: u64,
    pub available_kb: u64,
    pub used_kb: u64,
}

/// Load averages reported by the native system information provider.
#[derive(Debug, Clone, Default, Serialize, Deserialize, schemars::JsonSchema)]
pub struct LoadAvg {
    pub load1: f64,
    pub load5: f64,
    pub load15: f64,
}

/// Host uptime reported by the native system information provider.
#[derive(Debug, Clone, Default, Serialize, Deserialize, schemars::JsonSchema)]
pub struct Uptime {
    pub uptime_secs: u64,
}

/// Cumulative counters supported by `sysinfo` for one network interface.
#[derive(Debug, Clone, Default, Serialize, Deserialize, schemars::JsonSchema)]
pub struct NetDevInterface {
    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":930,"context":"infrastructure","ip":[0,1000],"pii":[70,950]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"3588bbe5bcb1f85bb019b2effb5eff0c1808d23bbe3545f9ced3e14e3ceb9ab7","st":[57,850,3],"unstructured":"yes","semantic_type_hint":"resource_identifier"} */ pub interface: String,
    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":970,"context":"infrastructure","ip":[0,1000],"pii":[20,980]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"measurement","source_fingerprint":"42d9813d1e2897317ec2f6e7b8afcd8199caea1ec0c1158b94847c2a82bb558c","st":[36,680,3],"unstructured":"no","semantic_type_hint":"measurement"} */ pub rx_bytes: u64,
    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":970,"context":"infrastructure","ip":[0,1000],"pii":[30,980]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"measurement","source_fingerprint":"b08bbb0454652bf5cd825a86b19eed20475e5a7bd5a7f575d53fa3a5ed0d5f25","st":[8,690,3],"unstructured":"no","semantic_type_hint":"count"} */ pub rx_packets: u64,
    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":990,"context":"infrastructure","ip":[0,1000],"pii":[20,990]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"measurement","source_fingerprint":"0064cef037aecce6939745e85c6b1b54da523d0b1ab5719c4a548b2dcb1075d8","st":[8,560,3],"unstructured":"no","semantic_type_hint":"unknown"} */ pub rx_errors: u64,
    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":980,"context":"infrastructure","ip":[0,1000],"pii":[20,980]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"measurement","source_fingerprint":"dbbea17dca04807b1d109f87d062cd5fc2dd72af5ecc9e86402d67b63f619645","st":[36,720,3],"unstructured":"no","semantic_type_hint":"measurement"} */ pub tx_bytes: u64,
    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":980,"context":"infrastructure","ip":[0,1000],"pii":[30,980]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"measurement","source_fingerprint":"9aae0884b70ceb35d6089bbac15f5fb6f1ea6b9b75304f1b8f1f26df89a2c1f8","st":[8,490,3],"unstructured":"no","semantic_type_hint":"unknown"} */ pub tx_packets: u64,
    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":980,"context":"infrastructure","ip":[0,1000],"pii":[10,990]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"measurement","source_fingerprint":"2255a4a7368101a72b862f647c19a1801670838e8b87b8a2fc829758508dca03","st":[8,500,3],"unstructured":"no","semantic_type_hint":"unknown"} */ pub tx_errors: u64,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize, schemars::JsonSchema)]
pub struct NetDev {
    pub interfaces: Vec<NetDevInterface>,
}

/// One mounted filesystem. This remains part of the projected state contract;
/// the retained method surface does not synthesize it from unsupported data.
#[derive(Debug, Clone, Default, Serialize, Deserialize, schemars::JsonSchema)]
pub struct MountEntry {
    pub device: String,
    pub mountpoint: String,
    pub fstype: String,
    pub options: String,
}

pub struct ProcfsPlugin;

impl ProcfsPlugin {
    pub fn new() -> Self {
        Self
    }
}

impl Default for ProcfsPlugin {
    fn default() -> Self {
        Self::new()
    }
}

#[async_trait]
impl StatePlugin for ProcfsPlugin {
    fn name(&self) -> &str {
        "procfs"
    }

    fn version(&self) -> &str {
        "2.0.0"
    }

    fn is_available(&self) -> bool {
        true
    }

    fn unavailable_reason(&self) -> String {
        "sysinfo native host snapshot unavailable".to_string()
    }

    fn schema(&self) -> Option<PluginSchema> {
        Some(procfs_schema().subsidiary(|capability| matches!(capability, "procfs.read")))
    }

    async fn calculate_diff(&self, current: &Value, desired: &Value) -> Result<StateDiff> {
        Ok(StateDiff {
            plugin: self.name().to_string(),
            actions: vec![StateAction::NoOp {
                resource: "procfs".to_string(),
            }],
            metadata: DiffMetadata {
                timestamp: chrono::Utc::now().timestamp(),
                current_hash: format!("{:x}", md5::compute(simd_json::to_string(current)?)),
                desired_hash: format!("{:x}", md5::compute(simd_json::to_string(desired)?)),
            },
        })
    }

    async fn apply_state(&self, _diff: &StateDiff) -> Result<ApplyResult> {
        Ok(ApplyResult {
            success: true,
            changes_applied: Vec::new(),
            errors: Vec::new(),
            checkpoint: None,
        })
    }

    async fn verify_state(&self, _desired: &Value) -> Result<bool> {
        Ok(true)
    }

    async fn create_checkpoint(&self) -> Result<Checkpoint> {
        Ok(Checkpoint {
            id: format!("procfs-{}", chrono::Utc::now().timestamp()),
            plugin: self.name().to_string(),
            timestamp: chrono::Utc::now().timestamp(),
            state_snapshot: simd_json::json!(null),
            backend_checkpoint: None,
        })
    }

    async fn rollback(&self, _checkpoint: &Checkpoint) -> Result<()> {
        Ok(())
    }

    fn capabilities(&self) -> PluginCapabilities {
        PluginCapabilities {
            supports_rollback: false,
            supports_checkpoints: true,
            supports_verification: true,
            atomic_operations: true,
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize, schemars::JsonSchema)]
pub struct ProcessSnapshot {
    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"compute","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":930,"context":"infrastructure","ip":[0,1000],"pii":[90,910]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"identifier","source_fingerprint":"05aabd81926c11478af187be32f3a59e35ec02437a3651a073eec51d1b4be692","st":[57,640,3],"unstructured":"unresolved","semantic_type_hint":"unknown"} */ pub pid: i32,
    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"compute","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":960,"context":"infrastructure","ip":[10,990],"pii":[160,850]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"67edb5f10eeddc3c0f829e9f757867402c9ac54ae5b474486c78e5cb778110c0","st":[66,850,3],"unstructured":"yes","semantic_type_hint":"text"} */ pub name: String,
    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"compute","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":990,"context":"infrastructure","ip":[0,1000],"pii":[20,990]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"measurement","source_fingerprint":"0368bf77c174b73e4e5f5302efd2f25dab05726d4f95ddcc9257f3b64ddf8c3b","st":[36,520,3],"unstructured":"no","semantic_type_hint":"unknown"} */ pub memory_bytes: u64,
    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"compute","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":970,"context":"infrastructure","ip":[0,1000],"pii":[20,980]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"measurement","source_fingerprint":"f5d60092df8c65b75251173dcb89c88c004fc3307b1e360eecd5a544771bd06f","st":[36,580,3],"unstructured":"unresolved","semantic_type_hint":"unknown"} */ pub virtual_memory_bytes: u64,
    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"compute","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":960,"context":"infrastructure","ip":[0,1000],"pii":[20,980]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"observed_state","source_fingerprint":"ee95c1ac04a6297d7b1e7535f57bbac9918a0f2d5789ff33729a9f6aaa31cc65","st":[64,960,1],"unstructured":"yes","semantic_type_hint":"status"} */ pub status: String,
}

#[derive(Debug, Clone, Serialize, Deserialize, schemars::JsonSchema)]
pub struct ListProcessesOutput {
    pub observed_at: String,
    pub processes: Vec<ProcessSnapshot>,
}

#[derive(Debug, Clone, Serialize, Deserialize, schemars::JsonSchema)]
pub struct GetProcessInfoOutput {
    pub observed_at: String,
    pub process: Option<ProcessSnapshot>,
}

#[derive(Debug, Clone, Serialize, Deserialize, schemars::JsonSchema)]
pub struct GetMeminfoOutput {
    pub observed_at: String,
    pub total_kb: u64,
    pub available_kb: u64,
    pub used_kb: u64,
}

#[derive(Debug, Clone, Serialize, Deserialize, schemars::JsonSchema)]
pub struct CpuSnapshot {
    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"compute","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":960,"context":"infrastructure","ip":[0,1000],"pii":[20,980]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"4c207a462e35f66751433cf1485f30c548ad839333ccbbe516cb1229510573c8","st":[66,900,3],"unstructured":"yes","semantic_type_hint":"text"} */ pub name: String,
    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"compute","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":1000,"context":"infrastructure","ip":[0,1000],"pii":[20,980]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"a044242ef5b48611978fdcd69d3b57d41c02c7790ded1792483cb5f803ce78c5","st":[43,580,3],"unstructured":"yes","semantic_type_hint":"unknown"} */ pub brand: Option<String>,
    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"compute","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":990,"context":"infrastructure","ip":[0,1000],"pii":[20,990]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"measurement","source_fingerprint":"767563bf6fc7854dbd77ef2dde716d494e5e94cd04e1a6dab68cb2371eadf05c","st":[36,990,3],"unstructured":"no","semantic_type_hint":"measurement"} */ pub frequency_mhz: Option<u64>,
}

#[derive(Debug, Clone, Serialize, Deserialize, schemars::JsonSchema)]
pub struct GetCpuinfoOutput {
    pub observed_at: String,
    pub cpus: Vec<CpuSnapshot>,
}

#[derive(Debug, Clone, Serialize, Deserialize, schemars::JsonSchema)]
pub struct GetLoadavgOutput {
    pub observed_at: String,
    pub load1: f64,
    pub load5: f64,
    pub load15: f64,
}

#[derive(Debug, Clone, Serialize, Deserialize, schemars::JsonSchema)]
pub struct GetUptimeOutput {
    pub observed_at: String,
    pub uptime_secs: u64,
}

#[derive(Debug, Clone, Serialize, Deserialize, schemars::JsonSchema)]
pub struct GetNetDevOutput {
    pub observed_at: String,
    pub interfaces: Vec<NetDevInterface>,
}

/// Method output paired with the complete state observed by the same native
/// snapshot. The caller commits `state` before returning `output`.
#[derive(Debug, Clone)]
pub struct ProcfsObservedDispatch {
    pub output: serde_json::Value,
    pub state: ProcfsState,
}

#[derive(Debug, Clone)]
struct ProcfsSnapshot {
    observed_at: String,
    processes: Vec<ProcessSnapshot>,
    total_memory_bytes: u64,
    available_memory_bytes: u64,
    cpus: Vec<CpuSnapshot>,
    loadavg: LoadAvg,
    uptime_secs: u64,
    interfaces: Vec<NetDevInterface>,
}

fn native_snapshot() -> Result<ProcfsSnapshot> {
    let mut system = System::new();
    system.refresh_memory();
    system.refresh_cpu_specifics(CpuRefreshKind::new().with_frequency());
    system.refresh_processes_specifics(ProcessRefreshKind::new().with_memory());
    let networks = Networks::new_with_refreshed_list();
    snapshot_from_native(
        chrono::Utc::now().to_rfc3339(),
        &system,
        &networks,
        System::load_average(),
        System::uptime(),
    )
}

fn snapshot_from_native(
    observed_at: String,
    system: &System,
    networks: &Networks,
    loadavg: sysinfo::LoadAvg,
    uptime_secs: u64,
) -> Result<ProcfsSnapshot> {
    let mut processes = system
        .processes()
        .iter()
        .map(|(pid, process)| process_snapshot(*pid, process))
        .collect::<Result<Vec<_>>>()?;
    processes.sort_unstable_by_key(|process| process.pid);

    let cpus = system
        .cpus()
        .iter()
        .map(|cpu| CpuSnapshot {
            name: cpu.name().to_string(),
            brand: nonempty(cpu.brand()),
            frequency_mhz: (cpu.frequency() > 0).then_some(cpu.frequency()),
        })
        .collect();

    let mut interfaces = networks
        .iter()
        .map(|(name, network)| NetDevInterface {
            interface: name.clone(),
            rx_bytes: network.total_received(),
            rx_packets: network.total_packets_received(),
            rx_errors: network.total_errors_on_received(),
            tx_bytes: network.total_transmitted(),
            tx_packets: network.total_packets_transmitted(),
            tx_errors: network.total_errors_on_transmitted(),
        })
        .collect::<Vec<_>>();
    interfaces.sort_unstable_by(|left, right| left.interface.cmp(&right.interface));

    Ok(ProcfsSnapshot {
        observed_at,
        processes,
        total_memory_bytes: system.total_memory(),
        available_memory_bytes: system.available_memory(),
        cpus,
        loadavg: LoadAvg {
            load1: loadavg.one,
            load5: loadavg.five,
            load15: loadavg.fifteen,
        },
        uptime_secs,
        interfaces,
    })
}

fn nonempty(value: &str) -> Option<String> {
    let value = value.trim();
    (!value.is_empty()).then(|| value.to_string())
}

fn process_snapshot(pid: Pid, process: &sysinfo::Process) -> Result<ProcessSnapshot> {
    Ok(ProcessSnapshot {
        pid: i32::try_from(pid.as_u32()).map_err(|_| anyhow::anyhow!("pid exceeds i32 range"))?,
        name: process.name().to_string(),
        memory_bytes: process.memory(),
        virtual_memory_bytes: process.virtual_memory(),
        status: process.status().to_string(),
    })
}

fn bytes_to_kib(bytes: u64) -> u64 {
    bytes / 1024
}

pub fn dispatch_procfs_method(method: &str, args: &serde_json::Value) -> Result<serde_json::Value> {
    Ok(dispatch_procfs_method_observed(method, args)?.output)
}

pub fn dispatch_procfs_method_observed(
    method: &str,
    args: &serde_json::Value,
) -> Result<ProcfsObservedDispatch> {
    dispatch_procfs_snapshot_observed(method, args, native_snapshot()?)
}

fn dispatch_procfs_snapshot(
    method: &str,
    args: &serde_json::Value,
    snapshot: ProcfsSnapshot,
) -> Result<serde_json::Value> {
    Ok(dispatch_procfs_snapshot_observed(method, args, snapshot)?.output)
}

fn dispatch_procfs_snapshot_observed(
    method: &str,
    args: &serde_json::Value,
    snapshot: ProcfsSnapshot,
) -> Result<ProcfsObservedDispatch> {
    validate_procfs_snapshot(&snapshot)?;
    let state = procfs_state_from_snapshot(&snapshot)?;
    let ProcfsSnapshot {
        observed_at,
        processes,
        total_memory_bytes,
        available_memory_bytes,
        cpus,
        loadavg,
        uptime_secs,
        interfaces,
    } = snapshot;

    let output = match method {
        "list_processes" => Ok::<_, anyhow::Error>(serde_json::to_value(ListProcessesOutput {
            observed_at,
            processes,
        })?),
        "get_process_info" => {
            let input: ProcessInfoInput = serde_json::from_value(args.clone())?;
            if input.pid < 0 {
                bail!("pid must be non-negative");
            }
            Ok(serde_json::to_value(GetProcessInfoOutput {
                observed_at,
                process: processes
                    .into_iter()
                    .find(|process| process.pid == input.pid),
            })?)
        }
        "get_meminfo" => Ok(serde_json::to_value(GetMeminfoOutput {
            observed_at,
            total_kb: bytes_to_kib(total_memory_bytes),
            available_kb: bytes_to_kib(available_memory_bytes),
            used_kb: bytes_to_kib(total_memory_bytes.saturating_sub(available_memory_bytes)),
        })?),
        "get_cpuinfo" => Ok(serde_json::to_value(GetCpuinfoOutput {
            observed_at,
            cpus,
        })?),
        "get_loadavg" => Ok(serde_json::to_value(GetLoadavgOutput {
            observed_at,
            load1: loadavg.load1,
            load5: loadavg.load5,
            load15: loadavg.load15,
        })?),
        "get_uptime" => Ok(serde_json::to_value(GetUptimeOutput {
            observed_at,
            uptime_secs,
        })?),
        "get_net_dev" => Ok(serde_json::to_value(GetNetDevOutput {
            observed_at,
            interfaces,
        })?),
        _ => bail!("unsupported procfs method: {method}"),
    }?;
    Ok(ProcfsObservedDispatch { output, state })
}

fn validate_procfs_snapshot(snapshot: &ProcfsSnapshot) -> Result<()> {
    if snapshot.total_memory_bytes == 0 {
        bail!("native procfs snapshot reported zero total memory");
    }
    if snapshot.available_memory_bytes > snapshot.total_memory_bytes {
        bail!("native procfs snapshot reported available memory greater than total memory");
    }
    if snapshot.cpus.is_empty() {
        bail!("native procfs snapshot reported no CPUs");
    }
    Ok(())
}

fn procfs_state_from_snapshot(snapshot: &ProcfsSnapshot) -> Result<ProcfsState> {
    let total_kb = bytes_to_kib(snapshot.total_memory_bytes);
    let available_kb = bytes_to_kib(snapshot.available_memory_bytes);
    Ok(ProcfsState {
        memory: MemInfo {
            total_kb,
            available_kb,
            used_kb: bytes_to_kib(
                snapshot
                    .total_memory_bytes
                    .saturating_sub(snapshot.available_memory_bytes),
            ),
        },
        loadavg: snapshot.loadavg.clone(),
        uptime: Uptime {
            uptime_secs: snapshot.uptime_secs,
        },
        cpuinfo: simd_json::serde::to_owned_value(&snapshot.cpus)?,
        stat: None,
        net_dev: NetDev {
            interfaces: snapshot.interfaces.clone(),
        },
        mounts: None,
        kernel: None,
        vmstat: None,
        diskstats: None,
    })
}

/// Procfs schema derived from the typed [`ProcfsState`] struct via schemars.
pub(crate) fn procfs_schema() -> PluginSchema {
    let root = serde_json::to_value(schemars::schema_for!(ProcfsState))
        .expect("schemars schema serializes to JSON");
    let mut schema = super::schemars_adapter::plugin_schema_from_json(
        "procfs",
        "2.0.0",
        "Read-only procfs host state projected through PluginSchema.",
        &root,
    );

    schema.methods.insert(
        "list_processes".to_string(),
        super::plugin_scaffold_helpers::method_decl_from_schemars_with_output::<
            super::plugin_scaffold_helpers::EmptyInput,
            ListProcessesOutput,
        >(
            "list_processes",
            op_state_store::SideEffect::Read,
            true,
            "procfs.read",
            "obs.service.procfs.process.list@v1",
        ),
    );
    schema.methods.insert(
        "get_process_info".to_string(),
        super::plugin_scaffold_helpers::method_decl_from_schemars_with_output::<
            ProcessInfoInput,
            GetProcessInfoOutput,
        >(
            "get_process_info",
            op_state_store::SideEffect::Read,
            true,
            "procfs.read",
            "obs.service.procfs.process.get@v1",
        ),
    );
    schema.methods.insert(
        "get_meminfo".to_string(),
        super::plugin_scaffold_helpers::method_decl_from_schemars_with_output::<
            super::plugin_scaffold_helpers::EmptyInput,
            GetMeminfoOutput,
        >(
            "get_meminfo",
            op_state_store::SideEffect::Read,
            true,
            "procfs.read",
            "obs.service.procfs.meminfo.get@v1",
        ),
    );
    schema.methods.insert(
        "get_cpuinfo".to_string(),
        super::plugin_scaffold_helpers::method_decl_from_schemars_with_output::<
            super::plugin_scaffold_helpers::EmptyInput,
            GetCpuinfoOutput,
        >(
            "get_cpuinfo",
            op_state_store::SideEffect::Read,
            true,
            "procfs.read",
            "obs.service.procfs.cpuinfo.get@v1",
        ),
    );
    schema.methods.insert(
        "get_loadavg".to_string(),
        super::plugin_scaffold_helpers::method_decl_from_schemars_with_output::<
            super::plugin_scaffold_helpers::EmptyInput,
            GetLoadavgOutput,
        >(
            "get_loadavg",
            op_state_store::SideEffect::Read,
            true,
            "procfs.read",
            "obs.service.procfs.loadavg.get@v1",
        ),
    );
    schema.methods.insert(
        "get_uptime".to_string(),
        super::plugin_scaffold_helpers::method_decl_from_schemars_with_output::<
            super::plugin_scaffold_helpers::EmptyInput,
            GetUptimeOutput,
        >(
            "get_uptime",
            op_state_store::SideEffect::Read,
            true,
            "procfs.read",
            "obs.service.procfs.uptime.get@v1",
        ),
    );
    schema.methods.insert(
        "get_net_dev".to_string(),
        super::plugin_scaffold_helpers::method_decl_from_schemars_with_output::<
            super::plugin_scaffold_helpers::EmptyInput,
            GetNetDevOutput,
        >(
            "get_net_dev",
            op_state_store::SideEffect::Read,
            true,
            "procfs.read",
            "obs.service.procfs.net-dev.get@v1",
        ),
    );

    schema.capabilities.insert(
        "procfs.read".to_string(),
        op_state_store::CapabilityDecl {
            id: "procfs.read".to_string(),
            description:
                "Grants: list_processes, get_process_info, get_meminfo, get_cpuinfo, get_loadavg, get_uptime, get_net_dev."
                    .to_string(),
        },
    );

    // Shared readers receive only bounded, typed host telemetry. Opaque
    // procfs documents, mount paths, process arguments, and open-ended maps
    // remain internal.
    schema.public_state.paths = vec![
        "/memory".to_string(),
        "/loadavg".to_string(),
        "/uptime".to_string(),
        "/net_dev".to_string(),
    ];

    schema
}

#[derive(Debug, Clone, serde::Serialize, serde::Deserialize, schemars::JsonSchema)]
pub struct ProcessInfoInput {
    pub pid: i32,
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::state_plugins::common::oscal::validate_subid;
    use serde_json::Value as JVal;

    fn fixture() -> ProcfsSnapshot {
        ProcfsSnapshot {
            observed_at: "2026-09-13T00:00:00Z".to_string(),
            processes: vec![ProcessSnapshot {
                pid: 42,
                name: "fixture-process".to_string(),
                memory_bytes: 4096,
                virtual_memory_bytes: 8192,
                status: "Run".to_string(),
            }],
            total_memory_bytes: 8193,
            available_memory_bytes: 2048,
            cpus: vec![CpuSnapshot {
                name: "cpu0".to_string(),
                brand: Some("fixture-cpu".to_string()),
                frequency_mhz: Some(3200),
            }],
            loadavg: LoadAvg {
                load1: 1.25,
                load5: 0.75,
                load15: 0.5,
            },
            uptime_secs: 1234,
            interfaces: vec![NetDevInterface {
                interface: "eth0".to_string(),
                rx_bytes: 10,
                rx_packets: 2,
                rx_errors: 1,
                tx_bytes: 20,
                tx_packets: 4,
                tx_errors: 3,
            }],
        }
    }

    fn collect_subids(value: &JVal, out: &mut Vec<String>) {
        if let Some(obj) = value.as_object() {
            if let Some(JVal::String(subid)) = obj.get("x-oscal-subid") {
                out.push(subid.clone());
            }
            for v in obj.values() {
                collect_subids(v, out);
            }
        }
        if let Some(arr) = value.as_array() {
            for v in arr {
                collect_subids(v, out);
            }
        }
    }

    #[test]
    fn all_subids_are_valid() {
        let root = serde_json::to_value(schemars::schema_for!(ProcfsState))
            .expect("schemars schema serializes to JSON");
        let mut subids = Vec::new();
        collect_subids(&root, &mut subids);
        assert!(!subids.is_empty(), "expected at least one subid");
        for subid in subids {
            assert!(validate_subid(&subid).is_ok(), "invalid subid: {subid}");
        }
    }

    #[test]
    fn all_seven_methods_dispatch_from_one_typed_fixture() {
        let empty = serde_json::json!({});

        let processes = dispatch_procfs_snapshot("list_processes", &empty, fixture()).unwrap();
        assert_eq!(processes["processes"][0]["pid"], 42);
        assert!(processes["processes"][0].get("command").is_none());

        let process = dispatch_procfs_snapshot(
            "get_process_info",
            &serde_json::json!({"pid": 42}),
            fixture(),
        )
        .unwrap();
        assert_eq!(process["process"]["name"], "fixture-process");

        let memory = dispatch_procfs_snapshot("get_meminfo", &empty, fixture()).unwrap();
        assert_eq!(memory["total_kb"], 8);
        assert_eq!(memory["available_kb"], 2);
        assert_eq!(memory["used_kb"], 6);

        let cpu = dispatch_procfs_snapshot("get_cpuinfo", &empty, fixture()).unwrap();
        assert_eq!(cpu["cpus"][0]["frequency_mhz"], 3200);

        let load = dispatch_procfs_snapshot("get_loadavg", &empty, fixture()).unwrap();
        assert_eq!(load["load1"], 1.25);

        let uptime = dispatch_procfs_snapshot("get_uptime", &empty, fixture()).unwrap();
        assert_eq!(uptime["uptime_secs"], 1234);

        let network = dispatch_procfs_snapshot("get_net_dev", &empty, fixture()).unwrap();
        assert_eq!(network["interfaces"][0]["rx_errors"], 1);
        assert!(network["interfaces"][0].get("rx_drop").is_none());
    }

    #[test]
    fn observed_dispatch_keeps_method_output_separate_from_plugin_state() {
        let receipt =
            dispatch_procfs_snapshot_observed("get_meminfo", &serde_json::json!({}), fixture())
                .unwrap();
        assert_eq!(receipt.output["total_kb"], 8);
        assert_eq!(receipt.state.memory.total_kb, 8);
        assert_eq!(receipt.state.memory.available_kb, 2);
        assert_eq!(receipt.state.memory.used_kb, 6);
        assert_eq!(receipt.state.net_dev.interfaces[0].interface, "eth0");

        let serialized = serde_json::to_value(&receipt.state).unwrap();
        for unobserved in ["stat", "mounts", "kernel", "vmstat", "diskstats"] {
            assert!(
                serialized.get(unobserved).is_none(),
                "{unobserved} must not be fabricated by the sysinfo snapshot"
            );
        }
        assert!(serialized.get("observed_at").is_none());
        assert!(serialized.get("processes").is_none());
    }

    #[test]
    fn actual_observed_state_projects_only_declared_public_telemetry() {
        let state = procfs_state_from_snapshot(&fixture()).unwrap();
        let state = simd_json::serde::to_owned_value(&state).unwrap();
        let projected = procfs_schema()
            .project_public_state(&state)
            .unwrap()
            .expect("procfs has an explicit public policy");
        let projected = serde_json::to_value(projected).unwrap();

        assert_eq!(projected["memory"]["total_kb"], 8);
        assert_eq!(projected["loadavg"]["load1"], 1.25);
        assert_eq!(projected["uptime"]["uptime_secs"], 1234);
        assert_eq!(projected["net_dev"]["interfaces"][0]["interface"], "eth0");
        assert!(projected.get("cpuinfo").is_none());
        assert!(projected.get("stat").is_none());
        assert!(projected.get("mounts").is_none());
    }

    #[test]
    fn process_lookup_rejects_invalid_pid_and_represents_missing_process() {
        assert!(
            dispatch_procfs_snapshot(
                "get_process_info",
                &serde_json::json!({"pid": -1}),
                fixture(),
            )
            .is_err()
        );
        assert!(
            dispatch_procfs_snapshot("get_process_info", &serde_json::json!({}), fixture(),)
                .is_err()
        );

        let missing = dispatch_procfs_snapshot(
            "get_process_info",
            &serde_json::json!({"pid": 404}),
            fixture(),
        )
        .unwrap();
        assert!(missing["process"].is_null());
    }

    #[test]
    fn invalid_native_snapshots_are_rejected_before_publication() {
        let mut zero_total = fixture();
        zero_total.total_memory_bytes = 0;
        assert!(
            dispatch_procfs_snapshot_observed("get_meminfo", &serde_json::json!({}), zero_total,)
                .is_err()
        );

        let mut impossible_available = fixture();
        impossible_available.available_memory_bytes = impossible_available.total_memory_bytes + 1;
        assert!(
            dispatch_procfs_snapshot_observed(
                "get_meminfo",
                &serde_json::json!({}),
                impossible_available,
            )
            .is_err()
        );

        let mut no_cpus = fixture();
        no_cpus.cpus.clear();
        assert!(
            dispatch_procfs_snapshot_observed("get_cpuinfo", &serde_json::json!({}), no_cpus,)
                .is_err()
        );

        let mut zero_available_and_frequency = fixture();
        zero_available_and_frequency.available_memory_bytes = 0;
        zero_available_and_frequency.cpus[0].frequency_mhz = None;
        assert!(
            dispatch_procfs_snapshot_observed(
                "get_cpuinfo",
                &serde_json::json!({}),
                zero_available_and_frequency,
            )
            .is_ok()
        );
    }

    #[test]
    fn schema_method_keys_match_declared_names() {
        let schema = procfs_schema();
        assert_eq!(schema.methods.len(), 7);
        for (key, method) in &schema.methods {
            assert_eq!(key, &method.name);
        }
    }

    #[test]
    fn native_bytes_are_converted_to_kibibytes_at_the_output_boundary() {
        assert_eq!(bytes_to_kib(2049), 2);
    }

    #[test]
    fn plugin_and_schema_versions_match_v2_memory_contract() {
        assert_eq!(ProcfsPlugin::new().version(), "2.0.0");
        assert_eq!(procfs_schema().version, "2.0.0");
    }
}

// Self-registration: the plugin registry discovers this via inventory
// (single source of the catalog; no central dispatch list).
inventory::submit! {
    crate::default_registry::PluginReg::new("procfs", |_ctx| std::sync::Arc::new(ProcfsPlugin::new()))
}

#[cfg(test)]
mod typed_field_tests {
    use super::procfs_schema;
    use op_state_store::FieldType;

    /// Untyped fields are why procfs rendered as `cpuinfo: any`, generated ten
    /// `google.protobuf.Value`s, and materialised an all-null projection.
    #[test]
    fn retyped_fields_are_no_longer_any() {
        let schema = procfs_schema();
        for name in ["loadavg", "uptime", "memory", "net_dev", "mounts"] {
            let f = schema.fields.get(name).expect("field present");
            assert!(
                !matches!(f.field_type, FieldType::Any),
                "{name} is still FieldType::Any"
            );
        }
    }

    #[test]
    fn loadavg_exposes_its_real_subfields() {
        let schema = procfs_schema();
        let FieldType::Object(fields) = &schema.fields["loadavg"].field_type else {
            panic!(
                "loadavg should be an object, got {:?}",
                schema.fields["loadavg"].field_type
            );
        };
        for (name, expected) in [
            ("load1", FieldType::Float),
            ("load5", FieldType::Float),
            ("load15", FieldType::Float),
        ] {
            let got = &fields
                .get(name)
                .unwrap_or_else(|| panic!("{name} missing"))
                .field_type;
            assert_eq!(*got, expected, "{name} typed as {got:?}");
        }
    }

    #[test]
    fn uptime_exposes_the_supported_integer_seconds() {
        let schema = procfs_schema();
        let FieldType::Object(fields) = &schema.fields["uptime"].field_type else {
            panic!("uptime should be an object");
        };
        assert_eq!(fields["uptime_secs"].field_type, FieldType::Integer);
        assert_eq!(fields.len(), 1);
    }
}

#[cfg(test)]
mod collection_field_tests {
    use super::procfs_schema;
    use op_state_store::FieldType;

    #[test]
    fn mounts_is_an_array_of_typed_rows() {
        let schema = procfs_schema();
        let FieldType::Array(item) = &schema.fields["mounts"].field_type else {
            panic!(
                "mounts should be an array, got {:?}",
                schema.fields["mounts"].field_type
            );
        };
        let FieldType::Object(cols) = item.as_ref() else {
            panic!("mount rows should be objects, got {item:?}");
        };
        for c in ["device", "mountpoint", "fstype", "options"] {
            assert_eq!(cols[c].field_type, FieldType::String, "{c}");
        }
    }

    #[test]
    fn net_dev_counters_are_integers_not_strings() {
        // num_or_str typed these by whatever the value happened to look like;
        // a counter that reads 0 must not be a different type from one at 10^9.
        let schema = procfs_schema();
        let FieldType::Object(top) = &schema.fields["net_dev"].field_type else {
            panic!("net_dev should be an object");
        };
        let FieldType::Array(item) = &top["interfaces"].field_type else {
            panic!("interfaces should be an array");
        };
        let FieldType::Object(cols) = item.as_ref() else {
            panic!("interface rows should be objects");
        };
        assert_eq!(cols["interface"].field_type, FieldType::String);
        for c in [
            "rx_bytes",
            "rx_packets",
            "rx_errors",
            "tx_bytes",
            "tx_packets",
            "tx_errors",
        ] {
            assert_eq!(cols[c].field_type, FieldType::Integer, "{c}");
        }
    }
}

// Source-owned Jev field context. Candidate classifications require review.
inventory::submit! {
    op_blob::field_context::PluginFieldContexts {
        plugin_id: "procfs",
        contract_sha256: "66d79a9e22c7edf29485a608693f181ee1e8cc3d5ffbbc1c7f34011161396918",
        annotations_json: r####"{
"group#b711d7573c08ac821ac4351d3c983f1b5e6af40afd51116c2eeb5b81b877edcc":{"direct_pii":"unresolved","domain":"compute","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":1000,"context":"infrastructure","ip":[0,1000],"pii":[40,960]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"b711d7573c08ac821ac4351d3c983f1b5e6af40afd51116c2eeb5b81b877edcc","st":[65,840,3],"unstructured":"yes","targets":["state#/fields/memory"]},
"group#d50b64a75b5c1ffdf31d8580250a22146ee51348e70f39883ed025c8af06c44b":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":1000,"context":"infrastructure","ip":[0,1000],"pii":[30,980]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"d50b64a75b5c1ffdf31d8580250a22146ee51348e70f39883ed025c8af06c44b","st":[65,820,3],"unstructured":"unresolved","targets":["state#/fields/loadavg"]},
"group#08bf27d6f429b72452744cbafaae8b7313cc14c7f3b409cf4d9fb4e4a81990fe":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":990,"context":"infrastructure","ip":[0,1000],"pii":[40,970]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"08bf27d6f429b72452744cbafaae8b7313cc14c7f3b409cf4d9fb4e4a81990fe","st":[65,860,3],"unstructured":"yes","targets":["state#/fields/uptime"]},
"group#5ca71b6726739adcc5528b4bb4bb6f151d85aa1214000e32c5697e8d3f493bb7":{"direct_pii":"unresolved","domain":"compute","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":1000,"context":"infrastructure","ip":[0,1000],"pii":[30,980]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"observed_state","source_fingerprint":"5ca71b6726739adcc5528b4bb4bb6f151d85aa1214000e32c5697e8d3f493bb7","st":[70,580,3],"unstructured":"yes","targets":["state#/fields/cpuinfo"]},
"group#fd06b3f928db8ac11a49bbffe6f7fd599b2ad8e3eb2773ca0bf891fcb5b8b045":{"direct_pii":"unresolved","domain":"compute","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":1000,"context":"infrastructure","ip":[0,1000],"pii":[40,950]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"fd06b3f928db8ac11a49bbffe6f7fd599b2ad8e3eb2773ca0bf891fcb5b8b045","st":[70,550,3],"unstructured":"yes","targets":["state#/fields/stat"]},
"group#a0202d33dd4bb6ed53affdaf9d66ec3e82a252c8cb51411389e2dbf1804dd77d":{"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":1000,"context":"infrastructure","ip":[0,1000],"pii":[60,950]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"a0202d33dd4bb6ed53affdaf9d66ec3e82a252c8cb51411389e2dbf1804dd77d","st":[65,670,3],"unstructured":"yes","targets":["state#/fields/net_dev"]},
"group#4c759aa24dce8458076482bcb202144c3c95a9eab06c60bd587f1671444baab9":{"direct_pii":"unresolved","domain":"storage","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":1000,"context":"infrastructure","ip":[0,1000],"pii":[110,890]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"observed_state","source_fingerprint":"4c759aa24dce8458076482bcb202144c3c95a9eab06c60bd587f1671444baab9","st":[3,990,3],"unstructured":"yes","targets":["state#/fields/mounts"]},
"group#7cd28a259c0eeb8c679888c4798340624ac4729a578a58220fe56811f13b9ef0":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":1000,"context":"infrastructure","ip":[0,1000],"pii":[50,930]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"7cd28a259c0eeb8c679888c4798340624ac4729a578a58220fe56811f13b9ef0","st":[76,880,3],"unstructured":"yes","targets":["state#/fields/kernel"]},
"group#74004c115920f5cd26f8088167d9aad19ff745ab15459d32e8823ae1f17f5e8d":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":1000,"context":"infrastructure","ip":[0,1000],"pii":[20,990]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"74004c115920f5cd26f8088167d9aad19ff745ab15459d32e8823ae1f17f5e8d","st":[70,530,3],"unstructured":"yes","targets":["state#/fields/vmstat"]},
"group#4343ef45fbcbe31c572ba0c240f893e29e8a91605af9f39f2f21141f3c00c959":{"direct_pii":"unresolved","domain":"storage","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":990,"context":"infrastructure","ip":[0,1000],"pii":[30,970]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"4343ef45fbcbe31c572ba0c240f893e29e8a91605af9f39f2f21141f3c00c959","st":[70,470,3],"unstructured":"yes","targets":["state#/fields/diskstats"]},
"group#3588bbe5bcb1f85bb019b2effb5eff0c1808d23bbe3545f9ced3e14e3ceb9ab7":{"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":930,"context":"infrastructure","ip":[0,1000],"pii":[70,950]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"3588bbe5bcb1f85bb019b2effb5eff0c1808d23bbe3545f9ced3e14e3ceb9ab7","st":[57,850,3],"unstructured":"yes","targets":["method_result:get_net_dev#/methods/get_net_dev/returns/$defs/NetDevInterface/properties/interface"]},
"group#42d9813d1e2897317ec2f6e7b8afcd8199caea1ec0c1158b94847c2a82bb558c":{"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":970,"context":"infrastructure","ip":[0,1000],"pii":[20,980]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"measurement","source_fingerprint":"42d9813d1e2897317ec2f6e7b8afcd8199caea1ec0c1158b94847c2a82bb558c","st":[36,680,3],"unstructured":"no","targets":["method_result:get_net_dev#/methods/get_net_dev/returns/$defs/NetDevInterface/properties/rx_bytes"]},
"group#b08bbb0454652bf5cd825a86b19eed20475e5a7bd5a7f575d53fa3a5ed0d5f25":{"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":970,"context":"infrastructure","ip":[0,1000],"pii":[30,980]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"measurement","source_fingerprint":"b08bbb0454652bf5cd825a86b19eed20475e5a7bd5a7f575d53fa3a5ed0d5f25","st":[8,690,3],"unstructured":"no","targets":["method_result:get_net_dev#/methods/get_net_dev/returns/$defs/NetDevInterface/properties/rx_packets"]},
"group#0064cef037aecce6939745e85c6b1b54da523d0b1ab5719c4a548b2dcb1075d8":{"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":990,"context":"infrastructure","ip":[0,1000],"pii":[20,990]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"measurement","source_fingerprint":"0064cef037aecce6939745e85c6b1b54da523d0b1ab5719c4a548b2dcb1075d8","st":[8,560,3],"unstructured":"no","targets":["method_result:get_net_dev#/methods/get_net_dev/returns/$defs/NetDevInterface/properties/rx_errors"]},
"group#dbbea17dca04807b1d109f87d062cd5fc2dd72af5ecc9e86402d67b63f619645":{"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":980,"context":"infrastructure","ip":[0,1000],"pii":[20,980]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"measurement","source_fingerprint":"dbbea17dca04807b1d109f87d062cd5fc2dd72af5ecc9e86402d67b63f619645","st":[36,720,3],"unstructured":"no","targets":["method_result:get_net_dev#/methods/get_net_dev/returns/$defs/NetDevInterface/properties/tx_bytes"]},
"group#9aae0884b70ceb35d6089bbac15f5fb6f1ea6b9b75304f1b8f1f26df89a2c1f8":{"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":980,"context":"infrastructure","ip":[0,1000],"pii":[30,980]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"measurement","source_fingerprint":"9aae0884b70ceb35d6089bbac15f5fb6f1ea6b9b75304f1b8f1f26df89a2c1f8","st":[8,490,3],"unstructured":"no","targets":["method_result:get_net_dev#/methods/get_net_dev/returns/$defs/NetDevInterface/properties/tx_packets"]},
"group#2255a4a7368101a72b862f647c19a1801670838e8b87b8a2fc829758508dca03":{"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":980,"context":"infrastructure","ip":[0,1000],"pii":[10,990]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"measurement","source_fingerprint":"2255a4a7368101a72b862f647c19a1801670838e8b87b8a2fc829758508dca03","st":[8,500,3],"unstructured":"no","targets":["method_result:get_net_dev#/methods/get_net_dev/returns/$defs/NetDevInterface/properties/tx_errors"]},
"group#05aabd81926c11478af187be32f3a59e35ec02437a3651a073eec51d1b4be692":{"direct_pii":"unresolved","domain":"compute","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":930,"context":"infrastructure","ip":[0,1000],"pii":[90,910]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"identifier","source_fingerprint":"05aabd81926c11478af187be32f3a59e35ec02437a3651a073eec51d1b4be692","st":[57,640,3],"unstructured":"unresolved","targets":["method_result:get_process_info#/methods/get_process_info/returns/$defs/ProcessSnapshot/properties/pid","method_result:list_processes#/methods/list_processes/returns/$defs/ProcessSnapshot/properties/pid"]},
"group#67edb5f10eeddc3c0f829e9f757867402c9ac54ae5b474486c78e5cb778110c0":{"direct_pii":"unresolved","domain":"compute","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":960,"context":"infrastructure","ip":[10,990],"pii":[160,850]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"67edb5f10eeddc3c0f829e9f757867402c9ac54ae5b474486c78e5cb778110c0","st":[66,850,3],"unstructured":"yes","targets":["method_result:get_process_info#/methods/get_process_info/returns/$defs/ProcessSnapshot/properties/name","method_result:list_processes#/methods/list_processes/returns/$defs/ProcessSnapshot/properties/name"]},
"group#0368bf77c174b73e4e5f5302efd2f25dab05726d4f95ddcc9257f3b64ddf8c3b":{"direct_pii":"unresolved","domain":"compute","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":990,"context":"infrastructure","ip":[0,1000],"pii":[20,990]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"measurement","source_fingerprint":"0368bf77c174b73e4e5f5302efd2f25dab05726d4f95ddcc9257f3b64ddf8c3b","st":[36,520,3],"unstructured":"no","targets":["method_result:get_process_info#/methods/get_process_info/returns/$defs/ProcessSnapshot/properties/memory_bytes","method_result:list_processes#/methods/list_processes/returns/$defs/ProcessSnapshot/properties/memory_bytes"]},
"group#f5d60092df8c65b75251173dcb89c88c004fc3307b1e360eecd5a544771bd06f":{"direct_pii":"unresolved","domain":"compute","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":970,"context":"infrastructure","ip":[0,1000],"pii":[20,980]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"measurement","source_fingerprint":"f5d60092df8c65b75251173dcb89c88c004fc3307b1e360eecd5a544771bd06f","st":[36,580,3],"unstructured":"unresolved","targets":["method_result:get_process_info#/methods/get_process_info/returns/$defs/ProcessSnapshot/properties/virtual_memory_bytes","method_result:list_processes#/methods/list_processes/returns/$defs/ProcessSnapshot/properties/virtual_memory_bytes"]},
"group#ee95c1ac04a6297d7b1e7535f57bbac9918a0f2d5789ff33729a9f6aaa31cc65":{"direct_pii":"unresolved","domain":"compute","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":960,"context":"infrastructure","ip":[0,1000],"pii":[20,980]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"observed_state","source_fingerprint":"ee95c1ac04a6297d7b1e7535f57bbac9918a0f2d5789ff33729a9f6aaa31cc65","st":[64,960,1],"unstructured":"yes","targets":["method_result:get_process_info#/methods/get_process_info/returns/$defs/ProcessSnapshot/properties/status","method_result:list_processes#/methods/list_processes/returns/$defs/ProcessSnapshot/properties/status"]},
"group#4c207a462e35f66751433cf1485f30c548ad839333ccbbe516cb1229510573c8":{"direct_pii":"unresolved","domain":"compute","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":960,"context":"infrastructure","ip":[0,1000],"pii":[20,980]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"4c207a462e35f66751433cf1485f30c548ad839333ccbbe516cb1229510573c8","st":[66,900,3],"unstructured":"yes","targets":["method_result:get_cpuinfo#/methods/get_cpuinfo/returns/$defs/CpuSnapshot/properties/name"]},
"group#a044242ef5b48611978fdcd69d3b57d41c02c7790ded1792483cb5f803ce78c5":{"direct_pii":"unresolved","domain":"compute","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":1000,"context":"infrastructure","ip":[0,1000],"pii":[20,980]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"a044242ef5b48611978fdcd69d3b57d41c02c7790ded1792483cb5f803ce78c5","st":[43,580,3],"unstructured":"yes","targets":["method_result:get_cpuinfo#/methods/get_cpuinfo/returns/$defs/CpuSnapshot/properties/brand"]},
"group#767563bf6fc7854dbd77ef2dde716d494e5e94cd04e1a6dab68cb2371eadf05c":{"direct_pii":"unresolved","domain":"compute","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":990,"context":"infrastructure","ip":[0,1000],"pii":[20,990]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"measurement","source_fingerprint":"767563bf6fc7854dbd77ef2dde716d494e5e94cd04e1a6dab68cb2371eadf05c","st":[36,990,3],"unstructured":"no","targets":["method_result:get_cpuinfo#/methods/get_cpuinfo/returns/$defs/CpuSnapshot/properties/frequency_mhz"]},
"group#4bacdb55668ca385b440684f7e894842969a2dfda2aaf07a14babd723649648f":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":980,"context":"infrastructure","ip":[0,1000],"pii":[10,990]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"4bacdb55668ca385b440684f7e894842969a2dfda2aaf07a14babd723649648f","st":[36,890,3],"unstructured":"no","targets":["state#/fields/loadavg/field_type/object/load1"]},
"group#bc0bc3c82698a7dc54850ad237511a4dd3a3a525327ae7778ffc34dcb2c32b63":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":990,"context":"infrastructure","ip":[0,1000],"pii":[10,990]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"measurement","source_fingerprint":"bc0bc3c82698a7dc54850ad237511a4dd3a3a525327ae7778ffc34dcb2c32b63","st":[36,990,3],"unstructured":"no","targets":["state#/fields/loadavg/field_type/object/load15"]},
"group#81eaece4e8bd20b233851741661f1aae0e928908dcdeb5037927ab1556181250":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":980,"context":"infrastructure","ip":[0,1000],"pii":[10,990]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"81eaece4e8bd20b233851741661f1aae0e928908dcdeb5037927ab1556181250","st":[36,900,3],"unstructured":"no","targets":["state#/fields/loadavg/field_type/object/load5"]},
"group#66b376c64f21e0cfce9853ac51af5cc1dfca4fa26f6eb175b2a0de6dda286b4a":{"direct_pii":"unresolved","domain":"compute","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":990,"context":"infrastructure","ip":[0,1000],"pii":[10,990]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"measurement","source_fingerprint":"66b376c64f21e0cfce9853ac51af5cc1dfca4fa26f6eb175b2a0de6dda286b4a","st":[36,690,3],"unstructured":"no","targets":["state#/fields/memory/field_type/object/available_kb"]},
"group#91efc797981d26e4618d5fb0bdefa5494622185f21ba0679198b7f39e5b58e2f":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":990,"context":"infrastructure","ip":[0,1000],"pii":[10,990]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"91efc797981d26e4618d5fb0bdefa5494622185f21ba0679198b7f39e5b58e2f","st":[62,650,3],"unstructured":"no","targets":["state#/fields/memory/field_type/object/total_kb"]},
"group#a2cdd638e4254d9a26c36f65994f0ed52a7ecc74cdf7770d40bf423d08661a14":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":990,"context":"infrastructure","ip":[0,1000],"pii":[10,990]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"a2cdd638e4254d9a26c36f65994f0ed52a7ecc74cdf7770d40bf423d08661a14","st":[62,570,3],"unstructured":"unresolved","targets":["state#/fields/memory/field_type/object/used_kb"]},
"group#b4e12cbfb26280a3611d746abb9dbdb5fadb4d7ae8c47aa0b7315619188c555b":{"direct_pii":"unresolved","domain":"storage","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":900,"context":"infrastructure","ip":[0,1000],"pii":[40,960]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"container","source_fingerprint":"b4e12cbfb26280a3611d746abb9dbdb5fadb4d7ae8c47aa0b7315619188c555b","st":[3,620,3],"unstructured":"yes","targets":["state#/fields/mounts/field_type/array"]},
"group#7f78f68d2e62c4674f4c205d6b5b6c4df956792a6c414b6dba6459211e991767":{"direct_pii":"unresolved","domain":"storage","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":990,"context":"infrastructure","ip":[0,1000],"pii":[50,960]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"7f78f68d2e62c4674f4c205d6b5b6c4df956792a6c414b6dba6459211e991767","st":[57,490,3],"unstructured":"yes","targets":["state#/fields/mounts/field_type/array/object/device"]},
"group#375598cd1bfa81e8aded9e83c3956482444c9d324c923fb44eeb120471309845":{"direct_pii":"unresolved","domain":"storage","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":990,"context":"infrastructure","ip":[0,1000],"pii":[20,980]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"375598cd1bfa81e8aded9e83c3956482444c9d324c923fb44eeb120471309845","st":[66,720,3],"unstructured":"yes","targets":["state#/fields/mounts/field_type/array/object/fstype"]},
"group#0a85cc40293eba73b39b296f780b7d06675456a9b0c25f229fba7adf41e9a330":{"direct_pii":"unresolved","domain":"storage","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":990,"context":"infrastructure","ip":[0,1000],"pii":[110,900]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"0a85cc40293eba73b39b296f780b7d06675456a9b0c25f229fba7adf41e9a330","st":[22,980,3],"unstructured":"yes","targets":["state#/fields/mounts/field_type/array/object/mountpoint"]},
"group#14247994fe623aa359a300cbfeab26081f1fb24c8c4c1f7988695a5007885082":{"direct_pii":"unresolved","domain":"storage","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":990,"context":"infrastructure","ip":[0,1000],"pii":[40,970]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"14247994fe623aa359a300cbfeab26081f1fb24c8c4c1f7988695a5007885082","st":[66,680,3],"unstructured":"yes","targets":["state#/fields/mounts/field_type/array/object/options"]},
"group#e8fe3aeeb58ad86af8f4ae8ad7f1578bc8beabcaaf02b4e3d93d9e8fb0afb6cc":{"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":990,"context":"infrastructure","ip":[0,1000],"pii":[20,980]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"container","source_fingerprint":"e8fe3aeeb58ad86af8f4ae8ad7f1578bc8beabcaaf02b4e3d93d9e8fb0afb6cc","st":[3,940,3],"unstructured":"yes","targets":["state#/fields/net_dev/field_type/object/interfaces"]},
"group#575516eb2f07cdb2b257fafcc2bf308c27b523a545ddcaacca7c428eb4cd7297":{"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":860,"context":"infrastructure","ip":[0,1000],"pii":[30,970]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"container","source_fingerprint":"575516eb2f07cdb2b257fafcc2bf308c27b523a545ddcaacca7c428eb4cd7297","st":[65,960,3],"unstructured":"yes","targets":["state#/fields/net_dev/field_type/object/interfaces/field_type/array"]},
"group#030c5a4f5bcc9515428e02888fc9f2ea478df71e2323603c27978326e1dc3891":{"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":990,"context":"infrastructure","ip":[0,1000],"pii":[40,960]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"030c5a4f5bcc9515428e02888fc9f2ea478df71e2323603c27978326e1dc3891","st":[57,820,3],"unstructured":"yes","targets":["state#/fields/net_dev/field_type/object/interfaces/field_type/array/object/interface"]},
"group#19bdb5ad23df083b4c1c25e4deb2073070bc175af02cea9163e15795e251aa4c":{"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":990,"context":"infrastructure","ip":[0,1000],"pii":[20,990]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"measurement","source_fingerprint":"19bdb5ad23df083b4c1c25e4deb2073070bc175af02cea9163e15795e251aa4c","st":[36,530,3],"unstructured":"no","targets":["state#/fields/net_dev/field_type/object/interfaces/field_type/array/object/rx_bytes"]},
"group#e26f0d4fa89b42087de80bab35992a0ea69674eabda23f5a20bccfcbd7a410d1":{"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":990,"context":"infrastructure","ip":[0,1000],"pii":[10,990]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"measurement","source_fingerprint":"e26f0d4fa89b42087de80bab35992a0ea69674eabda23f5a20bccfcbd7a410d1","st":[8,520,3],"unstructured":"no","targets":["state#/fields/net_dev/field_type/object/interfaces/field_type/array/object/rx_errors"]},
"group#e24ac42687bc07bea30e0bc7c788bc87616645b36452b329dfe01a102c1e1288":{"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":990,"context":"infrastructure","ip":[0,1000],"pii":[10,990]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"measurement","source_fingerprint":"e24ac42687bc07bea30e0bc7c788bc87616645b36452b329dfe01a102c1e1288","st":[8,680,3],"unstructured":"no","targets":["state#/fields/net_dev/field_type/object/interfaces/field_type/array/object/rx_packets"]},
"group#4821c1e5c8fb917ed5f93410e1ff94e6f728f5466ac4303e0f006e2c4636ee05":{"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":990,"context":"infrastructure","ip":[0,1000],"pii":[10,990]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"measurement","source_fingerprint":"4821c1e5c8fb917ed5f93410e1ff94e6f728f5466ac4303e0f006e2c4636ee05","st":[36,540,3],"unstructured":"no","targets":["state#/fields/net_dev/field_type/object/interfaces/field_type/array/object/tx_bytes"]},
"group#0d86bb4653477d2170078aa62195da35703b03901ba5b247abc0577d01ae4331":{"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":990,"context":"infrastructure","ip":[0,1000],"pii":[10,990]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"measurement","source_fingerprint":"0d86bb4653477d2170078aa62195da35703b03901ba5b247abc0577d01ae4331","st":[8,500,3],"unstructured":"no","targets":["state#/fields/net_dev/field_type/object/interfaces/field_type/array/object/tx_errors"]},
"group#0ae2391e40672053e51215189dac5cc8d3fb13209e2f598780e40ce8b8129deb":{"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":990,"context":"infrastructure","ip":[0,1000],"pii":[10,1000]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"measurement","source_fingerprint":"0ae2391e40672053e51215189dac5cc8d3fb13209e2f598780e40ce8b8129deb","st":[8,620,3],"unstructured":"no","targets":["state#/fields/net_dev/field_type/object/interfaces/field_type/array/object/tx_packets"]},
"group#e7df1d1ed931d1328c1efecafe55a1e874775811d65348ee88ec102ea4598b86":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":990,"context":"infrastructure","ip":[0,1000],"pii":[20,990]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"e7df1d1ed931d1328c1efecafe55a1e874775811d65348ee88ec102ea4598b86","st":[17,950,3],"unstructured":"no","targets":["state#/fields/uptime/field_type/object/uptime_secs"]},
"group#be7cbac48d37df3a095e652a1a7aaf64d8a0541d4161e9c61d3133e6bb623cd2":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":660,"context":"infrastructure","ip":[0,1000],"pii":[20,990]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"container","source_fingerprint":"be7cbac48d37df3a095e652a1a7aaf64d8a0541d4161e9c61d3133e6bb623cd2","st":[65,1000,2],"unstructured":"yes","targets":["method_input:get_cpuinfo#/methods/get_cpuinfo/args"]},
"group#e28b1cc48528045726b760aab3fa1dc84ce414f9e2de0f01e73fafb9e25f69c4":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":710,"context":"infrastructure","ip":[0,1000],"pii":[20,980]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"container","source_fingerprint":"e28b1cc48528045726b760aab3fa1dc84ce414f9e2de0f01e73fafb9e25f69c4","st":[65,1000,2],"unstructured":"yes","targets":["method_result:get_cpuinfo#/methods/get_cpuinfo/returns"]},
"group#706627fb5b413aa471781b6bbed38c1fa1bea34d22aad6c8eecd98a8fb0321f4":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":430,"context":"code_schema","ip":[10,990],"pii":[20,980]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"container","source_fingerprint":"706627fb5b413aa471781b6bbed38c1fa1bea34d22aad6c8eecd98a8fb0321f4","st":[65,890,3],"unstructured":"unresolved","targets":["method_result:get_cpuinfo#/methods/get_cpuinfo/returns/$defs/CpuSnapshot"]},
"group#6414f83a6f54f8228a00c85e3c63b1c01654943c252c0d364ab92bfd785dac4a":{"direct_pii":"unresolved","domain":"compute","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":960,"context":"infrastructure","ip":[0,1000],"pii":[30,980]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"container","source_fingerprint":"6414f83a6f54f8228a00c85e3c63b1c01654943c252c0d364ab92bfd785dac4a","st":[3,940,3],"unstructured":"unresolved","targets":["method_result:get_cpuinfo#/methods/get_cpuinfo/returns/properties/cpus"]},
"group#ce8c546b9ed33c8378a766195a02ddfa9001e2955b8a382ac5a54fdf4b1ad8f3":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":740,"context":"infrastructure","ip":[0,1000],"pii":[30,980]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"container","source_fingerprint":"ce8c546b9ed33c8378a766195a02ddfa9001e2955b8a382ac5a54fdf4b1ad8f3","st":[59,1000,2],"unstructured":"unresolved","targets":["method_result:get_cpuinfo#/methods/get_cpuinfo/returns/properties/cpus/items"]},
"group#476447bba92a9281376247b21f1ed23909d4b26cc742d01a2102a7502c7fb11e":{"direct_pii":"no","domain":"observability","evidence":[{"chunk_id":"chk_ver_47f8704e370d838fbc634288_structured-v2_457","chunk_sha256":"edb04dc3c79eb6d557825505f77de27138dc3a524428c30fcdeb092b83575a68","source_sha256":"b8ff7f2b7f8232bbd42b14a4fbbe4dddc12ce81d556efcd76d19dd89519499b3","source_uri":"https://raw.githubusercontent.com/oscal-compass-lab/fedramp-automation/76d0473eafe60676d4acbd6cd76362092c389c46/dist/content/rev4/baselines/json/FedRAMP_rev4_LOW-baseline-resolved-profile_catalog.json","version_id":"ver_47f8704e370d838fbc634288"}],"evidence_sufficient":"yes","linkable_pii":"no","model":"jev-1.16.0","proprietary_ip":"no","restricted":"no","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"no","semantic_role":"time","source_fingerprint":"476447bba92a9281376247b21f1ed23909d4b26cc742d01a2102a7502c7fb11e","st":[68,770,3],"unstructured":"yes","targets":["method_result:get_cpuinfo#/methods/get_cpuinfo/returns/properties/observed_at"]},
"group#f19954ee502e30a1d3490b63469870c04d8d352f6df13bc021f3eb668617d285":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":690,"context":"infrastructure","ip":[0,1000],"pii":[20,980]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"container","source_fingerprint":"f19954ee502e30a1d3490b63469870c04d8d352f6df13bc021f3eb668617d285","st":[65,1000,2],"unstructured":"yes","targets":["method_input:get_loadavg#/methods/get_loadavg/args"]},
"group#721d3893e3aed035d12131ff8f0e19df2af13f9f49129bd6f4df5a93dbe242bf":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":790,"context":"infrastructure","ip":[0,1000],"pii":[50,960]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"container","source_fingerprint":"721d3893e3aed035d12131ff8f0e19df2af13f9f49129bd6f4df5a93dbe242bf","st":[65,1000,2],"unstructured":"yes","targets":["method_result:get_loadavg#/methods/get_loadavg/returns"]},
"group#5c60636b67af23fb771b561444d31303e54c77e18eed695aa575a16ca9be9920":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":970,"context":"infrastructure","ip":[0,1000],"pii":[10,990]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"measurement","source_fingerprint":"5c60636b67af23fb771b561444d31303e54c77e18eed695aa575a16ca9be9920","st":[36,980,3],"unstructured":"no","targets":["method_result:get_loadavg#/methods/get_loadavg/returns/properties/load1"]},
"group#c720e376c7efcc2fba7e9f30de73b0863f2b41576852fc0123bd685a20b399a4":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":970,"context":"infrastructure","ip":[0,1000],"pii":[20,990]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"measurement","source_fingerprint":"c720e376c7efcc2fba7e9f30de73b0863f2b41576852fc0123bd685a20b399a4","st":[36,970,3],"unstructured":"no","targets":["method_result:get_loadavg#/methods/get_loadavg/returns/properties/load15"]},
"group#70615edbbb6c740ef7d0ce86094d9616bd255bb8d05608b74450b62a8ce4b940":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":980,"context":"infrastructure","ip":[0,1000],"pii":[20,990]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"measurement","source_fingerprint":"70615edbbb6c740ef7d0ce86094d9616bd255bb8d05608b74450b62a8ce4b940","st":[36,970,3],"unstructured":"no","targets":["method_result:get_loadavg#/methods/get_loadavg/returns/properties/load5"]},
"group#55dba7977435e6d48a98ba278571499fdf517be8216b6bda7824c535e882f53d":{"direct_pii":"no","domain":"observability","evidence":[{"chunk_id":"chk_ver_47f8704e370d838fbc634288_structured-v2_457","chunk_sha256":"edb04dc3c79eb6d557825505f77de27138dc3a524428c30fcdeb092b83575a68","source_sha256":"b8ff7f2b7f8232bbd42b14a4fbbe4dddc12ce81d556efcd76d19dd89519499b3","source_uri":"https://raw.githubusercontent.com/oscal-compass-lab/fedramp-automation/76d0473eafe60676d4acbd6cd76362092c389c46/dist/content/rev4/baselines/json/FedRAMP_rev4_LOW-baseline-resolved-profile_catalog.json","version_id":"ver_47f8704e370d838fbc634288"}],"evidence_sufficient":"yes","linkable_pii":"no","model":"jev-1.16.0","proprietary_ip":"no","restricted":"unresolved","review_required":true,"routing":{"confidence":790,"context":"infrastructure"},"rubric":"field-context-grounded-v3-shared","secret":"no","semantic_role":"time","source_fingerprint":"55dba7977435e6d48a98ba278571499fdf517be8216b6bda7824c535e882f53d","st":[68,830,3],"unstructured":"yes","targets":["method_result:get_loadavg#/methods/get_loadavg/returns/properties/observed_at"]},
"group#df8fe982a8016cf69f6fb193cf1a9cad8963d52d574a50d63516cd519c9ca872":{"direct_pii":"unresolved","domain":"compute","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":600,"context":"infrastructure","ip":[0,1000],"pii":[20,980]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"container","source_fingerprint":"df8fe982a8016cf69f6fb193cf1a9cad8963d52d574a50d63516cd519c9ca872","st":[65,1000,2],"unstructured":"yes","targets":["method_input:get_meminfo#/methods/get_meminfo/args"]},
"group#5bcaa64983fd649ed5f3f95015cbc401bb451eb5be971da2aeeb9111b119d626":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":780,"context":"infrastructure","ip":[0,1000],"pii":[30,970]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"container","source_fingerprint":"5bcaa64983fd649ed5f3f95015cbc401bb451eb5be971da2aeeb9111b119d626","st":[65,1000,2],"unstructured":"yes","targets":["method_result:get_meminfo#/methods/get_meminfo/returns"]},
"group#0b78879f87a71c4d646083f9687c74e79bd29c4ed92468255b33fc0d8f3601d6":{"direct_pii":"unresolved","domain":"compute","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":960,"context":"infrastructure","ip":[0,1000],"pii":[20,990]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"measurement","source_fingerprint":"0b78879f87a71c4d646083f9687c74e79bd29c4ed92468255b33fc0d8f3601d6","st":[36,640,3],"unstructured":"no","targets":["method_result:get_meminfo#/methods/get_meminfo/returns/properties/available_kb"]},
"group#6bdfa5bc86c8034068619bf4e352b9effc3facd7fb67332d562b341b05deaf1e":{"direct_pii":"no","domain":"unresolved","evidence":[{"chunk_id":"chk_ver_47f8704e370d838fbc634288_structured-v2_398","chunk_sha256":"714ea4f634219a25fc761830eca828848bafca74b30aabde300e5a27548c0469","source_sha256":"b8ff7f2b7f8232bbd42b14a4fbbe4dddc12ce81d556efcd76d19dd89519499b3","source_uri":"https://raw.githubusercontent.com/oscal-compass-lab/fedramp-automation/76d0473eafe60676d4acbd6cd76362092c389c46/dist/content/rev4/baselines/json/FedRAMP_rev4_LOW-baseline-resolved-profile_catalog.json","version_id":"ver_47f8704e370d838fbc634288"}],"evidence_sufficient":"yes","linkable_pii":"no","model":"jev-1.16.0","proprietary_ip":"no","restricted":"no","review_required":true,"routing":{"confidence":800,"context":"infrastructure"},"rubric":"field-context-grounded-v3-shared","secret":"no","semantic_role":"time","source_fingerprint":"6bdfa5bc86c8034068619bf4e352b9effc3facd7fb67332d562b341b05deaf1e","st":[68,910,3],"unstructured":"yes","targets":["method_result:get_meminfo#/methods/get_meminfo/returns/properties/observed_at"]},
"group#e21a095c5aa9b64507e00e1275f57bf2ce8cadd5debc50a6a307c460f50ac41a":{"direct_pii":"unresolved","domain":"compute","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":990,"context":"infrastructure","ip":[0,1000],"pii":[30,980]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"measurement","source_fingerprint":"e21a095c5aa9b64507e00e1275f57bf2ce8cadd5debc50a6a307c460f50ac41a","st":[36,540,3],"unstructured":"no","targets":["method_result:get_meminfo#/methods/get_meminfo/returns/properties/total_kb"]},
"group#69cc3fcbd7dddc8a4bdf3211bfa0123735d3feb1498c3e5ec2cb7db00c1a799f":{"direct_pii":"unresolved","domain":"compute","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":980,"context":"infrastructure","ip":[0,1000],"pii":[20,990]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"measurement","source_fingerprint":"69cc3fcbd7dddc8a4bdf3211bfa0123735d3feb1498c3e5ec2cb7db00c1a799f","st":[36,750,3],"unstructured":"no","targets":["method_result:get_meminfo#/methods/get_meminfo/returns/properties/used_kb"]},
"group#346ad653e8a567c69e2a8963b6ee902e68b26b9b7cbd89bda0a272018807f581":{"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":460,"context":"infrastructure","ip":[0,1000],"pii":[20,990]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"container","source_fingerprint":"346ad653e8a567c69e2a8963b6ee902e68b26b9b7cbd89bda0a272018807f581","st":[65,1000,2],"unstructured":"yes","targets":["method_input:get_net_dev#/methods/get_net_dev/args"]},
"group#ac76cfc4110de30d4106d9c842a824fa425b5e010199f12a029027d104156125":{"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":700,"context":"infrastructure","ip":[0,1000],"pii":[50,950]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"ac76cfc4110de30d4106d9c842a824fa425b5e010199f12a029027d104156125","st":[65,1000,2],"unstructured":"yes","targets":["method_result:get_net_dev#/methods/get_net_dev/returns"]},
"group#a4f4d78851c918baea84ef409c13c21ea44c51615b253e82d54a2f0b7cd047f9":{"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":810,"context":"infrastructure","ip":[0,1000],"pii":[30,980]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"container","source_fingerprint":"a4f4d78851c918baea84ef409c13c21ea44c51615b253e82d54a2f0b7cd047f9","st":[65,970,3],"unstructured":"unresolved","targets":["method_result:get_net_dev#/methods/get_net_dev/returns/$defs/NetDevInterface"]},
"group#0371e6a0367a1771a43be238b43ba68d79d225c785a77e3c37f3e675c7bf58f5":{"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":960,"context":"infrastructure","ip":[0,1000],"pii":[30,980]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"container","source_fingerprint":"0371e6a0367a1771a43be238b43ba68d79d225c785a77e3c37f3e675c7bf58f5","st":[3,910,3],"unstructured":"yes","targets":["method_result:get_net_dev#/methods/get_net_dev/returns/properties/interfaces"]},
"group#d44740f168dddb366c25fb176dc977c32952f1083523dec28633a9550e934286":{"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":700,"context":"infrastructure","ip":[0,1000],"pii":[30,970]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"container","source_fingerprint":"d44740f168dddb366c25fb176dc977c32952f1083523dec28633a9550e934286","st":[59,1000,2],"unstructured":"unresolved","targets":["method_result:get_net_dev#/methods/get_net_dev/returns/properties/interfaces/items"]},
"group#7f578ab0801d2cdf7989545c0a3a3dc0f9b48f49fc47d1f3612fa76c994b4883":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":870,"context":"infrastructure","ip":[0,1000],"pii":[40,970]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"time","source_fingerprint":"7f578ab0801d2cdf7989545c0a3a3dc0f9b48f49fc47d1f3612fa76c994b4883","st":[68,920,3],"unstructured":"yes","targets":["method_result:get_net_dev#/methods/get_net_dev/returns/properties/observed_at"]},
"group#1609f2c7200a19c32f052f1a3f9139b76c47e67680913bce863f6bd33fcfb000":{"direct_pii":"unresolved","domain":"compute","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":360,"context":"infrastructure","ip":[0,1000],"pii":[90,920]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"container","source_fingerprint":"1609f2c7200a19c32f052f1a3f9139b76c47e67680913bce863f6bd33fcfb000","st":[65,1000,2],"unstructured":"yes","targets":["method_input:get_process_info#/methods/get_process_info/args"]},
"group#59f35ec3d8200430f4f4f7be9e7d2bd42b125298997e138cf2c327099d6a50a7":{"direct_pii":"unresolved","domain":"compute","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":870,"context":"infrastructure","ip":[0,1000],"pii":[120,890]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"59f35ec3d8200430f4f4f7be9e7d2bd42b125298997e138cf2c327099d6a50a7","st":[57,460,3],"unstructured":"no","targets":["method_input:get_process_info#/methods/get_process_info/args/properties/pid"]},
"group#3759c86a2d3d756df60796e5acb7bf050c957881c4300e53639d10847f766d00":{"direct_pii":"unresolved","domain":"compute","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":570,"context":"infrastructure","ip":[10,1000],"pii":[220,790]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"container","source_fingerprint":"3759c86a2d3d756df60796e5acb7bf050c957881c4300e53639d10847f766d00","st":[65,1000,2],"unstructured":"yes","targets":["method_result:get_process_info#/methods/get_process_info/returns"]},
"group#aae275866a360cc2c4cda6c1cd6afcd4293af0503a463acfee032c66febe3420":{"direct_pii":"unresolved","domain":"compute","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":620,"context":"infrastructure","ip":[10,990],"pii":[240,770]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"aae275866a360cc2c4cda6c1cd6afcd4293af0503a463acfee032c66febe3420","st":[65,980,3],"unstructured":"yes","targets":["method_result:get_process_info#/methods/get_process_info/returns/$defs/ProcessSnapshot","method_result:list_processes#/methods/list_processes/returns/$defs/ProcessSnapshot"]},
"group#1170774869bf51395c31f281fd0109f3b24b21afa6a817d57a54d5300fb7d0ef":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":720,"context":"infrastructure","ip":[0,1000],"pii":[40,970]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"time","source_fingerprint":"1170774869bf51395c31f281fd0109f3b24b21afa6a817d57a54d5300fb7d0ef","st":[68,870,3],"unstructured":"yes","targets":["method_result:get_process_info#/methods/get_process_info/returns/properties/observed_at"]},
"group#ddfc6facdd1af37acd44c8f15fa19fce578f04229b0bf98f2a47a3f0cd7f51fc":{"direct_pii":"unresolved","domain":"compute","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":910,"context":"infrastructure","ip":[10,1000],"pii":[250,750]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"ddfc6facdd1af37acd44c8f15fa19fce578f04229b0bf98f2a47a3f0cd7f51fc","st":[65,830,3],"unstructured":"unresolved","targets":["method_result:get_process_info#/methods/get_process_info/returns/properties/process"]},
"group#d12afa9059a635c3a9439ef5d057875de50052f17ceea8426dd52cce5e8ac7e6":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":620,"context":"infrastructure","ip":[10,990],"pii":[180,830]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"d12afa9059a635c3a9439ef5d057875de50052f17ceea8426dd52cce5e8ac7e6","st":[59,1000,2],"unstructured":"unresolved","targets":["method_result:get_process_info#/methods/get_process_info/returns/properties/process/anyOf/0"]},
"group#19c6fad87f4653c6da3beb07488fe4c57e999e6709dd6fc1e1af4aea2332a6e4":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":380,"context":"infrastructure","ip":[10,1000],"pii":[30,970]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"19c6fad87f4653c6da3beb07488fe4c57e999e6709dd6fc1e1af4aea2332a6e4","st":[40,1000,2],"unstructured":"no","targets":["method_result:get_process_info#/methods/get_process_info/returns/properties/process/anyOf/1"]},
"group#78b79547eecef30b61fd86239fc3b804d516478acc4e88d6c3bb1d82920ddf1d":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":520,"context":"infrastructure","ip":[10,1000],"pii":[30,970]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"container","source_fingerprint":"78b79547eecef30b61fd86239fc3b804d516478acc4e88d6c3bb1d82920ddf1d","st":[65,1000,2],"unstructured":"yes","targets":["method_input:get_uptime#/methods/get_uptime/args"]},
"group#7d1c755a5d36e756053d214287ecbd4dbff22b01e3488ad31693e29b7a005305":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":660,"context":"infrastructure","ip":[0,1000],"pii":[60,940]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"7d1c755a5d36e756053d214287ecbd4dbff22b01e3488ad31693e29b7a005305","st":[65,1000,2],"unstructured":"yes","targets":["method_result:get_uptime#/methods/get_uptime/returns"]},
"group#4dfcf5c7d106d1227f1bbc3ce2e0c431688c55fc0e9cdcc6f780b6d10a218ef2":{"direct_pii":"no","domain":"unresolved","evidence":[{"chunk_id":"chk_ver_47f8704e370d838fbc634288_structured-v2_398","chunk_sha256":"714ea4f634219a25fc761830eca828848bafca74b30aabde300e5a27548c0469","source_sha256":"b8ff7f2b7f8232bbd42b14a4fbbe4dddc12ce81d556efcd76d19dd89519499b3","source_uri":"https://raw.githubusercontent.com/oscal-compass-lab/fedramp-automation/76d0473eafe60676d4acbd6cd76362092c389c46/dist/content/rev4/baselines/json/FedRAMP_rev4_LOW-baseline-resolved-profile_catalog.json","version_id":"ver_47f8704e370d838fbc634288"}],"evidence_sufficient":"yes","linkable_pii":"no","model":"jev-1.16.0","proprietary_ip":"no","restricted":"no","review_required":true,"routing":{"confidence":840,"context":"infrastructure"},"rubric":"field-context-grounded-v3-shared","secret":"no","semantic_role":"time","source_fingerprint":"4dfcf5c7d106d1227f1bbc3ce2e0c431688c55fc0e9cdcc6f780b6d10a218ef2","st":[68,930,3],"unstructured":"yes","targets":["method_result:get_uptime#/methods/get_uptime/returns/properties/observed_at"]},
"group#6971edcc5d966c0c313c173b9feff671087b81e3df083325deba319dd8bd60d4":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":980,"context":"infrastructure","ip":[0,1000],"pii":[30,980]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"6971edcc5d966c0c313c173b9feff671087b81e3df083325deba319dd8bd60d4","st":[17,900,3],"unstructured":"no","targets":["method_result:get_uptime#/methods/get_uptime/returns/properties/uptime_secs"]},
"group#8964f298c4a4d6af7528ae778c07ca37f320a475a66862fe0f16093fd1fad102":{"direct_pii":"unresolved","domain":"compute","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":410,"context":"infrastructure","ip":[10,1000],"pii":[50,960]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"container","source_fingerprint":"8964f298c4a4d6af7528ae778c07ca37f320a475a66862fe0f16093fd1fad102","st":[65,1000,2],"unstructured":"yes","targets":["method_input:list_processes#/methods/list_processes/args"]},
"group#fb20be4004330bad17610929b6e63e92ecc1afdb561d5ff6bb9bb43d6cf80d3f":{"direct_pii":"unresolved","domain":"compute","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":530,"context":"infrastructure","ip":[10,1000],"pii":[250,750]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"container","source_fingerprint":"fb20be4004330bad17610929b6e63e92ecc1afdb561d5ff6bb9bb43d6cf80d3f","st":[65,1000,2],"unstructured":"yes","targets":["method_result:list_processes#/methods/list_processes/returns"]},
"group#e18a672f46f07f77eda21225ef7fc689a6a36dfceadb42094c848b102a1ea325":{"direct_pii":"unresolved","domain":"observability","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":760,"context":"infrastructure","ip":[0,1000],"pii":[40,970]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"time","source_fingerprint":"e18a672f46f07f77eda21225ef7fc689a6a36dfceadb42094c848b102a1ea325","st":[68,920,3],"unstructured":"yes","targets":["method_result:list_processes#/methods/list_processes/returns/properties/observed_at"]},
"group#323577dceecf1032e23a5fa3c7c8c9c5c6c6f6c99525a68dc5d3b5ffb6fbf7eb":{"direct_pii":"unresolved","domain":"compute","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":940,"context":"infrastructure","ip":[10,1000],"pii":[240,770]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"container","source_fingerprint":"323577dceecf1032e23a5fa3c7c8c9c5c6c6f6c99525a68dc5d3b5ffb6fbf7eb","st":[3,990,3],"unstructured":"yes","targets":["method_result:list_processes#/methods/list_processes/returns/properties/processes"]},
"group#06c34d7de68462fe0a90f97e2828f64d4c59103c97adc33c63869588e2823f82":{"direct_pii":"unresolved","domain":"compute","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":700,"context":"infrastructure","ip":[10,990],"pii":[240,770]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"container","source_fingerprint":"06c34d7de68462fe0a90f97e2828f64d4c59103c97adc33c63869588e2823f82","st":[59,1000,2],"unstructured":"yes","targets":["method_result:list_processes#/methods/list_processes/returns/properties/processes/items"]}
}"####,
    }
}
// End source-owned Jev field context.
