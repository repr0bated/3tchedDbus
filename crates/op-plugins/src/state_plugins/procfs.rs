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
    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"compute","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":1000,"context":"infrastructure","ip":[0,1000],"pii":[40,960]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"df83c03d567ab1b4dae3c668d8b2ff24dcb06fb0cb79f5c742f189d98e03153f","st":[65,840,3],"unstructured":"yes","semantic_type_hint":"structured_record"} */ /// Parsed /proc/meminfo values.
    #[serde(default)]
    #[schemars(
        description = "Parsed /proc/meminfo values.",
        extend("readOnly" = true),
        extend("x-oscal-subid" = "obs.service.procfs.memory.query@v2")
    )]
    pub memory: MemInfo,
    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":1000,"context":"infrastructure","ip":[0,1000],"pii":[30,980]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"c8e3904e99aa19c639812f58bf2ce53848657d1509bc66224f7b709a6f72f523","st":[65,820,3],"unstructured":"unresolved","semantic_type_hint":"structured_record"} */ /// Parsed /proc/loadavg values.
    #[serde(default)]
    #[schemars(
        description = "Parsed /proc/loadavg values.",
        extend("readOnly" = true),
        extend("x-oscal-subid" = "obs.service.procfs.loadavg.query@v1")
    )]
    pub loadavg: LoadAvg,
    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":990,"context":"infrastructure","ip":[0,1000],"pii":[40,970]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"8a23e8da63fb8ff0e62ba1f6f7e73ee9019d5d219f72df301e0e117d68526699","st":[65,860,3],"unstructured":"yes","semantic_type_hint":"structured_record"} */ /// Parsed /proc/uptime values.
    #[serde(default)]
    #[schemars(
        description = "Parsed /proc/uptime values.",
        extend("readOnly" = true),
        extend("x-oscal-subid" = "obs.service.procfs.uptime.query@v1")
    )]
    pub uptime: Uptime,
    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"compute","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":1000,"context":"infrastructure","ip":[0,1000],"pii":[30,980]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"observed_state","source_fingerprint":"f146a1f274a5b3ec595cb1815bdc7b3c380106c7aa27e5376f1b995594d0ff62","st":[70,580,3],"unstructured":"yes","semantic_type_hint":"unknown"} */ /// Parsed CPU inventory from /proc/cpuinfo.
    #[serde(default)]
    #[schemars(
        description = "Parsed CPU inventory from /proc/cpuinfo.",
        with = "serde_json::Value",
        extend("readOnly" = true),
        extend("x-oscal-subid" = "obs.service.procfs.cpuinfo.query@v1")
    )]
    pub cpuinfo: Value,
    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"compute","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":1000,"context":"infrastructure","ip":[0,1000],"pii":[40,950]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"8945290b3d9644834a19d4bdd519f394dc820314f685ab54ef169dd0620bbdbc","st":[70,550,3],"unstructured":"yes","semantic_type_hint":"unknown"} */ /// Parsed /proc/stat values.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[schemars(
        description = "Parsed /proc/stat values.",
        with = "serde_json::Value",
        extend("readOnly" = true),
        extend("x-oscal-subid" = "obs.service.procfs.stat.query@v1")
    )]
    pub stat: Option<Value>,
    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":1000,"context":"infrastructure","ip":[0,1000],"pii":[60,950]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"4ea46a97333837b32bb259e2585dc2f316aa4f0bc1ff0279fa7597f95de98b6e","st":[65,670,3],"unstructured":"yes","semantic_type_hint":"structured_record"} */ /// Parsed /proc/net/dev counters.
    #[serde(default)]
    #[schemars(
        description = "Parsed /proc/net/dev counters.",
        extend("readOnly" = true),
        extend("x-oscal-subid" = "obs.service.procfs.net-dev.query@v1")
    )]
    pub net_dev: NetDev,
    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"storage","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":1000,"context":"infrastructure","ip":[0,1000],"pii":[110,890]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"observed_state","source_fingerprint":"df76adf3505ecb828e595a132d989a37895531c87227d564a4caf03b5c71b39b","st":[3,990,3],"unstructured":"yes","semantic_type_hint":"collection"} */ /// Parsed /proc/mounts entries.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[schemars(
        description = "Parsed /proc/mounts entries.",
        extend("readOnly" = true),
        extend("x-oscal-subid" = "obs.service.procfs.mounts.query@v1")
    )]
    pub mounts: Option<Vec<MountEntry>>,
    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":1000,"context":"infrastructure","ip":[0,1000],"pii":[50,930]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"d8b35c6be932c2c418ffaa44c24f19d613bc9963c4784c1a0c386fb4b48706f9","st":[76,880,3],"unstructured":"yes","semantic_type_hint":"version"} */ /// Kernel version from /proc/version.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[schemars(
        description = "Kernel version from /proc/version.",
        with = "serde_json::Value",
        extend("readOnly" = true),
        extend("x-oscal-subid" = "obs.service.procfs.kernel.query@v1")
    )]
    pub kernel: Option<Value>,
    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":1000,"context":"infrastructure","ip":[0,1000],"pii":[20,990]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"72a534ceb5c3df23928a43909ba93cd39492b21bf0e50f917619feab44b48373","st":[70,530,3],"unstructured":"yes","semantic_type_hint":"unknown"} */ /// Parsed /proc/vmstat values.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[schemars(
        description = "Parsed /proc/vmstat values.",
        with = "serde_json::Value",
        extend("readOnly" = true),
        extend("x-oscal-subid" = "obs.service.procfs.vmstat.query@v1")
    )]
    pub vmstat: Option<Value>,
    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"storage","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":990,"context":"infrastructure","ip":[0,1000],"pii":[30,970]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"e6bc3305cffb3a226f4ce9920118ff4c317d1df30092427178f55b32dcc7e587","st":[70,470,3],"unstructured":"yes","semantic_type_hint":"unknown"} */ /// Parsed /proc/diskstats rows.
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
    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":930,"context":"infrastructure","ip":[0,1000],"pii":[70,950]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"45cb931fbaf534f04eb58dbc589d85dee650e92948128812c787054ec688ebdb","st":[57,850,3],"unstructured":"yes","semantic_type_hint":"resource_identifier"} */ pub interface: String,
    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":970,"context":"infrastructure","ip":[0,1000],"pii":[20,980]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"measurement","source_fingerprint":"95d9fe8cd39ddebc42c37740e5b7bd189376b2b59a35a45d8fa4450b32519e30","st":[36,680,3],"unstructured":"no","semantic_type_hint":"measurement"} */ pub rx_bytes: u64,
    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":970,"context":"infrastructure","ip":[0,1000],"pii":[30,980]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"measurement","source_fingerprint":"c3365aab63be62e848c8e35ebac272a663dfd0a1f3c0edd9505dcd88c7d325b2","st":[8,690,3],"unstructured":"no","semantic_type_hint":"count"} */ pub rx_packets: u64,
    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":990,"context":"infrastructure","ip":[0,1000],"pii":[20,990]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"measurement","source_fingerprint":"9dbfbb06b4112662ed159f4c5de968592c78f4d7bc396ec854ad59d657c2c8fd","st":[8,560,3],"unstructured":"no","semantic_type_hint":"unknown"} */ pub rx_errors: u64,
    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":980,"context":"infrastructure","ip":[0,1000],"pii":[20,980]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"measurement","source_fingerprint":"02758111ef61333d826c74c9ed081af081fb2a0573785ae2874a3d2b576c6d89","st":[36,720,3],"unstructured":"no","semantic_type_hint":"measurement"} */ pub tx_bytes: u64,
    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":980,"context":"infrastructure","ip":[0,1000],"pii":[30,980]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"measurement","source_fingerprint":"fabc534cec57d1fb2aea34bff66559b906f7b1d82a3f679b95793f003d2311d8","st":[8,490,3],"unstructured":"no","semantic_type_hint":"unknown"} */ pub tx_packets: u64,
    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":980,"context":"infrastructure","ip":[0,1000],"pii":[10,990]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"measurement","source_fingerprint":"e3d776f8f73f16f15e318be3945dac6aaeac463d608994a2ae192b0b7d318fb4","st":[8,500,3],"unstructured":"no","semantic_type_hint":"unknown"} */ pub tx_errors: u64,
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
    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"compute","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":930,"context":"infrastructure","ip":[0,1000],"pii":[90,910]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"identifier","source_fingerprint":"19e4451dffb360abefd555b790b5051811c437e82bf110c7a72bab49ddeb0765","st":[57,640,3],"unstructured":"unresolved","semantic_type_hint":"unknown"} */ pub pid: i32,
    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"compute","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":960,"context":"infrastructure","ip":[10,990],"pii":[160,850]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"af40677a75ff343378ddda6f842e6a26e1c38247416efcbacf58b56b58cd07cd","st":[66,850,3],"unstructured":"yes","semantic_type_hint":"text"} */ pub name: String,
    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"compute","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":990,"context":"infrastructure","ip":[0,1000],"pii":[20,990]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"measurement","source_fingerprint":"0c5913aaf883d9764dd85c01719ba72e8422c42ed1d0d77ed5b5e15720bd5960","st":[36,520,3],"unstructured":"no","semantic_type_hint":"unknown"} */ pub memory_bytes: u64,
    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"compute","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":970,"context":"infrastructure","ip":[0,1000],"pii":[20,980]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"measurement","source_fingerprint":"b1374bc37b8998878bd6f7726d71a88fbfa394fd1390d7daa88adf854d2dcb50","st":[36,580,3],"unstructured":"unresolved","semantic_type_hint":"unknown"} */ pub virtual_memory_bytes: u64,
    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"compute","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":960,"context":"infrastructure","ip":[0,1000],"pii":[20,980]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"observed_state","source_fingerprint":"ba692d855caa5cd846a4386513983358974f4f1cdab652e44880db8d845f4699","st":[64,960,1],"unstructured":"yes","semantic_type_hint":"status"} */ pub status: String,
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
    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"compute","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":960,"context":"infrastructure","ip":[0,1000],"pii":[20,980]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"1e76cc118cf199a553fc26ed3459c2f94f78fc0b1f61b081aba7bc101d56452c","st":[66,900,3],"unstructured":"yes","semantic_type_hint":"text"} */ pub name: String,
    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"compute","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":1000,"context":"infrastructure","ip":[0,1000],"pii":[20,980]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"f597e8a9c91c6448a1a7e11e065859edba41b4d1291fd592733cfaf5b22573d9","st":[43,580,3],"unstructured":"yes","semantic_type_hint":"unknown"} */ pub brand: Option<String>,
    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"compute","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":990,"context":"infrastructure","ip":[0,1000],"pii":[20,990]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"measurement","source_fingerprint":"e2ab31a006fdfa80feeb456fabe1e1cedc0ba779947881a2537bc9ce715daedb","st":[36,990,3],"unstructured":"no","semantic_type_hint":"measurement"} */ pub frequency_mhz: Option<u64>,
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
"group#df83c03d567ab1b4dae3c668d8b2ff24dcb06fb0cb79f5c742f189d98e03153f":{"direct_pii":"unresolved","domain":"compute","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":1000,"context":"infrastructure","ip":[0,1000],"pii":[40,960]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"df83c03d567ab1b4dae3c668d8b2ff24dcb06fb0cb79f5c742f189d98e03153f","st":[65,840,3],"unstructured":"yes","targets":["state#/fields/memory"]},
"group#c8e3904e99aa19c639812f58bf2ce53848657d1509bc66224f7b709a6f72f523":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":1000,"context":"infrastructure","ip":[0,1000],"pii":[30,980]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"c8e3904e99aa19c639812f58bf2ce53848657d1509bc66224f7b709a6f72f523","st":[65,820,3],"unstructured":"unresolved","targets":["state#/fields/loadavg"]},
"group#8a23e8da63fb8ff0e62ba1f6f7e73ee9019d5d219f72df301e0e117d68526699":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":990,"context":"infrastructure","ip":[0,1000],"pii":[40,970]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"8a23e8da63fb8ff0e62ba1f6f7e73ee9019d5d219f72df301e0e117d68526699","st":[65,860,3],"unstructured":"yes","targets":["state#/fields/uptime"]},
"group#f146a1f274a5b3ec595cb1815bdc7b3c380106c7aa27e5376f1b995594d0ff62":{"direct_pii":"unresolved","domain":"compute","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":1000,"context":"infrastructure","ip":[0,1000],"pii":[30,980]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"observed_state","source_fingerprint":"f146a1f274a5b3ec595cb1815bdc7b3c380106c7aa27e5376f1b995594d0ff62","st":[70,580,3],"unstructured":"yes","targets":["state#/fields/cpuinfo"]},
"group#8945290b3d9644834a19d4bdd519f394dc820314f685ab54ef169dd0620bbdbc":{"direct_pii":"unresolved","domain":"compute","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":1000,"context":"infrastructure","ip":[0,1000],"pii":[40,950]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"8945290b3d9644834a19d4bdd519f394dc820314f685ab54ef169dd0620bbdbc","st":[70,550,3],"unstructured":"yes","targets":["state#/fields/stat"]},
"group#4ea46a97333837b32bb259e2585dc2f316aa4f0bc1ff0279fa7597f95de98b6e":{"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":1000,"context":"infrastructure","ip":[0,1000],"pii":[60,950]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"4ea46a97333837b32bb259e2585dc2f316aa4f0bc1ff0279fa7597f95de98b6e","st":[65,670,3],"unstructured":"yes","targets":["state#/fields/net_dev"]},
"group#df76adf3505ecb828e595a132d989a37895531c87227d564a4caf03b5c71b39b":{"direct_pii":"unresolved","domain":"storage","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":1000,"context":"infrastructure","ip":[0,1000],"pii":[110,890]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"observed_state","source_fingerprint":"df76adf3505ecb828e595a132d989a37895531c87227d564a4caf03b5c71b39b","st":[3,990,3],"unstructured":"yes","targets":["state#/fields/mounts"]},
"group#d8b35c6be932c2c418ffaa44c24f19d613bc9963c4784c1a0c386fb4b48706f9":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":1000,"context":"infrastructure","ip":[0,1000],"pii":[50,930]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"d8b35c6be932c2c418ffaa44c24f19d613bc9963c4784c1a0c386fb4b48706f9","st":[76,880,3],"unstructured":"yes","targets":["state#/fields/kernel"]},
"group#72a534ceb5c3df23928a43909ba93cd39492b21bf0e50f917619feab44b48373":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":1000,"context":"infrastructure","ip":[0,1000],"pii":[20,990]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"72a534ceb5c3df23928a43909ba93cd39492b21bf0e50f917619feab44b48373","st":[70,530,3],"unstructured":"yes","targets":["state#/fields/vmstat"]},
"group#e6bc3305cffb3a226f4ce9920118ff4c317d1df30092427178f55b32dcc7e587":{"direct_pii":"unresolved","domain":"storage","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":990,"context":"infrastructure","ip":[0,1000],"pii":[30,970]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"e6bc3305cffb3a226f4ce9920118ff4c317d1df30092427178f55b32dcc7e587","st":[70,470,3],"unstructured":"yes","targets":["state#/fields/diskstats"]},
"group#45cb931fbaf534f04eb58dbc589d85dee650e92948128812c787054ec688ebdb":{"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":930,"context":"infrastructure","ip":[0,1000],"pii":[70,950]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"45cb931fbaf534f04eb58dbc589d85dee650e92948128812c787054ec688ebdb","st":[57,850,3],"unstructured":"yes","targets":["method_result:get_net_dev#/methods/get_net_dev/returns/$defs/NetDevInterface/properties/interface"]},
"group#95d9fe8cd39ddebc42c37740e5b7bd189376b2b59a35a45d8fa4450b32519e30":{"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":970,"context":"infrastructure","ip":[0,1000],"pii":[20,980]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"measurement","source_fingerprint":"95d9fe8cd39ddebc42c37740e5b7bd189376b2b59a35a45d8fa4450b32519e30","st":[36,680,3],"unstructured":"no","targets":["method_result:get_net_dev#/methods/get_net_dev/returns/$defs/NetDevInterface/properties/rx_bytes"]},
"group#c3365aab63be62e848c8e35ebac272a663dfd0a1f3c0edd9505dcd88c7d325b2":{"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":970,"context":"infrastructure","ip":[0,1000],"pii":[30,980]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"measurement","source_fingerprint":"c3365aab63be62e848c8e35ebac272a663dfd0a1f3c0edd9505dcd88c7d325b2","st":[8,690,3],"unstructured":"no","targets":["method_result:get_net_dev#/methods/get_net_dev/returns/$defs/NetDevInterface/properties/rx_packets"]},
"group#9dbfbb06b4112662ed159f4c5de968592c78f4d7bc396ec854ad59d657c2c8fd":{"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":990,"context":"infrastructure","ip":[0,1000],"pii":[20,990]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"measurement","source_fingerprint":"9dbfbb06b4112662ed159f4c5de968592c78f4d7bc396ec854ad59d657c2c8fd","st":[8,560,3],"unstructured":"no","targets":["method_result:get_net_dev#/methods/get_net_dev/returns/$defs/NetDevInterface/properties/rx_errors"]},
"group#02758111ef61333d826c74c9ed081af081fb2a0573785ae2874a3d2b576c6d89":{"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":980,"context":"infrastructure","ip":[0,1000],"pii":[20,980]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"measurement","source_fingerprint":"02758111ef61333d826c74c9ed081af081fb2a0573785ae2874a3d2b576c6d89","st":[36,720,3],"unstructured":"no","targets":["method_result:get_net_dev#/methods/get_net_dev/returns/$defs/NetDevInterface/properties/tx_bytes"]},
"group#fabc534cec57d1fb2aea34bff66559b906f7b1d82a3f679b95793f003d2311d8":{"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":980,"context":"infrastructure","ip":[0,1000],"pii":[30,980]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"measurement","source_fingerprint":"fabc534cec57d1fb2aea34bff66559b906f7b1d82a3f679b95793f003d2311d8","st":[8,490,3],"unstructured":"no","targets":["method_result:get_net_dev#/methods/get_net_dev/returns/$defs/NetDevInterface/properties/tx_packets"]},
"group#e3d776f8f73f16f15e318be3945dac6aaeac463d608994a2ae192b0b7d318fb4":{"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":980,"context":"infrastructure","ip":[0,1000],"pii":[10,990]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"measurement","source_fingerprint":"e3d776f8f73f16f15e318be3945dac6aaeac463d608994a2ae192b0b7d318fb4","st":[8,500,3],"unstructured":"no","targets":["method_result:get_net_dev#/methods/get_net_dev/returns/$defs/NetDevInterface/properties/tx_errors"]},
"group#19e4451dffb360abefd555b790b5051811c437e82bf110c7a72bab49ddeb0765":{"direct_pii":"unresolved","domain":"compute","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":930,"context":"infrastructure","ip":[0,1000],"pii":[90,910]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"identifier","source_fingerprint":"19e4451dffb360abefd555b790b5051811c437e82bf110c7a72bab49ddeb0765","st":[57,640,3],"unstructured":"unresolved","targets":["method_result:get_process_info#/methods/get_process_info/returns/$defs/ProcessSnapshot/properties/pid","method_result:list_processes#/methods/list_processes/returns/$defs/ProcessSnapshot/properties/pid"]},
"group#af40677a75ff343378ddda6f842e6a26e1c38247416efcbacf58b56b58cd07cd":{"direct_pii":"unresolved","domain":"compute","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":960,"context":"infrastructure","ip":[10,990],"pii":[160,850]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"af40677a75ff343378ddda6f842e6a26e1c38247416efcbacf58b56b58cd07cd","st":[66,850,3],"unstructured":"yes","targets":["method_result:get_process_info#/methods/get_process_info/returns/$defs/ProcessSnapshot/properties/name","method_result:list_processes#/methods/list_processes/returns/$defs/ProcessSnapshot/properties/name"]},
"group#0c5913aaf883d9764dd85c01719ba72e8422c42ed1d0d77ed5b5e15720bd5960":{"direct_pii":"unresolved","domain":"compute","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":990,"context":"infrastructure","ip":[0,1000],"pii":[20,990]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"measurement","source_fingerprint":"0c5913aaf883d9764dd85c01719ba72e8422c42ed1d0d77ed5b5e15720bd5960","st":[36,520,3],"unstructured":"no","targets":["method_result:get_process_info#/methods/get_process_info/returns/$defs/ProcessSnapshot/properties/memory_bytes","method_result:list_processes#/methods/list_processes/returns/$defs/ProcessSnapshot/properties/memory_bytes"]},
"group#b1374bc37b8998878bd6f7726d71a88fbfa394fd1390d7daa88adf854d2dcb50":{"direct_pii":"unresolved","domain":"compute","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":970,"context":"infrastructure","ip":[0,1000],"pii":[20,980]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"measurement","source_fingerprint":"b1374bc37b8998878bd6f7726d71a88fbfa394fd1390d7daa88adf854d2dcb50","st":[36,580,3],"unstructured":"unresolved","targets":["method_result:get_process_info#/methods/get_process_info/returns/$defs/ProcessSnapshot/properties/virtual_memory_bytes","method_result:list_processes#/methods/list_processes/returns/$defs/ProcessSnapshot/properties/virtual_memory_bytes"]},
"group#ba692d855caa5cd846a4386513983358974f4f1cdab652e44880db8d845f4699":{"direct_pii":"unresolved","domain":"compute","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":960,"context":"infrastructure","ip":[0,1000],"pii":[20,980]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"observed_state","source_fingerprint":"ba692d855caa5cd846a4386513983358974f4f1cdab652e44880db8d845f4699","st":[64,960,1],"unstructured":"yes","targets":["method_result:get_process_info#/methods/get_process_info/returns/$defs/ProcessSnapshot/properties/status","method_result:list_processes#/methods/list_processes/returns/$defs/ProcessSnapshot/properties/status"]},
"group#1e76cc118cf199a553fc26ed3459c2f94f78fc0b1f61b081aba7bc101d56452c":{"direct_pii":"unresolved","domain":"compute","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":960,"context":"infrastructure","ip":[0,1000],"pii":[20,980]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"1e76cc118cf199a553fc26ed3459c2f94f78fc0b1f61b081aba7bc101d56452c","st":[66,900,3],"unstructured":"yes","targets":["method_result:get_cpuinfo#/methods/get_cpuinfo/returns/$defs/CpuSnapshot/properties/name"]},
"group#f597e8a9c91c6448a1a7e11e065859edba41b4d1291fd592733cfaf5b22573d9":{"direct_pii":"unresolved","domain":"compute","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":1000,"context":"infrastructure","ip":[0,1000],"pii":[20,980]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"f597e8a9c91c6448a1a7e11e065859edba41b4d1291fd592733cfaf5b22573d9","st":[43,580,3],"unstructured":"yes","targets":["method_result:get_cpuinfo#/methods/get_cpuinfo/returns/$defs/CpuSnapshot/properties/brand"]},
"group#e2ab31a006fdfa80feeb456fabe1e1cedc0ba779947881a2537bc9ce715daedb":{"direct_pii":"unresolved","domain":"compute","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":990,"context":"infrastructure","ip":[0,1000],"pii":[20,990]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"measurement","source_fingerprint":"e2ab31a006fdfa80feeb456fabe1e1cedc0ba779947881a2537bc9ce715daedb","st":[36,990,3],"unstructured":"no","targets":["method_result:get_cpuinfo#/methods/get_cpuinfo/returns/$defs/CpuSnapshot/properties/frequency_mhz"]},
"group#475f79a407949bab87b0417e385ee29c0ddb71cf7c98d6a32499674dd1a49dff":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":980,"context":"infrastructure","ip":[0,1000],"pii":[10,990]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"475f79a407949bab87b0417e385ee29c0ddb71cf7c98d6a32499674dd1a49dff","st":[36,890,3],"unstructured":"no","targets":["state#/fields/loadavg/field_type/object/load1"]},
"group#338b8188a30ef1ec6b213a60fa27f41193e4971fbd19279e24d6214258347480":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":990,"context":"infrastructure","ip":[0,1000],"pii":[10,990]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"measurement","source_fingerprint":"338b8188a30ef1ec6b213a60fa27f41193e4971fbd19279e24d6214258347480","st":[36,990,3],"unstructured":"no","targets":["state#/fields/loadavg/field_type/object/load15"]},
"group#9b3296a0f61f4767dcddf1a90b82ae5329f7627a11b6bec52f5bb035c5d5bb92":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":980,"context":"infrastructure","ip":[0,1000],"pii":[10,990]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"9b3296a0f61f4767dcddf1a90b82ae5329f7627a11b6bec52f5bb035c5d5bb92","st":[36,900,3],"unstructured":"no","targets":["state#/fields/loadavg/field_type/object/load5"]},
"group#13859b53cf2047044615a2c60365ad720b962062ac0d8976815c039386ecf596":{"direct_pii":"unresolved","domain":"compute","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":990,"context":"infrastructure","ip":[0,1000],"pii":[10,990]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"measurement","source_fingerprint":"13859b53cf2047044615a2c60365ad720b962062ac0d8976815c039386ecf596","st":[36,690,3],"unstructured":"no","targets":["state#/fields/memory/field_type/object/available_kb"]},
"group#1effac30ac6b8625440aebbccdfe681f1e31c4e3268b9b18bb36efcf9b5d453c":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":990,"context":"infrastructure","ip":[0,1000],"pii":[10,990]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"1effac30ac6b8625440aebbccdfe681f1e31c4e3268b9b18bb36efcf9b5d453c","st":[62,650,3],"unstructured":"no","targets":["state#/fields/memory/field_type/object/total_kb"]},
"group#c6b001556a35afd9c45b506b1ddeff36e5870ae7578b1d34a477f34c285cc903":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":990,"context":"infrastructure","ip":[0,1000],"pii":[10,990]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"c6b001556a35afd9c45b506b1ddeff36e5870ae7578b1d34a477f34c285cc903","st":[62,570,3],"unstructured":"unresolved","targets":["state#/fields/memory/field_type/object/used_kb"]},
"group#19165a1d92e4990af0c4be847d028bce147cc99506d796f05842437158ccd17d":{"direct_pii":"unresolved","domain":"storage","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":900,"context":"infrastructure","ip":[0,1000],"pii":[40,960]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"container","source_fingerprint":"19165a1d92e4990af0c4be847d028bce147cc99506d796f05842437158ccd17d","st":[3,620,3],"unstructured":"yes","targets":["state#/fields/mounts/field_type/array"]},
"group#0fd55ddcb2655894614bfdaa7a7d8580b5d4954944ad4901a1805ea2ad94953a":{"direct_pii":"unresolved","domain":"storage","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":990,"context":"infrastructure","ip":[0,1000],"pii":[50,960]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"0fd55ddcb2655894614bfdaa7a7d8580b5d4954944ad4901a1805ea2ad94953a","st":[57,490,3],"unstructured":"yes","targets":["state#/fields/mounts/field_type/array/object/device"]},
"group#69a7f55646affc72d4f00692543d0eaf96abd2cf6433befccc79993e0ad53d5e":{"direct_pii":"unresolved","domain":"storage","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":990,"context":"infrastructure","ip":[0,1000],"pii":[20,980]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"69a7f55646affc72d4f00692543d0eaf96abd2cf6433befccc79993e0ad53d5e","st":[66,720,3],"unstructured":"yes","targets":["state#/fields/mounts/field_type/array/object/fstype"]},
"group#8411beeb067bdbb7477dc527be6aea5323bb369adcfc6b4746c45438d19eb49d":{"direct_pii":"unresolved","domain":"storage","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":990,"context":"infrastructure","ip":[0,1000],"pii":[110,900]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"8411beeb067bdbb7477dc527be6aea5323bb369adcfc6b4746c45438d19eb49d","st":[22,980,3],"unstructured":"yes","targets":["state#/fields/mounts/field_type/array/object/mountpoint"]},
"group#da894426fb485b4b0b3f178ecb97253120eeee7ebda67464de9e2609b33ccf7c":{"direct_pii":"unresolved","domain":"storage","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":990,"context":"infrastructure","ip":[0,1000],"pii":[40,970]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"da894426fb485b4b0b3f178ecb97253120eeee7ebda67464de9e2609b33ccf7c","st":[66,680,3],"unstructured":"yes","targets":["state#/fields/mounts/field_type/array/object/options"]},
"group#8578ebdd605d22cd7872603caadd77fdf69bb5fb450a746b5e4ea4e341449da8":{"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":990,"context":"infrastructure","ip":[0,1000],"pii":[20,980]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"container","source_fingerprint":"8578ebdd605d22cd7872603caadd77fdf69bb5fb450a746b5e4ea4e341449da8","st":[3,940,3],"unstructured":"yes","targets":["state#/fields/net_dev/field_type/object/interfaces"]},
"group#3c4ecd2fe9c39a7e258e05054dfc6852a3a2c571d15e63a4800ea27217a73694":{"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":860,"context":"infrastructure","ip":[0,1000],"pii":[30,970]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"container","source_fingerprint":"3c4ecd2fe9c39a7e258e05054dfc6852a3a2c571d15e63a4800ea27217a73694","st":[65,960,3],"unstructured":"yes","targets":["state#/fields/net_dev/field_type/object/interfaces/field_type/array"]},
"group#cc176ddc6c78402597a89ea6aa2a674f886e2f330bc6e16391cc3121f7862e52":{"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":990,"context":"infrastructure","ip":[0,1000],"pii":[40,960]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"cc176ddc6c78402597a89ea6aa2a674f886e2f330bc6e16391cc3121f7862e52","st":[57,820,3],"unstructured":"yes","targets":["state#/fields/net_dev/field_type/object/interfaces/field_type/array/object/interface"]},
"group#64819533234a817414f70c98770011633c0cbdd1f5e660e81da68e1551446aa6":{"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":990,"context":"infrastructure","ip":[0,1000],"pii":[20,990]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"measurement","source_fingerprint":"64819533234a817414f70c98770011633c0cbdd1f5e660e81da68e1551446aa6","st":[36,530,3],"unstructured":"no","targets":["state#/fields/net_dev/field_type/object/interfaces/field_type/array/object/rx_bytes"]},
"group#088295ac3b1b0d6f68d4ceb049215a42d5f1de9ec09679bf0ddee228b01904a6":{"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":990,"context":"infrastructure","ip":[0,1000],"pii":[10,990]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"measurement","source_fingerprint":"088295ac3b1b0d6f68d4ceb049215a42d5f1de9ec09679bf0ddee228b01904a6","st":[8,520,3],"unstructured":"no","targets":["state#/fields/net_dev/field_type/object/interfaces/field_type/array/object/rx_errors"]},
"group#cb79f301994f241ef493e023a42299524da45d64218865c18804089de5e5c113":{"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":990,"context":"infrastructure","ip":[0,1000],"pii":[10,990]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"measurement","source_fingerprint":"cb79f301994f241ef493e023a42299524da45d64218865c18804089de5e5c113","st":[8,680,3],"unstructured":"no","targets":["state#/fields/net_dev/field_type/object/interfaces/field_type/array/object/rx_packets"]},
"group#eaf2a7eb6396605d75192017a5abc5f0c0ebe7e7cc4d9f0718a00c5715ca9f9e":{"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":990,"context":"infrastructure","ip":[0,1000],"pii":[10,990]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"measurement","source_fingerprint":"eaf2a7eb6396605d75192017a5abc5f0c0ebe7e7cc4d9f0718a00c5715ca9f9e","st":[36,540,3],"unstructured":"no","targets":["state#/fields/net_dev/field_type/object/interfaces/field_type/array/object/tx_bytes"]},
"group#378d4bd7d8d08eaf8caf0513f4207003730553281919ac77e958c72a91937bef":{"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":990,"context":"infrastructure","ip":[0,1000],"pii":[10,990]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"measurement","source_fingerprint":"378d4bd7d8d08eaf8caf0513f4207003730553281919ac77e958c72a91937bef","st":[8,500,3],"unstructured":"no","targets":["state#/fields/net_dev/field_type/object/interfaces/field_type/array/object/tx_errors"]},
"group#973e7cf463d6c3bb661b3d60e7fb46639ff110a1d16d762cc2248e609515a112":{"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":990,"context":"infrastructure","ip":[0,1000],"pii":[10,1000]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"measurement","source_fingerprint":"973e7cf463d6c3bb661b3d60e7fb46639ff110a1d16d762cc2248e609515a112","st":[8,620,3],"unstructured":"no","targets":["state#/fields/net_dev/field_type/object/interfaces/field_type/array/object/tx_packets"]},
"group#3a937b9423ed70791ef8767d78974ac218674294924cc8c9ee8d2cdee864ea71":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":990,"context":"infrastructure","ip":[0,1000],"pii":[20,990]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"3a937b9423ed70791ef8767d78974ac218674294924cc8c9ee8d2cdee864ea71","st":[17,950,3],"unstructured":"no","targets":["state#/fields/uptime/field_type/object/uptime_secs"]},
"group#f59cd634644a9b718e70952ffad1ce5cf19fc42bfce864920a021827ce8a0166":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":660,"context":"infrastructure","ip":[0,1000],"pii":[20,990]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"container","source_fingerprint":"f59cd634644a9b718e70952ffad1ce5cf19fc42bfce864920a021827ce8a0166","st":[65,1000,2],"unstructured":"yes","targets":["method_input:get_cpuinfo#/methods/get_cpuinfo/args"]},
"group#c989550dd1cdce12e77674c9373abd77fccad4f5730e259d4f66aa8a300e7743":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":710,"context":"infrastructure","ip":[0,1000],"pii":[20,980]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"container","source_fingerprint":"c989550dd1cdce12e77674c9373abd77fccad4f5730e259d4f66aa8a300e7743","st":[65,1000,2],"unstructured":"yes","targets":["method_result:get_cpuinfo#/methods/get_cpuinfo/returns"]},
"group#16de1d38d5be79e0e5631290d8b2c9de351c98e8e2dad58f4587d9420750e6f8":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":430,"context":"code_schema","ip":[10,990],"pii":[20,980]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"container","source_fingerprint":"16de1d38d5be79e0e5631290d8b2c9de351c98e8e2dad58f4587d9420750e6f8","st":[65,890,3],"unstructured":"unresolved","targets":["method_result:get_cpuinfo#/methods/get_cpuinfo/returns/$defs/CpuSnapshot"]},
"group#084653539b0508d3ed835305367beb39ffe9001c5ee95c35359795247cfdd5f2":{"direct_pii":"unresolved","domain":"compute","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":960,"context":"infrastructure","ip":[0,1000],"pii":[30,980]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"container","source_fingerprint":"084653539b0508d3ed835305367beb39ffe9001c5ee95c35359795247cfdd5f2","st":[3,940,3],"unstructured":"unresolved","targets":["method_result:get_cpuinfo#/methods/get_cpuinfo/returns/properties/cpus"]},
"group#477576881b6e6462d8357634ff4ce6ef980c33e247ec3a7bea124805f0dd7aa1":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":740,"context":"infrastructure","ip":[0,1000],"pii":[30,980]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"container","source_fingerprint":"477576881b6e6462d8357634ff4ce6ef980c33e247ec3a7bea124805f0dd7aa1","st":[59,1000,2],"unstructured":"unresolved","targets":["method_result:get_cpuinfo#/methods/get_cpuinfo/returns/properties/cpus/items"]},
"group#daa843f54e587682e37765f2de7ffb7157f9800e69e404d17b1b201fa1738870":{"direct_pii":"no","domain":"observability","evidence":[{"chunk_id":"chk_ver_47f8704e370d838fbc634288_structured-v2_457","chunk_sha256":"edb04dc3c79eb6d557825505f77de27138dc3a524428c30fcdeb092b83575a68","source_sha256":"b8ff7f2b7f8232bbd42b14a4fbbe4dddc12ce81d556efcd76d19dd89519499b3","source_uri":"https://raw.githubusercontent.com/oscal-compass-lab/fedramp-automation/76d0473eafe60676d4acbd6cd76362092c389c46/dist/content/rev4/baselines/json/FedRAMP_rev4_LOW-baseline-resolved-profile_catalog.json","version_id":"ver_47f8704e370d838fbc634288"}],"evidence_sufficient":"yes","linkable_pii":"no","model":"jev-1.16.0","proprietary_ip":"no","restricted":"no","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"no","semantic_role":"time","source_fingerprint":"daa843f54e587682e37765f2de7ffb7157f9800e69e404d17b1b201fa1738870","st":[68,770,3],"unstructured":"yes","targets":["method_result:get_cpuinfo#/methods/get_cpuinfo/returns/properties/observed_at"]},
"group#c8892da99f375b9ef5e6198698cf988d1059e88ce78f7ba3928ee205fff561af":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":690,"context":"infrastructure","ip":[0,1000],"pii":[20,980]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"container","source_fingerprint":"c8892da99f375b9ef5e6198698cf988d1059e88ce78f7ba3928ee205fff561af","st":[65,1000,2],"unstructured":"yes","targets":["method_input:get_loadavg#/methods/get_loadavg/args"]},
"group#8ad97e91b248197435e24d43389c1557b32b0adcc3aab1ce515dc276f816ed0d":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":790,"context":"infrastructure","ip":[0,1000],"pii":[50,960]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"container","source_fingerprint":"8ad97e91b248197435e24d43389c1557b32b0adcc3aab1ce515dc276f816ed0d","st":[65,1000,2],"unstructured":"yes","targets":["method_result:get_loadavg#/methods/get_loadavg/returns"]},
"group#c3bd04d50937c447bf574e5970913ae4ca259507058113d837fd3d4472295e3a":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":970,"context":"infrastructure","ip":[0,1000],"pii":[10,990]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"measurement","source_fingerprint":"c3bd04d50937c447bf574e5970913ae4ca259507058113d837fd3d4472295e3a","st":[36,980,3],"unstructured":"no","targets":["method_result:get_loadavg#/methods/get_loadavg/returns/properties/load1"]},
"group#2b19827da04fa36c527722cf4b688077101e81889343d3c8764c28b869576831":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":970,"context":"infrastructure","ip":[0,1000],"pii":[20,990]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"measurement","source_fingerprint":"2b19827da04fa36c527722cf4b688077101e81889343d3c8764c28b869576831","st":[36,970,3],"unstructured":"no","targets":["method_result:get_loadavg#/methods/get_loadavg/returns/properties/load15"]},
"group#d9c249ab8f701c881f5c7bb5db71e3afed8628666cf576adf1944972ccdd0dfa":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":980,"context":"infrastructure","ip":[0,1000],"pii":[20,990]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"measurement","source_fingerprint":"d9c249ab8f701c881f5c7bb5db71e3afed8628666cf576adf1944972ccdd0dfa","st":[36,970,3],"unstructured":"no","targets":["method_result:get_loadavg#/methods/get_loadavg/returns/properties/load5"]},
"group#3f22653924e6cb2595204e6ab5e2e96733a4335dec870b1d9c19a65176964bb2":{"direct_pii":"no","domain":"observability","evidence":[{"chunk_id":"chk_ver_47f8704e370d838fbc634288_structured-v2_457","chunk_sha256":"edb04dc3c79eb6d557825505f77de27138dc3a524428c30fcdeb092b83575a68","source_sha256":"b8ff7f2b7f8232bbd42b14a4fbbe4dddc12ce81d556efcd76d19dd89519499b3","source_uri":"https://raw.githubusercontent.com/oscal-compass-lab/fedramp-automation/76d0473eafe60676d4acbd6cd76362092c389c46/dist/content/rev4/baselines/json/FedRAMP_rev4_LOW-baseline-resolved-profile_catalog.json","version_id":"ver_47f8704e370d838fbc634288"}],"evidence_sufficient":"yes","linkable_pii":"no","model":"jev-1.16.0","proprietary_ip":"no","restricted":"unresolved","review_required":true,"routing":{"confidence":790,"context":"infrastructure"},"rubric":"field-context-grounded-v3-shared","secret":"no","semantic_role":"time","source_fingerprint":"3f22653924e6cb2595204e6ab5e2e96733a4335dec870b1d9c19a65176964bb2","st":[68,830,3],"unstructured":"yes","targets":["method_result:get_loadavg#/methods/get_loadavg/returns/properties/observed_at"]},
"group#5153afa2a673fbf6003252f02ab571edd6b0f4fb7efff234151216c81d44d718":{"direct_pii":"unresolved","domain":"compute","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":600,"context":"infrastructure","ip":[0,1000],"pii":[20,980]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"container","source_fingerprint":"5153afa2a673fbf6003252f02ab571edd6b0f4fb7efff234151216c81d44d718","st":[65,1000,2],"unstructured":"yes","targets":["method_input:get_meminfo#/methods/get_meminfo/args"]},
"group#3fa9b45971eb4af0b705ecdd435c0fb8f7b242080e46c69e74fbbebc85d3f657":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":780,"context":"infrastructure","ip":[0,1000],"pii":[30,970]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"container","source_fingerprint":"3fa9b45971eb4af0b705ecdd435c0fb8f7b242080e46c69e74fbbebc85d3f657","st":[65,1000,2],"unstructured":"yes","targets":["method_result:get_meminfo#/methods/get_meminfo/returns"]},
"group#066665e66bffb9baba3b6d00b7db58c09cf6cceac319bf8fc246bcb71d073db7":{"direct_pii":"unresolved","domain":"compute","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":960,"context":"infrastructure","ip":[0,1000],"pii":[20,990]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"measurement","source_fingerprint":"066665e66bffb9baba3b6d00b7db58c09cf6cceac319bf8fc246bcb71d073db7","st":[36,640,3],"unstructured":"no","targets":["method_result:get_meminfo#/methods/get_meminfo/returns/properties/available_kb"]},
"group#b0f0d4fa85d347e43e18c972cb3d4cb10c02da6008f9b7c7c7b3ad77700a426a":{"direct_pii":"no","domain":"unresolved","evidence":[{"chunk_id":"chk_ver_47f8704e370d838fbc634288_structured-v2_398","chunk_sha256":"714ea4f634219a25fc761830eca828848bafca74b30aabde300e5a27548c0469","source_sha256":"b8ff7f2b7f8232bbd42b14a4fbbe4dddc12ce81d556efcd76d19dd89519499b3","source_uri":"https://raw.githubusercontent.com/oscal-compass-lab/fedramp-automation/76d0473eafe60676d4acbd6cd76362092c389c46/dist/content/rev4/baselines/json/FedRAMP_rev4_LOW-baseline-resolved-profile_catalog.json","version_id":"ver_47f8704e370d838fbc634288"}],"evidence_sufficient":"yes","linkable_pii":"no","model":"jev-1.16.0","proprietary_ip":"no","restricted":"no","review_required":true,"routing":{"confidence":800,"context":"infrastructure"},"rubric":"field-context-grounded-v3-shared","secret":"no","semantic_role":"time","source_fingerprint":"b0f0d4fa85d347e43e18c972cb3d4cb10c02da6008f9b7c7c7b3ad77700a426a","st":[68,910,3],"unstructured":"yes","targets":["method_result:get_meminfo#/methods/get_meminfo/returns/properties/observed_at"]},
"group#d876831954b2e694a58477952e323f61f1bb950b4649aa0be492dc8fe5dae577":{"direct_pii":"unresolved","domain":"compute","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":990,"context":"infrastructure","ip":[0,1000],"pii":[30,980]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"measurement","source_fingerprint":"d876831954b2e694a58477952e323f61f1bb950b4649aa0be492dc8fe5dae577","st":[36,540,3],"unstructured":"no","targets":["method_result:get_meminfo#/methods/get_meminfo/returns/properties/total_kb"]},
"group#d45c47d9a285e4ff850936b9e51afa7c0995f185ed5c56f7baf30363b2ea9f31":{"direct_pii":"unresolved","domain":"compute","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":980,"context":"infrastructure","ip":[0,1000],"pii":[20,990]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"measurement","source_fingerprint":"d45c47d9a285e4ff850936b9e51afa7c0995f185ed5c56f7baf30363b2ea9f31","st":[36,750,3],"unstructured":"no","targets":["method_result:get_meminfo#/methods/get_meminfo/returns/properties/used_kb"]},
"group#715f7ceb4f1637b823dc4c94447958befc99ea028c8b011e584a1f57daa068f7":{"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":460,"context":"infrastructure","ip":[0,1000],"pii":[20,990]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"container","source_fingerprint":"715f7ceb4f1637b823dc4c94447958befc99ea028c8b011e584a1f57daa068f7","st":[65,1000,2],"unstructured":"yes","targets":["method_input:get_net_dev#/methods/get_net_dev/args"]},
"group#e61741c261ef8405b786b2bfd3843c356bd7cc5852d5f85b5ccc5fec0c72c354":{"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":700,"context":"infrastructure","ip":[0,1000],"pii":[50,950]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"e61741c261ef8405b786b2bfd3843c356bd7cc5852d5f85b5ccc5fec0c72c354","st":[65,1000,2],"unstructured":"yes","targets":["method_result:get_net_dev#/methods/get_net_dev/returns"]},
"group#d003d35df4f0c9349ddbfe51c89918efb4a8eaa130e752fb21807f6382216111":{"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":810,"context":"infrastructure","ip":[0,1000],"pii":[30,980]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"container","source_fingerprint":"d003d35df4f0c9349ddbfe51c89918efb4a8eaa130e752fb21807f6382216111","st":[65,970,3],"unstructured":"unresolved","targets":["method_result:get_net_dev#/methods/get_net_dev/returns/$defs/NetDevInterface"]},
"group#fdd68be7e5c4d8155fba2068117f1c66325552adf61b16986922ddd9b0a7205f":{"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":960,"context":"infrastructure","ip":[0,1000],"pii":[30,980]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"container","source_fingerprint":"fdd68be7e5c4d8155fba2068117f1c66325552adf61b16986922ddd9b0a7205f","st":[3,910,3],"unstructured":"yes","targets":["method_result:get_net_dev#/methods/get_net_dev/returns/properties/interfaces"]},
"group#0eb33e813fe682e3fd83c4b4f44a348a2d142568f05c8e18d835220ecdd986a8":{"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":700,"context":"infrastructure","ip":[0,1000],"pii":[30,970]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"container","source_fingerprint":"0eb33e813fe682e3fd83c4b4f44a348a2d142568f05c8e18d835220ecdd986a8","st":[59,1000,2],"unstructured":"unresolved","targets":["method_result:get_net_dev#/methods/get_net_dev/returns/properties/interfaces/items"]},
"group#084726e93824384294cc99ab0989b60b5e7c105c23daf72596913925d5ec8db0":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":870,"context":"infrastructure","ip":[0,1000],"pii":[40,970]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"time","source_fingerprint":"084726e93824384294cc99ab0989b60b5e7c105c23daf72596913925d5ec8db0","st":[68,920,3],"unstructured":"yes","targets":["method_result:get_net_dev#/methods/get_net_dev/returns/properties/observed_at"]},
"group#d1b808d8e27199c8f21a55d80863c018629d210c56e227acae15f0a86d960291":{"direct_pii":"unresolved","domain":"compute","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":360,"context":"infrastructure","ip":[0,1000],"pii":[90,920]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"container","source_fingerprint":"d1b808d8e27199c8f21a55d80863c018629d210c56e227acae15f0a86d960291","st":[65,1000,2],"unstructured":"yes","targets":["method_input:get_process_info#/methods/get_process_info/args"]},
"group#45a480dd1d75844c41da544417ba004c76f0e411baf0396e2ed2136c43153be5":{"direct_pii":"unresolved","domain":"compute","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":870,"context":"infrastructure","ip":[0,1000],"pii":[120,890]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"45a480dd1d75844c41da544417ba004c76f0e411baf0396e2ed2136c43153be5","st":[57,460,3],"unstructured":"no","targets":["method_input:get_process_info#/methods/get_process_info/args/properties/pid"]},
"group#46c0de8511a8509b562c0d319ec21e4be5fd55d61634005f4f2b37836941da9c":{"direct_pii":"unresolved","domain":"compute","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":570,"context":"infrastructure","ip":[10,1000],"pii":[220,790]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"container","source_fingerprint":"46c0de8511a8509b562c0d319ec21e4be5fd55d61634005f4f2b37836941da9c","st":[65,1000,2],"unstructured":"yes","targets":["method_result:get_process_info#/methods/get_process_info/returns"]},
"group#442f180b02a757b6496b1c688ea87949d76aa008d2034bac7b3a76644a121adb":{"direct_pii":"unresolved","domain":"compute","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":620,"context":"infrastructure","ip":[10,990],"pii":[240,770]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"442f180b02a757b6496b1c688ea87949d76aa008d2034bac7b3a76644a121adb","st":[65,980,3],"unstructured":"yes","targets":["method_result:get_process_info#/methods/get_process_info/returns/$defs/ProcessSnapshot","method_result:list_processes#/methods/list_processes/returns/$defs/ProcessSnapshot"]},
"group#91df4fb1441504567d8a0d3ca8903233bc7e4dbd84958415ac0c707cea666995":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":720,"context":"infrastructure","ip":[0,1000],"pii":[40,970]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"time","source_fingerprint":"91df4fb1441504567d8a0d3ca8903233bc7e4dbd84958415ac0c707cea666995","st":[68,870,3],"unstructured":"yes","targets":["method_result:get_process_info#/methods/get_process_info/returns/properties/observed_at"]},
"group#210fc4aaed307c710adf0227e22d28464085b85d59d1db4a63f0882c3cc12b78":{"direct_pii":"unresolved","domain":"compute","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":910,"context":"infrastructure","ip":[10,1000],"pii":[250,750]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"210fc4aaed307c710adf0227e22d28464085b85d59d1db4a63f0882c3cc12b78","st":[65,830,3],"unstructured":"unresolved","targets":["method_result:get_process_info#/methods/get_process_info/returns/properties/process"]},
"group#18d9ff7b7beebacac6e277b0cb4e9627a4a8b3df3cdfcb823a1c8ec441306520":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":620,"context":"infrastructure","ip":[10,990],"pii":[180,830]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"18d9ff7b7beebacac6e277b0cb4e9627a4a8b3df3cdfcb823a1c8ec441306520","st":[59,1000,2],"unstructured":"unresolved","targets":["method_result:get_process_info#/methods/get_process_info/returns/properties/process/anyOf/0"]},
"group#c1a5573bbfb693f24c7f2554e9b79ad266712e53eed4a8364b8ec986d93dce3e":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":380,"context":"infrastructure","ip":[10,1000],"pii":[30,970]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"c1a5573bbfb693f24c7f2554e9b79ad266712e53eed4a8364b8ec986d93dce3e","st":[40,1000,2],"unstructured":"no","targets":["method_result:get_process_info#/methods/get_process_info/returns/properties/process/anyOf/1"]},
"group#baf90f342fe0f42b0d74741badc0be765d9b3208514ba1160261db06d319243f":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":520,"context":"infrastructure","ip":[10,1000],"pii":[30,970]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"container","source_fingerprint":"baf90f342fe0f42b0d74741badc0be765d9b3208514ba1160261db06d319243f","st":[65,1000,2],"unstructured":"yes","targets":["method_input:get_uptime#/methods/get_uptime/args"]},
"group#105eadd09dd440f631e96498125b8244828a8567b22e0e9ecb2ed94d7d926970":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":660,"context":"infrastructure","ip":[0,1000],"pii":[60,940]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"105eadd09dd440f631e96498125b8244828a8567b22e0e9ecb2ed94d7d926970","st":[65,1000,2],"unstructured":"yes","targets":["method_result:get_uptime#/methods/get_uptime/returns"]},
"group#5cbc08bc1b824a06f8fedc921663937d07442fcfcea12457325a0c335b34dfd3":{"direct_pii":"no","domain":"unresolved","evidence":[{"chunk_id":"chk_ver_47f8704e370d838fbc634288_structured-v2_398","chunk_sha256":"714ea4f634219a25fc761830eca828848bafca74b30aabde300e5a27548c0469","source_sha256":"b8ff7f2b7f8232bbd42b14a4fbbe4dddc12ce81d556efcd76d19dd89519499b3","source_uri":"https://raw.githubusercontent.com/oscal-compass-lab/fedramp-automation/76d0473eafe60676d4acbd6cd76362092c389c46/dist/content/rev4/baselines/json/FedRAMP_rev4_LOW-baseline-resolved-profile_catalog.json","version_id":"ver_47f8704e370d838fbc634288"}],"evidence_sufficient":"yes","linkable_pii":"no","model":"jev-1.16.0","proprietary_ip":"no","restricted":"no","review_required":true,"routing":{"confidence":840,"context":"infrastructure"},"rubric":"field-context-grounded-v3-shared","secret":"no","semantic_role":"time","source_fingerprint":"5cbc08bc1b824a06f8fedc921663937d07442fcfcea12457325a0c335b34dfd3","st":[68,930,3],"unstructured":"yes","targets":["method_result:get_uptime#/methods/get_uptime/returns/properties/observed_at"]},
"group#245a26505f94263952211e5049a91247245cba2edc8d0a698625964e2a6344bd":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":980,"context":"infrastructure","ip":[0,1000],"pii":[30,980]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"245a26505f94263952211e5049a91247245cba2edc8d0a698625964e2a6344bd","st":[17,900,3],"unstructured":"no","targets":["method_result:get_uptime#/methods/get_uptime/returns/properties/uptime_secs"]},
"group#9e0446ea2d04f1e890bfa6098d459a15bc9f1240324745cbeece134b4e3bbf3f":{"direct_pii":"unresolved","domain":"compute","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":410,"context":"infrastructure","ip":[10,1000],"pii":[50,960]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"container","source_fingerprint":"9e0446ea2d04f1e890bfa6098d459a15bc9f1240324745cbeece134b4e3bbf3f","st":[65,1000,2],"unstructured":"yes","targets":["method_input:list_processes#/methods/list_processes/args"]},
"group#605e6454b1776f4f0a1f350d1e0667fd485ab752069f0b70204c1749a73efdb7":{"direct_pii":"unresolved","domain":"compute","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":530,"context":"infrastructure","ip":[10,1000],"pii":[250,750]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"container","source_fingerprint":"605e6454b1776f4f0a1f350d1e0667fd485ab752069f0b70204c1749a73efdb7","st":[65,1000,2],"unstructured":"yes","targets":["method_result:list_processes#/methods/list_processes/returns"]},
"group#4484f1edd3041d1a4db35ceb82dbbf8848c5124b9da83d9870de4667bc8e0df3":{"direct_pii":"unresolved","domain":"observability","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":760,"context":"infrastructure","ip":[0,1000],"pii":[40,970]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"time","source_fingerprint":"4484f1edd3041d1a4db35ceb82dbbf8848c5124b9da83d9870de4667bc8e0df3","st":[68,920,3],"unstructured":"yes","targets":["method_result:list_processes#/methods/list_processes/returns/properties/observed_at"]},
"group#6634406a5877016d58d0d1f02a08ca1a5697ff25476321aa9a0c55f49cfbaf41":{"direct_pii":"unresolved","domain":"compute","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":940,"context":"infrastructure","ip":[10,1000],"pii":[240,770]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"container","source_fingerprint":"6634406a5877016d58d0d1f02a08ca1a5697ff25476321aa9a0c55f49cfbaf41","st":[3,990,3],"unstructured":"yes","targets":["method_result:list_processes#/methods/list_processes/returns/properties/processes"]},
"group#9bc3c6e38aa27f8ed09ab03c87b67c9a1edf3396da24f86d36a72a194e184fe4":{"direct_pii":"unresolved","domain":"compute","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":700,"context":"infrastructure","ip":[10,990],"pii":[240,770]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"container","source_fingerprint":"9bc3c6e38aa27f8ed09ab03c87b67c9a1edf3396da24f86d36a72a194e184fe4","st":[59,1000,2],"unstructured":"yes","targets":["method_result:list_processes#/methods/list_processes/returns/properties/processes/items"]}
}"####,
    }
}
// End source-owned Jev field context.
