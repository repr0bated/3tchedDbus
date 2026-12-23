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
    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"compute","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":1000,"context":"infrastructure","ip":[0,1000],"pii":[40,960]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"e6bdff42deda8b7c1b3cf96dfeb9eb1d7088b8e5762a1146eff15c980316acf3","unstructured":"yes"} */ /// Parsed /proc/meminfo values.
    #[serde(default)]
    #[schemars(
        description = "Parsed /proc/meminfo values.",
        extend("readOnly" = true),
        extend("x-oscal-subid" = "obs.service.procfs.memory.query@v2")
    )]
    pub memory: MemInfo,
    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":1000,"context":"infrastructure","ip":[0,1000],"pii":[30,980]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"1a25a0cd58b7afb827a3ec9c250901e061c2101db34c20f01eb55e2579227650","unstructured":"unresolved"} */ /// Parsed /proc/loadavg values.
    #[serde(default)]
    #[schemars(
        description = "Parsed /proc/loadavg values.",
        extend("readOnly" = true),
        extend("x-oscal-subid" = "obs.service.procfs.loadavg.query@v1")
    )]
    pub loadavg: LoadAvg,
    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":990,"context":"infrastructure","ip":[0,1000],"pii":[40,970]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"f0bc097496c8e40e2caf0143d12f2fd9f49c18bd522aeb2b3332fb126feb5c38","unstructured":"yes"} */ /// Parsed /proc/uptime values.
    #[serde(default)]
    #[schemars(
        description = "Parsed /proc/uptime values.",
        extend("readOnly" = true),
        extend("x-oscal-subid" = "obs.service.procfs.uptime.query@v1")
    )]
    pub uptime: Uptime,
    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"compute","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":1000,"context":"infrastructure","ip":[0,1000],"pii":[30,980]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"observed_state","source_fingerprint":"26f0cc4e5a5e9bec63384275ce0ad14f229025a5c6af45314552613406113c74","unstructured":"yes"} */ /// Parsed CPU inventory from /proc/cpuinfo.
    #[serde(default)]
    #[schemars(
        description = "Parsed CPU inventory from /proc/cpuinfo.",
        with = "serde_json::Value",
        extend("readOnly" = true),
        extend("x-oscal-subid" = "obs.service.procfs.cpuinfo.query@v1")
    )]
    pub cpuinfo: Value,
    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"compute","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":1000,"context":"infrastructure","ip":[0,1000],"pii":[40,950]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"125be1defb3f6601680f57cbc0de50a686026d2625e6beebaa97ed33a47a6ab2","unstructured":"yes"} */ /// Parsed /proc/stat values.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[schemars(
        description = "Parsed /proc/stat values.",
        with = "serde_json::Value",
        extend("readOnly" = true),
        extend("x-oscal-subid" = "obs.service.procfs.stat.query@v1")
    )]
    pub stat: Option<Value>,
    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":1000,"context":"infrastructure","ip":[0,1000],"pii":[60,950]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"c76091acf04c96f6fa22823f2ac90bdc3d4dbfb1bd6aa20d912db5cd5217e72b","unstructured":"yes"} */ /// Parsed /proc/net/dev counters.
    #[serde(default)]
    #[schemars(
        description = "Parsed /proc/net/dev counters.",
        extend("readOnly" = true),
        extend("x-oscal-subid" = "obs.service.procfs.net-dev.query@v1")
    )]
    pub net_dev: NetDev,
    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"storage","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":1000,"context":"infrastructure","ip":[0,1000],"pii":[110,890]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"observed_state","source_fingerprint":"b96bbb4773b36944dc32999139469a04b66d52c8bbdc0e574c789780ae3e85d7","unstructured":"yes"} */ /// Parsed /proc/mounts entries.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[schemars(
        description = "Parsed /proc/mounts entries.",
        extend("readOnly" = true),
        extend("x-oscal-subid" = "obs.service.procfs.mounts.query@v1")
    )]
    pub mounts: Option<Vec<MountEntry>>,
    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":1000,"context":"infrastructure","ip":[0,1000],"pii":[50,930]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"4c2993b3a71b180df403f8fb55bf26c5e0b13795e7f6ce98309e788db01565cc","unstructured":"yes"} */ /// Kernel version from /proc/version.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[schemars(
        description = "Kernel version from /proc/version.",
        with = "serde_json::Value",
        extend("readOnly" = true),
        extend("x-oscal-subid" = "obs.service.procfs.kernel.query@v1")
    )]
    pub kernel: Option<Value>,
    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":1000,"context":"infrastructure","ip":[0,1000],"pii":[20,990]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"b3d5a70acce4bd0028b90a5013682c5bda305e2cd96c70e5d84e72a2b50c0f0a","unstructured":"yes"} */ /// Parsed /proc/vmstat values.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[schemars(
        description = "Parsed /proc/vmstat values.",
        with = "serde_json::Value",
        extend("readOnly" = true),
        extend("x-oscal-subid" = "obs.service.procfs.vmstat.query@v1")
    )]
    pub vmstat: Option<Value>,
    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"storage","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":990,"context":"infrastructure","ip":[0,1000],"pii":[30,970]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"f06d6f3c48d1d5cff0d0383291f16e1d4d2936f9352f319a31905fceaceef4f6","unstructured":"yes"} */ /// Parsed /proc/diskstats rows.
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
    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":930,"context":"infrastructure","ip":[0,1000],"pii":[70,950]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"0e7479990d5818413778d08c574401d51f9d4ec77c23174ef5a3adc1bda50ffc","unstructured":"yes"} */ pub interface: String,
    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":970,"context":"infrastructure","ip":[0,1000],"pii":[20,980]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"measurement","source_fingerprint":"5e6ca7d2809d9f651b63c69a1d79fa118c00cc96858a393b368b38e23c8de486","unstructured":"no"} */ pub rx_bytes: u64,
    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":970,"context":"infrastructure","ip":[0,1000],"pii":[30,980]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"measurement","source_fingerprint":"2e32e3ff8c2fba37e656761591d9fe199315b01f346e9e4abfe78148c354ce6c","unstructured":"no"} */ pub rx_packets: u64,
    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":990,"context":"infrastructure","ip":[0,1000],"pii":[20,990]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"measurement","source_fingerprint":"61a2603b08270dd9cb20e5134186aa9aeed13da9a9ffe51df87d202b46634c99","unstructured":"no"} */ pub rx_errors: u64,
    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":980,"context":"infrastructure","ip":[0,1000],"pii":[20,980]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"measurement","source_fingerprint":"4bbb366255cb8d80b41b5ccee9b0cbda14d474235cccf49968f30bd09c1a9ce5","unstructured":"no"} */ pub tx_bytes: u64,
    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":980,"context":"infrastructure","ip":[0,1000],"pii":[30,980]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"measurement","source_fingerprint":"5109e6c395589c5eff3af4959a95d629f6edae79a4e8aea8e49295d774726eba","unstructured":"no"} */ pub tx_packets: u64,
    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":980,"context":"infrastructure","ip":[0,1000],"pii":[10,990]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"measurement","source_fingerprint":"f5676f59d5a43831dbe16557077fdf7710a9c3edb9ca895af6c1cc316c0825c8","unstructured":"no"} */ pub tx_errors: u64,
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
    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"compute","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":930,"context":"infrastructure","ip":[0,1000],"pii":[90,910]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"identifier","source_fingerprint":"3447f7b4fbadc86832ab2782644035dd378d3c4104c7fada2ec048183dc4ccfe","unstructured":"unresolved"} */ pub pid: i32,
    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"compute","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":960,"context":"infrastructure","ip":[10,990],"pii":[160,850]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"888ad3b7ed99695addd83531db61952d92b3e35d93688472ac37abaa2c4f6b91","unstructured":"yes"} */ pub name: String,
    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"compute","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":990,"context":"infrastructure","ip":[0,1000],"pii":[20,990]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"measurement","source_fingerprint":"d9a7e93699d20646d0bc38ca2aada05eb0416e61a79f05104dfd36be433cd38a","unstructured":"no"} */ pub memory_bytes: u64,
    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"compute","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":970,"context":"infrastructure","ip":[0,1000],"pii":[20,980]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"measurement","source_fingerprint":"4c3dfd8e691706700890ef7efda808cc211ad67db645c65b8aa53aa4a69bff20","unstructured":"unresolved"} */ pub virtual_memory_bytes: u64,
    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"compute","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":960,"context":"infrastructure","ip":[0,1000],"pii":[20,980]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"observed_state","source_fingerprint":"5c9bbe8279242147118352334ac3d6b0c6530d78c08ecdc6d2f79d9f7c4f77a3","unstructured":"yes"} */ pub status: String,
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
    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"compute","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":960,"context":"infrastructure","ip":[0,1000],"pii":[20,980]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"291d1db3b4f8b724944d9492807299b803443c970f76b364117a08f3f01e1f95","unstructured":"yes"} */ pub name: String,
    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"compute","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":1000,"context":"infrastructure","ip":[0,1000],"pii":[20,980]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"95b3eb0e12a94143f4794c697bab8a153c696c9e8c6bae24aaa6ae675e65496b","unstructured":"yes"} */ pub brand: Option<String>,
    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"compute","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":990,"context":"infrastructure","ip":[0,1000],"pii":[20,990]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"measurement","source_fingerprint":"f3b22c803b5b7e1510fe3fac81f29489bd30da47d36f8146a22ad0a72c451723","unstructured":"no"} */ pub frequency_mhz: Option<u64>,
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
"group#e6bdff42deda8b7c1b3cf96dfeb9eb1d7088b8e5762a1146eff15c980316acf3":{"direct_pii":"unresolved","domain":"compute","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":1000,"context":"infrastructure","ip":[0,1000],"pii":[40,960]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"e6bdff42deda8b7c1b3cf96dfeb9eb1d7088b8e5762a1146eff15c980316acf3","unstructured":"yes","targets":["state#/fields/memory"]},
"group#1a25a0cd58b7afb827a3ec9c250901e061c2101db34c20f01eb55e2579227650":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":1000,"context":"infrastructure","ip":[0,1000],"pii":[30,980]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"1a25a0cd58b7afb827a3ec9c250901e061c2101db34c20f01eb55e2579227650","unstructured":"unresolved","targets":["state#/fields/loadavg"]},
"group#f0bc097496c8e40e2caf0143d12f2fd9f49c18bd522aeb2b3332fb126feb5c38":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":990,"context":"infrastructure","ip":[0,1000],"pii":[40,970]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"f0bc097496c8e40e2caf0143d12f2fd9f49c18bd522aeb2b3332fb126feb5c38","unstructured":"yes","targets":["state#/fields/uptime"]},
"group#26f0cc4e5a5e9bec63384275ce0ad14f229025a5c6af45314552613406113c74":{"direct_pii":"unresolved","domain":"compute","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":1000,"context":"infrastructure","ip":[0,1000],"pii":[30,980]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"observed_state","source_fingerprint":"26f0cc4e5a5e9bec63384275ce0ad14f229025a5c6af45314552613406113c74","unstructured":"yes","targets":["state#/fields/cpuinfo"]},
"group#125be1defb3f6601680f57cbc0de50a686026d2625e6beebaa97ed33a47a6ab2":{"direct_pii":"unresolved","domain":"compute","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":1000,"context":"infrastructure","ip":[0,1000],"pii":[40,950]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"125be1defb3f6601680f57cbc0de50a686026d2625e6beebaa97ed33a47a6ab2","unstructured":"yes","targets":["state#/fields/stat"]},
"group#c76091acf04c96f6fa22823f2ac90bdc3d4dbfb1bd6aa20d912db5cd5217e72b":{"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":1000,"context":"infrastructure","ip":[0,1000],"pii":[60,950]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"c76091acf04c96f6fa22823f2ac90bdc3d4dbfb1bd6aa20d912db5cd5217e72b","unstructured":"yes","targets":["state#/fields/net_dev"]},
"group#b96bbb4773b36944dc32999139469a04b66d52c8bbdc0e574c789780ae3e85d7":{"direct_pii":"unresolved","domain":"storage","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":1000,"context":"infrastructure","ip":[0,1000],"pii":[110,890]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"observed_state","source_fingerprint":"b96bbb4773b36944dc32999139469a04b66d52c8bbdc0e574c789780ae3e85d7","unstructured":"yes","targets":["state#/fields/mounts"]},
"group#4c2993b3a71b180df403f8fb55bf26c5e0b13795e7f6ce98309e788db01565cc":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":1000,"context":"infrastructure","ip":[0,1000],"pii":[50,930]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"4c2993b3a71b180df403f8fb55bf26c5e0b13795e7f6ce98309e788db01565cc","unstructured":"yes","targets":["state#/fields/kernel"]},
"group#b3d5a70acce4bd0028b90a5013682c5bda305e2cd96c70e5d84e72a2b50c0f0a":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":1000,"context":"infrastructure","ip":[0,1000],"pii":[20,990]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"b3d5a70acce4bd0028b90a5013682c5bda305e2cd96c70e5d84e72a2b50c0f0a","unstructured":"yes","targets":["state#/fields/vmstat"]},
"group#f06d6f3c48d1d5cff0d0383291f16e1d4d2936f9352f319a31905fceaceef4f6":{"direct_pii":"unresolved","domain":"storage","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":990,"context":"infrastructure","ip":[0,1000],"pii":[30,970]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"f06d6f3c48d1d5cff0d0383291f16e1d4d2936f9352f319a31905fceaceef4f6","unstructured":"yes","targets":["state#/fields/diskstats"]},
"group#0e7479990d5818413778d08c574401d51f9d4ec77c23174ef5a3adc1bda50ffc":{"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":930,"context":"infrastructure","ip":[0,1000],"pii":[70,950]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"0e7479990d5818413778d08c574401d51f9d4ec77c23174ef5a3adc1bda50ffc","unstructured":"yes","targets":["method_result:get_net_dev#/methods/get_net_dev/returns/$defs/NetDevInterface/properties/interface"]},
"group#5e6ca7d2809d9f651b63c69a1d79fa118c00cc96858a393b368b38e23c8de486":{"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":970,"context":"infrastructure","ip":[0,1000],"pii":[20,980]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"measurement","source_fingerprint":"5e6ca7d2809d9f651b63c69a1d79fa118c00cc96858a393b368b38e23c8de486","unstructured":"no","targets":["method_result:get_net_dev#/methods/get_net_dev/returns/$defs/NetDevInterface/properties/rx_bytes"]},
"group#2e32e3ff8c2fba37e656761591d9fe199315b01f346e9e4abfe78148c354ce6c":{"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":970,"context":"infrastructure","ip":[0,1000],"pii":[30,980]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"measurement","source_fingerprint":"2e32e3ff8c2fba37e656761591d9fe199315b01f346e9e4abfe78148c354ce6c","unstructured":"no","targets":["method_result:get_net_dev#/methods/get_net_dev/returns/$defs/NetDevInterface/properties/rx_packets"]},
"group#61a2603b08270dd9cb20e5134186aa9aeed13da9a9ffe51df87d202b46634c99":{"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":990,"context":"infrastructure","ip":[0,1000],"pii":[20,990]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"measurement","source_fingerprint":"61a2603b08270dd9cb20e5134186aa9aeed13da9a9ffe51df87d202b46634c99","unstructured":"no","targets":["method_result:get_net_dev#/methods/get_net_dev/returns/$defs/NetDevInterface/properties/rx_errors"]},
"group#4bbb366255cb8d80b41b5ccee9b0cbda14d474235cccf49968f30bd09c1a9ce5":{"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":980,"context":"infrastructure","ip":[0,1000],"pii":[20,980]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"measurement","source_fingerprint":"4bbb366255cb8d80b41b5ccee9b0cbda14d474235cccf49968f30bd09c1a9ce5","unstructured":"no","targets":["method_result:get_net_dev#/methods/get_net_dev/returns/$defs/NetDevInterface/properties/tx_bytes"]},
"group#5109e6c395589c5eff3af4959a95d629f6edae79a4e8aea8e49295d774726eba":{"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":980,"context":"infrastructure","ip":[0,1000],"pii":[30,980]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"measurement","source_fingerprint":"5109e6c395589c5eff3af4959a95d629f6edae79a4e8aea8e49295d774726eba","unstructured":"no","targets":["method_result:get_net_dev#/methods/get_net_dev/returns/$defs/NetDevInterface/properties/tx_packets"]},
"group#f5676f59d5a43831dbe16557077fdf7710a9c3edb9ca895af6c1cc316c0825c8":{"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":980,"context":"infrastructure","ip":[0,1000],"pii":[10,990]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"measurement","source_fingerprint":"f5676f59d5a43831dbe16557077fdf7710a9c3edb9ca895af6c1cc316c0825c8","unstructured":"no","targets":["method_result:get_net_dev#/methods/get_net_dev/returns/$defs/NetDevInterface/properties/tx_errors"]},
"group#3447f7b4fbadc86832ab2782644035dd378d3c4104c7fada2ec048183dc4ccfe":{"direct_pii":"unresolved","domain":"compute","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":930,"context":"infrastructure","ip":[0,1000],"pii":[90,910]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"identifier","source_fingerprint":"3447f7b4fbadc86832ab2782644035dd378d3c4104c7fada2ec048183dc4ccfe","unstructured":"unresolved","targets":["method_result:get_process_info#/methods/get_process_info/returns/$defs/ProcessSnapshot/properties/pid","method_result:list_processes#/methods/list_processes/returns/$defs/ProcessSnapshot/properties/pid"]},
"group#888ad3b7ed99695addd83531db61952d92b3e35d93688472ac37abaa2c4f6b91":{"direct_pii":"unresolved","domain":"compute","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":960,"context":"infrastructure","ip":[10,990],"pii":[160,850]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"888ad3b7ed99695addd83531db61952d92b3e35d93688472ac37abaa2c4f6b91","unstructured":"yes","targets":["method_result:get_process_info#/methods/get_process_info/returns/$defs/ProcessSnapshot/properties/name","method_result:list_processes#/methods/list_processes/returns/$defs/ProcessSnapshot/properties/name"]},
"group#d9a7e93699d20646d0bc38ca2aada05eb0416e61a79f05104dfd36be433cd38a":{"direct_pii":"unresolved","domain":"compute","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":990,"context":"infrastructure","ip":[0,1000],"pii":[20,990]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"measurement","source_fingerprint":"d9a7e93699d20646d0bc38ca2aada05eb0416e61a79f05104dfd36be433cd38a","unstructured":"no","targets":["method_result:get_process_info#/methods/get_process_info/returns/$defs/ProcessSnapshot/properties/memory_bytes","method_result:list_processes#/methods/list_processes/returns/$defs/ProcessSnapshot/properties/memory_bytes"]},
"group#4c3dfd8e691706700890ef7efda808cc211ad67db645c65b8aa53aa4a69bff20":{"direct_pii":"unresolved","domain":"compute","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":970,"context":"infrastructure","ip":[0,1000],"pii":[20,980]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"measurement","source_fingerprint":"4c3dfd8e691706700890ef7efda808cc211ad67db645c65b8aa53aa4a69bff20","unstructured":"unresolved","targets":["method_result:get_process_info#/methods/get_process_info/returns/$defs/ProcessSnapshot/properties/virtual_memory_bytes","method_result:list_processes#/methods/list_processes/returns/$defs/ProcessSnapshot/properties/virtual_memory_bytes"]},
"group#5c9bbe8279242147118352334ac3d6b0c6530d78c08ecdc6d2f79d9f7c4f77a3":{"direct_pii":"unresolved","domain":"compute","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":960,"context":"infrastructure","ip":[0,1000],"pii":[20,980]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"observed_state","source_fingerprint":"5c9bbe8279242147118352334ac3d6b0c6530d78c08ecdc6d2f79d9f7c4f77a3","unstructured":"yes","targets":["method_result:get_process_info#/methods/get_process_info/returns/$defs/ProcessSnapshot/properties/status","method_result:list_processes#/methods/list_processes/returns/$defs/ProcessSnapshot/properties/status"]},
"group#291d1db3b4f8b724944d9492807299b803443c970f76b364117a08f3f01e1f95":{"direct_pii":"unresolved","domain":"compute","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":960,"context":"infrastructure","ip":[0,1000],"pii":[20,980]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"291d1db3b4f8b724944d9492807299b803443c970f76b364117a08f3f01e1f95","unstructured":"yes","targets":["method_result:get_cpuinfo#/methods/get_cpuinfo/returns/$defs/CpuSnapshot/properties/name"]},
"group#95b3eb0e12a94143f4794c697bab8a153c696c9e8c6bae24aaa6ae675e65496b":{"direct_pii":"unresolved","domain":"compute","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":1000,"context":"infrastructure","ip":[0,1000],"pii":[20,980]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"95b3eb0e12a94143f4794c697bab8a153c696c9e8c6bae24aaa6ae675e65496b","unstructured":"yes","targets":["method_result:get_cpuinfo#/methods/get_cpuinfo/returns/$defs/CpuSnapshot/properties/brand"]},
"group#f3b22c803b5b7e1510fe3fac81f29489bd30da47d36f8146a22ad0a72c451723":{"direct_pii":"unresolved","domain":"compute","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":990,"context":"infrastructure","ip":[0,1000],"pii":[20,990]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"measurement","source_fingerprint":"f3b22c803b5b7e1510fe3fac81f29489bd30da47d36f8146a22ad0a72c451723","unstructured":"no","targets":["method_result:get_cpuinfo#/methods/get_cpuinfo/returns/$defs/CpuSnapshot/properties/frequency_mhz"]},
"group#c2fcec0ec97e6c78df48071d8fd06269967cc66415e4790d18ca52bd76ea1937":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":980,"context":"infrastructure","ip":[0,1000],"pii":[10,990]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"c2fcec0ec97e6c78df48071d8fd06269967cc66415e4790d18ca52bd76ea1937","unstructured":"no","targets":["state#/fields/loadavg/field_type/object/load1"]},
"group#4f584b10bac6f2e52610c305b6f5d4d217d4d3dafb1a63e65404e5b090f9ed70":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":990,"context":"infrastructure","ip":[0,1000],"pii":[10,990]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"measurement","source_fingerprint":"4f584b10bac6f2e52610c305b6f5d4d217d4d3dafb1a63e65404e5b090f9ed70","unstructured":"no","targets":["state#/fields/loadavg/field_type/object/load15"]},
"group#41ffa9f68b2b6e71864cf712cc566c60df30856dd7fa96f30e3484667cf56c18":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":980,"context":"infrastructure","ip":[0,1000],"pii":[10,990]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"41ffa9f68b2b6e71864cf712cc566c60df30856dd7fa96f30e3484667cf56c18","unstructured":"no","targets":["state#/fields/loadavg/field_type/object/load5"]},
"group#7bd8143cfa6486ecaedba285600ea7a9967690faeb893f56588ea7204932fd8c":{"direct_pii":"unresolved","domain":"compute","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":990,"context":"infrastructure","ip":[0,1000],"pii":[10,990]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"measurement","source_fingerprint":"7bd8143cfa6486ecaedba285600ea7a9967690faeb893f56588ea7204932fd8c","unstructured":"no","targets":["state#/fields/memory/field_type/object/available_kb"]},
"group#e1ea41176b4118dc91274331bee3c45c390d50ae987301ff12466e062787f09c":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":990,"context":"infrastructure","ip":[0,1000],"pii":[10,990]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"e1ea41176b4118dc91274331bee3c45c390d50ae987301ff12466e062787f09c","unstructured":"no","targets":["state#/fields/memory/field_type/object/total_kb"]},
"group#31b5b7ea013505b908e31e71fcee9a53ccf04932d54d2579fa4cd999974a06c0":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":990,"context":"infrastructure","ip":[0,1000],"pii":[10,990]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"31b5b7ea013505b908e31e71fcee9a53ccf04932d54d2579fa4cd999974a06c0","unstructured":"unresolved","targets":["state#/fields/memory/field_type/object/used_kb"]},
"group#a538b9b8e44cbe9a64f216b3cc82ed72c6f360305c979c31644c422618654e34":{"direct_pii":"unresolved","domain":"storage","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":900,"context":"infrastructure","ip":[0,1000],"pii":[40,960]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"container","source_fingerprint":"a538b9b8e44cbe9a64f216b3cc82ed72c6f360305c979c31644c422618654e34","unstructured":"yes","targets":["state#/fields/mounts/field_type/array"]},
"group#c6ec6d5a667324d02b8f714ac06d6b0c02399ac14b0add5fa8c824bf22f31dd1":{"direct_pii":"unresolved","domain":"storage","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":990,"context":"infrastructure","ip":[0,1000],"pii":[50,960]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"c6ec6d5a667324d02b8f714ac06d6b0c02399ac14b0add5fa8c824bf22f31dd1","unstructured":"yes","targets":["state#/fields/mounts/field_type/array/object/device"]},
"group#1014b9d4cb98afe1ce64ab0fa78dfc5515832fb10ee5501525842ded9d580429":{"direct_pii":"unresolved","domain":"storage","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":990,"context":"infrastructure","ip":[0,1000],"pii":[20,980]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"1014b9d4cb98afe1ce64ab0fa78dfc5515832fb10ee5501525842ded9d580429","unstructured":"yes","targets":["state#/fields/mounts/field_type/array/object/fstype"]},
"group#0feacad9656df1c44394ac0aec6bc85463f57c5d0ab1cc81cf67f452d6cc45f7":{"direct_pii":"unresolved","domain":"storage","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":990,"context":"infrastructure","ip":[0,1000],"pii":[110,900]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"0feacad9656df1c44394ac0aec6bc85463f57c5d0ab1cc81cf67f452d6cc45f7","unstructured":"yes","targets":["state#/fields/mounts/field_type/array/object/mountpoint"]},
"group#193f7b0c60ee0728f83fb9ba6aebfb6565c91f242d16be4bccc775896ef50436":{"direct_pii":"unresolved","domain":"storage","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":990,"context":"infrastructure","ip":[0,1000],"pii":[40,970]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"193f7b0c60ee0728f83fb9ba6aebfb6565c91f242d16be4bccc775896ef50436","unstructured":"yes","targets":["state#/fields/mounts/field_type/array/object/options"]},
"group#de40465ac44374fd788b3970e26706747e2bd491599fadc91d2406da8e305d6e":{"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":990,"context":"infrastructure","ip":[0,1000],"pii":[20,980]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"container","source_fingerprint":"de40465ac44374fd788b3970e26706747e2bd491599fadc91d2406da8e305d6e","unstructured":"yes","targets":["state#/fields/net_dev/field_type/object/interfaces"]},
"group#96ffc38309fee8dbd0376006e2ad8630a32a42425198006c205db2ea21619094":{"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":860,"context":"infrastructure","ip":[0,1000],"pii":[30,970]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"container","source_fingerprint":"96ffc38309fee8dbd0376006e2ad8630a32a42425198006c205db2ea21619094","unstructured":"yes","targets":["state#/fields/net_dev/field_type/object/interfaces/field_type/array"]},
"group#5d4737f8e8891a8326d974dacbe0172f14ce4bfc69531e30006586b1194971ea":{"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":990,"context":"infrastructure","ip":[0,1000],"pii":[40,960]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"5d4737f8e8891a8326d974dacbe0172f14ce4bfc69531e30006586b1194971ea","unstructured":"yes","targets":["state#/fields/net_dev/field_type/object/interfaces/field_type/array/object/interface"]},
"group#9caba39caf9382bbe37b49174f20daa9b7a1dcf614d1645ec4338d82825c4448":{"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":990,"context":"infrastructure","ip":[0,1000],"pii":[20,990]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"measurement","source_fingerprint":"9caba39caf9382bbe37b49174f20daa9b7a1dcf614d1645ec4338d82825c4448","unstructured":"no","targets":["state#/fields/net_dev/field_type/object/interfaces/field_type/array/object/rx_bytes"]},
"group#bf5774c86945a4bfcdfe4ff70f53d6e88e2e6c553d12b060cff900f44133e4f6":{"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":990,"context":"infrastructure","ip":[0,1000],"pii":[10,990]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"measurement","source_fingerprint":"bf5774c86945a4bfcdfe4ff70f53d6e88e2e6c553d12b060cff900f44133e4f6","unstructured":"no","targets":["state#/fields/net_dev/field_type/object/interfaces/field_type/array/object/rx_errors"]},
"group#16172a930f4b13c55f97ea1924ae2b1502d743baedc402014eba0a1b273b4402":{"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":990,"context":"infrastructure","ip":[0,1000],"pii":[10,990]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"measurement","source_fingerprint":"16172a930f4b13c55f97ea1924ae2b1502d743baedc402014eba0a1b273b4402","unstructured":"no","targets":["state#/fields/net_dev/field_type/object/interfaces/field_type/array/object/rx_packets"]},
"group#d8398779d8309c9d9ddd99b687c9d22380886c5297d5c650d61fd798c755e40f":{"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":990,"context":"infrastructure","ip":[0,1000],"pii":[10,990]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"measurement","source_fingerprint":"d8398779d8309c9d9ddd99b687c9d22380886c5297d5c650d61fd798c755e40f","unstructured":"no","targets":["state#/fields/net_dev/field_type/object/interfaces/field_type/array/object/tx_bytes"]},
"group#69d9fb026920f4d5ce4a6f97a5702d0b4b7298b0b53a8166cc001b230c3cb798":{"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":990,"context":"infrastructure","ip":[0,1000],"pii":[10,990]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"measurement","source_fingerprint":"69d9fb026920f4d5ce4a6f97a5702d0b4b7298b0b53a8166cc001b230c3cb798","unstructured":"no","targets":["state#/fields/net_dev/field_type/object/interfaces/field_type/array/object/tx_errors"]},
"group#d757d6acb69605148dbc5cb63ac1338329a49cc184163c0226801da28af999f8":{"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":990,"context":"infrastructure","ip":[0,1000],"pii":[10,1000]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"measurement","source_fingerprint":"d757d6acb69605148dbc5cb63ac1338329a49cc184163c0226801da28af999f8","unstructured":"no","targets":["state#/fields/net_dev/field_type/object/interfaces/field_type/array/object/tx_packets"]},
"group#183dd246b520170ed8d3cc1f6d843261056a4553d7cf722aa555fbed186df4e3":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":990,"context":"infrastructure","ip":[0,1000],"pii":[20,990]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"183dd246b520170ed8d3cc1f6d843261056a4553d7cf722aa555fbed186df4e3","unstructured":"no","targets":["state#/fields/uptime/field_type/object/uptime_secs"]},
"group#9779c6243c9d2b668becc09b1dbeeffc792a1c0cfcd61d433c355a6e9f888ba6":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":660,"context":"infrastructure","ip":[0,1000],"pii":[20,990]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"container","source_fingerprint":"9779c6243c9d2b668becc09b1dbeeffc792a1c0cfcd61d433c355a6e9f888ba6","unstructured":"yes","targets":["method_input:get_cpuinfo#/methods/get_cpuinfo/args"]},
"group#9051f8faf1a8096d3c1927de5c93567d14b5b45462b1fd59dad77d973dcb2a22":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":710,"context":"infrastructure","ip":[0,1000],"pii":[20,980]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"container","source_fingerprint":"9051f8faf1a8096d3c1927de5c93567d14b5b45462b1fd59dad77d973dcb2a22","unstructured":"yes","targets":["method_result:get_cpuinfo#/methods/get_cpuinfo/returns"]},
"group#924d4459e0468ffa013265ef17968e369bde07a8b5f9f1d48290e85e125e155c":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":430,"context":"code_schema","ip":[10,990],"pii":[20,980]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"container","source_fingerprint":"924d4459e0468ffa013265ef17968e369bde07a8b5f9f1d48290e85e125e155c","unstructured":"unresolved","targets":["method_result:get_cpuinfo#/methods/get_cpuinfo/returns/$defs/CpuSnapshot"]},
"group#26df1df30eefaf10d41e15bc761fe6fdeecd9273599e80844568ad2fcb85b74e":{"direct_pii":"unresolved","domain":"compute","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":960,"context":"infrastructure","ip":[0,1000],"pii":[30,980]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"container","source_fingerprint":"26df1df30eefaf10d41e15bc761fe6fdeecd9273599e80844568ad2fcb85b74e","unstructured":"unresolved","targets":["method_result:get_cpuinfo#/methods/get_cpuinfo/returns/properties/cpus"]},
"group#017366afab3dd65efa1462024c0f362b4b877c4881544b2a3905541002e7ba9d":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":740,"context":"infrastructure","ip":[0,1000],"pii":[30,980]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"container","source_fingerprint":"017366afab3dd65efa1462024c0f362b4b877c4881544b2a3905541002e7ba9d","unstructured":"unresolved","targets":["method_result:get_cpuinfo#/methods/get_cpuinfo/returns/properties/cpus/items"]},
"group#c99b4a9f19cf8c5892f75827325382a2dca9251ac27ed8eda22456b36876d551":{"direct_pii":"no","domain":"observability","evidence":[{"chunk_id":"chk_ver_47f8704e370d838fbc634288_structured-v2_457","chunk_sha256":"edb04dc3c79eb6d557825505f77de27138dc3a524428c30fcdeb092b83575a68","source_sha256":"b8ff7f2b7f8232bbd42b14a4fbbe4dddc12ce81d556efcd76d19dd89519499b3","source_uri":"https://raw.githubusercontent.com/oscal-compass-lab/fedramp-automation/76d0473eafe60676d4acbd6cd76362092c389c46/dist/content/rev4/baselines/json/FedRAMP_rev4_LOW-baseline-resolved-profile_catalog.json","version_id":"ver_47f8704e370d838fbc634288"}],"evidence_sufficient":"yes","linkable_pii":"no","model":"jev-1.16.0","proprietary_ip":"no","restricted":"no","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"no","semantic_role":"time","source_fingerprint":"c99b4a9f19cf8c5892f75827325382a2dca9251ac27ed8eda22456b36876d551","unstructured":"yes","targets":["method_result:get_cpuinfo#/methods/get_cpuinfo/returns/properties/observed_at"]},
"group#3a3248cdde742772e895b2138408c445d9180953f0e7af6f7d41ad5c49a8f710":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":690,"context":"infrastructure","ip":[0,1000],"pii":[20,980]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"container","source_fingerprint":"3a3248cdde742772e895b2138408c445d9180953f0e7af6f7d41ad5c49a8f710","unstructured":"yes","targets":["method_input:get_loadavg#/methods/get_loadavg/args"]},
"group#2a513b79e0d5a3913fa1f45ad2730eb01f152da412250a48c9a5c458ea39ac42":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":790,"context":"infrastructure","ip":[0,1000],"pii":[50,960]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"container","source_fingerprint":"2a513b79e0d5a3913fa1f45ad2730eb01f152da412250a48c9a5c458ea39ac42","unstructured":"yes","targets":["method_result:get_loadavg#/methods/get_loadavg/returns"]},
"group#bf90bd6b34a59616785fa42eef22b7b5095a34b71dd5a9620c231416a0cc2bac":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":970,"context":"infrastructure","ip":[0,1000],"pii":[10,990]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"measurement","source_fingerprint":"bf90bd6b34a59616785fa42eef22b7b5095a34b71dd5a9620c231416a0cc2bac","unstructured":"no","targets":["method_result:get_loadavg#/methods/get_loadavg/returns/properties/load1"]},
"group#1c2d15cd4f0bfb980da02e174583b59dc1f19aa46fca1c99c84f13eaae4fa8f4":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":970,"context":"infrastructure","ip":[0,1000],"pii":[20,990]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"measurement","source_fingerprint":"1c2d15cd4f0bfb980da02e174583b59dc1f19aa46fca1c99c84f13eaae4fa8f4","unstructured":"no","targets":["method_result:get_loadavg#/methods/get_loadavg/returns/properties/load15"]},
"group#435350dc3daa12bcf1da5df03bddbe6d993a9d9822edd9930c2ac5e65281b319":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":980,"context":"infrastructure","ip":[0,1000],"pii":[20,990]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"measurement","source_fingerprint":"435350dc3daa12bcf1da5df03bddbe6d993a9d9822edd9930c2ac5e65281b319","unstructured":"no","targets":["method_result:get_loadavg#/methods/get_loadavg/returns/properties/load5"]},
"group#a35e7653e85b2702e88d1945e4edf02df58205d95d708bd95e26c1c75038e388":{"direct_pii":"no","domain":"observability","evidence":[{"chunk_id":"chk_ver_47f8704e370d838fbc634288_structured-v2_457","chunk_sha256":"edb04dc3c79eb6d557825505f77de27138dc3a524428c30fcdeb092b83575a68","source_sha256":"b8ff7f2b7f8232bbd42b14a4fbbe4dddc12ce81d556efcd76d19dd89519499b3","source_uri":"https://raw.githubusercontent.com/oscal-compass-lab/fedramp-automation/76d0473eafe60676d4acbd6cd76362092c389c46/dist/content/rev4/baselines/json/FedRAMP_rev4_LOW-baseline-resolved-profile_catalog.json","version_id":"ver_47f8704e370d838fbc634288"}],"evidence_sufficient":"yes","linkable_pii":"no","model":"jev-1.16.0","proprietary_ip":"no","restricted":"unresolved","review_required":true,"routing":{"confidence":790,"context":"infrastructure"},"rubric":"field-context-grounded-v3-shared","secret":"no","semantic_role":"time","source_fingerprint":"a35e7653e85b2702e88d1945e4edf02df58205d95d708bd95e26c1c75038e388","unstructured":"yes","targets":["method_result:get_loadavg#/methods/get_loadavg/returns/properties/observed_at"]},
"group#26c8a20b5bed9adab54525b02e9edcef07352ce8511b724be396a89841054352":{"direct_pii":"unresolved","domain":"compute","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":600,"context":"infrastructure","ip":[0,1000],"pii":[20,980]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"container","source_fingerprint":"26c8a20b5bed9adab54525b02e9edcef07352ce8511b724be396a89841054352","unstructured":"yes","targets":["method_input:get_meminfo#/methods/get_meminfo/args"]},
"group#c2744ae8e1014a242c78b3a8455b723f827a26fbfa62ed91e29febb8968e25ee":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":780,"context":"infrastructure","ip":[0,1000],"pii":[30,970]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"container","source_fingerprint":"c2744ae8e1014a242c78b3a8455b723f827a26fbfa62ed91e29febb8968e25ee","unstructured":"yes","targets":["method_result:get_meminfo#/methods/get_meminfo/returns"]},
"group#42471b0d404681397c3a9f7a87035c53b6d4f8a8d99845139ed139248afa1c8e":{"direct_pii":"unresolved","domain":"compute","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":960,"context":"infrastructure","ip":[0,1000],"pii":[20,990]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"measurement","source_fingerprint":"42471b0d404681397c3a9f7a87035c53b6d4f8a8d99845139ed139248afa1c8e","unstructured":"no","targets":["method_result:get_meminfo#/methods/get_meminfo/returns/properties/available_kb"]},
"group#742a522c9d58f161393e89874ed299ae7cbed345103032ec8dbc157e8a4e168c":{"direct_pii":"no","domain":"unresolved","evidence":[{"chunk_id":"chk_ver_47f8704e370d838fbc634288_structured-v2_398","chunk_sha256":"714ea4f634219a25fc761830eca828848bafca74b30aabde300e5a27548c0469","source_sha256":"b8ff7f2b7f8232bbd42b14a4fbbe4dddc12ce81d556efcd76d19dd89519499b3","source_uri":"https://raw.githubusercontent.com/oscal-compass-lab/fedramp-automation/76d0473eafe60676d4acbd6cd76362092c389c46/dist/content/rev4/baselines/json/FedRAMP_rev4_LOW-baseline-resolved-profile_catalog.json","version_id":"ver_47f8704e370d838fbc634288"}],"evidence_sufficient":"yes","linkable_pii":"no","model":"jev-1.16.0","proprietary_ip":"no","restricted":"no","review_required":true,"routing":{"confidence":800,"context":"infrastructure"},"rubric":"field-context-grounded-v3-shared","secret":"no","semantic_role":"time","source_fingerprint":"742a522c9d58f161393e89874ed299ae7cbed345103032ec8dbc157e8a4e168c","unstructured":"yes","targets":["method_result:get_meminfo#/methods/get_meminfo/returns/properties/observed_at"]},
"group#488d4eab684632d5b62dab7f9b9344fb2668b905eb468181076295687b5b3628":{"direct_pii":"unresolved","domain":"compute","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":990,"context":"infrastructure","ip":[0,1000],"pii":[30,980]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"measurement","source_fingerprint":"488d4eab684632d5b62dab7f9b9344fb2668b905eb468181076295687b5b3628","unstructured":"no","targets":["method_result:get_meminfo#/methods/get_meminfo/returns/properties/total_kb"]},
"group#c5b6d588bab13c0fa0feea7a73688eec99c5cda18da3cedbd8ea8afa245e4e7e":{"direct_pii":"unresolved","domain":"compute","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":980,"context":"infrastructure","ip":[0,1000],"pii":[20,990]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"measurement","source_fingerprint":"c5b6d588bab13c0fa0feea7a73688eec99c5cda18da3cedbd8ea8afa245e4e7e","unstructured":"no","targets":["method_result:get_meminfo#/methods/get_meminfo/returns/properties/used_kb"]},
"group#f5d908ee183151a6d7058445f215ef382c3ff70cf53065e8df3086346afb680a":{"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":460,"context":"infrastructure","ip":[0,1000],"pii":[20,990]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"container","source_fingerprint":"f5d908ee183151a6d7058445f215ef382c3ff70cf53065e8df3086346afb680a","unstructured":"yes","targets":["method_input:get_net_dev#/methods/get_net_dev/args"]},
"group#68dd2f33841521b1903347b696bd30f40532edd0cdba37031f995f2612efdac0":{"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":700,"context":"infrastructure","ip":[0,1000],"pii":[50,950]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"68dd2f33841521b1903347b696bd30f40532edd0cdba37031f995f2612efdac0","unstructured":"yes","targets":["method_result:get_net_dev#/methods/get_net_dev/returns"]},
"group#f0c8349d528b069b13c3c46370aafd67fece9c72c690cad55774a17c1e67a1f8":{"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":810,"context":"infrastructure","ip":[0,1000],"pii":[30,980]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"container","source_fingerprint":"f0c8349d528b069b13c3c46370aafd67fece9c72c690cad55774a17c1e67a1f8","unstructured":"unresolved","targets":["method_result:get_net_dev#/methods/get_net_dev/returns/$defs/NetDevInterface"]},
"group#e6e35dadec6e86a15a1c0798ce9b6b9c94674c95e150f937dbffd4fc6fe67b2a":{"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":960,"context":"infrastructure","ip":[0,1000],"pii":[30,980]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"container","source_fingerprint":"e6e35dadec6e86a15a1c0798ce9b6b9c94674c95e150f937dbffd4fc6fe67b2a","unstructured":"yes","targets":["method_result:get_net_dev#/methods/get_net_dev/returns/properties/interfaces"]},
"group#db69263a414a37ee46b201588f5aec635649240870ba07cea74e0fe7aa24189d":{"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":700,"context":"infrastructure","ip":[0,1000],"pii":[30,970]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"container","source_fingerprint":"db69263a414a37ee46b201588f5aec635649240870ba07cea74e0fe7aa24189d","unstructured":"unresolved","targets":["method_result:get_net_dev#/methods/get_net_dev/returns/properties/interfaces/items"]},
"group#cdd44c0ec5b68194c0769876016ed7afa405069310c92ced2740e559ba7581db":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":870,"context":"infrastructure","ip":[0,1000],"pii":[40,970]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"time","source_fingerprint":"cdd44c0ec5b68194c0769876016ed7afa405069310c92ced2740e559ba7581db","unstructured":"yes","targets":["method_result:get_net_dev#/methods/get_net_dev/returns/properties/observed_at"]},
"group#c6c12add324da514a909b5c15a46569846d591ec4c3ee0f1581802cc2cb10162":{"direct_pii":"unresolved","domain":"compute","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":360,"context":"infrastructure","ip":[0,1000],"pii":[90,920]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"container","source_fingerprint":"c6c12add324da514a909b5c15a46569846d591ec4c3ee0f1581802cc2cb10162","unstructured":"yes","targets":["method_input:get_process_info#/methods/get_process_info/args"]},
"group#ba8e00a16eb8af225071c33607d0e123db570f5d0843f188e27a98207f1b6f16":{"direct_pii":"unresolved","domain":"compute","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":870,"context":"infrastructure","ip":[0,1000],"pii":[120,890]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"ba8e00a16eb8af225071c33607d0e123db570f5d0843f188e27a98207f1b6f16","unstructured":"no","targets":["method_input:get_process_info#/methods/get_process_info/args/properties/pid"]},
"group#a35c091c9c08594ff294fbe8b2d53509f5518181ed2bb25f9d10a0ace137ad8d":{"direct_pii":"unresolved","domain":"compute","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":570,"context":"infrastructure","ip":[10,1000],"pii":[220,790]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"container","source_fingerprint":"a35c091c9c08594ff294fbe8b2d53509f5518181ed2bb25f9d10a0ace137ad8d","unstructured":"yes","targets":["method_result:get_process_info#/methods/get_process_info/returns"]},
"group#d8f9cb96bdac325e09a26926743868630caec1183f812e3e737780ee0309340c":{"direct_pii":"unresolved","domain":"compute","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":620,"context":"infrastructure","ip":[10,990],"pii":[240,770]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"d8f9cb96bdac325e09a26926743868630caec1183f812e3e737780ee0309340c","unstructured":"yes","targets":["method_result:get_process_info#/methods/get_process_info/returns/$defs/ProcessSnapshot","method_result:list_processes#/methods/list_processes/returns/$defs/ProcessSnapshot"]},
"group#3ac20ac79e91c214d85829d9c9a4662a22576a66124906c6eff62f5813e2eb3d":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":720,"context":"infrastructure","ip":[0,1000],"pii":[40,970]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"time","source_fingerprint":"3ac20ac79e91c214d85829d9c9a4662a22576a66124906c6eff62f5813e2eb3d","unstructured":"yes","targets":["method_result:get_process_info#/methods/get_process_info/returns/properties/observed_at"]},
"group#47caad3dd42bb184bcaa7d4578c7ea98ca2ed0e69f76582f973620eb2755b141":{"direct_pii":"unresolved","domain":"compute","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":910,"context":"infrastructure","ip":[10,1000],"pii":[250,750]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"47caad3dd42bb184bcaa7d4578c7ea98ca2ed0e69f76582f973620eb2755b141","unstructured":"unresolved","targets":["method_result:get_process_info#/methods/get_process_info/returns/properties/process"]},
"group#0ad0430f543d37fd05d097108a16322ffc9249d4f0c1d0e1116ba112ae2eb9d5":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":620,"context":"infrastructure","ip":[10,990],"pii":[180,830]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"0ad0430f543d37fd05d097108a16322ffc9249d4f0c1d0e1116ba112ae2eb9d5","unstructured":"unresolved","targets":["method_result:get_process_info#/methods/get_process_info/returns/properties/process/anyOf/0"]},
"group#685aeb94e0d3af09ce0055d3cf2fac5a18d2563edc3f16ca3e55d4ce81e46ba4":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":380,"context":"infrastructure","ip":[10,1000],"pii":[30,970]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"685aeb94e0d3af09ce0055d3cf2fac5a18d2563edc3f16ca3e55d4ce81e46ba4","unstructured":"no","targets":["method_result:get_process_info#/methods/get_process_info/returns/properties/process/anyOf/1"]},
"group#9f0e7ada13b607eca417a27d5304d3c2348b0f3659c26fca19f7a3155fb696f1":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":520,"context":"infrastructure","ip":[10,1000],"pii":[30,970]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"container","source_fingerprint":"9f0e7ada13b607eca417a27d5304d3c2348b0f3659c26fca19f7a3155fb696f1","unstructured":"yes","targets":["method_input:get_uptime#/methods/get_uptime/args"]},
"group#2739956f74d0687c41007bf290e67120acc502ea181dc2d897f44828a094c7e4":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":660,"context":"infrastructure","ip":[0,1000],"pii":[60,940]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"2739956f74d0687c41007bf290e67120acc502ea181dc2d897f44828a094c7e4","unstructured":"yes","targets":["method_result:get_uptime#/methods/get_uptime/returns"]},
"group#c74a432b38049c058dbf4a8a190b326b10b67c08c6fc3c30befdf0b16a5112a3":{"direct_pii":"no","domain":"unresolved","evidence":[{"chunk_id":"chk_ver_47f8704e370d838fbc634288_structured-v2_398","chunk_sha256":"714ea4f634219a25fc761830eca828848bafca74b30aabde300e5a27548c0469","source_sha256":"b8ff7f2b7f8232bbd42b14a4fbbe4dddc12ce81d556efcd76d19dd89519499b3","source_uri":"https://raw.githubusercontent.com/oscal-compass-lab/fedramp-automation/76d0473eafe60676d4acbd6cd76362092c389c46/dist/content/rev4/baselines/json/FedRAMP_rev4_LOW-baseline-resolved-profile_catalog.json","version_id":"ver_47f8704e370d838fbc634288"}],"evidence_sufficient":"yes","linkable_pii":"no","model":"jev-1.16.0","proprietary_ip":"no","restricted":"no","review_required":true,"routing":{"confidence":840,"context":"infrastructure"},"rubric":"field-context-grounded-v3-shared","secret":"no","semantic_role":"time","source_fingerprint":"c74a432b38049c058dbf4a8a190b326b10b67c08c6fc3c30befdf0b16a5112a3","unstructured":"yes","targets":["method_result:get_uptime#/methods/get_uptime/returns/properties/observed_at"]},
"group#65a849ea444c9e96f0836a263939e214bea9f83b89fa63a3f2138f27aed9f581":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":980,"context":"infrastructure","ip":[0,1000],"pii":[30,980]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"65a849ea444c9e96f0836a263939e214bea9f83b89fa63a3f2138f27aed9f581","unstructured":"no","targets":["method_result:get_uptime#/methods/get_uptime/returns/properties/uptime_secs"]},
"group#b00a1ae4f321f331a57288097705c226196885022cf4f062db6a2a8a0b9008c8":{"direct_pii":"unresolved","domain":"compute","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":410,"context":"infrastructure","ip":[10,1000],"pii":[50,960]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"container","source_fingerprint":"b00a1ae4f321f331a57288097705c226196885022cf4f062db6a2a8a0b9008c8","unstructured":"yes","targets":["method_input:list_processes#/methods/list_processes/args"]},
"group#c4af2b43c7ae9641f9a6be43e534ab376a145074472c21fa8b21e6f7648d93ec":{"direct_pii":"unresolved","domain":"compute","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":530,"context":"infrastructure","ip":[10,1000],"pii":[250,750]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"container","source_fingerprint":"c4af2b43c7ae9641f9a6be43e534ab376a145074472c21fa8b21e6f7648d93ec","unstructured":"yes","targets":["method_result:list_processes#/methods/list_processes/returns"]},
"group#3a1f66fb3d3e728ab5a2a2a3b2a80abd1cc02a27610b14da69b24fcc8d05da9e":{"direct_pii":"unresolved","domain":"observability","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":760,"context":"infrastructure","ip":[0,1000],"pii":[40,970]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"time","source_fingerprint":"3a1f66fb3d3e728ab5a2a2a3b2a80abd1cc02a27610b14da69b24fcc8d05da9e","unstructured":"yes","targets":["method_result:list_processes#/methods/list_processes/returns/properties/observed_at"]},
"group#fc61b8f96c65f9e96c7b739ab554b1818f8cbfe97919df237153884da741ef59":{"direct_pii":"unresolved","domain":"compute","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":940,"context":"infrastructure","ip":[10,1000],"pii":[240,770]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"container","source_fingerprint":"fc61b8f96c65f9e96c7b739ab554b1818f8cbfe97919df237153884da741ef59","unstructured":"yes","targets":["method_result:list_processes#/methods/list_processes/returns/properties/processes"]},
"group#d11eadc2457953158805535e96fd95d178428dbb7ea690c02a9e38d27b11d96b":{"direct_pii":"unresolved","domain":"compute","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":700,"context":"infrastructure","ip":[10,990],"pii":[240,770]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"container","source_fingerprint":"d11eadc2457953158805535e96fd95d178428dbb7ea690c02a9e38d27b11d96b","unstructured":"yes","targets":["method_result:list_processes#/methods/list_processes/returns/properties/processes/items"]}
}"####,
    }
}
// End source-owned Jev field context.
