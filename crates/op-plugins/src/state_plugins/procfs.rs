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
    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"compute","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"d7f70d3c34f1d4b469753ed36b9549093efc1021e69b9543791167fd897c93b2","unstructured":"yes"} */ /// Parsed /proc/meminfo values.
    #[serde(default)]
    #[schemars(
        description = "Parsed /proc/meminfo values.",
        extend("readOnly" = true),
        extend("x-oscal-subid" = "obs.service.procfs.memory.query@v2")
    )]
    pub memory: MemInfo,
    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"69d64cec4804099966fb5f1475668670d79f7a2538e8673f016466699f8a788f","unstructured":"unresolved"} */ /// Parsed /proc/loadavg values.
    #[serde(default)]
    #[schemars(
        description = "Parsed /proc/loadavg values.",
        extend("readOnly" = true),
        extend("x-oscal-subid" = "obs.service.procfs.loadavg.query@v1")
    )]
    pub loadavg: LoadAvg,
    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"617666908e2462a8e16e5c8009f6fe94c619fa824c2421b3378baf8018b621c4","unstructured":"yes"} */ /// Parsed /proc/uptime values.
    #[serde(default)]
    #[schemars(
        description = "Parsed /proc/uptime values.",
        extend("readOnly" = true),
        extend("x-oscal-subid" = "obs.service.procfs.uptime.query@v1")
    )]
    pub uptime: Uptime,
    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"compute","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"observed_state","source_fingerprint":"8b0149c9620865adfda989c712c0b0322aa6665a93f1895145a411dcf809f5a1","unstructured":"yes"} */ /// Parsed CPU inventory from /proc/cpuinfo.
    #[serde(default)]
    #[schemars(
        description = "Parsed CPU inventory from /proc/cpuinfo.",
        with = "serde_json::Value",
        extend("readOnly" = true),
        extend("x-oscal-subid" = "obs.service.procfs.cpuinfo.query@v1")
    )]
    pub cpuinfo: Value,
    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"compute","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"967da7b6ab3517f9cd616359789bede72c6428eeee5ead3d8baa93e61bd71827","unstructured":"yes"} */ /// Parsed /proc/stat values.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[schemars(
        description = "Parsed /proc/stat values.",
        with = "serde_json::Value",
        extend("readOnly" = true),
        extend("x-oscal-subid" = "obs.service.procfs.stat.query@v1")
    )]
    pub stat: Option<Value>,
    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"6c4d9ab0c93615e933ea336ce0b8dd56df64d802e282b676089607a2f2c43c07","unstructured":"yes"} */ /// Parsed /proc/net/dev counters.
    #[serde(default)]
    #[schemars(
        description = "Parsed /proc/net/dev counters.",
        extend("readOnly" = true),
        extend("x-oscal-subid" = "obs.service.procfs.net-dev.query@v1")
    )]
    pub net_dev: NetDev,
    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"storage","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"observed_state","source_fingerprint":"2751ee04d01725a51ca89d293d2b58bcc055b6539cfa8de58dec86d38442c00c","unstructured":"yes"} */ /// Parsed /proc/mounts entries.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[schemars(
        description = "Parsed /proc/mounts entries.",
        extend("readOnly" = true),
        extend("x-oscal-subid" = "obs.service.procfs.mounts.query@v1")
    )]
    pub mounts: Option<Vec<MountEntry>>,
    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"80de3e4fae435ac68e8601a97768f801705b1a03df3ecfd1b9c28d031340d5f4","unstructured":"yes"} */ /// Kernel version from /proc/version.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[schemars(
        description = "Kernel version from /proc/version.",
        with = "serde_json::Value",
        extend("readOnly" = true),
        extend("x-oscal-subid" = "obs.service.procfs.kernel.query@v1")
    )]
    pub kernel: Option<Value>,
    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"4be4b0e780a49292ff255bc0693d8b6851181c2b1fcddd2b45d77d4ffbffb6c9","unstructured":"yes"} */ /// Parsed /proc/vmstat values.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[schemars(
        description = "Parsed /proc/vmstat values.",
        with = "serde_json::Value",
        extend("readOnly" = true),
        extend("x-oscal-subid" = "obs.service.procfs.vmstat.query@v1")
    )]
    pub vmstat: Option<Value>,
    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"storage","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"d41d752e0f76303e94a9a151c1fa356cf3ebc4e37cdcb964299095f7bac667ca","unstructured":"yes"} */ /// Parsed /proc/diskstats rows.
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
    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"45f344e0e1b0e0ae58282a0091dec9547612294f0651260a8c4251a284627bad","unstructured":"yes"} */ pub interface: String,
    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"measurement","source_fingerprint":"a771a391917d7949c595614233d0d580f2558c77d22503ddb2bf2e5c87333a65","unstructured":"no"} */ pub rx_bytes: u64,
    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"measurement","source_fingerprint":"131b69987ea5dc85a57afec855f6205ebdfdf27ded17a3d93c2f3084a2c66844","unstructured":"no"} */ pub rx_packets: u64,
    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"measurement","source_fingerprint":"40192afe475d66095110ce1bd9d138585168672abbe97e390bad5b1110e4fa8d","unstructured":"no"} */ pub rx_errors: u64,
    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"measurement","source_fingerprint":"9670496af60bdea0345e5807337eeef80067b036825aea45227ec128a6c7f6ad","unstructured":"no"} */ pub tx_bytes: u64,
    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"measurement","source_fingerprint":"025d31b0f5bc540b993ede72e9edf6816353d255b3195af6357f3fafb89233dd","unstructured":"no"} */ pub tx_packets: u64,
    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"measurement","source_fingerprint":"211ae32951c8d83577f6b5cc503a5eec37e6633b1d594b2475d0537fbd307154","unstructured":"no"} */ pub tx_errors: u64,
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
    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"compute","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"identifier","source_fingerprint":"3cb01b8d3824d52a9fddf76959cff0a3585a8abac8d47490ea847d00441ad94f","unstructured":"unresolved"} */ pub pid: i32,
    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"compute","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"38646ffe528067edb11325af75f47d1ca85caad0245790038f8a16bf7949c398","unstructured":"yes"} */ pub name: String,
    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"compute","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"measurement","source_fingerprint":"3e0e22c2684d5a93eb61ea6dd9f90a5bf98f728a6377bc21aed34e773da19254","unstructured":"no"} */ pub memory_bytes: u64,
    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"compute","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"measurement","source_fingerprint":"9df7ee46fe0d7601df9028ed4aca127ae48e888913df52aa812419f5bb54359c","unstructured":"unresolved"} */ pub virtual_memory_bytes: u64,
    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"compute","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"observed_state","source_fingerprint":"b44db92df61ad004fa0cc6859bd4866a91a31018871d370d8dcf510ef110259b","unstructured":"yes"} */ pub status: String,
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
    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"compute","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"c254e82aefbe4bd78adab543f0a4b76485f8d1f26420543300e1c6c9ebd69bcc","unstructured":"yes"} */ pub name: String,
    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"compute","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"c9f59c2104cab00b319509a0c244dc9356539783757eaa46ecee33864952db50","unstructured":"yes"} */ pub brand: Option<String>,
    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"compute","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"measurement","source_fingerprint":"0cfa37162e5b2f6e2f31e8b0ca9d91ddd244a82cffccb19ee59f4fdad0f08163","unstructured":"no"} */ pub frequency_mhz: Option<u64>,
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
"group#d7f70d3c34f1d4b469753ed36b9549093efc1021e69b9543791167fd897c93b2":{"direct_pii":"unresolved","domain":"compute","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"d7f70d3c34f1d4b469753ed36b9549093efc1021e69b9543791167fd897c93b2","unstructured":"yes","targets":["state#/fields/memory"]},
"group#69d64cec4804099966fb5f1475668670d79f7a2538e8673f016466699f8a788f":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"69d64cec4804099966fb5f1475668670d79f7a2538e8673f016466699f8a788f","unstructured":"unresolved","targets":["state#/fields/loadavg"]},
"group#617666908e2462a8e16e5c8009f6fe94c619fa824c2421b3378baf8018b621c4":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"617666908e2462a8e16e5c8009f6fe94c619fa824c2421b3378baf8018b621c4","unstructured":"yes","targets":["state#/fields/uptime"]},
"group#8b0149c9620865adfda989c712c0b0322aa6665a93f1895145a411dcf809f5a1":{"direct_pii":"unresolved","domain":"compute","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"observed_state","source_fingerprint":"8b0149c9620865adfda989c712c0b0322aa6665a93f1895145a411dcf809f5a1","unstructured":"yes","targets":["state#/fields/cpuinfo"]},
"group#967da7b6ab3517f9cd616359789bede72c6428eeee5ead3d8baa93e61bd71827":{"direct_pii":"unresolved","domain":"compute","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"967da7b6ab3517f9cd616359789bede72c6428eeee5ead3d8baa93e61bd71827","unstructured":"yes","targets":["state#/fields/stat"]},
"group#6c4d9ab0c93615e933ea336ce0b8dd56df64d802e282b676089607a2f2c43c07":{"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"6c4d9ab0c93615e933ea336ce0b8dd56df64d802e282b676089607a2f2c43c07","unstructured":"yes","targets":["state#/fields/net_dev"]},
"group#2751ee04d01725a51ca89d293d2b58bcc055b6539cfa8de58dec86d38442c00c":{"direct_pii":"unresolved","domain":"storage","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"observed_state","source_fingerprint":"2751ee04d01725a51ca89d293d2b58bcc055b6539cfa8de58dec86d38442c00c","unstructured":"yes","targets":["state#/fields/mounts"]},
"group#80de3e4fae435ac68e8601a97768f801705b1a03df3ecfd1b9c28d031340d5f4":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"80de3e4fae435ac68e8601a97768f801705b1a03df3ecfd1b9c28d031340d5f4","unstructured":"yes","targets":["state#/fields/kernel"]},
"group#4be4b0e780a49292ff255bc0693d8b6851181c2b1fcddd2b45d77d4ffbffb6c9":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"4be4b0e780a49292ff255bc0693d8b6851181c2b1fcddd2b45d77d4ffbffb6c9","unstructured":"yes","targets":["state#/fields/vmstat"]},
"group#d41d752e0f76303e94a9a151c1fa356cf3ebc4e37cdcb964299095f7bac667ca":{"direct_pii":"unresolved","domain":"storage","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"d41d752e0f76303e94a9a151c1fa356cf3ebc4e37cdcb964299095f7bac667ca","unstructured":"yes","targets":["state#/fields/diskstats"]},
"group#45f344e0e1b0e0ae58282a0091dec9547612294f0651260a8c4251a284627bad":{"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"45f344e0e1b0e0ae58282a0091dec9547612294f0651260a8c4251a284627bad","unstructured":"yes","targets":["method_result:get_net_dev#/methods/get_net_dev/returns/$defs/NetDevInterface/properties/interface"]},
"group#a771a391917d7949c595614233d0d580f2558c77d22503ddb2bf2e5c87333a65":{"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"measurement","source_fingerprint":"a771a391917d7949c595614233d0d580f2558c77d22503ddb2bf2e5c87333a65","unstructured":"no","targets":["method_result:get_net_dev#/methods/get_net_dev/returns/$defs/NetDevInterface/properties/rx_bytes"]},
"group#131b69987ea5dc85a57afec855f6205ebdfdf27ded17a3d93c2f3084a2c66844":{"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"measurement","source_fingerprint":"131b69987ea5dc85a57afec855f6205ebdfdf27ded17a3d93c2f3084a2c66844","unstructured":"no","targets":["method_result:get_net_dev#/methods/get_net_dev/returns/$defs/NetDevInterface/properties/rx_packets"]},
"group#40192afe475d66095110ce1bd9d138585168672abbe97e390bad5b1110e4fa8d":{"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"measurement","source_fingerprint":"40192afe475d66095110ce1bd9d138585168672abbe97e390bad5b1110e4fa8d","unstructured":"no","targets":["method_result:get_net_dev#/methods/get_net_dev/returns/$defs/NetDevInterface/properties/rx_errors"]},
"group#9670496af60bdea0345e5807337eeef80067b036825aea45227ec128a6c7f6ad":{"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"measurement","source_fingerprint":"9670496af60bdea0345e5807337eeef80067b036825aea45227ec128a6c7f6ad","unstructured":"no","targets":["method_result:get_net_dev#/methods/get_net_dev/returns/$defs/NetDevInterface/properties/tx_bytes"]},
"group#025d31b0f5bc540b993ede72e9edf6816353d255b3195af6357f3fafb89233dd":{"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"measurement","source_fingerprint":"025d31b0f5bc540b993ede72e9edf6816353d255b3195af6357f3fafb89233dd","unstructured":"no","targets":["method_result:get_net_dev#/methods/get_net_dev/returns/$defs/NetDevInterface/properties/tx_packets"]},
"group#211ae32951c8d83577f6b5cc503a5eec37e6633b1d594b2475d0537fbd307154":{"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"measurement","source_fingerprint":"211ae32951c8d83577f6b5cc503a5eec37e6633b1d594b2475d0537fbd307154","unstructured":"no","targets":["method_result:get_net_dev#/methods/get_net_dev/returns/$defs/NetDevInterface/properties/tx_errors"]},
"group#3cb01b8d3824d52a9fddf76959cff0a3585a8abac8d47490ea847d00441ad94f":{"direct_pii":"unresolved","domain":"compute","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"identifier","source_fingerprint":"3cb01b8d3824d52a9fddf76959cff0a3585a8abac8d47490ea847d00441ad94f","unstructured":"unresolved","targets":["method_result:get_process_info#/methods/get_process_info/returns/$defs/ProcessSnapshot/properties/pid","method_result:list_processes#/methods/list_processes/returns/$defs/ProcessSnapshot/properties/pid"]},
"group#38646ffe528067edb11325af75f47d1ca85caad0245790038f8a16bf7949c398":{"direct_pii":"unresolved","domain":"compute","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"38646ffe528067edb11325af75f47d1ca85caad0245790038f8a16bf7949c398","unstructured":"yes","targets":["method_result:get_process_info#/methods/get_process_info/returns/$defs/ProcessSnapshot/properties/name","method_result:list_processes#/methods/list_processes/returns/$defs/ProcessSnapshot/properties/name"]},
"group#3e0e22c2684d5a93eb61ea6dd9f90a5bf98f728a6377bc21aed34e773da19254":{"direct_pii":"unresolved","domain":"compute","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"measurement","source_fingerprint":"3e0e22c2684d5a93eb61ea6dd9f90a5bf98f728a6377bc21aed34e773da19254","unstructured":"no","targets":["method_result:get_process_info#/methods/get_process_info/returns/$defs/ProcessSnapshot/properties/memory_bytes","method_result:list_processes#/methods/list_processes/returns/$defs/ProcessSnapshot/properties/memory_bytes"]},
"group#9df7ee46fe0d7601df9028ed4aca127ae48e888913df52aa812419f5bb54359c":{"direct_pii":"unresolved","domain":"compute","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"measurement","source_fingerprint":"9df7ee46fe0d7601df9028ed4aca127ae48e888913df52aa812419f5bb54359c","unstructured":"unresolved","targets":["method_result:get_process_info#/methods/get_process_info/returns/$defs/ProcessSnapshot/properties/virtual_memory_bytes","method_result:list_processes#/methods/list_processes/returns/$defs/ProcessSnapshot/properties/virtual_memory_bytes"]},
"group#b44db92df61ad004fa0cc6859bd4866a91a31018871d370d8dcf510ef110259b":{"direct_pii":"unresolved","domain":"compute","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"observed_state","source_fingerprint":"b44db92df61ad004fa0cc6859bd4866a91a31018871d370d8dcf510ef110259b","unstructured":"yes","targets":["method_result:get_process_info#/methods/get_process_info/returns/$defs/ProcessSnapshot/properties/status","method_result:list_processes#/methods/list_processes/returns/$defs/ProcessSnapshot/properties/status"]},
"group#c254e82aefbe4bd78adab543f0a4b76485f8d1f26420543300e1c6c9ebd69bcc":{"direct_pii":"unresolved","domain":"compute","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"c254e82aefbe4bd78adab543f0a4b76485f8d1f26420543300e1c6c9ebd69bcc","unstructured":"yes","targets":["method_result:get_cpuinfo#/methods/get_cpuinfo/returns/$defs/CpuSnapshot/properties/name"]},
"group#c9f59c2104cab00b319509a0c244dc9356539783757eaa46ecee33864952db50":{"direct_pii":"unresolved","domain":"compute","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"c9f59c2104cab00b319509a0c244dc9356539783757eaa46ecee33864952db50","unstructured":"yes","targets":["method_result:get_cpuinfo#/methods/get_cpuinfo/returns/$defs/CpuSnapshot/properties/brand"]},
"group#0cfa37162e5b2f6e2f31e8b0ca9d91ddd244a82cffccb19ee59f4fdad0f08163":{"direct_pii":"unresolved","domain":"compute","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"measurement","source_fingerprint":"0cfa37162e5b2f6e2f31e8b0ca9d91ddd244a82cffccb19ee59f4fdad0f08163","unstructured":"no","targets":["method_result:get_cpuinfo#/methods/get_cpuinfo/returns/$defs/CpuSnapshot/properties/frequency_mhz"]},
"group#e56d334c6bb2e1b97a2ad5e17e4b375eaad8061e14245ebb35b17e78b9ba3b22":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"e56d334c6bb2e1b97a2ad5e17e4b375eaad8061e14245ebb35b17e78b9ba3b22","unstructured":"no","targets":["state#/fields/loadavg/field_type/object/load1"]},
"group#b3f67f6a5942c163f5a370ae90f93571c9fd02d9568cd56b8536aea619e41b81":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"measurement","source_fingerprint":"b3f67f6a5942c163f5a370ae90f93571c9fd02d9568cd56b8536aea619e41b81","unstructured":"no","targets":["state#/fields/loadavg/field_type/object/load15"]},
"group#a5ac53f7a97aa0925c0e3f6d6bde553f98fad2e3cb271ea0e135eb35c8dd8f16":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"a5ac53f7a97aa0925c0e3f6d6bde553f98fad2e3cb271ea0e135eb35c8dd8f16","unstructured":"no","targets":["state#/fields/loadavg/field_type/object/load5"]},
"group#36ad191cfb4aafc4b6cf08d29c89cc34bd06d689eb53a111304d9489e2d880eb":{"direct_pii":"unresolved","domain":"compute","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"measurement","source_fingerprint":"36ad191cfb4aafc4b6cf08d29c89cc34bd06d689eb53a111304d9489e2d880eb","unstructured":"no","targets":["state#/fields/memory/field_type/object/available_kb"]},
"group#4e1757cae7ee1a7a642161fa540408efa4e51d00517015d8b6de230c9530f88c":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"4e1757cae7ee1a7a642161fa540408efa4e51d00517015d8b6de230c9530f88c","unstructured":"no","targets":["state#/fields/memory/field_type/object/total_kb"]},
"group#acf2c9795b29455260060f90bd02a52bccee8259f2716f38a8314731c92ef08d":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"acf2c9795b29455260060f90bd02a52bccee8259f2716f38a8314731c92ef08d","unstructured":"unresolved","targets":["state#/fields/memory/field_type/object/used_kb"]},
"group#d5b6d257937f8383d5ecbfcf5012cc9576dc912ca0fe834495cf3d4e235bd71f":{"direct_pii":"unresolved","domain":"storage","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"container","source_fingerprint":"d5b6d257937f8383d5ecbfcf5012cc9576dc912ca0fe834495cf3d4e235bd71f","unstructured":"yes","targets":["state#/fields/mounts/field_type/array"]},
"group#9bcafcd02cff09e306c613d1d7c19df25cba19d52a519dca37a30c4c6f56f1c7":{"direct_pii":"unresolved","domain":"storage","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"9bcafcd02cff09e306c613d1d7c19df25cba19d52a519dca37a30c4c6f56f1c7","unstructured":"yes","targets":["state#/fields/mounts/field_type/array/object/device"]},
"group#6f26a00ed8d27c4b3178a0026811ce40f0f112d73bda5d03e0a500a7de8bd7d7":{"direct_pii":"unresolved","domain":"storage","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"6f26a00ed8d27c4b3178a0026811ce40f0f112d73bda5d03e0a500a7de8bd7d7","unstructured":"yes","targets":["state#/fields/mounts/field_type/array/object/fstype"]},
"group#c55d739f5d527b2aaa7e8e5615859f1e794bb8f456a677bbc24554718a27588b":{"direct_pii":"unresolved","domain":"storage","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"c55d739f5d527b2aaa7e8e5615859f1e794bb8f456a677bbc24554718a27588b","unstructured":"yes","targets":["state#/fields/mounts/field_type/array/object/mountpoint"]},
"group#3635c756785c1097889cbb6e7a455ca8b87b4c808fd539e2eae499a92d0cae8f":{"direct_pii":"unresolved","domain":"storage","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"3635c756785c1097889cbb6e7a455ca8b87b4c808fd539e2eae499a92d0cae8f","unstructured":"yes","targets":["state#/fields/mounts/field_type/array/object/options"]},
"group#76f0a3b5af58400f964bc774d438d342e1c346d7da8f8e4b21687dc2a474e7c6":{"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"container","source_fingerprint":"76f0a3b5af58400f964bc774d438d342e1c346d7da8f8e4b21687dc2a474e7c6","unstructured":"yes","targets":["state#/fields/net_dev/field_type/object/interfaces"]},
"group#0991ed914b3887201b563d484bc24ad74e3827595131fd7ea06f2541c4a76cbe":{"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"container","source_fingerprint":"0991ed914b3887201b563d484bc24ad74e3827595131fd7ea06f2541c4a76cbe","unstructured":"yes","targets":["state#/fields/net_dev/field_type/object/interfaces/field_type/array"]},
"group#ae0ccb71955455498987d42e03afe5cca83589a0567aa3bb1ff2982b23b768a6":{"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"ae0ccb71955455498987d42e03afe5cca83589a0567aa3bb1ff2982b23b768a6","unstructured":"yes","targets":["state#/fields/net_dev/field_type/object/interfaces/field_type/array/object/interface"]},
"group#1b9baca3e1ce9fafde46271d22a1b50747e03bd6f30c67c40167fc297ea852f3":{"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"measurement","source_fingerprint":"1b9baca3e1ce9fafde46271d22a1b50747e03bd6f30c67c40167fc297ea852f3","unstructured":"no","targets":["state#/fields/net_dev/field_type/object/interfaces/field_type/array/object/rx_bytes"]},
"group#ba0d48b5a16425b6909e371ef5340adcb89133e71ab40d0f4b47d8f1e457ffbc":{"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"measurement","source_fingerprint":"ba0d48b5a16425b6909e371ef5340adcb89133e71ab40d0f4b47d8f1e457ffbc","unstructured":"no","targets":["state#/fields/net_dev/field_type/object/interfaces/field_type/array/object/rx_errors"]},
"group#9c43d9be7ce31280a52289113b65af6f5d747bde6acefc0b30778c4e31606201":{"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"measurement","source_fingerprint":"9c43d9be7ce31280a52289113b65af6f5d747bde6acefc0b30778c4e31606201","unstructured":"no","targets":["state#/fields/net_dev/field_type/object/interfaces/field_type/array/object/rx_packets"]},
"group#434fc27381792ec782fdd87319f603c8ec008d9fe16432da10780b5ec7e7b55b":{"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"measurement","source_fingerprint":"434fc27381792ec782fdd87319f603c8ec008d9fe16432da10780b5ec7e7b55b","unstructured":"no","targets":["state#/fields/net_dev/field_type/object/interfaces/field_type/array/object/tx_bytes"]},
"group#86efd661b4e8d5dd0a6adff837053180cfa745f3fca38ede5aadc2f6ce192e5c":{"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"measurement","source_fingerprint":"86efd661b4e8d5dd0a6adff837053180cfa745f3fca38ede5aadc2f6ce192e5c","unstructured":"no","targets":["state#/fields/net_dev/field_type/object/interfaces/field_type/array/object/tx_errors"]},
"group#e5eaac42698002d3e2b5296415e93928db68cc4a02f584474f43a429111315c2":{"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"measurement","source_fingerprint":"e5eaac42698002d3e2b5296415e93928db68cc4a02f584474f43a429111315c2","unstructured":"no","targets":["state#/fields/net_dev/field_type/object/interfaces/field_type/array/object/tx_packets"]},
"group#ee114d0b90ffade3f62a95b19e1a6219a6c457e8cdd3d58a9c22299ac4ed0ee3":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"ee114d0b90ffade3f62a95b19e1a6219a6c457e8cdd3d58a9c22299ac4ed0ee3","unstructured":"no","targets":["state#/fields/uptime/field_type/object/uptime_secs"]},
"group#bf2db242efa70297e1d211b8a8e961f5d60f8355f237a26bd11ea8da8a5b54c0":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"container","source_fingerprint":"bf2db242efa70297e1d211b8a8e961f5d60f8355f237a26bd11ea8da8a5b54c0","unstructured":"yes","targets":["method_input:get_cpuinfo#/methods/get_cpuinfo/args"]},
"group#740cf877f6842126d2885ec8be8769d3b864982912ca8ec949ca83fd3db26836":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"container","source_fingerprint":"740cf877f6842126d2885ec8be8769d3b864982912ca8ec949ca83fd3db26836","unstructured":"yes","targets":["method_result:get_cpuinfo#/methods/get_cpuinfo/returns"]},
"group#27b44a97df66462f0331d0695ea1748a3f918a1861028d6d62521983d575e907":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"container","source_fingerprint":"27b44a97df66462f0331d0695ea1748a3f918a1861028d6d62521983d575e907","unstructured":"unresolved","targets":["method_result:get_cpuinfo#/methods/get_cpuinfo/returns/$defs/CpuSnapshot"]},
"group#356aef01e3d76ae82f38387dc49c4a3e2bc51ab034c22c095ae6595d39ffee54":{"direct_pii":"unresolved","domain":"compute","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"container","source_fingerprint":"356aef01e3d76ae82f38387dc49c4a3e2bc51ab034c22c095ae6595d39ffee54","unstructured":"unresolved","targets":["method_result:get_cpuinfo#/methods/get_cpuinfo/returns/properties/cpus"]},
"group#b7839a21bf8d87f319731ac97d67804515385f605537c15dfb6f03fdb062a103":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"container","source_fingerprint":"b7839a21bf8d87f319731ac97d67804515385f605537c15dfb6f03fdb062a103","unstructured":"unresolved","targets":["method_result:get_cpuinfo#/methods/get_cpuinfo/returns/properties/cpus/items"]},
"group#c99b4a9f19cf8c5892f75827325382a2dca9251ac27ed8eda22456b36876d551":{"direct_pii":"no","domain":"observability","evidence":[{"chunk_id":"chk_ver_47f8704e370d838fbc634288_structured-v2_457","chunk_sha256":"edb04dc3c79eb6d557825505f77de27138dc3a524428c30fcdeb092b83575a68","source_sha256":"b8ff7f2b7f8232bbd42b14a4fbbe4dddc12ce81d556efcd76d19dd89519499b3","source_uri":"https://raw.githubusercontent.com/oscal-compass-lab/fedramp-automation/76d0473eafe60676d4acbd6cd76362092c389c46/dist/content/rev4/baselines/json/FedRAMP_rev4_LOW-baseline-resolved-profile_catalog.json","version_id":"ver_47f8704e370d838fbc634288"}],"evidence_sufficient":"yes","linkable_pii":"no","model":"jev-1.16.0","proprietary_ip":"no","restricted":"no","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"no","semantic_role":"time","source_fingerprint":"c99b4a9f19cf8c5892f75827325382a2dca9251ac27ed8eda22456b36876d551","unstructured":"yes","targets":["method_result:get_cpuinfo#/methods/get_cpuinfo/returns/properties/observed_at"]},
"group#fdda4ff78eafa8bb15c0b73ef6f519e02e576edd9506d984f156e39069ef9949":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"container","source_fingerprint":"fdda4ff78eafa8bb15c0b73ef6f519e02e576edd9506d984f156e39069ef9949","unstructured":"yes","targets":["method_input:get_loadavg#/methods/get_loadavg/args"]},
"group#a434c23b77fbe0dcf1b9f27e02bd7ed9fc8f703ebc5d3d487e0a71557c0396b8":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"container","source_fingerprint":"a434c23b77fbe0dcf1b9f27e02bd7ed9fc8f703ebc5d3d487e0a71557c0396b8","unstructured":"yes","targets":["method_result:get_loadavg#/methods/get_loadavg/returns"]},
"group#9e4f888c47702bc3019551cb4d5a12ffab35c8e0949756fa767565073f6e0e1c":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"measurement","source_fingerprint":"9e4f888c47702bc3019551cb4d5a12ffab35c8e0949756fa767565073f6e0e1c","unstructured":"no","targets":["method_result:get_loadavg#/methods/get_loadavg/returns/properties/load1"]},
"group#185d8b4a3b71b0071140016fcab78ccad1f99f536d1ba4b747f9d9754761ead2":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"measurement","source_fingerprint":"185d8b4a3b71b0071140016fcab78ccad1f99f536d1ba4b747f9d9754761ead2","unstructured":"no","targets":["method_result:get_loadavg#/methods/get_loadavg/returns/properties/load15"]},
"group#eda6c16220b669f52bcc92fc3882308881c566a22ecab9a261145bf95992079c":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"measurement","source_fingerprint":"eda6c16220b669f52bcc92fc3882308881c566a22ecab9a261145bf95992079c","unstructured":"no","targets":["method_result:get_loadavg#/methods/get_loadavg/returns/properties/load5"]},
"group#6941c19e9684e0514cbdad9353268b5c4f7a58e97fe3c51d65b345fc8ecf9757":{"direct_pii":"no","domain":"observability","evidence":[{"chunk_id":"chk_ver_47f8704e370d838fbc634288_structured-v2_457","chunk_sha256":"edb04dc3c79eb6d557825505f77de27138dc3a524428c30fcdeb092b83575a68","source_sha256":"b8ff7f2b7f8232bbd42b14a4fbbe4dddc12ce81d556efcd76d19dd89519499b3","source_uri":"https://raw.githubusercontent.com/oscal-compass-lab/fedramp-automation/76d0473eafe60676d4acbd6cd76362092c389c46/dist/content/rev4/baselines/json/FedRAMP_rev4_LOW-baseline-resolved-profile_catalog.json","version_id":"ver_47f8704e370d838fbc634288"}],"evidence_sufficient":"yes","linkable_pii":"no","model":"jev-1.16.0","proprietary_ip":"no","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"no","semantic_role":"time","source_fingerprint":"6941c19e9684e0514cbdad9353268b5c4f7a58e97fe3c51d65b345fc8ecf9757","unstructured":"yes","targets":["method_result:get_loadavg#/methods/get_loadavg/returns/properties/observed_at"]},
"group#ee10fd35d85e245e129a452a7a92e9c5231f27adb1150dca37c7ddf914c63625":{"direct_pii":"unresolved","domain":"compute","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"container","source_fingerprint":"ee10fd35d85e245e129a452a7a92e9c5231f27adb1150dca37c7ddf914c63625","unstructured":"yes","targets":["method_input:get_meminfo#/methods/get_meminfo/args"]},
"group#3a1670ee50ef72605c3fc82a4a0694b90d0f1f0a4f38d86ccee2f3d943e42c63":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"container","source_fingerprint":"3a1670ee50ef72605c3fc82a4a0694b90d0f1f0a4f38d86ccee2f3d943e42c63","unstructured":"yes","targets":["method_result:get_meminfo#/methods/get_meminfo/returns"]},
"group#2daef0c9ea17b7b2e02d4f5dce25ceae2c7b63658270b98e2daca22da7d1f01f":{"direct_pii":"unresolved","domain":"compute","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"measurement","source_fingerprint":"2daef0c9ea17b7b2e02d4f5dce25ceae2c7b63658270b98e2daca22da7d1f01f","unstructured":"no","targets":["method_result:get_meminfo#/methods/get_meminfo/returns/properties/available_kb"]},
"group#37463ed0dafdf58e47c5e72a694a120bbe9b59f16b76f669987cc63e04689793":{"direct_pii":"no","domain":"unresolved","evidence":[{"chunk_id":"chk_ver_47f8704e370d838fbc634288_structured-v2_398","chunk_sha256":"714ea4f634219a25fc761830eca828848bafca74b30aabde300e5a27548c0469","source_sha256":"b8ff7f2b7f8232bbd42b14a4fbbe4dddc12ce81d556efcd76d19dd89519499b3","source_uri":"https://raw.githubusercontent.com/oscal-compass-lab/fedramp-automation/76d0473eafe60676d4acbd6cd76362092c389c46/dist/content/rev4/baselines/json/FedRAMP_rev4_LOW-baseline-resolved-profile_catalog.json","version_id":"ver_47f8704e370d838fbc634288"}],"evidence_sufficient":"yes","linkable_pii":"no","model":"jev-1.16.0","proprietary_ip":"no","restricted":"no","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"no","semantic_role":"time","source_fingerprint":"37463ed0dafdf58e47c5e72a694a120bbe9b59f16b76f669987cc63e04689793","unstructured":"yes","targets":["method_result:get_meminfo#/methods/get_meminfo/returns/properties/observed_at"]},
"group#e66ce2c09b249a852e077cf81c83b6ff14a8e274d0a993857f37b6a4ad6f48bf":{"direct_pii":"unresolved","domain":"compute","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"measurement","source_fingerprint":"e66ce2c09b249a852e077cf81c83b6ff14a8e274d0a993857f37b6a4ad6f48bf","unstructured":"no","targets":["method_result:get_meminfo#/methods/get_meminfo/returns/properties/total_kb"]},
"group#f69eb9a21ad50dabe064031086218cf72c23dd71595278ce83479d0a90307e29":{"direct_pii":"unresolved","domain":"compute","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"measurement","source_fingerprint":"f69eb9a21ad50dabe064031086218cf72c23dd71595278ce83479d0a90307e29","unstructured":"no","targets":["method_result:get_meminfo#/methods/get_meminfo/returns/properties/used_kb"]},
"group#355c856dd85b852e5662368709e41563365b11ed4f560b7e399c6d81c156f029":{"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"container","source_fingerprint":"355c856dd85b852e5662368709e41563365b11ed4f560b7e399c6d81c156f029","unstructured":"yes","targets":["method_input:get_net_dev#/methods/get_net_dev/args"]},
"group#062b333296884b39105f5222348a3ef6864dca630d3d5dc8fceb0cdf89c44f79":{"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"062b333296884b39105f5222348a3ef6864dca630d3d5dc8fceb0cdf89c44f79","unstructured":"yes","targets":["method_result:get_net_dev#/methods/get_net_dev/returns"]},
"group#6de2399558c37f5407c8cb78af141168ff364191d4bb4f91cf2b34dbb2a53b01":{"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"container","source_fingerprint":"6de2399558c37f5407c8cb78af141168ff364191d4bb4f91cf2b34dbb2a53b01","unstructured":"unresolved","targets":["method_result:get_net_dev#/methods/get_net_dev/returns/$defs/NetDevInterface"]},
"group#ff6cde0294c093cdf3b6531873244eff8ae8724abdac893649b40f7bd84b724d":{"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"container","source_fingerprint":"ff6cde0294c093cdf3b6531873244eff8ae8724abdac893649b40f7bd84b724d","unstructured":"yes","targets":["method_result:get_net_dev#/methods/get_net_dev/returns/properties/interfaces"]},
"group#dfec7640e5290c339c42bc8b9b20cd392f04022de72a5a7f44f91f07a5844363":{"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"container","source_fingerprint":"dfec7640e5290c339c42bc8b9b20cd392f04022de72a5a7f44f91f07a5844363","unstructured":"unresolved","targets":["method_result:get_net_dev#/methods/get_net_dev/returns/properties/interfaces/items"]},
"group#3750f1c76594fa5167fb491c887dc68c089d7450a286bc8c232dce2b6845bde0":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"time","source_fingerprint":"3750f1c76594fa5167fb491c887dc68c089d7450a286bc8c232dce2b6845bde0","unstructured":"yes","targets":["method_result:get_net_dev#/methods/get_net_dev/returns/properties/observed_at"]},
"group#f99aac03378114b3a43f1423c6144a20b79411fcca72a0bbf24af2c89f6fbdd9":{"direct_pii":"unresolved","domain":"compute","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"container","source_fingerprint":"f99aac03378114b3a43f1423c6144a20b79411fcca72a0bbf24af2c89f6fbdd9","unstructured":"yes","targets":["method_input:get_process_info#/methods/get_process_info/args"]},
"group#c1e189c208c52ff887915a54bbe54796ac1580d93277beee98374e0c2664f607":{"direct_pii":"unresolved","domain":"compute","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"c1e189c208c52ff887915a54bbe54796ac1580d93277beee98374e0c2664f607","unstructured":"no","targets":["method_input:get_process_info#/methods/get_process_info/args/properties/pid"]},
"group#7098a2ad058598aa397a4b8f57fa00cfdd7b1fae66bd5e3e354960708b81bec9":{"direct_pii":"unresolved","domain":"compute","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"container","source_fingerprint":"7098a2ad058598aa397a4b8f57fa00cfdd7b1fae66bd5e3e354960708b81bec9","unstructured":"yes","targets":["method_result:get_process_info#/methods/get_process_info/returns"]},
"group#53283401008fdaa75a9440a7ea6d8fc7e3357c6403d823363c31c2d75021f730":{"direct_pii":"unresolved","domain":"compute","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"53283401008fdaa75a9440a7ea6d8fc7e3357c6403d823363c31c2d75021f730","unstructured":"yes","targets":["method_result:get_process_info#/methods/get_process_info/returns/$defs/ProcessSnapshot","method_result:list_processes#/methods/list_processes/returns/$defs/ProcessSnapshot"]},
"group#9b27517dfcea7eb4c5ea484b455747f22d07a8e767bcc6cc7deb79a586edbb33":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"time","source_fingerprint":"9b27517dfcea7eb4c5ea484b455747f22d07a8e767bcc6cc7deb79a586edbb33","unstructured":"yes","targets":["method_result:get_process_info#/methods/get_process_info/returns/properties/observed_at"]},
"group#bd7e9806d940b7b772bea892d9f228e9d989643d67bfd80f1b72b6a5dc67baf8":{"direct_pii":"unresolved","domain":"compute","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"bd7e9806d940b7b772bea892d9f228e9d989643d67bfd80f1b72b6a5dc67baf8","unstructured":"unresolved","targets":["method_result:get_process_info#/methods/get_process_info/returns/properties/process"]},
"group#89afdff2011a202d1c298371b283c82d441485f6f32b311c2d366230da038d06":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"89afdff2011a202d1c298371b283c82d441485f6f32b311c2d366230da038d06","unstructured":"unresolved","targets":["method_result:get_process_info#/methods/get_process_info/returns/properties/process/anyOf/0"]},
"group#37e084809b0397216700f8fa039a5e5043b25b1d46c7f1b239fb67f6e82dcc35":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"37e084809b0397216700f8fa039a5e5043b25b1d46c7f1b239fb67f6e82dcc35","unstructured":"no","targets":["method_result:get_process_info#/methods/get_process_info/returns/properties/process/anyOf/1"]},
"group#e99fb8334d0694a3715d73af02744583bbcae09860979677c6ee34ca112b2b3d":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"container","source_fingerprint":"e99fb8334d0694a3715d73af02744583bbcae09860979677c6ee34ca112b2b3d","unstructured":"yes","targets":["method_input:get_uptime#/methods/get_uptime/args"]},
"group#f0a724eb1780b69cc6f790738be222978c7f49e53b2a1b4dda7178d055b79f09":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"f0a724eb1780b69cc6f790738be222978c7f49e53b2a1b4dda7178d055b79f09","unstructured":"yes","targets":["method_result:get_uptime#/methods/get_uptime/returns"]},
"group#e3c281ca569885d18d3326bc0873da0a5d384661167d049b6e48bee0b921b68f":{"direct_pii":"no","domain":"unresolved","evidence":[{"chunk_id":"chk_ver_47f8704e370d838fbc634288_structured-v2_398","chunk_sha256":"714ea4f634219a25fc761830eca828848bafca74b30aabde300e5a27548c0469","source_sha256":"b8ff7f2b7f8232bbd42b14a4fbbe4dddc12ce81d556efcd76d19dd89519499b3","source_uri":"https://raw.githubusercontent.com/oscal-compass-lab/fedramp-automation/76d0473eafe60676d4acbd6cd76362092c389c46/dist/content/rev4/baselines/json/FedRAMP_rev4_LOW-baseline-resolved-profile_catalog.json","version_id":"ver_47f8704e370d838fbc634288"}],"evidence_sufficient":"yes","linkable_pii":"no","model":"jev-1.16.0","proprietary_ip":"no","restricted":"no","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"no","semantic_role":"time","source_fingerprint":"e3c281ca569885d18d3326bc0873da0a5d384661167d049b6e48bee0b921b68f","unstructured":"yes","targets":["method_result:get_uptime#/methods/get_uptime/returns/properties/observed_at"]},
"group#77c07e1f968b97e5e917abee1cc922d87ab08907352553f8bfe616fb83fc2bf9":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"77c07e1f968b97e5e917abee1cc922d87ab08907352553f8bfe616fb83fc2bf9","unstructured":"no","targets":["method_result:get_uptime#/methods/get_uptime/returns/properties/uptime_secs"]},
"group#f8d5dd595a8669d1a746aa32381e1415917e68cbfd8dfb5d47a7bd460464525a":{"direct_pii":"unresolved","domain":"compute","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"container","source_fingerprint":"f8d5dd595a8669d1a746aa32381e1415917e68cbfd8dfb5d47a7bd460464525a","unstructured":"yes","targets":["method_input:list_processes#/methods/list_processes/args"]},
"group#d1b5a06ec6396c913fee6f24c13281f8bc422b6a2392b812746498f4f0147829":{"direct_pii":"unresolved","domain":"compute","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"container","source_fingerprint":"d1b5a06ec6396c913fee6f24c13281f8bc422b6a2392b812746498f4f0147829","unstructured":"yes","targets":["method_result:list_processes#/methods/list_processes/returns"]},
"group#288117566a9771474349c0f0bd14561713bf7b02d9539d291e5438467d71ac99":{"direct_pii":"unresolved","domain":"observability","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"time","source_fingerprint":"288117566a9771474349c0f0bd14561713bf7b02d9539d291e5438467d71ac99","unstructured":"yes","targets":["method_result:list_processes#/methods/list_processes/returns/properties/observed_at"]},
"group#5ba81d3741df784d9ad552f6c23500b646ae65676cc247095a5163ce078d14c4":{"direct_pii":"unresolved","domain":"compute","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"container","source_fingerprint":"5ba81d3741df784d9ad552f6c23500b646ae65676cc247095a5163ce078d14c4","unstructured":"yes","targets":["method_result:list_processes#/methods/list_processes/returns/properties/processes"]},
"group#9d3be7b5a161107ee3ad026f2d1dcdf140756fa9f0b9c10fb786fc14de601c3b":{"direct_pii":"unresolved","domain":"compute","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"container","source_fingerprint":"9d3be7b5a161107ee3ad026f2d1dcdf140756fa9f0b9c10fb786fc14de601c3b","unstructured":"yes","targets":["method_result:list_processes#/methods/list_processes/returns/properties/processes/items"]}
}"####,
    }
}
// End source-owned Jev field context.
