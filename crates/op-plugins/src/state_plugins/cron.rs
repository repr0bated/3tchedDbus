//! Global operator cron surface backed by the v0.8.4 chat-router gateway.
//!
//! The plugin owns this schema. The native gateway owns the install-wide job
//! store and applies the configured agent's risk/tool policy at execution.
//! OP-DBUS verifies the current SID1 session and exact method capability before
//! dispatch; those credentials are never forwarded to the gateway.

use anyhow::{Result, bail};
use async_trait::async_trait;
use op_state::{ApplyResult, Checkpoint, PluginCapabilities, StateDiff, StatePlugin};
use op_state_store::{CapabilityDecl, PluginSchema, SideEffect};
use schemars::JsonSchema;
use serde::{Deserialize, Serialize};
use simd_json::OwnedValue as Value;
pub const MAX_CRON_JOBS: usize = 4096;
pub const MAX_CRON_HISTORY: u32 = 100;
pub const MAX_CRON_TEXT_BYTES: usize = 256 * 1024;
pub const MAX_CRON_TOOL_NAMES: usize = 256;
fn default_true() -> bool {
    true
}

#[derive(Debug, Clone, Copy, Serialize, Deserialize, JsonSchema, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum CronScope {
    GlobalDaemon,
}

#[derive(Debug, Clone, Copy, Serialize, Deserialize, JsonSchema, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum CronEventSequencing {
    Unsequenced,
}

#[derive(Debug, Clone, Copy, Serialize, Deserialize, JsonSchema, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum CronEventDelivery {
    BestEffort,
}

/// Integrity of the native wakeup stream, independent of the full snapshot
/// that follows each wakeup. v0.8.4 has no event IDs or replay cursor, so OP-DBUS
/// does not claim that every autonomous execution notification was delivered.
#[derive(Debug, Clone, Serialize, Deserialize, JsonSchema, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct CronEventStreamIntegrity {
    pub sequencing: CronEventSequencing,
    pub delivery: CronEventDelivery,
}

impl Default for CronEventStreamIntegrity {
    fn default() -> Self {
        Self {
            sequencing: CronEventSequencing::Unsequenced,
            delivery: CronEventDelivery::BestEffort,
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize, JsonSchema, PartialEq, Eq)]
#[serde(tag = "kind", rename_all = "lowercase", deny_unknown_fields)]
pub enum CronSchedule {
    Cron {
        expr: String,
        #[serde(default)]
        tz: Option<String>,
    },
    At {
        at: String,
    },
    Every {
        every_ms: u64,
    },
}

#[derive(Debug, Clone, Serialize, Deserialize, JsonSchema, PartialEq, Eq)]
#[serde(rename_all = "lowercase")]
pub enum CronJobType {
    Shell,
    Agent,
}
#[derive(Debug, Clone, Serialize, Deserialize, JsonSchema, PartialEq, Eq)]
#[serde(rename_all = "lowercase")]
pub enum CronSessionTarget {
    Isolated,
    Main,
}
#[derive(Debug, Clone, Serialize, Deserialize, JsonSchema, PartialEq, Eq)]
#[serde(rename_all = "lowercase")]
pub enum CronShellOutputFormat {
    Wrapped,
    Raw,
}

#[derive(Debug, Clone, Serialize, Deserialize, JsonSchema, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct CronDelivery {
    pub mode: String,
    #[serde(default)]
    pub channel: Option<String>,
    #[serde(default)]
    pub to: Option<String>,
    #[serde(default)]
    pub thread_id: Option<String>,
    #[serde(default = "default_true")]
    pub best_effort: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize, JsonSchema, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct CronJobRecord {
    pub id: String,
    pub expression: String,
    pub schedule: CronSchedule,
    pub command: String,
    #[serde(default)]
    pub prompt: Option<String>,
    #[serde(default)]
    pub name: Option<String>,
    pub job_type: CronJobType,
    pub session_target: CronSessionTarget,
    #[serde(default)]
    pub model: Option<String>,
    pub agent_alias: String,
    pub enabled: bool,
    pub delivery: CronDelivery,
    pub delete_after_run: bool,
    #[serde(default)]
    pub allowed_tools: Option<Vec<String>>,
    pub uses_memory: bool,
    pub source: String,
    pub shell_output_format: CronShellOutputFormat,
    pub created_at: String,
    pub next_run: String,
    #[serde(default)]
    pub last_run: Option<String>,
    #[serde(default)]
    pub last_status: Option<String>,
    #[serde(default)]
    pub last_output: Option<String>,
}

/// Complete authoritative cron projection. Global scheduler settings are not
/// included because they are not among the retained nine methods and the old
/// plugin values were fabricated.
#[derive(Debug, Clone, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
#[schemars(extend("x-oscal-subid" = "sch.service.plugin.cron.schema@v2"))]
#[schemars(extend("x-oscal-category" = "service"))]
pub struct CronStateV2 {
    #[schemars(extend("x-oscal-subid" = "obs.service.cron.scope@v2"))]
    pub scope: CronScope,
    /// Native `/api/events` is a wakeup transport only. State below always
    /// comes from a complete bounded `/api/cron` readback.
    pub event_stream: CronEventStreamIntegrity,
    #[schemars(extend("x-oscal-subid" = "mut.service.cron.manage-jobs@v1"))]
    pub jobs: Vec<CronJobRecord>,
}

#[derive(Debug, Clone, Serialize, Deserialize, JsonSchema, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct CronRunRecord {
    pub id: i64,
    pub job_id: String,
    pub started_at: String,
    pub finished_at: String,
    pub status: String,
    #[serde(default)]
    pub output: Option<String>,
    #[serde(default)]
    pub duration_ms: Option<i64>,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct ListJobsInput {}
#[derive(Debug, Clone, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct ListJobsOutput {
    pub scope: CronScope,
    pub jobs: Vec<CronJobRecord>,
}

#[derive(Debug, Clone, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct JobIdInput {
    pub job_id: String,
}
#[derive(Debug, Clone, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct GetJobOutput {
    pub scope: CronScope,
    pub job: CronJobRecord,
}

fn default_history_limit() -> u32 {
    20
}
#[derive(Debug, Clone, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct GetHistoryInput {
    pub job_id: String,
    #[serde(default = "default_history_limit")]
    #[schemars(range(min = 1, max = 100))]
    pub limit: u32,
}
#[derive(Debug, Clone, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct GetHistoryOutput {
    pub scope: CronScope,
    pub job_id: String,
    pub runs: Vec<CronRunRecord>,
}

/// v0.8.4's gateway create endpoint accepts cron expressions only. The native
/// runtime also has `at`/`every` variants, but they are not admitted here.
#[derive(Debug, Clone, Serialize, Deserialize, JsonSchema)]
#[serde(tag = "job_type", rename_all = "lowercase", deny_unknown_fields)]
pub enum CreateJobInput {
    Agent {
        agent: String,
        #[serde(default)]
        name: Option<String>,
        schedule: String,
        #[serde(default)]
        tz: Option<String>,
        prompt: String,
        #[serde(default)]
        delivery: Option<CronDelivery>,
        #[serde(default)]
        session_target: Option<CronSessionTarget>,
        #[serde(default)]
        model: Option<String>,
        #[serde(default)]
        allowed_tools: Option<Vec<String>>,
        #[serde(default)]
        delete_after_run: Option<bool>,
        #[serde(default)]
        uses_memory: Option<bool>,
    },
    Shell {
        agent: String,
        #[serde(default)]
        name: Option<String>,
        schedule: String,
        #[serde(default)]
        tz: Option<String>,
        command: String,
        #[serde(default)]
        delivery: Option<CronDelivery>,
        #[serde(default)]
        shell_output_format: Option<CronShellOutputFormat>,
    },
}

#[derive(Debug, Clone, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct UpdateJobInput {
    pub job_id: String,
    /// Required only when changing a shell command; the provider ignores it
    /// for other patches.
    #[serde(default)]
    pub agent: Option<String>,
    #[serde(default)]
    pub name: Option<String>,
    #[serde(default)]
    pub schedule: Option<String>,
    #[serde(default)]
    pub tz: Option<String>,
    #[serde(default)]
    pub clear_tz: Option<bool>,
    #[serde(default)]
    pub command: Option<String>,
    #[serde(default)]
    pub prompt: Option<String>,
    #[serde(default)]
    pub enabled: Option<bool>,
    #[serde(default)]
    pub uses_memory: Option<bool>,
    #[serde(default)]
    pub shell_output_format: Option<CronShellOutputFormat>,
}

#[derive(Debug, Clone, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct JobMutationOutput {
    pub scope: CronScope,
    pub disposition: MutationDisposition,
    /// Provider-returned post-mutation job. v0.8.4 obtains this from its store
    /// after create/update, so this is actual readback rather than an echo.
    #[serde(default)]
    pub job: Option<CronJobRecord>,
    #[serde(default)]
    pub diagnostic: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize, JsonSchema, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum MutationDisposition {
    Confirmed,
    ProviderCompletedUnverified,
    Indeterminate,
}

#[derive(Debug, Clone, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct DeleteJobOutput {
    pub scope: CronScope,
    pub job_id: String,
    /// True only after the provider returned `status=ok`.
    pub provider_completed: bool,
    pub disposition: MutationDisposition,
    /// `Some(true)` means a follow-up global list confirmed absence. `None`
    /// means readback failed after provider completion; the delete is not
    /// relabelled as failed or rolled back.
    #[serde(default)]
    pub absent_on_readback: Option<bool>,
    #[serde(default)]
    pub readback_error: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize, JsonSchema, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum RunDisposition {
    Completed,
    Indeterminate,
}

#[derive(Debug, Clone, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct ManualRunResult {
    pub status: String,
    pub job_id: String,
    pub success: bool,
    pub output: String,
    pub duration_ms: i64,
    pub started_at: String,
    pub finished_at: String,
}

#[derive(Debug, Clone, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct RunJobOutput {
    pub scope: CronScope,
    pub job_id: String,
    pub disposition: RunDisposition,
    #[serde(default)]
    pub result: Option<ManualRunResult>,
    /// Sanitized uncertainty detail, including a bounded native transport
    /// timeout or failure to publish observed state after a completed run.
    #[serde(default)]
    pub diagnostic: Option<String>,
}

pub struct CronPlugin;
impl Default for CronPlugin {
    fn default() -> Self {
        Self
    }
}
impl CronPlugin {
    pub fn new() -> Self {
        Self
    }
}

#[async_trait]
impl StatePlugin for CronPlugin {
    fn name(&self) -> &str {
        "cron"
    }
    fn version(&self) -> &str {
        "2.1.0"
    }
    fn schema(&self) -> Option<PluginSchema> {
        let mut schema = cron_schema();
        super::common::oscal::ensure_category_metadata_fields(&mut schema);
        Some(schema.subsidiary(|capability| matches!(capability, "cron.read")))
    }
    async fn calculate_diff(&self, _: &Value, _: &Value) -> Result<StateDiff> {
        bail!("cron state is observed from the native gateway; use a declared cron method")
    }
    async fn apply_state(&self, _: &StateDiff) -> Result<ApplyResult> {
        bail!("cron has no generic apply operation; use a declared cron method")
    }
    async fn verify_state(&self, _: &Value) -> Result<bool> {
        bail!("cron has no generic desired-state verification operation")
    }
    async fn create_checkpoint(&self) -> Result<Checkpoint> {
        bail!("cron does not own native gateway checkpoints")
    }
    async fn rollback(&self, _: &Checkpoint) -> Result<()> {
        bail!("cron does not own native gateway rollback")
    }
    fn capabilities(&self) -> PluginCapabilities {
        PluginCapabilities {
            supports_rollback: false,
            supports_checkpoints: false,
            supports_verification: false,
            atomic_operations: false,
        }
    }
}

pub(crate) fn cron_schema() -> PluginSchema {
    let root = serde_json::to_value(schemars::schema_for!(CronStateV2))
        .expect("cron state schema serializes");
    let mut schema = super::schemars_adapter::plugin_schema_from_json(
        "cron",
        "2.1.0",
        "Global operator view and management of the native chat-router cron store",
        &root,
    );
    macro_rules! method {
        ($name:literal, $input:ty, $output:ty, $effect:expr_2021, $idem:expr_2021, $cap:literal, $subid:literal) => {
            schema.methods.insert(
                $name.into(),
                super::plugin_scaffold_helpers::method_decl_from_schemars_with_output::<
                    $input,
                    $output,
                >($name, $effect, $idem, $cap, $subid),
            );
        };
    }
    method!(
        "list_jobs",
        ListJobsInput,
        ListJobsOutput,
        SideEffect::Read,
        true,
        "cron.read",
        "obs.service.cron.job.list@v1"
    );
    method!(
        "get_job",
        JobIdInput,
        GetJobOutput,
        SideEffect::Read,
        true,
        "cron.read",
        "obs.service.cron.job.get@v1"
    );
    method!(
        "get_history",
        GetHistoryInput,
        GetHistoryOutput,
        SideEffect::Read,
        true,
        "cron.read",
        "obs.service.cron.history.get@v1"
    );
    method!(
        "create_job",
        CreateJobInput,
        JobMutationOutput,
        SideEffect::Mutation,
        false,
        "cron.invoke",
        "mut.service.cron.job.create@v1"
    );
    method!(
        "update_job",
        UpdateJobInput,
        JobMutationOutput,
        SideEffect::Mutation,
        false,
        "cron.invoke",
        "mut.service.cron.job.update@v1"
    );
    method!(
        "delete_job",
        JobIdInput,
        DeleteJobOutput,
        SideEffect::Mutation,
        false,
        "cron.invoke",
        "mut.service.cron.job.delete@v1"
    );
    method!(
        "enable_job",
        JobIdInput,
        JobMutationOutput,
        SideEffect::Mutation,
        true,
        "cron.invoke",
        "mut.service.cron.job.enable@v1"
    );
    method!(
        "disable_job",
        JobIdInput,
        JobMutationOutput,
        SideEffect::Mutation,
        true,
        "cron.invoke",
        "mut.service.cron.job.disable@v1"
    );
    method!(
        "run_job",
        JobIdInput,
        RunJobOutput,
        SideEffect::Mutation,
        false,
        "cron.invoke",
        "mut.service.cron.job.run@v1"
    );
    schema.capabilities.insert("cron.read".into(), CapabilityDecl {
        id: "cron.read".into(),
        description: "Global operator observation of the native daemon cron job store and run history. Job prompts, commands, delivery targets, and outputs may be present.".into(),
    });
    schema.capabilities.insert("cron.invoke".into(), CapabilityDecl {
        id: "cron.invoke".into(),
        description: "Global operator management and manual execution of native daemon cron jobs. Creating an enabled job delegates future autonomous runs to its configured native agent risk/tool policy; later runs do not re-check the originating OP-DBUS grant.".into(),
    });
    // The global job store may contain prompts, commands, delivery targets and
    // outputs. No field is exposed on the shared public projection by default.
    schema.example = Some(simd_json::json!({
        "scope":"global_daemon",
        "event_stream":{"sequencing":"unsequenced","delivery":"best_effort"},
        "jobs":[]
    }));
    schema
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn retained_methods_are_exact_and_typed() {
        let schema = cron_schema();
        let expected = [
            "create_job",
            "delete_job",
            "disable_job",
            "enable_job",
            "get_history",
            "get_job",
            "list_jobs",
            "run_job",
            "update_job",
        ];
        let mut actual = schema
            .methods
            .keys()
            .map(String::as_str)
            .collect::<Vec<_>>();
        actual.sort_unstable();
        assert_eq!(actual, expected);
        assert!(
            schema
                .methods
                .values()
                .all(|decl| decl.args != simd_json::json!(null))
        );
        assert!(schema.methods.values().all(|decl| {
            decl.returns
                .as_ref()
                .is_some_and(|schema| schema != &simd_json::json!(null))
        }));
        assert!(schema.public_state.paths.is_empty());
    }
    #[test]
    fn unknown_and_cross_variant_create_fields_fail() {
        assert!(
            serde_json::from_value::<CreateJobInput>(serde_json::json!({
                "job_type":"agent", "agent":"operator", "schedule":"*/5 * * * *",
                "prompt":"digest", "command":"echo bypass"
            }))
            .is_err()
        );
        assert!(
            serde_json::from_value::<JobIdInput>(serde_json::json!({
                "job_id":"id", "sealed_id":"caller-supplied"
            }))
            .is_err()
        );
    }
    #[test]
    fn global_state_example_matches_contract() {
        let state: CronStateV2 = serde_json::from_value(serde_json::json!({
            "scope":"global_daemon",
            "event_stream":{"sequencing":"unsequenced","delivery":"best_effort"},
            "jobs":[]
        }))
        .unwrap();
        assert!(state.jobs.is_empty());
        assert_eq!(state.event_stream, CronEventStreamIntegrity::default());
    }
}

inventory::submit! {
    crate::default_registry::PluginReg::new("cron", |_ctx| std::sync::Arc::new(CronPlugin::new()))
}

// Source-owned Jev field context. Candidate classifications require review.
inventory::submit! {
    op_blob::field_context::PluginFieldContexts {
        plugin_id: "cron",
        contract_sha256: "880d0e766972f96bfc31d8030489fa68260b6c9ce9540246f93204c39d347fbb",
        annotations_json: r####"{"version":2,"runs":[{"model":"jev-1.16.0","questions_sha256":"ccbfe5b0f3852cf895b03e49d8f616019e7b471535a6ecde2ba77def254c27a3","date":"2026-12-28"}],"categories":["temporal_date_time","devops_cloud_sre","identifiers_references","enumerations_sets_choice","coding_vcs_software_architecture","compliance_privacy_grc","ai_search_analytics","networking_infrastructure_systems","quantities","workflow_distributed_systems_orchestration","text_markup_structured_content","observability_audit_governance"],"types":["schedule","enum","session_ref","agent_ref","model_ref","name","prompt","timezone","command","timestamp","duration","explanation","log_message","actor_ref","capability_ref"],"restricted_reasons":["recorded_content","personal"],"labels":[
{"run":0,"category":0,"type":[0,1000],"secret":["no",10,"contents"],"personal":["no",0,"contents"],"restricted":"yes","reasons":[0],"targets":["method_input:create_job#/methods/create_job/args"]},
{"run":0,"secret":["unresolved",140,"contents"],"personal":["unresolved",90,"contents"],"restricted":"unresolved","targets":["method_input:create_job#/methods/create_job/args/$defs/CronDelivery","method_result:create_job#/methods/create_job/returns/$defs/CronDelivery","method_result:disable_job#/methods/disable_job/returns/$defs/CronDelivery","method_result:enable_job#/methods/enable_job/returns/$defs/CronDelivery","method_result:get_job#/methods/get_job/returns/$defs/CronDelivery","method_result:list_jobs#/methods/list_jobs/returns/$defs/CronDelivery","method_result:update_job#/methods/update_job/returns/$defs/CronDelivery"]},
{"run":0,"secret":["no",80,"schema"],"personal":["no",60,"schema"],"restricted":"no","targets":["method_input:create_job#/methods/create_job/args/$defs/CronDelivery/additionalProperties","method_result:create_job#/methods/create_job/returns/$defs/CronDelivery/additionalProperties","method_result:disable_job#/methods/disable_job/returns/$defs/CronDelivery/additionalProperties","method_result:enable_job#/methods/enable_job/returns/$defs/CronDelivery/additionalProperties","method_result:get_job#/methods/get_job/returns/$defs/CronDelivery/additionalProperties","method_result:list_jobs#/methods/list_jobs/returns/$defs/CronDelivery/additionalProperties","method_result:update_job#/methods/update_job/returns/$defs/CronDelivery/additionalProperties"]},
{"run":0,"category":1,"secret":["no",0,"schema"],"personal":["no",0,"schema"],"restricted":"no","targets":["method_input:create_job#/methods/create_job/args/$defs/CronDelivery/properties/best_effort","method_result:create_job#/methods/create_job/returns/$defs/CronDelivery/properties/best_effort","method_result:disable_job#/methods/disable_job/returns/$defs/CronDelivery/properties/best_effort","method_result:enable_job#/methods/enable_job/returns/$defs/CronDelivery/properties/best_effort","method_result:get_job#/methods/get_job/returns/$defs/CronDelivery/properties/best_effort","method_result:list_jobs#/methods/list_jobs/returns/$defs/CronDelivery/properties/best_effort","method_result:update_job#/methods/update_job/returns/$defs/CronDelivery/properties/best_effort"]},
{"run":0,"category":2,"secret":["no",20,"model"],"personal":["no",40,"model"],"restricted":"no","targets":["method_input:create_job#/methods/create_job/args/$defs/CronDelivery/properties/channel","method_result:create_job#/methods/create_job/returns/$defs/CronDelivery/properties/channel","method_result:disable_job#/methods/disable_job/returns/$defs/CronDelivery/properties/channel","method_result:enable_job#/methods/enable_job/returns/$defs/CronDelivery/properties/channel","method_result:get_job#/methods/get_job/returns/$defs/CronDelivery/properties/channel","method_result:list_jobs#/methods/list_jobs/returns/$defs/CronDelivery/properties/channel","method_result:update_job#/methods/update_job/returns/$defs/CronDelivery/properties/channel"]},
{"run":0,"category":3,"type":[1,1000],"secret":["no",10,"model"],"personal":["no",10,"model"],"restricted":"no","targets":["method_input:create_job#/methods/create_job/args/$defs/CronDelivery/properties/mode","method_result:create_job#/methods/create_job/returns/$defs/CronDelivery/properties/mode","method_result:disable_job#/methods/disable_job/returns/$defs/CronDelivery/properties/mode","method_result:enable_job#/methods/enable_job/returns/$defs/CronDelivery/properties/mode","method_result:get_job#/methods/get_job/returns/$defs/CronDelivery/properties/mode","method_result:list_jobs#/methods/list_jobs/returns/$defs/CronDelivery/properties/mode","method_result:update_job#/methods/update_job/returns/$defs/CronDelivery/properties/mode"]},
{"run":0,"category":2,"secret":["no",10,"model"],"personal":["no",30,"model"],"restricted":"no","targets":["method_input:create_job#/methods/create_job/args/$defs/CronDelivery/properties/thread_id","method_result:create_job#/methods/create_job/returns/$defs/CronDelivery/properties/thread_id","method_result:disable_job#/methods/disable_job/returns/$defs/CronDelivery/properties/thread_id","method_result:enable_job#/methods/enable_job/returns/$defs/CronDelivery/properties/thread_id","method_result:get_job#/methods/get_job/returns/$defs/CronDelivery/properties/thread_id","method_result:list_jobs#/methods/list_jobs/returns/$defs/CronDelivery/properties/thread_id","method_result:update_job#/methods/update_job/returns/$defs/CronDelivery/properties/thread_id"]},
{"run":0,"category":2,"secret":["no",30,"panel"],"personal":["unresolved",460,"panel"],"restricted":"unresolved","targets":["method_input:create_job#/methods/create_job/args/$defs/CronDelivery/properties/to","method_result:create_job#/methods/create_job/returns/$defs/CronDelivery/properties/to","method_result:disable_job#/methods/disable_job/returns/$defs/CronDelivery/properties/to","method_result:enable_job#/methods/enable_job/returns/$defs/CronDelivery/properties/to","method_result:get_job#/methods/get_job/returns/$defs/CronDelivery/properties/to","method_result:list_jobs#/methods/list_jobs/returns/$defs/CronDelivery/properties/to","method_result:update_job#/methods/update_job/returns/$defs/CronDelivery/properties/to"]},
{"run":0,"category":2,"type":[2,890],"secret":["no",40,"model"],"personal":["no",120,"model"],"restricted":"no","targets":["method_input:create_job#/methods/create_job/args/$defs/CronSessionTarget","method_result:create_job#/methods/create_job/returns/$defs/CronSessionTarget","method_result:disable_job#/methods/disable_job/returns/$defs/CronSessionTarget","method_result:enable_job#/methods/enable_job/returns/$defs/CronSessionTarget","method_result:get_job#/methods/get_job/returns/$defs/CronSessionTarget","method_result:list_jobs#/methods/list_jobs/returns/$defs/CronSessionTarget","method_result:update_job#/methods/update_job/returns/$defs/CronSessionTarget"]},
{"run":0,"category":3,"type":[1,1000],"secret":["no",10,"model"],"personal":["no",10,"model"],"restricted":"no","targets":["method_input:create_job#/methods/create_job/args/$defs/CronShellOutputFormat","method_input:update_job#/methods/update_job/args/$defs/CronShellOutputFormat","method_result:create_job#/methods/create_job/returns/$defs/CronShellOutputFormat","method_result:disable_job#/methods/disable_job/returns/$defs/CronShellOutputFormat","method_result:enable_job#/methods/enable_job/returns/$defs/CronShellOutputFormat","method_result:get_job#/methods/get_job/returns/$defs/CronShellOutputFormat","method_result:list_jobs#/methods/list_jobs/returns/$defs/CronShellOutputFormat","method_result:update_job#/methods/update_job/returns/$defs/CronShellOutputFormat"]},
{"run":0,"secret":["no",80,"contents"],"personal":["no",50,"contents"],"restricted":"yes","reasons":[0],"targets":["method_input:create_job#/methods/create_job/args/oneOf/0"]},
{"run":0,"secret":["no",40,"schema"],"personal":["no",30,"schema"],"restricted":"no","targets":["method_input:create_job#/methods/create_job/args/oneOf/0/additionalProperties"]},
{"run":0,"category":2,"type":[3,1000],"secret":["no",30,"model"],"personal":["no",100,"model"],"restricted":"no","targets":["method_input:create_job#/methods/create_job/args/oneOf/0/properties/agent"]},
{"run":0,"secret":["no",20,"contents"],"personal":["no",10,"contents"],"restricted":"no","targets":["method_input:create_job#/methods/create_job/args/oneOf/0/properties/allowed_tools"]},
{"run":0,"category":4,"secret":["no",10,"model"],"personal":["no",10,"model"],"restricted":"no","targets":["method_input:create_job#/methods/create_job/args/oneOf/0/properties/allowed_tools/items"]},
{"run":0,"category":5,"secret":["no",0,"schema"],"personal":["no",0,"schema"],"restricted":"no","targets":["method_input:create_job#/methods/create_job/args/oneOf/0/properties/delete_after_run"]},
{"run":0,"secret":["unresolved",60,"contents"],"personal":["unresolved",200,"contents"],"restricted":"unresolved","targets":["method_input:create_job#/methods/create_job/args/oneOf/0/properties/delivery"]},
{"run":0,"secret":["unresolved",170,"contents"],"personal":["unresolved",200,"contents"],"restricted":"unresolved","targets":["method_input:create_job#/methods/create_job/args/oneOf/0/properties/delivery/anyOf/0"]},
{"run":0,"category":4,"secret":["no",10,"schema"],"personal":["no",10,"schema"],"restricted":"no","targets":["method_input:create_job#/methods/create_job/args/oneOf/0/properties/delivery/anyOf/1"]},
{"run":0,"category":3,"type":[1,990],"secret":["no",10,"model"],"personal":["no",10,"model"],"restricted":"no","targets":["method_input:create_job#/methods/create_job/args/oneOf/0/properties/job_type"]},
{"run":0,"category":6,"type":[4,990],"secret":["no",10,"model"],"personal":["no",10,"model"],"restricted":"no","targets":["method_input:create_job#/methods/create_job/args/oneOf/0/properties/model"]},
{"run":0,"category":2,"type":[5,990],"secret":["no",10,"model"],"personal":["no",40,"model"],"restricted":"no","targets":["method_input:create_job#/methods/create_job/args/oneOf/0/properties/name"]},
{"run":0,"category":6,"type":[6,1000],"secret":["no",70,"model"],"personal":["no",80,"model"],"restricted":"yes","reasons":[0],"targets":["method_input:create_job#/methods/create_job/args/oneOf/0/properties/prompt"]},
{"run":0,"category":0,"type":[0,1000],"secret":["no",0,"model"],"personal":["no",10,"model"],"restricted":"no","targets":["method_input:create_job#/methods/create_job/args/oneOf/0/properties/schedule"]},
{"run":0,"category":2,"type":[2,940],"secret":["no",90,"contents"],"personal":["no",170,"contents"],"restricted":"no","targets":["method_input:create_job#/methods/create_job/args/oneOf/0/properties/session_target"]},
{"run":0,"secret":["no",110,"contents"],"personal":["no",260,"contents"],"restricted":"no","targets":["method_input:create_job#/methods/create_job/args/oneOf/0/properties/session_target/anyOf/0"]},
{"run":0,"category":4,"secret":["no",10,"schema"],"personal":["no",20,"schema"],"restricted":"no","targets":["method_input:create_job#/methods/create_job/args/oneOf/0/properties/session_target/anyOf/1"]},
{"run":0,"category":0,"type":[7,1000],"secret":["no",0,"model"],"personal":["no",10,"model"],"restricted":"no","targets":["method_input:create_job#/methods/create_job/args/oneOf/0/properties/tz"]},
{"run":0,"category":1,"secret":["no",0,"schema"],"personal":["no",0,"schema"],"restricted":"no","targets":["method_input:create_job#/methods/create_job/args/oneOf/0/properties/uses_memory"]},
{"run":0,"secret":["unresolved",120,"contents"],"personal":["unresolved",70,"contents"],"restricted":"unresolved","targets":["method_input:create_job#/methods/create_job/args/oneOf/1"]},
{"run":0,"secret":["no",50,"schema"],"personal":["no",40,"schema"],"restricted":"no","targets":["method_input:create_job#/methods/create_job/args/oneOf/1/additionalProperties"]},
{"run":0,"category":2,"type":[3,1000],"secret":["no",20,"model"],"personal":["no",140,"model"],"restricted":"no","targets":["method_input:create_job#/methods/create_job/args/oneOf/1/properties/agent"]},
{"run":0,"category":7,"type":[8,980],"secret":["no",160,"panel"],"personal":["no",20,"panel"],"restricted":"no","targets":["method_input:create_job#/methods/create_job/args/oneOf/1/properties/command"]},
{"run":0,"secret":["unresolved",100,"contents"],"personal":["unresolved",130,"contents"],"restricted":"unresolved","targets":["method_input:create_job#/methods/create_job/args/oneOf/1/properties/delivery"]},
{"run":0,"secret":["unresolved",180,"contents"],"personal":["unresolved",170,"contents"],"restricted":"unresolved","targets":["method_input:create_job#/methods/create_job/args/oneOf/1/properties/delivery/anyOf/0"]},
{"run":0,"category":4,"secret":["no",20,"schema"],"personal":["no",30,"schema"],"restricted":"no","targets":["method_input:create_job#/methods/create_job/args/oneOf/1/properties/delivery/anyOf/1"]},
{"run":0,"category":3,"type":[1,1000],"secret":["no",10,"model"],"personal":["no",10,"model"],"restricted":"no","targets":["method_input:create_job#/methods/create_job/args/oneOf/1/properties/job_type"]},
{"run":0,"category":2,"type":[5,1000],"secret":["no",10,"model"],"personal":["no",30,"model"],"restricted":"no","targets":["method_input:create_job#/methods/create_job/args/oneOf/1/properties/name"]},
{"run":0,"category":0,"type":[0,1000],"secret":["no",0,"model"],"personal":["no",10,"model"],"restricted":"no","targets":["method_input:create_job#/methods/create_job/args/oneOf/1/properties/schedule"]},
{"run":0,"category":3,"type":[1,970],"secret":["no",10,"contents"],"personal":["no",10,"contents"],"restricted":"no","targets":["method_input:create_job#/methods/create_job/args/oneOf/1/properties/shell_output_format"]},
{"run":0,"category":3,"type":[1,970],"secret":["no",10,"contents"],"personal":["no",10,"contents"],"restricted":"no","targets":["method_input:create_job#/methods/create_job/args/oneOf/1/properties/shell_output_format/anyOf/0"]},
{"run":0,"secret":["no",0,"schema"],"personal":["no",0,"schema"],"restricted":"no","targets":["method_input:create_job#/methods/create_job/args/oneOf/1/properties/shell_output_format/anyOf/1"]},
{"run":0,"category":0,"type":[7,1000],"secret":["no",0,"model"],"personal":["no",10,"model"],"restricted":"no","targets":["method_input:create_job#/methods/create_job/args/oneOf/1/properties/tz"]},
{"run":0,"secret":["no",50,"contents"],"personal":["no",40,"contents"],"restricted":"no","targets":["method_input:delete_job#/methods/delete_job/args"]},
{"run":0,"secret":["no",20,"schema"],"personal":["no",30,"schema"],"restricted":"no","targets":["method_input:delete_job#/methods/delete_job/args/additionalProperties"]},
{"run":0,"category":2,"secret":["no",20,"model"],"personal":["no",10,"model"],"restricted":"no","targets":["method_input:delete_job#/methods/delete_job/args/properties/job_id"]},
{"run":0,"secret":["no",30,"contents"],"personal":["no",40,"contents"],"restricted":"no","targets":["method_input:disable_job#/methods/disable_job/args"]},
{"run":0,"secret":["no",20,"schema"],"personal":["no",30,"schema"],"restricted":"no","targets":["method_input:disable_job#/methods/disable_job/args/additionalProperties"]},
{"run":0,"category":2,"secret":["no",10,"model"],"personal":["no",10,"model"],"restricted":"no","targets":["method_input:disable_job#/methods/disable_job/args/properties/job_id"]},
{"run":0,"secret":["no",120,"contents"],"personal":["no",40,"contents"],"restricted":"no","targets":["method_input:enable_job#/methods/enable_job/args"]},
{"run":0,"secret":["no",30,"schema"],"personal":["no",20,"schema"],"restricted":"no","targets":["method_input:enable_job#/methods/enable_job/args/additionalProperties"]},
{"run":0,"category":2,"secret":["no",10,"model"],"personal":["no",10,"model"],"restricted":"no","targets":["method_input:enable_job#/methods/enable_job/args/properties/job_id"]},
{"run":0,"secret":["no",40,"contents"],"personal":["no",60,"contents"],"restricted":"no","targets":["method_input:get_history#/methods/get_history/args"]},
{"run":0,"secret":["no",10,"schema"],"personal":["no",20,"schema"],"restricted":"no","targets":["method_input:get_history#/methods/get_history/args/additionalProperties"]},
{"run":0,"category":2,"secret":["no",10,"model"],"personal":["no",10,"model"],"restricted":"no","targets":["method_input:get_history#/methods/get_history/args/properties/job_id"]},
{"run":0,"category":8,"secret":["no",0,"model"],"personal":["no",0,"model"],"restricted":"no","targets":["method_input:get_history#/methods/get_history/args/properties/limit"]},
{"run":0,"secret":["no",140,"contents"],"personal":["no",50,"contents"],"restricted":"no","targets":["method_input:get_job#/methods/get_job/args"]},
{"run":0,"secret":["no",20,"schema"],"personal":["no",20,"schema"],"restricted":"no","targets":["method_input:get_job#/methods/get_job/args/additionalProperties"]},
{"run":0,"category":2,"secret":["no",20,"model"],"personal":["no",10,"model"],"restricted":"no","targets":["method_input:get_job#/methods/get_job/args/properties/job_id"]},
{"run":0,"secret":["no",70,"contents"],"personal":["no",50,"contents"],"restricted":"no","targets":["method_input:list_jobs#/methods/list_jobs/args"]},
{"run":0,"secret":["no",10,"schema"],"personal":["no",20,"schema"],"restricted":"no","targets":["method_input:list_jobs#/methods/list_jobs/args/additionalProperties"]},
{"run":0,"secret":["no",160,"contents"],"personal":["no",60,"contents"],"restricted":"no","targets":["method_input:run_job#/methods/run_job/args"]},
{"run":0,"secret":["no",50,"schema"],"personal":["no",20,"schema"],"restricted":"no","targets":["method_input:run_job#/methods/run_job/args/additionalProperties"]},
{"run":0,"category":9,"secret":["no",20,"model"],"personal":["no",10,"model"],"restricted":"no","targets":["method_input:run_job#/methods/run_job/args/properties/job_id"]},
{"run":0,"secret":["no",130,"contents"],"personal":["no",60,"contents"],"restricted":"yes","reasons":[0],"targets":["method_input:update_job#/methods/update_job/args"]},
{"run":0,"secret":["no",30,"schema"],"personal":["no",30,"schema"],"restricted":"no","targets":["method_input:update_job#/methods/update_job/args/additionalProperties"]},
{"run":0,"category":2,"type":[3,970],"secret":["no",40,"model"],"personal":["no",70,"model"],"restricted":"no","targets":["method_input:update_job#/methods/update_job/args/properties/agent"]},
{"run":0,"category":3,"secret":["no",0,"schema"],"personal":["no",0,"schema"],"restricted":"no","targets":["method_input:update_job#/methods/update_job/args/properties/clear_tz"]},
{"run":0,"category":7,"type":[8,980],"secret":["no",200,"panel"],"personal":["no",20,"panel"],"restricted":"no","targets":["method_input:update_job#/methods/update_job/args/properties/command"]},
{"run":0,"category":3,"secret":["no",0,"schema"],"personal":["no",0,"schema"],"restricted":"no","targets":["method_input:update_job#/methods/update_job/args/properties/enabled"]},
{"run":0,"category":2,"secret":["no",20,"model"],"personal":["no",10,"model"],"restricted":"no","targets":["method_input:update_job#/methods/update_job/args/properties/job_id"]},
{"run":0,"category":2,"type":[5,1000],"secret":["no",10,"model"],"personal":["no",30,"model"],"restricted":"no","targets":["method_input:update_job#/methods/update_job/args/properties/name"]},
{"run":0,"category":6,"type":[6,1000],"secret":["no",50,"model"],"personal":["no",60,"model"],"restricted":"yes","reasons":[0],"targets":["method_input:update_job#/methods/update_job/args/properties/prompt"]},
{"run":0,"category":0,"type":[0,1000],"secret":["no",0,"model"],"personal":["no",10,"model"],"restricted":"no","targets":["method_input:update_job#/methods/update_job/args/properties/schedule"]},
{"run":0,"category":3,"type":[1,970],"secret":["no",10,"contents"],"personal":["no",10,"contents"],"restricted":"no","targets":["method_input:update_job#/methods/update_job/args/properties/shell_output_format"]},
{"run":0,"category":3,"type":[1,970],"secret":["no",10,"contents"],"personal":["no",10,"contents"],"restricted":"no","targets":["method_input:update_job#/methods/update_job/args/properties/shell_output_format/anyOf/0"]},
{"run":0,"category":3,"secret":["no",0,"schema"],"personal":["no",0,"schema"],"restricted":"no","targets":["method_input:update_job#/methods/update_job/args/properties/shell_output_format/anyOf/1"]},
{"run":0,"category":0,"type":[7,1000],"secret":["no",0,"model"],"personal":["no",0,"model"],"restricted":"no","targets":["method_input:update_job#/methods/update_job/args/properties/tz"]},
{"run":0,"category":1,"secret":["no",0,"schema"],"personal":["no",0,"schema"],"restricted":"no","targets":["method_input:update_job#/methods/update_job/args/properties/uses_memory"]},
{"run":0,"secret":["no",100,"contents"],"personal":["no",60,"contents"],"restricted":"yes","reasons":[0],"targets":["method_result:create_job#/methods/create_job/returns"]},
{"run":0,"secret":["no",50,"contents"],"personal":["no",20,"contents"],"restricted":"yes","reasons":[0],"targets":["method_result:create_job#/methods/create_job/returns/$defs/CronJobRecord","method_result:disable_job#/methods/disable_job/returns/$defs/CronJobRecord","method_result:enable_job#/methods/enable_job/returns/$defs/CronJobRecord","method_result:get_job#/methods/get_job/returns/$defs/CronJobRecord","method_result:list_jobs#/methods/list_jobs/returns/$defs/CronJobRecord","method_result:update_job#/methods/update_job/returns/$defs/CronJobRecord"]},
{"run":0,"secret":["no",50,"schema"],"personal":["no",40,"schema"],"restricted":"no","targets":["method_result:create_job#/methods/create_job/returns/$defs/CronJobRecord/additionalProperties","method_result:disable_job#/methods/disable_job/returns/$defs/CronJobRecord/additionalProperties","method_result:enable_job#/methods/enable_job/returns/$defs/CronJobRecord/additionalProperties","method_result:get_job#/methods/get_job/returns/$defs/CronJobRecord/additionalProperties","method_result:list_jobs#/methods/list_jobs/returns/$defs/CronJobRecord/additionalProperties","method_result:update_job#/methods/update_job/returns/$defs/CronJobRecord/additionalProperties"]},
{"run":0,"category":2,"type":[3,960],"secret":["no",10,"model"],"personal":["no",110,"model"],"restricted":"no","targets":["method_result:create_job#/methods/create_job/returns/$defs/CronJobRecord/properties/agent_alias","method_result:disable_job#/methods/disable_job/returns/$defs/CronJobRecord/properties/agent_alias","method_result:enable_job#/methods/enable_job/returns/$defs/CronJobRecord/properties/agent_alias","method_result:get_job#/methods/get_job/returns/$defs/CronJobRecord/properties/agent_alias","method_result:list_jobs#/methods/list_jobs/returns/$defs/CronJobRecord/properties/agent_alias","method_result:update_job#/methods/update_job/returns/$defs/CronJobRecord/properties/agent_alias"]},
{"run":0,"category":2,"secret":["no",10,"contents"],"personal":["no",10,"contents"],"restricted":"no","targets":["method_result:create_job#/methods/create_job/returns/$defs/CronJobRecord/properties/allowed_tools","method_result:disable_job#/methods/disable_job/returns/$defs/CronJobRecord/properties/allowed_tools","method_result:enable_job#/methods/enable_job/returns/$defs/CronJobRecord/properties/allowed_tools","method_result:get_job#/methods/get_job/returns/$defs/CronJobRecord/properties/allowed_tools","method_result:list_jobs#/methods/list_jobs/returns/$defs/CronJobRecord/properties/allowed_tools","method_result:update_job#/methods/update_job/returns/$defs/CronJobRecord/properties/allowed_tools"]},
{"run":0,"category":4,"secret":["no",10,"model"],"personal":["no",10,"model"],"restricted":"no","targets":["method_result:create_job#/methods/create_job/returns/$defs/CronJobRecord/properties/allowed_tools/items","method_result:disable_job#/methods/disable_job/returns/$defs/CronJobRecord/properties/allowed_tools/items","method_result:enable_job#/methods/enable_job/returns/$defs/CronJobRecord/properties/allowed_tools/items","method_result:get_job#/methods/get_job/returns/$defs/CronJobRecord/properties/allowed_tools/items","method_result:list_jobs#/methods/list_jobs/returns/$defs/CronJobRecord/properties/allowed_tools/items","method_result:update_job#/methods/update_job/returns/$defs/CronJobRecord/properties/allowed_tools/items"]},
{"run":0,"category":7,"type":[8,970],"secret":["no",190,"panel"],"personal":["no",10,"panel"],"restricted":"no","targets":["method_result:create_job#/methods/create_job/returns/$defs/CronJobRecord/properties/command","method_result:disable_job#/methods/disable_job/returns/$defs/CronJobRecord/properties/command","method_result:enable_job#/methods/enable_job/returns/$defs/CronJobRecord/properties/command","method_result:get_job#/methods/get_job/returns/$defs/CronJobRecord/properties/command","method_result:list_jobs#/methods/list_jobs/returns/$defs/CronJobRecord/properties/command","method_result:update_job#/methods/update_job/returns/$defs/CronJobRecord/properties/command"]},
{"run":0,"category":0,"type":[9,1000],"secret":["no",0,"model"],"personal":["no",0,"model"],"restricted":"no","targets":["method_result:create_job#/methods/create_job/returns/$defs/CronJobRecord/properties/created_at","method_result:disable_job#/methods/disable_job/returns/$defs/CronJobRecord/properties/created_at","method_result:enable_job#/methods/enable_job/returns/$defs/CronJobRecord/properties/created_at","method_result:get_job#/methods/get_job/returns/$defs/CronJobRecord/properties/created_at","method_result:list_jobs#/methods/list_jobs/returns/$defs/CronJobRecord/properties/created_at","method_result:update_job#/methods/update_job/returns/$defs/CronJobRecord/properties/created_at"]},
{"run":0,"category":1,"secret":["no",0,"schema"],"personal":["no",0,"schema"],"restricted":"no","targets":["method_result:create_job#/methods/create_job/returns/$defs/CronJobRecord/properties/delete_after_run","method_result:disable_job#/methods/disable_job/returns/$defs/CronJobRecord/properties/delete_after_run","method_result:enable_job#/methods/enable_job/returns/$defs/CronJobRecord/properties/delete_after_run","method_result:get_job#/methods/get_job/returns/$defs/CronJobRecord/properties/delete_after_run","method_result:list_jobs#/methods/list_jobs/returns/$defs/CronJobRecord/properties/delete_after_run","method_result:update_job#/methods/update_job/returns/$defs/CronJobRecord/properties/delete_after_run"]},
{"run":0,"secret":["unresolved",90,"contents"],"personal":["unresolved",90,"contents"],"restricted":"unresolved","targets":["method_result:create_job#/methods/create_job/returns/$defs/CronJobRecord/properties/delivery","method_result:disable_job#/methods/disable_job/returns/$defs/CronJobRecord/properties/delivery","method_result:enable_job#/methods/enable_job/returns/$defs/CronJobRecord/properties/delivery","method_result:get_job#/methods/get_job/returns/$defs/CronJobRecord/properties/delivery","method_result:list_jobs#/methods/list_jobs/returns/$defs/CronJobRecord/properties/delivery","method_result:update_job#/methods/update_job/returns/$defs/CronJobRecord/properties/delivery"]},
{"run":0,"category":3,"secret":["no",0,"schema"],"personal":["no",0,"schema"],"restricted":"no","targets":["method_result:create_job#/methods/create_job/returns/$defs/CronJobRecord/properties/enabled","method_result:disable_job#/methods/disable_job/returns/$defs/CronJobRecord/properties/enabled","method_result:enable_job#/methods/enable_job/returns/$defs/CronJobRecord/properties/enabled","method_result:get_job#/methods/get_job/returns/$defs/CronJobRecord/properties/enabled","method_result:list_jobs#/methods/list_jobs/returns/$defs/CronJobRecord/properties/enabled","method_result:update_job#/methods/update_job/returns/$defs/CronJobRecord/properties/enabled"]},
{"run":0,"category":0,"type":[0,1000],"secret":["no",0,"model"],"personal":["no",0,"model"],"restricted":"no","targets":["method_result:create_job#/methods/create_job/returns/$defs/CronJobRecord/properties/expression","method_result:disable_job#/methods/disable_job/returns/$defs/CronJobRecord/properties/expression","method_result:enable_job#/methods/enable_job/returns/$defs/CronJobRecord/properties/expression","method_result:get_job#/methods/get_job/returns/$defs/CronJobRecord/properties/expression","method_result:list_jobs#/methods/list_jobs/returns/$defs/CronJobRecord/properties/expression","method_result:update_job#/methods/update_job/returns/$defs/CronJobRecord/properties/expression"]},
{"run":0,"category":2,"secret":["no",20,"model"],"personal":["no",10,"model"],"restricted":"no","targets":["method_result:create_job#/methods/create_job/returns/$defs/CronJobRecord/properties/id","method_result:disable_job#/methods/disable_job/returns/$defs/CronJobRecord/properties/id","method_result:enable_job#/methods/enable_job/returns/$defs/CronJobRecord/properties/id","method_result:get_job#/methods/get_job/returns/$defs/CronJobRecord/properties/id","method_result:list_jobs#/methods/list_jobs/returns/$defs/CronJobRecord/properties/id","method_result:update_job#/methods/update_job/returns/$defs/CronJobRecord/properties/id"]},
{"run":0,"category":3,"type":[1,1000],"secret":["no",10,"contents"],"personal":["no",0,"contents"],"restricted":"no","targets":["method_result:create_job#/methods/create_job/returns/$defs/CronJobRecord/properties/job_type","method_result:disable_job#/methods/disable_job/returns/$defs/CronJobRecord/properties/job_type","method_result:enable_job#/methods/enable_job/returns/$defs/CronJobRecord/properties/job_type","method_result:get_job#/methods/get_job/returns/$defs/CronJobRecord/properties/job_type","method_result:list_jobs#/methods/list_jobs/returns/$defs/CronJobRecord/properties/job_type","method_result:update_job#/methods/update_job/returns/$defs/CronJobRecord/properties/job_type"]},
{"run":0,"category":10,"secret":["no",260,"panel"],"personal":["no",50,"panel"],"restricted":"no","targets":["method_result:create_job#/methods/create_job/returns/$defs/CronJobRecord/properties/last_output","method_result:disable_job#/methods/disable_job/returns/$defs/CronJobRecord/properties/last_output","method_result:enable_job#/methods/enable_job/returns/$defs/CronJobRecord/properties/last_output","method_result:get_job#/methods/get_job/returns/$defs/CronJobRecord/properties/last_output","method_result:list_jobs#/methods/list_jobs/returns/$defs/CronJobRecord/properties/last_output","method_result:update_job#/methods/update_job/returns/$defs/CronJobRecord/properties/last_output"]},
{"run":0,"category":0,"type":[9,1000],"secret":["no",0,"model"],"personal":["no",10,"model"],"restricted":"no","targets":["method_result:create_job#/methods/create_job/returns/$defs/CronJobRecord/properties/last_run","method_result:disable_job#/methods/disable_job/returns/$defs/CronJobRecord/properties/last_run","method_result:enable_job#/methods/enable_job/returns/$defs/CronJobRecord/properties/last_run","method_result:get_job#/methods/get_job/returns/$defs/CronJobRecord/properties/last_run","method_result:list_jobs#/methods/list_jobs/returns/$defs/CronJobRecord/properties/last_run","method_result:update_job#/methods/update_job/returns/$defs/CronJobRecord/properties/last_run"]},
{"run":0,"category":3,"secret":["no",10,"model"],"personal":["no",10,"model"],"restricted":"no","targets":["method_result:create_job#/methods/create_job/returns/$defs/CronJobRecord/properties/last_status","method_result:disable_job#/methods/disable_job/returns/$defs/CronJobRecord/properties/last_status","method_result:enable_job#/methods/enable_job/returns/$defs/CronJobRecord/properties/last_status","method_result:get_job#/methods/get_job/returns/$defs/CronJobRecord/properties/last_status","method_result:list_jobs#/methods/list_jobs/returns/$defs/CronJobRecord/properties/last_status","method_result:update_job#/methods/update_job/returns/$defs/CronJobRecord/properties/last_status"]},
{"run":0,"category":6,"secret":["no",10,"model"],"personal":["no",10,"model"],"restricted":"no","targets":["method_result:create_job#/methods/create_job/returns/$defs/CronJobRecord/properties/model","method_result:disable_job#/methods/disable_job/returns/$defs/CronJobRecord/properties/model","method_result:enable_job#/methods/enable_job/returns/$defs/CronJobRecord/properties/model","method_result:get_job#/methods/get_job/returns/$defs/CronJobRecord/properties/model","method_result:list_jobs#/methods/list_jobs/returns/$defs/CronJobRecord/properties/model","method_result:update_job#/methods/update_job/returns/$defs/CronJobRecord/properties/model"]},
{"run":0,"category":2,"type":[5,1000],"secret":["no",10,"model"],"personal":["no",10,"model"],"restricted":"no","targets":["method_result:create_job#/methods/create_job/returns/$defs/CronJobRecord/properties/name","method_result:disable_job#/methods/disable_job/returns/$defs/CronJobRecord/properties/name","method_result:enable_job#/methods/enable_job/returns/$defs/CronJobRecord/properties/name","method_result:get_job#/methods/get_job/returns/$defs/CronJobRecord/properties/name","method_result:list_jobs#/methods/list_jobs/returns/$defs/CronJobRecord/properties/name","method_result:update_job#/methods/update_job/returns/$defs/CronJobRecord/properties/name"]},
{"run":0,"category":0,"type":[9,990],"secret":["no",0,"model"],"personal":["no",0,"model"],"restricted":"no","targets":["method_result:create_job#/methods/create_job/returns/$defs/CronJobRecord/properties/next_run","method_result:disable_job#/methods/disable_job/returns/$defs/CronJobRecord/properties/next_run","method_result:enable_job#/methods/enable_job/returns/$defs/CronJobRecord/properties/next_run","method_result:get_job#/methods/get_job/returns/$defs/CronJobRecord/properties/next_run","method_result:list_jobs#/methods/list_jobs/returns/$defs/CronJobRecord/properties/next_run","method_result:update_job#/methods/update_job/returns/$defs/CronJobRecord/properties/next_run"]},
{"run":0,"category":6,"type":[6,990],"secret":["no",50,"model"],"personal":["no",40,"model"],"restricted":"yes","reasons":[0],"targets":["method_result:create_job#/methods/create_job/returns/$defs/CronJobRecord/properties/prompt","method_result:disable_job#/methods/disable_job/returns/$defs/CronJobRecord/properties/prompt","method_result:enable_job#/methods/enable_job/returns/$defs/CronJobRecord/properties/prompt","method_result:get_job#/methods/get_job/returns/$defs/CronJobRecord/properties/prompt","method_result:list_jobs#/methods/list_jobs/returns/$defs/CronJobRecord/properties/prompt","method_result:update_job#/methods/update_job/returns/$defs/CronJobRecord/properties/prompt"]},
{"run":0,"secret":["no",10,"contents"],"personal":["no",10,"contents"],"restricted":"no","targets":["method_result:create_job#/methods/create_job/returns/$defs/CronJobRecord/properties/schedule","method_result:disable_job#/methods/disable_job/returns/$defs/CronJobRecord/properties/schedule","method_result:enable_job#/methods/enable_job/returns/$defs/CronJobRecord/properties/schedule","method_result:get_job#/methods/get_job/returns/$defs/CronJobRecord/properties/schedule","method_result:list_jobs#/methods/list_jobs/returns/$defs/CronJobRecord/properties/schedule","method_result:update_job#/methods/update_job/returns/$defs/CronJobRecord/properties/schedule"]},
{"run":0,"secret":["no",60,"contents"],"personal":["no",140,"contents"],"restricted":"no","targets":["method_result:create_job#/methods/create_job/returns/$defs/CronJobRecord/properties/session_target","method_result:disable_job#/methods/disable_job/returns/$defs/CronJobRecord/properties/session_target","method_result:enable_job#/methods/enable_job/returns/$defs/CronJobRecord/properties/session_target","method_result:get_job#/methods/get_job/returns/$defs/CronJobRecord/properties/session_target","method_result:list_jobs#/methods/list_jobs/returns/$defs/CronJobRecord/properties/session_target","method_result:update_job#/methods/update_job/returns/$defs/CronJobRecord/properties/session_target"]},
{"run":0,"category":3,"type":[1,980],"secret":["no",0,"contents"],"personal":["no",0,"contents"],"restricted":"no","targets":["method_result:create_job#/methods/create_job/returns/$defs/CronJobRecord/properties/shell_output_format","method_result:disable_job#/methods/disable_job/returns/$defs/CronJobRecord/properties/shell_output_format","method_result:enable_job#/methods/enable_job/returns/$defs/CronJobRecord/properties/shell_output_format","method_result:get_job#/methods/get_job/returns/$defs/CronJobRecord/properties/shell_output_format","method_result:list_jobs#/methods/list_jobs/returns/$defs/CronJobRecord/properties/shell_output_format","method_result:update_job#/methods/update_job/returns/$defs/CronJobRecord/properties/shell_output_format"]},
{"run":0,"category":2,"secret":["no",30,"model"],"personal":["no",50,"model"],"restricted":"no","targets":["method_result:create_job#/methods/create_job/returns/$defs/CronJobRecord/properties/source","method_result:disable_job#/methods/disable_job/returns/$defs/CronJobRecord/properties/source","method_result:enable_job#/methods/enable_job/returns/$defs/CronJobRecord/properties/source","method_result:get_job#/methods/get_job/returns/$defs/CronJobRecord/properties/source","method_result:list_jobs#/methods/list_jobs/returns/$defs/CronJobRecord/properties/source","method_result:update_job#/methods/update_job/returns/$defs/CronJobRecord/properties/source"]},
{"run":0,"category":1,"secret":["no",0,"schema"],"personal":["no",0,"schema"],"restricted":"no","targets":["method_result:create_job#/methods/create_job/returns/$defs/CronJobRecord/properties/uses_memory","method_result:disable_job#/methods/disable_job/returns/$defs/CronJobRecord/properties/uses_memory","method_result:enable_job#/methods/enable_job/returns/$defs/CronJobRecord/properties/uses_memory","method_result:get_job#/methods/get_job/returns/$defs/CronJobRecord/properties/uses_memory","method_result:list_jobs#/methods/list_jobs/returns/$defs/CronJobRecord/properties/uses_memory","method_result:update_job#/methods/update_job/returns/$defs/CronJobRecord/properties/uses_memory"]},
{"run":0,"category":3,"type":[1,1000],"secret":["no",0,"model"],"personal":["no",0,"model"],"restricted":"no","targets":["method_result:create_job#/methods/create_job/returns/$defs/CronJobType","method_result:disable_job#/methods/disable_job/returns/$defs/CronJobType","method_result:enable_job#/methods/enable_job/returns/$defs/CronJobType","method_result:get_job#/methods/get_job/returns/$defs/CronJobType","method_result:list_jobs#/methods/list_jobs/returns/$defs/CronJobType","method_result:update_job#/methods/update_job/returns/$defs/CronJobType"]},
{"run":0,"category":0,"type":[0,1000],"secret":["no",0,"contents"],"personal":["no",0,"contents"],"restricted":"no","targets":["method_result:create_job#/methods/create_job/returns/$defs/CronSchedule","method_result:disable_job#/methods/disable_job/returns/$defs/CronSchedule","method_result:enable_job#/methods/enable_job/returns/$defs/CronSchedule","method_result:get_job#/methods/get_job/returns/$defs/CronSchedule","method_result:list_jobs#/methods/list_jobs/returns/$defs/CronSchedule","method_result:update_job#/methods/update_job/returns/$defs/CronSchedule"]},
{"run":0,"secret":["no",10,"contents"],"personal":["no",10,"contents"],"restricted":"no","targets":["method_result:create_job#/methods/create_job/returns/$defs/CronSchedule/oneOf/0","method_result:disable_job#/methods/disable_job/returns/$defs/CronSchedule/oneOf/0","method_result:enable_job#/methods/enable_job/returns/$defs/CronSchedule/oneOf/0","method_result:get_job#/methods/get_job/returns/$defs/CronSchedule/oneOf/0","method_result:list_jobs#/methods/list_jobs/returns/$defs/CronSchedule/oneOf/0","method_result:update_job#/methods/update_job/returns/$defs/CronSchedule/oneOf/0"]},
{"run":0,"secret":["no",20,"schema"],"personal":["no",20,"schema"],"restricted":"no","targets":["method_result:create_job#/methods/create_job/returns/$defs/CronSchedule/oneOf/0/additionalProperties","method_result:disable_job#/methods/disable_job/returns/$defs/CronSchedule/oneOf/0/additionalProperties","method_result:enable_job#/methods/enable_job/returns/$defs/CronSchedule/oneOf/0/additionalProperties","method_result:get_job#/methods/get_job/returns/$defs/CronSchedule/oneOf/0/additionalProperties","method_result:list_jobs#/methods/list_jobs/returns/$defs/CronSchedule/oneOf/0/additionalProperties","method_result:update_job#/methods/update_job/returns/$defs/CronSchedule/oneOf/0/additionalProperties"]},
{"run":0,"category":0,"type":[0,1000],"secret":["no",0,"model"],"personal":["no",0,"model"],"restricted":"no","targets":["method_result:create_job#/methods/create_job/returns/$defs/CronSchedule/oneOf/0/properties/expr","method_result:disable_job#/methods/disable_job/returns/$defs/CronSchedule/oneOf/0/properties/expr","method_result:enable_job#/methods/enable_job/returns/$defs/CronSchedule/oneOf/0/properties/expr","method_result:get_job#/methods/get_job/returns/$defs/CronSchedule/oneOf/0/properties/expr","method_result:list_jobs#/methods/list_jobs/returns/$defs/CronSchedule/oneOf/0/properties/expr","method_result:update_job#/methods/update_job/returns/$defs/CronSchedule/oneOf/0/properties/expr"]},
{"run":0,"category":3,"type":[1,990],"secret":["no",0,"model"],"personal":["no",0,"model"],"restricted":"no","targets":["method_result:create_job#/methods/create_job/returns/$defs/CronSchedule/oneOf/0/properties/kind","method_result:disable_job#/methods/disable_job/returns/$defs/CronSchedule/oneOf/0/properties/kind","method_result:enable_job#/methods/enable_job/returns/$defs/CronSchedule/oneOf/0/properties/kind","method_result:get_job#/methods/get_job/returns/$defs/CronSchedule/oneOf/0/properties/kind","method_result:list_jobs#/methods/list_jobs/returns/$defs/CronSchedule/oneOf/0/properties/kind","method_result:update_job#/methods/update_job/returns/$defs/CronSchedule/oneOf/0/properties/kind"]},
{"run":0,"category":0,"type":[7,1000],"secret":["no",0,"model"],"personal":["no",10,"model"],"restricted":"no","targets":["method_result:create_job#/methods/create_job/returns/$defs/CronSchedule/oneOf/0/properties/tz","method_result:disable_job#/methods/disable_job/returns/$defs/CronSchedule/oneOf/0/properties/tz","method_result:enable_job#/methods/enable_job/returns/$defs/CronSchedule/oneOf/0/properties/tz","method_result:get_job#/methods/get_job/returns/$defs/CronSchedule/oneOf/0/properties/tz","method_result:list_jobs#/methods/list_jobs/returns/$defs/CronSchedule/oneOf/0/properties/tz","method_result:update_job#/methods/update_job/returns/$defs/CronSchedule/oneOf/0/properties/tz"]},
{"run":0,"secret":["no",10,"contents"],"personal":["no",10,"contents"],"restricted":"no","targets":["method_result:create_job#/methods/create_job/returns/$defs/CronSchedule/oneOf/1","method_result:disable_job#/methods/disable_job/returns/$defs/CronSchedule/oneOf/1","method_result:enable_job#/methods/enable_job/returns/$defs/CronSchedule/oneOf/1","method_result:get_job#/methods/get_job/returns/$defs/CronSchedule/oneOf/1","method_result:list_jobs#/methods/list_jobs/returns/$defs/CronSchedule/oneOf/1","method_result:update_job#/methods/update_job/returns/$defs/CronSchedule/oneOf/1"]},
{"run":0,"secret":["no",20,"schema"],"personal":["no",20,"schema"],"restricted":"no","targets":["method_result:create_job#/methods/create_job/returns/$defs/CronSchedule/oneOf/1/additionalProperties","method_result:disable_job#/methods/disable_job/returns/$defs/CronSchedule/oneOf/1/additionalProperties","method_result:enable_job#/methods/enable_job/returns/$defs/CronSchedule/oneOf/1/additionalProperties","method_result:get_job#/methods/get_job/returns/$defs/CronSchedule/oneOf/1/additionalProperties","method_result:list_jobs#/methods/list_jobs/returns/$defs/CronSchedule/oneOf/1/additionalProperties","method_result:update_job#/methods/update_job/returns/$defs/CronSchedule/oneOf/1/additionalProperties"]},
{"run":0,"category":0,"secret":["no",0,"model"],"personal":["no",0,"model"],"restricted":"no","targets":["method_result:create_job#/methods/create_job/returns/$defs/CronSchedule/oneOf/1/properties/at","method_result:disable_job#/methods/disable_job/returns/$defs/CronSchedule/oneOf/1/properties/at","method_result:enable_job#/methods/enable_job/returns/$defs/CronSchedule/oneOf/1/properties/at","method_result:get_job#/methods/get_job/returns/$defs/CronSchedule/oneOf/1/properties/at","method_result:list_jobs#/methods/list_jobs/returns/$defs/CronSchedule/oneOf/1/properties/at","method_result:update_job#/methods/update_job/returns/$defs/CronSchedule/oneOf/1/properties/at"]},
{"run":0,"category":3,"type":[1,990],"secret":["no",0,"model"],"personal":["no",0,"model"],"restricted":"no","targets":["method_result:create_job#/methods/create_job/returns/$defs/CronSchedule/oneOf/1/properties/kind","method_result:disable_job#/methods/disable_job/returns/$defs/CronSchedule/oneOf/1/properties/kind","method_result:enable_job#/methods/enable_job/returns/$defs/CronSchedule/oneOf/1/properties/kind","method_result:get_job#/methods/get_job/returns/$defs/CronSchedule/oneOf/1/properties/kind","method_result:list_jobs#/methods/list_jobs/returns/$defs/CronSchedule/oneOf/1/properties/kind","method_result:update_job#/methods/update_job/returns/$defs/CronSchedule/oneOf/1/properties/kind"]},
{"run":0,"secret":["no",20,"contents"],"personal":["no",10,"contents"],"restricted":"no","targets":["method_result:create_job#/methods/create_job/returns/$defs/CronSchedule/oneOf/2","method_result:disable_job#/methods/disable_job/returns/$defs/CronSchedule/oneOf/2","method_result:enable_job#/methods/enable_job/returns/$defs/CronSchedule/oneOf/2","method_result:get_job#/methods/get_job/returns/$defs/CronSchedule/oneOf/2","method_result:list_jobs#/methods/list_jobs/returns/$defs/CronSchedule/oneOf/2","method_result:update_job#/methods/update_job/returns/$defs/CronSchedule/oneOf/2"]},
{"run":0,"secret":["no",20,"schema"],"personal":["no",30,"schema"],"restricted":"no","targets":["method_result:create_job#/methods/create_job/returns/$defs/CronSchedule/oneOf/2/additionalProperties","method_result:disable_job#/methods/disable_job/returns/$defs/CronSchedule/oneOf/2/additionalProperties","method_result:enable_job#/methods/enable_job/returns/$defs/CronSchedule/oneOf/2/additionalProperties","method_result:get_job#/methods/get_job/returns/$defs/CronSchedule/oneOf/2/additionalProperties","method_result:list_jobs#/methods/list_jobs/returns/$defs/CronSchedule/oneOf/2/additionalProperties","method_result:update_job#/methods/update_job/returns/$defs/CronSchedule/oneOf/2/additionalProperties"]},
{"run":0,"category":0,"type":[10,1000],"secret":["no",0,"model"],"personal":["no",0,"model"],"restricted":"no","targets":["method_result:create_job#/methods/create_job/returns/$defs/CronSchedule/oneOf/2/properties/every_ms","method_result:disable_job#/methods/disable_job/returns/$defs/CronSchedule/oneOf/2/properties/every_ms","method_result:enable_job#/methods/enable_job/returns/$defs/CronSchedule/oneOf/2/properties/every_ms","method_result:get_job#/methods/get_job/returns/$defs/CronSchedule/oneOf/2/properties/every_ms","method_result:list_jobs#/methods/list_jobs/returns/$defs/CronSchedule/oneOf/2/properties/every_ms","method_result:update_job#/methods/update_job/returns/$defs/CronSchedule/oneOf/2/properties/every_ms"]},
{"run":0,"category":3,"type":[1,1000],"secret":["no",0,"model"],"personal":["no",0,"model"],"restricted":"no","targets":["method_result:create_job#/methods/create_job/returns/$defs/CronSchedule/oneOf/2/properties/kind","method_result:disable_job#/methods/disable_job/returns/$defs/CronSchedule/oneOf/2/properties/kind","method_result:enable_job#/methods/enable_job/returns/$defs/CronSchedule/oneOf/2/properties/kind","method_result:get_job#/methods/get_job/returns/$defs/CronSchedule/oneOf/2/properties/kind","method_result:list_jobs#/methods/list_jobs/returns/$defs/CronSchedule/oneOf/2/properties/kind","method_result:update_job#/methods/update_job/returns/$defs/CronSchedule/oneOf/2/properties/kind"]},
{"run":0,"category":3,"type":[1,700],"secret":["no",10,"model"],"personal":["no",30,"model"],"restricted":"no","targets":["method_result:create_job#/methods/create_job/returns/$defs/CronScope","method_result:delete_job#/methods/delete_job/returns/$defs/CronScope","method_result:disable_job#/methods/disable_job/returns/$defs/CronScope","method_result:enable_job#/methods/enable_job/returns/$defs/CronScope","method_result:get_history#/methods/get_history/returns/$defs/CronScope","method_result:get_job#/methods/get_job/returns/$defs/CronScope","method_result:list_jobs#/methods/list_jobs/returns/$defs/CronScope","method_result:run_job#/methods/run_job/returns/$defs/CronScope","method_result:update_job#/methods/update_job/returns/$defs/CronScope"]},
{"run":0,"category":3,"type":[1,1000],"secret":["no",0,"model"],"personal":["no",10,"model"],"restricted":"no","targets":["method_result:create_job#/methods/create_job/returns/$defs/MutationDisposition","method_result:delete_job#/methods/delete_job/returns/$defs/MutationDisposition","method_result:disable_job#/methods/disable_job/returns/$defs/MutationDisposition","method_result:enable_job#/methods/enable_job/returns/$defs/MutationDisposition","method_result:update_job#/methods/update_job/returns/$defs/MutationDisposition"]},
{"run":0,"secret":["no",20,"schema"],"personal":["no",20,"schema"],"restricted":"no","targets":["method_result:create_job#/methods/create_job/returns/additionalProperties"]},
{"run":0,"category":10,"type":[11,820],"secret":["no",30,"model"],"personal":["no",30,"model"],"restricted":"no","targets":["method_result:create_job#/methods/create_job/returns/properties/diagnostic"]},
{"run":0,"category":3,"type":[1,990],"secret":["no",0,"contents"],"personal":["no",10,"contents"],"restricted":"no","targets":["method_result:create_job#/methods/create_job/returns/properties/disposition"]},
{"run":0,"secret":["no",30,"contents"],"personal":["no",20,"contents"],"restricted":"yes","reasons":[0],"targets":["method_result:create_job#/methods/create_job/returns/properties/job","method_result:disable_job#/methods/disable_job/returns/properties/job","method_result:enable_job#/methods/enable_job/returns/properties/job","method_result:update_job#/methods/update_job/returns/properties/job"]},
{"run":0,"secret":["no",70,"contents"],"personal":["no",30,"contents"],"restricted":"yes","reasons":[0],"targets":["method_result:create_job#/methods/create_job/returns/properties/job/anyOf/0"]},
{"run":0,"category":4,"secret":["no",10,"schema"],"personal":["no",10,"schema"],"restricted":"no","targets":["method_result:create_job#/methods/create_job/returns/properties/job/anyOf/1"]},
{"run":0,"secret":["no",20,"contents"],"personal":["no",50,"contents"],"restricted":"no","targets":["method_result:create_job#/methods/create_job/returns/properties/scope"]},
{"run":0,"secret":["no",40,"contents"],"personal":["no",20,"contents"],"restricted":"no","targets":["method_result:delete_job#/methods/delete_job/returns"]},
{"run":0,"secret":["no",10,"schema"],"personal":["no",20,"schema"],"restricted":"no","targets":["method_result:delete_job#/methods/delete_job/returns/additionalProperties"]},
{"run":0,"category":3,"secret":["no",0,"schema"],"personal":["no",0,"schema"],"restricted":"no","targets":["method_result:delete_job#/methods/delete_job/returns/properties/absent_on_readback"]},
{"run":0,"category":3,"type":[1,990],"secret":["no",0,"contents"],"personal":["no",0,"contents"],"restricted":"no","targets":["method_result:delete_job#/methods/delete_job/returns/properties/disposition"]},
{"run":0,"category":2,"secret":["no",10,"model"],"personal":["no",0,"model"],"restricted":"no","targets":["method_result:delete_job#/methods/delete_job/returns/properties/job_id"]},
{"run":0,"category":3,"secret":["no",0,"schema"],"personal":["no",0,"schema"],"restricted":"no","targets":["method_result:delete_job#/methods/delete_job/returns/properties/provider_completed"]},
{"run":0,"category":10,"type":[11,820],"secret":["no",10,"model"],"personal":["no",10,"model"],"restricted":"no","targets":["method_result:delete_job#/methods/delete_job/returns/properties/readback_error"]},
{"run":0,"secret":["no",10,"contents"],"personal":["no",30,"contents"],"restricted":"no","targets":["method_result:delete_job#/methods/delete_job/returns/properties/scope"]},
{"run":0,"secret":["no",30,"contents"],"personal":["no",50,"contents"],"restricted":"yes","reasons":[0],"targets":["method_result:disable_job#/methods/disable_job/returns"]},
{"run":0,"secret":["no",10,"schema"],"personal":["no",10,"schema"],"restricted":"no","targets":["method_result:disable_job#/methods/disable_job/returns/additionalProperties"]},
{"run":0,"category":10,"type":[11,880],"secret":["no",20,"model"],"personal":["no",20,"model"],"restricted":"no","targets":["method_result:disable_job#/methods/disable_job/returns/properties/diagnostic"]},
{"run":0,"category":3,"type":[1,980],"secret":["no",0,"contents"],"personal":["no",0,"contents"],"restricted":"no","targets":["method_result:disable_job#/methods/disable_job/returns/properties/disposition"]},
{"run":0,"secret":["no",80,"contents"],"personal":["no",40,"contents"],"restricted":"yes","reasons":[0],"targets":["method_result:disable_job#/methods/disable_job/returns/properties/job/anyOf/0"]},
{"run":0,"category":4,"secret":["no",10,"schema"],"personal":["no",10,"schema"],"restricted":"no","targets":["method_result:disable_job#/methods/disable_job/returns/properties/job/anyOf/1"]},
{"run":0,"secret":["no",10,"contents"],"personal":["no",20,"contents"],"restricted":"no","targets":["method_result:disable_job#/methods/disable_job/returns/properties/scope"]},
{"run":0,"secret":["no",40,"contents"],"personal":["no",30,"contents"],"restricted":"yes","reasons":[0],"targets":["method_result:enable_job#/methods/enable_job/returns"]},
{"run":0,"secret":["no",20,"schema"],"personal":["no",20,"schema"],"restricted":"no","targets":["method_result:enable_job#/methods/enable_job/returns/additionalProperties"]},
{"run":0,"category":10,"type":[11,790],"secret":["no",30,"model"],"personal":["no",20,"model"],"restricted":"no","targets":["method_result:enable_job#/methods/enable_job/returns/properties/diagnostic"]},
{"run":0,"category":3,"type":[1,990],"secret":["no",0,"contents"],"personal":["no",10,"contents"],"restricted":"no","targets":["method_result:enable_job#/methods/enable_job/returns/properties/disposition"]},
{"run":0,"secret":["no",90,"contents"],"personal":["no",20,"contents"],"restricted":"yes","reasons":[0],"targets":["method_result:enable_job#/methods/enable_job/returns/properties/job/anyOf/0"]},
{"run":0,"category":4,"secret":["no",10,"schema"],"personal":["no",10,"schema"],"restricted":"no","targets":["method_result:enable_job#/methods/enable_job/returns/properties/job/anyOf/1"]},
{"run":0,"secret":["no",20,"contents"],"personal":["no",30,"contents"],"restricted":"no","targets":["method_result:enable_job#/methods/enable_job/returns/properties/scope"]},
{"run":0,"secret":["no",80,"contents"],"personal":["no",50,"contents"],"restricted":"yes","reasons":[0],"targets":["method_result:get_history#/methods/get_history/returns"]},
{"run":0,"secret":["no",20,"contents"],"personal":["no",40,"contents"],"restricted":"yes","reasons":[0],"targets":["method_result:get_history#/methods/get_history/returns/$defs/CronRunRecord"]},
{"run":0,"secret":["no",30,"schema"],"personal":["no",40,"schema"],"restricted":"no","targets":["method_result:get_history#/methods/get_history/returns/$defs/CronRunRecord/additionalProperties"]},
{"run":0,"category":0,"type":[10,1000],"secret":["no",0,"model"],"personal":["no",0,"model"],"restricted":"no","targets":["method_result:get_history#/methods/get_history/returns/$defs/CronRunRecord/properties/duration_ms"]},
{"run":0,"category":0,"type":[9,1000],"secret":["no",0,"model"],"personal":["no",0,"model"],"restricted":"no","targets":["method_result:get_history#/methods/get_history/returns/$defs/CronRunRecord/properties/finished_at"]},
{"run":0,"category":9,"secret":["no",0,"model"],"personal":["no",0,"model"],"restricted":"no","targets":["method_result:get_history#/methods/get_history/returns/$defs/CronRunRecord/properties/id"]},
{"run":0,"category":2,"secret":["no",10,"model"],"personal":["no",10,"model"],"restricted":"no","targets":["method_result:get_history#/methods/get_history/returns/$defs/CronRunRecord/properties/job_id"]},
{"run":0,"category":11,"type":[12,710],"secret":["no",220,"panel"],"personal":["no",30,"panel"],"restricted":"yes","reasons":[0],"targets":["method_result:get_history#/methods/get_history/returns/$defs/CronRunRecord/properties/output"]},
{"run":0,"category":0,"type":[9,1000],"secret":["no",0,"model"],"personal":["no",0,"model"],"restricted":"no","targets":["method_result:get_history#/methods/get_history/returns/$defs/CronRunRecord/properties/started_at"]},
{"run":0,"category":3,"secret":["no",0,"model"],"personal":["no",0,"model"],"restricted":"no","targets":["method_result:get_history#/methods/get_history/returns/$defs/CronRunRecord/properties/status"]},
{"run":0,"secret":["no",10,"schema"],"personal":["no",20,"schema"],"restricted":"no","targets":["method_result:get_history#/methods/get_history/returns/additionalProperties"]},
{"run":0,"category":2,"secret":["no",10,"model"],"personal":["no",10,"model"],"restricted":"no","targets":["method_result:get_history#/methods/get_history/returns/properties/job_id"]},
{"run":0,"secret":["no",10,"contents"],"personal":["no",20,"contents"],"restricted":"yes","reasons":[0],"targets":["method_result:get_history#/methods/get_history/returns/properties/runs"]},
{"run":0,"secret":["no",20,"contents"],"personal":["no",30,"contents"],"restricted":"yes","reasons":[0],"targets":["method_result:get_history#/methods/get_history/returns/properties/runs/items"]},
{"run":0,"secret":["no",20,"contents"],"personal":["no",30,"contents"],"restricted":"no","targets":["method_result:get_history#/methods/get_history/returns/properties/scope"]},
{"run":0,"secret":["no",170,"contents"],"personal":["no",50,"contents"],"restricted":"yes","reasons":[0],"targets":["method_result:get_job#/methods/get_job/returns"]},
{"run":0,"secret":["no",30,"schema"],"personal":["no",30,"schema"],"restricted":"no","targets":["method_result:get_job#/methods/get_job/returns/additionalProperties"]},
{"run":0,"secret":["no",60,"contents"],"personal":["no",20,"contents"],"restricted":"yes","reasons":[0],"targets":["method_result:get_job#/methods/get_job/returns/properties/job"]},
{"run":0,"secret":["no",30,"contents"],"personal":["no",50,"contents"],"restricted":"no","targets":["method_result:get_job#/methods/get_job/returns/properties/scope"]},
{"run":0,"secret":["no",230,"contents"],"personal":["no",50,"contents"],"restricted":"yes","reasons":[0],"targets":["method_result:list_jobs#/methods/list_jobs/returns"]},
{"run":0,"secret":["no",20,"schema"],"personal":["no",30,"schema"],"restricted":"no","targets":["method_result:list_jobs#/methods/list_jobs/returns/additionalProperties"]},
{"run":0,"secret":["no",30,"contents"],"personal":["no",20,"contents"],"restricted":"yes","reasons":[0],"targets":["method_result:list_jobs#/methods/list_jobs/returns/properties/jobs"]},
{"run":0,"secret":["no",80,"contents"],"personal":["no",30,"contents"],"restricted":"yes","reasons":[0],"targets":["method_result:list_jobs#/methods/list_jobs/returns/properties/jobs/items"]},
{"run":0,"secret":["no",20,"contents"],"personal":["no",30,"contents"],"restricted":"no","targets":["method_result:list_jobs#/methods/list_jobs/returns/properties/scope"]},
{"run":0,"secret":["unresolved",170,"contents"],"personal":["unresolved",60,"contents"],"restricted":"unresolved","targets":["method_result:run_job#/methods/run_job/returns"]},
{"run":0,"secret":["unresolved",20,"contents"],"personal":["unresolved",30,"contents"],"restricted":"unresolved","targets":["method_result:run_job#/methods/run_job/returns/$defs/ManualRunResult"]},
{"run":0,"secret":["no",40,"schema"],"personal":["no",40,"schema"],"restricted":"no","targets":["method_result:run_job#/methods/run_job/returns/$defs/ManualRunResult/additionalProperties"]},
{"run":0,"category":0,"type":[10,1000],"secret":["no",0,"model"],"personal":["no",0,"model"],"restricted":"no","targets":["method_result:run_job#/methods/run_job/returns/$defs/ManualRunResult/properties/duration_ms"]},
{"run":0,"category":0,"type":[9,1000],"secret":["no",0,"model"],"personal":["no",0,"model"],"restricted":"no","targets":["method_result:run_job#/methods/run_job/returns/$defs/ManualRunResult/properties/finished_at"]},
{"run":0,"category":9,"secret":["no",10,"model"],"personal":["no",10,"model"],"restricted":"no","targets":["method_result:run_job#/methods/run_job/returns/$defs/ManualRunResult/properties/job_id"]},
{"run":0,"category":10,"secret":["no",150,"panel"],"personal":["no",30,"panel"],"restricted":"unresolved","targets":["method_result:run_job#/methods/run_job/returns/$defs/ManualRunResult/properties/output"]},
{"run":0,"category":0,"type":[9,1000],"secret":["no",0,"model"],"personal":["no",0,"model"],"restricted":"no","targets":["method_result:run_job#/methods/run_job/returns/$defs/ManualRunResult/properties/started_at"]},
{"run":0,"category":3,"secret":["no",0,"model"],"personal":["no",0,"model"],"restricted":"no","targets":["method_result:run_job#/methods/run_job/returns/$defs/ManualRunResult/properties/status"]},
{"run":0,"category":3,"secret":["no",0,"schema"],"personal":["no",0,"schema"],"restricted":"no","targets":["method_result:run_job#/methods/run_job/returns/$defs/ManualRunResult/properties/success"]},
{"run":0,"category":3,"type":[1,980],"secret":["no",0,"model"],"personal":["no",10,"model"],"restricted":"no","targets":["method_result:run_job#/methods/run_job/returns/$defs/RunDisposition"]},
{"run":0,"secret":["no",20,"schema"],"personal":["no",30,"schema"],"restricted":"no","targets":["method_result:run_job#/methods/run_job/returns/additionalProperties"]},
{"run":0,"category":10,"type":[11,970],"secret":["no",10,"model"],"personal":["no",10,"model"],"restricted":"no","targets":["method_result:run_job#/methods/run_job/returns/properties/diagnostic"]},
{"run":0,"category":3,"type":[1,980],"secret":["no",10,"contents"],"personal":["no",10,"contents"],"restricted":"no","targets":["method_result:run_job#/methods/run_job/returns/properties/disposition"]},
{"run":0,"category":9,"secret":["no",10,"model"],"personal":["no",10,"model"],"restricted":"no","targets":["method_result:run_job#/methods/run_job/returns/properties/job_id"]},
{"run":0,"secret":["unresolved",80,"contents"],"personal":["unresolved",40,"contents"],"restricted":"unresolved","targets":["method_result:run_job#/methods/run_job/returns/properties/result"]},
{"run":0,"secret":["unresolved",40,"contents"],"personal":["unresolved",80,"contents"],"restricted":"unresolved","targets":["method_result:run_job#/methods/run_job/returns/properties/result/anyOf/0"]},
{"run":0,"category":4,"secret":["no",10,"schema"],"personal":["no",20,"schema"],"restricted":"no","targets":["method_result:run_job#/methods/run_job/returns/properties/result/anyOf/1"]},
{"run":0,"secret":["no",30,"contents"],"personal":["no",30,"contents"],"restricted":"no","targets":["method_result:run_job#/methods/run_job/returns/properties/scope"]},
{"run":0,"secret":["no",80,"contents"],"personal":["no",40,"contents"],"restricted":"yes","reasons":[0],"targets":["method_result:update_job#/methods/update_job/returns"]},
{"run":0,"secret":["no",20,"schema"],"personal":["no",20,"schema"],"restricted":"no","targets":["method_result:update_job#/methods/update_job/returns/additionalProperties"]},
{"run":0,"category":10,"type":[11,790],"secret":["no",30,"model"],"personal":["no",20,"model"],"restricted":"no","targets":["method_result:update_job#/methods/update_job/returns/properties/diagnostic"]},
{"run":0,"category":3,"type":[1,990],"secret":["no",0,"contents"],"personal":["no",10,"contents"],"restricted":"no","targets":["method_result:update_job#/methods/update_job/returns/properties/disposition"]},
{"run":0,"secret":["no",100,"contents"],"personal":["no",30,"contents"],"restricted":"yes","reasons":[0],"targets":["method_result:update_job#/methods/update_job/returns/properties/job/anyOf/0"]},
{"run":0,"category":4,"secret":["no",10,"schema"],"personal":["no",10,"schema"],"restricted":"no","targets":["method_result:update_job#/methods/update_job/returns/properties/job/anyOf/1"]},
{"run":0,"secret":["no",20,"contents"],"personal":["no",30,"contents"],"restricted":"no","targets":["method_result:update_job#/methods/update_job/returns/properties/scope"]},
{"run":0,"category":11,"type":[13,1000],"secret":["no",10,"panel"],"personal":["yes",630,"panel"],"restricted":"yes","reasons":[1],"targets":["state#/fields/actor_id"]},
{"run":0,"category":9,"type":[14,1000],"secret":["no",110,"panel"],"personal":["no",10,"panel"],"restricted":"no","targets":["state#/fields/capability_id"]},
{"run":0,"secret":["no",30,"contents"],"personal":["no",20,"contents"],"restricted":"no","targets":["state#/fields/event_stream"]},
{"run":0,"category":3,"type":[1,1000],"secret":["no",10,"model"],"personal":["no",10,"model"],"restricted":"no","targets":["state#/fields/event_stream/field_type/object/delivery"]},
{"run":0,"category":3,"type":[1,1000],"secret":["no",0,"model"],"personal":["no",0,"model"],"restricted":"no","targets":["state#/fields/event_stream/field_type/object/sequencing"]},
{"run":0,"secret":["no",30,"contents"],"personal":["yes",10,"contents"],"restricted":"yes","reasons":[0,1],"targets":["state#/fields/jobs"]},
{"run":0,"secret":["no",30,"contents"],"personal":["yes",20,"contents"],"restricted":"yes","reasons":[0,1],"targets":["state#/fields/jobs/field_type/array"]},
{"run":0,"category":2,"type":[3,960],"secret":["no",10,"model"],"personal":["no",100,"model"],"restricted":"no","targets":["state#/fields/jobs/field_type/array/object/agent_alias"]},
{"run":0,"category":2,"secret":["no",10,"contents"],"personal":["no",10,"contents"],"restricted":"no","targets":["state#/fields/jobs/field_type/array/object/allowed_tools"]},
{"run":0,"category":4,"secret":["no",10,"model"],"personal":["no",10,"model"],"restricted":"no","targets":["state#/fields/jobs/field_type/array/object/allowed_tools/field_type/array"]},
{"run":0,"category":7,"type":[8,980],"secret":["no",190,"panel"],"personal":["no",20,"panel"],"restricted":"no","targets":["state#/fields/jobs/field_type/array/object/command"]},
{"run":0,"category":0,"type":[9,1000],"secret":["no",0,"model"],"personal":["no",10,"model"],"restricted":"no","targets":["state#/fields/jobs/field_type/array/object/created_at"]},
{"run":0,"category":1,"secret":["no",0,"schema"],"personal":["no",0,"schema"],"restricted":"no","targets":["state#/fields/jobs/field_type/array/object/delete_after_run"]},
{"run":0,"secret":["no",150,"contents"],"personal":["yes",110,"contents"],"restricted":"yes","reasons":[1],"targets":["state#/fields/jobs/field_type/array/object/delivery"]},
{"run":0,"category":1,"secret":["no",0,"schema"],"personal":["no",0,"schema"],"restricted":"no","targets":["state#/fields/jobs/field_type/array/object/delivery/field_type/object/best_effort"]},
{"run":0,"category":3,"type":[1,700],"secret":["no",20,"model"],"personal":["no",40,"model"],"restricted":"no","targets":["state#/fields/jobs/field_type/array/object/delivery/field_type/object/channel"]},
{"run":0,"category":3,"type":[1,1000],"secret":["no",10,"model"],"personal":["no",10,"model"],"restricted":"no","targets":["state#/fields/jobs/field_type/array/object/delivery/field_type/object/mode"]},
{"run":0,"category":2,"secret":["no",20,"model"],"personal":["no",30,"model"],"restricted":"no","targets":["state#/fields/jobs/field_type/array/object/delivery/field_type/object/thread_id"]},
{"run":0,"category":2,"secret":["no",30,"panel"],"personal":["yes",470,"panel"],"restricted":"yes","reasons":[1],"targets":["state#/fields/jobs/field_type/array/object/delivery/field_type/object/to"]},
{"run":0,"category":3,"secret":["no",0,"schema"],"personal":["no",0,"schema"],"restricted":"no","targets":["state#/fields/jobs/field_type/array/object/enabled"]},
{"run":0,"category":0,"type":[0,1000],"secret":["no",10,"model"],"personal":["no",10,"model"],"restricted":"no","targets":["state#/fields/jobs/field_type/array/object/expression"]},
{"run":0,"category":2,"secret":["no",10,"model"],"personal":["no",10,"model"],"restricted":"no","targets":["state#/fields/jobs/field_type/array/object/id"]},
{"run":0,"category":3,"type":[1,1000],"secret":["no",10,"model"],"personal":["no",0,"model"],"restricted":"no","targets":["state#/fields/jobs/field_type/array/object/job_type"]},
{"run":0,"category":10,"secret":["no",240,"panel"],"personal":["no",40,"panel"],"restricted":"no","targets":["state#/fields/jobs/field_type/array/object/last_output"]},
{"run":0,"category":0,"type":[9,990],"secret":["no",0,"model"],"personal":["no",10,"model"],"restricted":"no","targets":["state#/fields/jobs/field_type/array/object/last_run"]},
{"run":0,"category":3,"secret":["no",10,"model"],"personal":["no",10,"model"],"restricted":"no","targets":["state#/fields/jobs/field_type/array/object/last_status"]},
{"run":0,"category":6,"type":[4,970],"secret":["no",10,"model"],"personal":["no",10,"model"],"restricted":"no","targets":["state#/fields/jobs/field_type/array/object/model"]},
{"run":0,"category":2,"type":[5,1000],"secret":["no",10,"model"],"personal":["no",10,"model"],"restricted":"no","targets":["state#/fields/jobs/field_type/array/object/name"]},
{"run":0,"category":0,"type":[9,990],"secret":["no",10,"model"],"personal":["no",10,"model"],"restricted":"no","targets":["state#/fields/jobs/field_type/array/object/next_run"]},
{"run":0,"category":6,"type":[6,1000],"secret":["no",50,"model"],"personal":["no",40,"model"],"restricted":"yes","reasons":[0],"targets":["state#/fields/jobs/field_type/array/object/prompt"]},
{"run":0,"category":0,"type":[0,1000],"secret":["no",0,"contents"],"personal":["no",10,"contents"],"restricted":"no","targets":["state#/fields/jobs/field_type/array/object/schedule"]},
{"run":0,"secret":["no",20,"contents"],"personal":["no",10,"contents"],"restricted":"no","targets":["state#/fields/jobs/field_type/array/object/schedule/field_type/one_of/0"]},
{"run":0,"category":0,"type":[0,1000],"secret":["no",0,"model"],"personal":["no",0,"model"],"restricted":"no","targets":["state#/fields/jobs/field_type/array/object/schedule/field_type/one_of/0/object/expr"]},
{"run":0,"category":3,"type":[1,990],"secret":["no",0,"model"],"personal":["no",0,"model"],"restricted":"no","targets":["state#/fields/jobs/field_type/array/object/schedule/field_type/one_of/0/object/kind"]},
{"run":0,"category":0,"type":[7,1000],"secret":["no",0,"model"],"personal":["no",0,"model"],"restricted":"no","targets":["state#/fields/jobs/field_type/array/object/schedule/field_type/one_of/0/object/tz"]},
{"run":0,"secret":["no",30,"contents"],"personal":["no",20,"contents"],"restricted":"no","targets":["state#/fields/jobs/field_type/array/object/schedule/field_type/one_of/1"]},
{"run":0,"category":0,"secret":["no",0,"model"],"personal":["no",10,"model"],"restricted":"no","targets":["state#/fields/jobs/field_type/array/object/schedule/field_type/one_of/1/object/at"]},
{"run":0,"category":3,"type":[1,990],"secret":["no",0,"model"],"personal":["no",0,"model"],"restricted":"no","targets":["state#/fields/jobs/field_type/array/object/schedule/field_type/one_of/1/object/kind"]},
{"run":0,"secret":["no",40,"contents"],"personal":["no",20,"contents"],"restricted":"no","targets":["state#/fields/jobs/field_type/array/object/schedule/field_type/one_of/2"]},
{"run":0,"category":0,"type":[10,1000],"secret":["no",0,"model"],"personal":["no",0,"model"],"restricted":"no","targets":["state#/fields/jobs/field_type/array/object/schedule/field_type/one_of/2/object/every_ms"]},
{"run":0,"category":3,"type":[1,1000],"secret":["no",0,"model"],"personal":["no",0,"model"],"restricted":"no","targets":["state#/fields/jobs/field_type/array/object/schedule/field_type/one_of/2/object/kind"]},
{"run":0,"category":3,"type":[1,780],"secret":["no",30,"model"],"personal":["no",80,"model"],"restricted":"no","targets":["state#/fields/jobs/field_type/array/object/session_target"]},
{"run":0,"category":3,"type":[1,1000],"secret":["no",0,"model"],"personal":["no",0,"model"],"restricted":"no","targets":["state#/fields/jobs/field_type/array/object/shell_output_format"]},
{"run":0,"category":0,"secret":["no",60,"model"],"personal":["no",20,"model"],"restricted":"no","targets":["state#/fields/jobs/field_type/array/object/source"]},
{"run":0,"category":1,"secret":["no",0,"schema"],"personal":["no",0,"schema"],"restricted":"no","targets":["state#/fields/jobs/field_type/array/object/uses_memory"]},
{"run":0,"category":3,"type":[1,700],"secret":["no",10,"model"],"personal":["no",20,"model"],"restricted":"no","targets":["state#/fields/scope"]}
]}"####,
    }
}
// End source-owned Jev field context.
