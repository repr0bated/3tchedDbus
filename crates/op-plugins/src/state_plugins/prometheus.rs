//! Prometheus HTTP API v1 plugin — read-only.
//!
//! Every method input and output is a type generated from the official
//! Prometheus OpenAPI document pinned at `prometheus/prometheus` tag v3.16.0
//! (`web/api/v1/testdata/openapi_3.1_golden.yaml`, the same document the
//! server serves at `/api/v1/openapi.yaml`). See `prometheus/openapi/` (vendored
//! spec, provenance, selection, errata) and the generated
//! `prometheus/api_types.rs`; nothing here restates an API shape.
//! Reference: <https://prometheus.io/docs/prometheus/latest/querying/api/>.
//!
//! The server root comes from `PROMETHEUS_URL` (deploy-time environment,
//! default `http://127.0.0.1:9090`), never from method input. Calls are bounded
//! by a timeout, a response size, and series/point limits; violations are
//! typed `UpstreamCallError`s (see `methods`).

use super::plugin_scaffold_helpers::method_decl_from_schemars_with_output;
use anyhow::Result;
use async_trait::async_trait;
use op_state::{ApplyResult, Checkpoint, DiffMetadata, PluginCapabilities, StateDiff, StatePlugin};
use op_state_store::{PluginSchema, SideEffect};
use schemars::JsonSchema;
use serde::{Deserialize, Serialize};
use simd_json::OwnedValue as Value;

#[path = "prometheus/api_types.rs"]
pub mod api_types;
#[path = "prometheus/methods.rs"]
pub mod methods;

use api_types as api;
pub use methods::{current_state, dispatch_prometheus_method, enforce_result_limits};

// =============================================================================
// PLUGIN ENTRY: identity and typed schema seed
// =============================================================================

const PLUGIN_NAME: &str = "prometheus";
const PLUGIN_VERSION: &str = "1.0.0";
const PLUGIN_CATEGORY: &str = "service";
const PLUGIN_DESCRIPTION: &str = "Prometheus HTTP API v1 (read-only): PromQL queries, series, labels, targets, rules, alerts, metadata and server status";
const PLUGIN_DISPLAY_NAME: &str = "GB.Prometheus";
const READ_CAPABILITY: &str = "prometheus.read";

/// Observed Prometheus server summary. Every value is read from generated
/// response types (`PrometheusVersion`, `RuntimeInfo`, `TargetDiscovery`).
#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize, JsonSchema)]
#[schemars(extend("x-oscal-subid" = "sch.service.plugin.prometheus.schema@v1"))]
#[schemars(extend("x-oscal-category" = "service"))]
pub struct PrometheusState {
    /// Configured server root (`PROMETHEUS_URL`).
    pub endpoint: String,
    /// `status/buildinfo` version.
    #[serde(default)]
    pub version: Option<String>,
    /// `status/buildinfo` revision.
    #[serde(default)]
    pub revision: Option<String>,
    /// `status/runtimeinfo` startTime.
    #[serde(default)]
    pub start_time: Option<String>,
    /// `status/runtimeinfo` storageRetention.
    #[serde(default)]
    pub storage_retention: Option<String>,
    /// `status/runtimeinfo` reloadConfigSuccess.
    #[serde(default)]
    pub reload_config_success: Option<bool>,
    /// Active scrape targets.
    pub targets_total: u64,
    /// Active targets whose health is `up`.
    pub targets_up: u64,
    /// Active targets whose health is `down`.
    pub targets_down: u64,
    /// Active targets whose health is neither `up` nor `down`.
    pub targets_unknown: u64,
}

// =============================================================================
// PLUGIN BODY: upstream-backed behavior only
// =============================================================================

pub struct PrometheusPlugin;

impl Default for PrometheusPlugin {
    fn default() -> Self {
        Self
    }
}

impl PrometheusPlugin {
    pub fn new() -> Self {
        Self
    }

    pub(crate) fn exemplar_state() -> PrometheusState {
        PrometheusState {
            endpoint: methods::prometheus_url(),
            ..PrometheusState::default()
        }
    }
}

#[async_trait]
impl StatePlugin for PrometheusPlugin {
    fn name(&self) -> &str {
        PLUGIN_NAME
    }

    fn version(&self) -> &str {
        PLUGIN_VERSION
    }

    fn schema(&self) -> Option<PluginSchema> {
        let mut schema = prometheus_schema();
        super::common::oscal::ensure_category_metadata_fields(&mut schema);
        Some(schema.subsidiary(|capability| matches!(capability, "prometheus.read")))
    }

    async fn calculate_diff(&self, _current: &Value, _desired: &Value) -> Result<StateDiff> {
        Ok(StateDiff {
            plugin: PLUGIN_NAME.to_string(),
            actions: vec![],
            metadata: DiffMetadata {
                timestamp: chrono::Utc::now().timestamp(),
                current_hash: String::new(),
                desired_hash: String::new(),
            },
        })
    }

    async fn apply_state(&self, _diff: &StateDiff) -> Result<ApplyResult> {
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
            plugin: PLUGIN_NAME.to_string(),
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
            supports_checkpoints: false,
            supports_verification: true,
            atomic_operations: false,
        }
    }
}

// =============================================================================
// PLUGIN EXIT: publish the single PluginSchema contract
// =============================================================================

fn read_method<I: JsonSchema, O: JsonSchema>(
    schema: &mut PluginSchema,
    method: &str,
    subject: &str,
) {
    schema.methods.insert(
        method.to_string(),
        method_decl_from_schemars_with_output::<I, O>(
            method,
            SideEffect::Read,
            true,
            READ_CAPABILITY,
            &format!("obs.service.prometheus.{subject}.get@v1"),
        ),
    );
}

pub(crate) fn prometheus_schema() -> PluginSchema {
    let root = serde_json::to_value(schemars::schema_for!(PrometheusState))
        .expect("schemars schema serializes to JSON");
    let mut schema = super::schemars_adapter::plugin_schema_from_json(
        PLUGIN_NAME,
        PLUGIN_VERSION,
        PLUGIN_DESCRIPTION,
        &root,
    );
    schema.category = PLUGIN_CATEGORY.to_string();
    if let Ok(defaults) = simd_json::serde::to_owned_value(PrometheusPlugin::exemplar_state()) {
        super::schemars_adapter::apply_state_defaults(&mut schema, &defaults);
    }
    schema.display_name = Some(PLUGIN_DISPLAY_NAME.to_string());
    schema.subids.insert(
        "__schema__".to_string(),
        "sch.service.plugin.prometheus.schema@v1".to_string(),
    );

    read_method::<api::QueryInput, api::QueryOutput>(&mut schema, "query", "query");
    read_method::<api::QueryRangeInput, api::QueryRangeOutput>(
        &mut schema,
        "query_range",
        "query-range",
    );
    read_method::<api::SeriesInput, api::SeriesOutput>(&mut schema, "series", "series");
    read_method::<api::LabelsInput, api::LabelsOutput>(&mut schema, "labels", "labels");
    read_method::<api::LabelValuesInput, api::LabelValuesOutput>(
        &mut schema,
        "label_values",
        "label-values",
    );
    read_method::<api::TargetsInput, api::TargetsOutput>(&mut schema, "targets", "targets");
    read_method::<api::ScrapePoolsInput, api::ScrapePoolsOutput>(
        &mut schema,
        "scrape_pools",
        "scrape-pools",
    );
    read_method::<api::RulesInput, api::RulesOutput>(&mut schema, "rules", "rules");
    read_method::<api::AlertsInput, api::AlertsOutput>(&mut schema, "alerts", "alerts");
    read_method::<api::MetadataInput, api::MetadataOutput>(&mut schema, "metadata", "metadata");
    read_method::<api::BuildInfoInput, api::BuildInfoOutput>(
        &mut schema,
        "build_info",
        "build-info",
    );
    read_method::<api::RuntimeInfoInput, api::RuntimeInfoOutput>(
        &mut schema,
        "runtime_info",
        "runtime-info",
    );
    read_method::<api::TsdbStatusInput, api::TsdbStatusOutput>(
        &mut schema,
        "tsdb_status",
        "tsdb-status",
    );

    let granted: Vec<&str> = api::OPERATIONS.iter().map(|op| op.method).collect();
    schema.capabilities.insert(
        READ_CAPABILITY.to_string(),
        op_state_store::CapabilityDecl {
            id: READ_CAPABILITY.to_string(),
            description: format!("Grants: {}.", granted.join(", ")),
        },
    );

    // Shared readers see only the server summary; query results stay with
    // the caller that holds the read capability.
    schema.public_state.paths = vec![
        "/endpoint".to_string(),
        "/version".to_string(),
        "/revision".to_string(),
        "/start_time".to_string(),
        "/storage_retention".to_string(),
        "/reload_config_success".to_string(),
        "/targets_total".to_string(),
        "/targets_up".to_string(),
        "/targets_down".to_string(),
        "/targets_unknown".to_string(),
    ];

    schema
}

inventory::submit! {
    crate::default_registry::PluginReg::new(PLUGIN_NAME, |_ctx| std::sync::Arc::new(PrometheusPlugin::new()))
}

// Source-owned Jev field context. Candidate classifications require review.
inventory::submit! {
    op_blob::field_context::PluginFieldContexts {
        plugin_id: "prometheus",
        contract_sha256: "6dd511efed76e622821bc48d4328af7d6240475df782d10b0c506b26438fba90",
        annotations_json: r####"{"version":2,"runs":[{"model":"jev-1.16.0","questions_sha256":"ccbfe5b0f3852cf895b03e49d8f616019e7b471535a6ecde2ba77def254c27a3","date":"2026-12-28"}],"categories":["temporal_date_time","quantities","ui_presentation_expressions","identifiers_references","enumerations_sets_choice","networking_infrastructure_systems","devops_cloud_sre","geospatial_physical_measurement","text_markup_structured_content","coding_vcs_software_architecture","observability_audit_governance","compliance_privacy_grc"],"types":["timestamp","limit","query","name","duration","enum","file_path","cursor","explanation","git_ref","handle","version","tag_list","count","metric_sample","display_text","env_var","hostname","uri"],"restricted_reasons":["recorded_content","personal","network"],"labels":[
{"run":0,"secret":["no",10,"contents"],"personal":["no",20,"contents"],"restricted":"no","targets":["method_input:alerts#/methods/alerts/args"]},
{"run":0,"secret":["no",30,"schema"],"personal":["no",30,"schema"],"restricted":"no","targets":["method_input:alerts#/methods/alerts/args/additionalProperties"]},
{"run":0,"secret":["no",10,"contents"],"personal":["no",10,"contents"],"restricted":"no","targets":["method_input:build_info#/methods/build_info/args"]},
{"run":0,"secret":["no",10,"schema"],"personal":["no",20,"schema"],"restricted":"no","targets":["method_input:build_info#/methods/build_info/args/additionalProperties"]},
{"run":0,"secret":["no",10,"contents"],"personal":["no",10,"contents"],"restricted":"yes","reasons":[0],"targets":["method_input:label_values#/methods/label_values/args"]},
{"run":0,"category":0,"type":[0,1000],"secret":["no",0,"contents"],"personal":["no",0,"contents"],"restricted":"no","targets":["method_input:label_values#/methods/label_values/args/$defs/LabelValuesInputEnd"]},
{"run":0,"category":0,"secret":["no",10,"model"],"personal":["no",20,"model"],"restricted":"no","targets":["method_input:label_values#/methods/label_values/args/$defs/LabelValuesInputEnd/anyOf/0"]},
{"run":0,"category":0,"secret":["no",10,"model"],"personal":["no",10,"model"],"restricted":"no","targets":["method_input:label_values#/methods/label_values/args/$defs/LabelValuesInputEnd/anyOf/1"]},
{"run":0,"category":0,"type":[0,1000],"secret":["unresolved",0,"contents"],"personal":["unresolved",0,"contents"],"restricted":"unresolved","targets":["method_input:label_values#/methods/label_values/args/$defs/LabelValuesInputStart"]},
{"run":0,"category":0,"secret":["no",10,"model"],"personal":["no",20,"model"],"restricted":"unresolved","targets":["method_input:label_values#/methods/label_values/args/$defs/LabelValuesInputStart/anyOf/0"]},
{"run":0,"category":0,"type":[0,830],"secret":["no",0,"model"],"personal":["no",10,"model"],"restricted":"no","targets":["method_input:label_values#/methods/label_values/args/$defs/LabelValuesInputStart/anyOf/1"]},
{"run":0,"secret":["no",10,"schema"],"personal":["no",10,"schema"],"restricted":"no","targets":["method_input:label_values#/methods/label_values/args/additionalProperties"]},
{"run":0,"category":0,"type":[0,1000],"secret":["no",0,"contents"],"personal":["no",0,"contents"],"restricted":"no","targets":["method_input:label_values#/methods/label_values/args/properties/end"]},
{"run":0,"category":0,"type":[0,930],"secret":["no",10,"contents"],"personal":["no",10,"contents"],"restricted":"no","targets":["method_input:label_values#/methods/label_values/args/properties/end/anyOf/0"]},
{"run":0,"category":0,"secret":["no",0,"schema"],"personal":["no",10,"schema"],"restricted":"no","targets":["method_input:label_values#/methods/label_values/args/properties/end/anyOf/1"]},
{"run":0,"category":1,"type":[1,890],"secret":["no",0,"model"],"personal":["no",0,"model"],"restricted":"no","targets":["method_input:label_values#/methods/label_values/args/properties/limit"]},
{"run":0,"category":2,"type":[2,1000],"secret":["no",10,"contents"],"personal":["no",10,"contents"],"restricted":"yes","reasons":[0],"targets":["method_input:label_values#/methods/label_values/args/properties/match[]"]},
{"run":0,"category":2,"type":[2,980],"secret":["no",10,"model"],"personal":["no",20,"model"],"restricted":"yes","reasons":[0],"targets":["method_input:label_values#/methods/label_values/args/properties/match[]/items"]},
{"run":0,"category":3,"type":[3,940],"secret":["no",0,"model"],"personal":["no",10,"model"],"restricted":"no","targets":["method_input:label_values#/methods/label_values/args/properties/name"]},
{"run":0,"category":0,"type":[0,1000],"secret":["unresolved",0,"contents"],"personal":["unresolved",0,"contents"],"restricted":"unresolved","targets":["method_input:label_values#/methods/label_values/args/properties/start"]},
{"run":0,"secret":["unresolved",10,"contents"],"personal":["unresolved",10,"contents"],"restricted":"unresolved","targets":["method_input:label_values#/methods/label_values/args/properties/start/anyOf/0"]},
{"run":0,"category":0,"secret":["no",10,"schema"],"personal":["no",10,"schema"],"restricted":"no","targets":["method_input:label_values#/methods/label_values/args/properties/start/anyOf/1"]},
{"run":0,"secret":["no",10,"contents"],"personal":["no",20,"contents"],"restricted":"yes","reasons":[0],"targets":["method_input:labels#/methods/labels/args"]},
{"run":0,"category":0,"type":[0,1000],"secret":["no",0,"contents"],"personal":["no",0,"contents"],"restricted":"no","targets":["method_input:labels#/methods/labels/args/$defs/LabelsInputEnd"]},
{"run":0,"category":4,"secret":["no",10,"model"],"personal":["no",30,"model"],"restricted":"no","targets":["method_input:labels#/methods/labels/args/$defs/LabelsInputEnd/anyOf/0"]},
{"run":0,"category":1,"secret":["no",10,"model"],"personal":["no",20,"model"],"restricted":"no","targets":["method_input:labels#/methods/labels/args/$defs/LabelsInputEnd/anyOf/1"]},
{"run":0,"category":0,"type":[0,1000],"secret":["unresolved",0,"contents"],"personal":["unresolved",0,"contents"],"restricted":"unresolved","targets":["method_input:labels#/methods/labels/args/$defs/LabelsInputStart"]},
{"run":0,"category":4,"secret":["no",10,"model"],"personal":["no",30,"model"],"restricted":"unresolved","targets":["method_input:labels#/methods/labels/args/$defs/LabelsInputStart/anyOf/0"]},
{"run":0,"category":0,"secret":["no",10,"model"],"personal":["no",10,"model"],"restricted":"no","targets":["method_input:labels#/methods/labels/args/$defs/LabelsInputStart/anyOf/1"]},
{"run":0,"secret":["no",20,"schema"],"personal":["no",40,"schema"],"restricted":"no","targets":["method_input:labels#/methods/labels/args/additionalProperties"]},
{"run":0,"category":0,"type":[0,1000],"secret":["no",0,"contents"],"personal":["no",0,"contents"],"restricted":"no","targets":["method_input:labels#/methods/labels/args/properties/end"]},
{"run":0,"secret":["no",10,"contents"],"personal":["no",20,"contents"],"restricted":"no","targets":["method_input:labels#/methods/labels/args/properties/end/anyOf/0"]},
{"run":0,"category":0,"secret":["no",10,"schema"],"personal":["no",10,"schema"],"restricted":"no","targets":["method_input:labels#/methods/labels/args/properties/end/anyOf/1"]},
{"run":0,"category":1,"type":[1,840],"secret":["no",0,"model"],"personal":["no",0,"model"],"restricted":"no","targets":["method_input:labels#/methods/labels/args/properties/limit"]},
{"run":0,"category":2,"type":[2,990],"secret":["no",10,"contents"],"personal":["no",10,"contents"],"restricted":"yes","reasons":[0],"targets":["method_input:labels#/methods/labels/args/properties/match[]"]},
{"run":0,"category":2,"type":[2,960],"secret":["no",10,"model"],"personal":["no",20,"model"],"restricted":"yes","reasons":[0],"targets":["method_input:labels#/methods/labels/args/properties/match[]/items"]},
{"run":0,"category":0,"type":[0,1000],"secret":["unresolved",0,"contents"],"personal":["unresolved",0,"contents"],"restricted":"unresolved","targets":["method_input:labels#/methods/labels/args/properties/start"]},
{"run":0,"secret":["unresolved",10,"contents"],"personal":["unresolved",10,"contents"],"restricted":"unresolved","targets":["method_input:labels#/methods/labels/args/properties/start/anyOf/0"]},
{"run":0,"category":0,"secret":["no",0,"schema"],"personal":["no",10,"schema"],"restricted":"no","targets":["method_input:labels#/methods/labels/args/properties/start/anyOf/1"]},
{"run":0,"secret":["no",10,"contents"],"personal":["no",10,"contents"],"restricted":"no","targets":["method_input:metadata#/methods/metadata/args"]},
{"run":0,"secret":["no",20,"schema"],"personal":["no",20,"schema"],"restricted":"no","targets":["method_input:metadata#/methods/metadata/args/additionalProperties"]},
{"run":0,"category":1,"type":[1,870],"secret":["no",0,"model"],"personal":["no",0,"model"],"restricted":"no","targets":["method_input:metadata#/methods/metadata/args/properties/limit"]},
{"run":0,"category":1,"type":[1,930],"secret":["no",0,"model"],"personal":["no",0,"model"],"restricted":"no","targets":["method_input:metadata#/methods/metadata/args/properties/limit_per_metric"]},
{"run":0,"category":3,"type":[3,920],"secret":["no",0,"model"],"personal":["no",10,"model"],"restricted":"no","targets":["method_input:metadata#/methods/metadata/args/properties/metric"]},
{"run":0,"secret":["no",10,"contents"],"personal":["no",20,"contents"],"restricted":"yes","reasons":[0],"targets":["method_input:query#/methods/query/args"]},
{"run":0,"category":0,"type":[4,1000],"secret":["no",0,"contents"],"personal":["no",0,"contents"],"restricted":"no","targets":["method_input:query#/methods/query/args/$defs/QueryInputLookbackDelta"]},
{"run":0,"category":0,"type":[4,960],"secret":["no",0,"model"],"personal":["no",10,"model"],"restricted":"no","targets":["method_input:query#/methods/query/args/$defs/QueryInputLookbackDelta/anyOf/0"]},
{"run":0,"category":0,"type":[4,950],"secret":["no",0,"model"],"personal":["no",0,"model"],"restricted":"no","targets":["method_input:query#/methods/query/args/$defs/QueryInputLookbackDelta/anyOf/1"]},
{"run":0,"category":0,"type":[4,990],"secret":["no",0,"contents"],"personal":["no",0,"contents"],"restricted":"no","targets":["method_input:query#/methods/query/args/$defs/QueryInputMaxQueryDuration"]},
{"run":0,"category":0,"type":[4,990],"secret":["no",0,"model"],"personal":["no",0,"model"],"restricted":"no","targets":["method_input:query#/methods/query/args/$defs/QueryInputMaxQueryDuration/anyOf/0"]},
{"run":0,"category":0,"type":[4,880],"secret":["no",0,"model"],"personal":["no",0,"model"],"restricted":"no","targets":["method_input:query#/methods/query/args/$defs/QueryInputMaxQueryDuration/anyOf/1"]},
{"run":0,"category":0,"type":[0,1000],"secret":["unresolved",0,"contents"],"personal":["unresolved",0,"contents"],"restricted":"unresolved","targets":["method_input:query#/methods/query/args/$defs/QueryInputTime"]},
{"run":0,"category":0,"secret":["no",0,"model"],"personal":["no",10,"model"],"restricted":"unresolved","targets":["method_input:query#/methods/query/args/$defs/QueryInputTime/anyOf/0"]},
{"run":0,"category":0,"type":[0,940],"secret":["no",0,"model"],"personal":["no",10,"model"],"restricted":"no","targets":["method_input:query#/methods/query/args/$defs/QueryInputTime/anyOf/1"]},
{"run":0,"category":0,"type":[4,1000],"secret":["no",0,"contents"],"personal":["no",0,"contents"],"restricted":"no","targets":["method_input:query#/methods/query/args/$defs/QueryInputTimeout"]},
{"run":0,"category":0,"type":[4,910],"secret":["no",0,"model"],"personal":["no",0,"model"],"restricted":"no","targets":["method_input:query#/methods/query/args/$defs/QueryInputTimeout/anyOf/0"]},
{"run":0,"category":0,"type":[4,970],"secret":["no",0,"model"],"personal":["no",0,"model"],"restricted":"no","targets":["method_input:query#/methods/query/args/$defs/QueryInputTimeout/anyOf/1"]},
{"run":0,"secret":["no",10,"schema"],"personal":["no",20,"schema"],"restricted":"no","targets":["method_input:query#/methods/query/args/additionalProperties"]},
{"run":0,"category":4,"secret":["no",0,"schema"],"personal":["no",0,"schema"],"restricted":"no","targets":["method_input:query#/methods/query/args/properties/cost"]},
{"run":0,"category":1,"type":[1,860],"secret":["no",0,"model"],"personal":["no",0,"model"],"restricted":"no","targets":["method_input:query#/methods/query/args/properties/limit"]},
{"run":0,"category":0,"type":[4,1000],"secret":["no",0,"contents"],"personal":["no",0,"contents"],"restricted":"no","targets":["method_input:query#/methods/query/args/properties/lookback_delta"]},
{"run":0,"category":0,"type":[4,990],"secret":["no",0,"contents"],"personal":["no",0,"contents"],"restricted":"no","targets":["method_input:query#/methods/query/args/properties/lookback_delta/anyOf/0"]},
{"run":0,"category":0,"secret":["no",0,"schema"],"personal":["no",0,"schema"],"restricted":"no","targets":["method_input:query#/methods/query/args/properties/lookback_delta/anyOf/1"]},
{"run":0,"category":0,"type":[4,990],"secret":["no",0,"contents"],"personal":["no",0,"contents"],"restricted":"no","targets":["method_input:query#/methods/query/args/properties/max_query_duration"]},
{"run":0,"category":0,"type":[4,990],"secret":["no",0,"contents"],"personal":["no",0,"contents"],"restricted":"no","targets":["method_input:query#/methods/query/args/properties/max_query_duration/anyOf/0"]},
{"run":0,"category":0,"type":[4,860],"secret":["no",0,"schema"],"personal":["no",0,"schema"],"restricted":"no","targets":["method_input:query#/methods/query/args/properties/max_query_duration/anyOf/1"]},
{"run":0,"category":1,"type":[1,910],"secret":["no",0,"model"],"personal":["no",0,"model"],"restricted":"no","targets":["method_input:query#/methods/query/args/properties/max_samples_read"]},
{"run":0,"category":1,"type":[1,910],"secret":["no",0,"model"],"personal":["no",0,"model"],"restricted":"no","targets":["method_input:query#/methods/query/args/properties/max_series"]},
{"run":0,"category":2,"type":[2,980],"secret":["no",10,"model"],"personal":["no",20,"model"],"restricted":"yes","reasons":[0],"targets":["method_input:query#/methods/query/args/properties/query"]},
{"run":0,"category":4,"type":[5,1000],"secret":["no",0,"model"],"personal":["no",0,"model"],"restricted":"no","targets":["method_input:query#/methods/query/args/properties/stats"]},
{"run":0,"category":0,"type":[0,1000],"secret":["unresolved",0,"contents"],"personal":["unresolved",0,"contents"],"restricted":"unresolved","targets":["method_input:query#/methods/query/args/properties/time"]},
{"run":0,"category":0,"type":[0,740],"secret":["unresolved",0,"contents"],"personal":["unresolved",0,"contents"],"restricted":"unresolved","targets":["method_input:query#/methods/query/args/properties/time/anyOf/0"]},
{"run":0,"category":0,"secret":["no",0,"schema"],"personal":["no",0,"schema"],"restricted":"no","targets":["method_input:query#/methods/query/args/properties/time/anyOf/1"]},
{"run":0,"category":0,"type":[4,1000],"secret":["no",0,"contents"],"personal":["no",0,"contents"],"restricted":"no","targets":["method_input:query#/methods/query/args/properties/timeout"]},
{"run":0,"category":0,"type":[4,980],"secret":["no",0,"contents"],"personal":["no",0,"contents"],"restricted":"no","targets":["method_input:query#/methods/query/args/properties/timeout/anyOf/0"]},
{"run":0,"category":0,"type":[4,840],"secret":["no",0,"schema"],"personal":["no",0,"schema"],"restricted":"no","targets":["method_input:query#/methods/query/args/properties/timeout/anyOf/1"]},
{"run":0,"secret":["no",10,"contents"],"personal":["no",10,"contents"],"restricted":"yes","reasons":[0],"targets":["method_input:query_range#/methods/query_range/args"]},
{"run":0,"category":0,"type":[0,1000],"secret":["no",0,"contents"],"personal":["no",0,"contents"],"restricted":"no","targets":["method_input:query_range#/methods/query_range/args/$defs/QueryRangeInputEnd"]},
{"run":0,"category":0,"type":[0,980],"secret":["no",0,"model"],"personal":["no",10,"model"],"restricted":"no","targets":["method_input:query_range#/methods/query_range/args/$defs/QueryRangeInputEnd/anyOf/0"]},
{"run":0,"category":0,"type":[0,990],"secret":["no",0,"model"],"personal":["no",0,"model"],"restricted":"no","targets":["method_input:query_range#/methods/query_range/args/$defs/QueryRangeInputEnd/anyOf/1"]},
{"run":0,"category":0,"type":[4,1000],"secret":["no",0,"contents"],"personal":["no",0,"contents"],"restricted":"no","targets":["method_input:query_range#/methods/query_range/args/$defs/QueryRangeInputLookbackDelta"]},
{"run":0,"category":0,"type":[4,910],"secret":["no",0,"model"],"personal":["no",0,"model"],"restricted":"no","targets":["method_input:query_range#/methods/query_range/args/$defs/QueryRangeInputLookbackDelta/anyOf/0"]},
{"run":0,"category":0,"type":[4,950],"secret":["no",0,"model"],"personal":["no",0,"model"],"restricted":"no","targets":["method_input:query_range#/methods/query_range/args/$defs/QueryRangeInputLookbackDelta/anyOf/1"]},
{"run":0,"category":0,"type":[4,990],"secret":["no",0,"contents"],"personal":["no",0,"contents"],"restricted":"no","targets":["method_input:query_range#/methods/query_range/args/$defs/QueryRangeInputMaxQueryDuration"]},
{"run":0,"category":0,"type":[4,990],"secret":["no",0,"model"],"personal":["no",0,"model"],"restricted":"no","targets":["method_input:query_range#/methods/query_range/args/$defs/QueryRangeInputMaxQueryDuration/anyOf/0"]},
{"run":0,"category":0,"type":[4,790],"secret":["no",0,"model"],"personal":["no",0,"model"],"restricted":"no","targets":["method_input:query_range#/methods/query_range/args/$defs/QueryRangeInputMaxQueryDuration/anyOf/1"]},
{"run":0,"category":0,"type":[0,1000],"secret":["no",0,"contents"],"personal":["no",0,"contents"],"restricted":"no","targets":["method_input:query_range#/methods/query_range/args/$defs/QueryRangeInputStart"]},
{"run":0,"category":0,"type":[0,970],"secret":["no",0,"model"],"personal":["no",10,"model"],"restricted":"no","targets":["method_input:query_range#/methods/query_range/args/$defs/QueryRangeInputStart/anyOf/0"]},
{"run":0,"category":0,"type":[0,990],"secret":["no",0,"model"],"personal":["no",0,"model"],"restricted":"no","targets":["method_input:query_range#/methods/query_range/args/$defs/QueryRangeInputStart/anyOf/1"]},
{"run":0,"category":0,"type":[4,1000],"secret":["unresolved",0,"contents"],"personal":["unresolved",0,"contents"],"restricted":"unresolved","targets":["method_input:query_range#/methods/query_range/args/$defs/QueryRangeInputStep"]},
{"run":0,"category":2,"secret":["no",10,"model"],"personal":["no",20,"model"],"restricted":"unresolved","targets":["method_input:query_range#/methods/query_range/args/$defs/QueryRangeInputStep/anyOf/0"]},
{"run":0,"category":0,"secret":["no",0,"model"],"personal":["no",10,"model"],"restricted":"no","targets":["method_input:query_range#/methods/query_range/args/$defs/QueryRangeInputStep/anyOf/1"]},
{"run":0,"category":0,"type":[4,1000],"secret":["no",0,"contents"],"personal":["no",0,"contents"],"restricted":"no","targets":["method_input:query_range#/methods/query_range/args/$defs/QueryRangeInputTimeout"]},
{"run":0,"category":0,"type":[4,980],"secret":["no",0,"model"],"personal":["no",0,"model"],"restricted":"no","targets":["method_input:query_range#/methods/query_range/args/$defs/QueryRangeInputTimeout/anyOf/0"]},
{"run":0,"category":0,"type":[4,960],"secret":["no",0,"model"],"personal":["no",0,"model"],"restricted":"no","targets":["method_input:query_range#/methods/query_range/args/$defs/QueryRangeInputTimeout/anyOf/1"]},
{"run":0,"secret":["no",20,"schema"],"personal":["no",10,"schema"],"restricted":"no","targets":["method_input:query_range#/methods/query_range/args/additionalProperties"]},
{"run":0,"category":4,"secret":["no",0,"schema"],"personal":["no",0,"schema"],"restricted":"no","targets":["method_input:query_range#/methods/query_range/args/properties/cost"]},
{"run":0,"category":0,"type":[0,1000],"secret":["no",0,"contents"],"personal":["no",0,"contents"],"restricted":"no","targets":["method_input:query_range#/methods/query_range/args/properties/end"]},
{"run":0,"category":1,"type":[1,860],"secret":["no",0,"model"],"personal":["no",0,"model"],"restricted":"no","targets":["method_input:query_range#/methods/query_range/args/properties/limit"]},
{"run":0,"category":0,"type":[4,1000],"secret":["no",0,"contents"],"personal":["no",0,"contents"],"restricted":"no","targets":["method_input:query_range#/methods/query_range/args/properties/lookback_delta"]},
{"run":0,"category":0,"type":[4,990],"secret":["no",0,"contents"],"personal":["no",0,"contents"],"restricted":"no","targets":["method_input:query_range#/methods/query_range/args/properties/lookback_delta/anyOf/0"]},
{"run":0,"category":0,"type":[4,750],"secret":["no",0,"schema"],"personal":["no",0,"schema"],"restricted":"no","targets":["method_input:query_range#/methods/query_range/args/properties/lookback_delta/anyOf/1"]},
{"run":0,"category":0,"type":[4,1000],"secret":["no",0,"contents"],"personal":["no",0,"contents"],"restricted":"no","targets":["method_input:query_range#/methods/query_range/args/properties/max_query_duration"]},
{"run":0,"category":0,"type":[4,990],"secret":["no",0,"contents"],"personal":["no",0,"contents"],"restricted":"no","targets":["method_input:query_range#/methods/query_range/args/properties/max_query_duration/anyOf/0"]},
{"run":0,"category":0,"type":[4,820],"secret":["no",0,"schema"],"personal":["no",0,"schema"],"restricted":"no","targets":["method_input:query_range#/methods/query_range/args/properties/max_query_duration/anyOf/1"]},
{"run":0,"category":1,"type":[1,860],"secret":["no",0,"model"],"personal":["no",0,"model"],"restricted":"no","targets":["method_input:query_range#/methods/query_range/args/properties/max_samples_read"]},
{"run":0,"category":1,"type":[1,910],"secret":["no",0,"model"],"personal":["no",0,"model"],"restricted":"no","targets":["method_input:query_range#/methods/query_range/args/properties/max_series"]},
{"run":0,"category":2,"type":[2,990],"secret":["no",20,"model"],"personal":["no",20,"model"],"restricted":"yes","reasons":[0],"targets":["method_input:query_range#/methods/query_range/args/properties/query"]},
{"run":0,"category":0,"type":[0,1000],"secret":["no",0,"contents"],"personal":["no",0,"contents"],"restricted":"no","targets":["method_input:query_range#/methods/query_range/args/properties/start"]},
{"run":0,"category":4,"type":[5,1000],"secret":["no",0,"model"],"personal":["no",0,"model"],"restricted":"no","targets":["method_input:query_range#/methods/query_range/args/properties/stats"]},
{"run":0,"category":0,"type":[4,1000],"secret":["unresolved",0,"contents"],"personal":["unresolved",0,"contents"],"restricted":"unresolved","targets":["method_input:query_range#/methods/query_range/args/properties/step"]},
{"run":0,"category":0,"type":[4,1000],"secret":["no",0,"contents"],"personal":["no",0,"contents"],"restricted":"no","targets":["method_input:query_range#/methods/query_range/args/properties/timeout"]},
{"run":0,"category":0,"type":[4,990],"secret":["no",0,"contents"],"personal":["no",0,"contents"],"restricted":"no","targets":["method_input:query_range#/methods/query_range/args/properties/timeout/anyOf/0"]},
{"run":0,"category":0,"type":[4,790],"secret":["no",0,"schema"],"personal":["no",0,"schema"],"restricted":"no","targets":["method_input:query_range#/methods/query_range/args/properties/timeout/anyOf/1"]},
{"run":0,"secret":["no",10,"contents"],"personal":["no",10,"contents"],"restricted":"yes","reasons":[0],"targets":["method_input:rules#/methods/rules/args"]},
{"run":0,"secret":["no",30,"schema"],"personal":["no",20,"schema"],"restricted":"no","targets":["method_input:rules#/methods/rules/args/additionalProperties"]},
{"run":0,"category":4,"secret":["no",0,"model"],"personal":["no",0,"model"],"restricted":"unresolved","targets":["method_input:rules#/methods/rules/args/properties/exclude_alerts"]},
{"run":0,"category":5,"type":[6,880],"secret":["no",10,"contents"],"personal":["no",10,"contents"],"restricted":"no","targets":["method_input:rules#/methods/rules/args/properties/file[]"]},
{"run":0,"category":5,"secret":["no",50,"model"],"personal":["no",20,"model"],"restricted":"no","targets":["method_input:rules#/methods/rules/args/properties/file[]/items"]},
{"run":0,"category":1,"type":[1,940],"secret":["no",0,"model"],"personal":["no",0,"model"],"restricted":"no","targets":["method_input:rules#/methods/rules/args/properties/group_limit"]},
{"run":0,"category":3,"type":[7,1000],"secret":["no",10,"model"],"personal":["no",10,"model"],"restricted":"no","targets":["method_input:rules#/methods/rules/args/properties/group_next_token"]},
{"run":0,"category":2,"type":[2,980],"secret":["no",0,"contents"],"personal":["no",10,"contents"],"restricted":"yes","reasons":[0],"targets":["method_input:rules#/methods/rules/args/properties/match[]"]},
{"run":0,"category":2,"type":[2,880],"secret":["no",10,"model"],"personal":["no",10,"model"],"restricted":"yes","reasons":[0],"targets":["method_input:rules#/methods/rules/args/properties/match[]/items"]},
{"run":0,"category":3,"type":[3,980],"secret":["unresolved",0,"contents"],"personal":["unresolved",0,"contents"],"restricted":"unresolved","targets":["method_input:rules#/methods/rules/args/properties/rule_group[]"]},
{"run":0,"category":6,"secret":["no",20,"model"],"personal":["no",20,"model"],"restricted":"unresolved","targets":["method_input:rules#/methods/rules/args/properties/rule_group[]/items"]},
{"run":0,"category":3,"type":[3,940],"secret":["no",0,"contents"],"personal":["no",10,"contents"],"restricted":"no","targets":["method_input:rules#/methods/rules/args/properties/rule_name[]"]},
{"run":0,"category":3,"type":[3,760],"secret":["no",10,"model"],"personal":["no",10,"model"],"restricted":"no","targets":["method_input:rules#/methods/rules/args/properties/rule_name[]/items"]},
{"run":0,"category":4,"type":[5,1000],"secret":["no",0,"model"],"personal":["no",0,"model"],"restricted":"no","targets":["method_input:rules#/methods/rules/args/properties/type"]},
{"run":0,"secret":["no",10,"contents"],"personal":["no",10,"contents"],"restricted":"no","targets":["method_input:runtime_info#/methods/runtime_info/args"]},
{"run":0,"secret":["no",20,"schema"],"personal":["no",20,"schema"],"restricted":"no","targets":["method_input:runtime_info#/methods/runtime_info/args/additionalProperties"]},
{"run":0,"secret":["no",20,"contents"],"personal":["no",10,"contents"],"restricted":"no","targets":["method_input:scrape_pools#/methods/scrape_pools/args"]},
{"run":0,"secret":["no",20,"schema"],"personal":["no",10,"schema"],"restricted":"no","targets":["method_input:scrape_pools#/methods/scrape_pools/args/additionalProperties"]},
{"run":0,"secret":["no",10,"contents"],"personal":["no",10,"contents"],"restricted":"yes","reasons":[0],"targets":["method_input:series#/methods/series/args"]},
{"run":0,"category":0,"type":[0,1000],"secret":["no",0,"contents"],"personal":["no",0,"contents"],"restricted":"no","targets":["method_input:series#/methods/series/args/$defs/SeriesInputEnd"]},
{"run":0,"category":0,"type":[0,850],"secret":["no",0,"model"],"personal":["no",10,"model"],"restricted":"no","targets":["method_input:series#/methods/series/args/$defs/SeriesInputEnd/anyOf/0"]},
{"run":0,"category":0,"type":[0,880],"secret":["no",0,"model"],"personal":["no",10,"model"],"restricted":"no","targets":["method_input:series#/methods/series/args/$defs/SeriesInputEnd/anyOf/1"]},
{"run":0,"category":0,"type":[0,1000],"secret":["unresolved",0,"contents"],"personal":["unresolved",0,"contents"],"restricted":"unresolved","targets":["method_input:series#/methods/series/args/$defs/SeriesInputStart"]},
{"run":0,"category":0,"secret":["no",10,"model"],"personal":["no",20,"model"],"restricted":"unresolved","targets":["method_input:series#/methods/series/args/$defs/SeriesInputStart/anyOf/0"]},
{"run":0,"category":0,"secret":["no",0,"model"],"personal":["no",10,"model"],"restricted":"no","targets":["method_input:series#/methods/series/args/$defs/SeriesInputStart/anyOf/1"]},
{"run":0,"secret":["no",10,"schema"],"personal":["no",20,"schema"],"restricted":"no","targets":["method_input:series#/methods/series/args/additionalProperties"]},
{"run":0,"category":0,"type":[0,1000],"secret":["no",0,"contents"],"personal":["no",0,"contents"],"restricted":"no","targets":["method_input:series#/methods/series/args/properties/end"]},
{"run":0,"category":0,"type":[0,960],"secret":["no",0,"contents"],"personal":["no",10,"contents"],"restricted":"no","targets":["method_input:series#/methods/series/args/properties/end/anyOf/0"]},
{"run":0,"category":0,"type":[0,740],"secret":["no",0,"schema"],"personal":["no",0,"schema"],"restricted":"no","targets":["method_input:series#/methods/series/args/properties/end/anyOf/1"]},
{"run":0,"category":1,"type":[1,850],"secret":["no",0,"model"],"personal":["no",0,"model"],"restricted":"no","targets":["method_input:series#/methods/series/args/properties/limit"]},
{"run":0,"category":2,"type":[2,1000],"secret":["no",10,"contents"],"personal":["no",10,"contents"],"restricted":"yes","reasons":[0],"targets":["method_input:series#/methods/series/args/properties/match[]"]},
{"run":0,"category":2,"type":[2,990],"secret":["no",10,"model"],"personal":["no",10,"model"],"restricted":"yes","reasons":[0],"targets":["method_input:series#/methods/series/args/properties/match[]/items"]},
{"run":0,"category":0,"type":[0,1000],"secret":["unresolved",0,"contents"],"personal":["unresolved",0,"contents"],"restricted":"unresolved","targets":["method_input:series#/methods/series/args/properties/start"]},
{"run":0,"secret":["unresolved",0,"contents"],"personal":["unresolved",10,"contents"],"restricted":"unresolved","targets":["method_input:series#/methods/series/args/properties/start/anyOf/0"]},
{"run":0,"category":0,"secret":["no",0,"schema"],"personal":["no",0,"schema"],"restricted":"no","targets":["method_input:series#/methods/series/args/properties/start/anyOf/1"]},
{"run":0,"secret":["no",10,"contents"],"personal":["no",10,"contents"],"restricted":"no","targets":["method_input:targets#/methods/targets/args"]},
{"run":0,"secret":["no",70,"schema"],"personal":["no",20,"schema"],"restricted":"no","targets":["method_input:targets#/methods/targets/args/additionalProperties"]},
{"run":0,"category":3,"type":[3,970],"secret":["no",0,"model"],"personal":["no",0,"model"],"restricted":"no","targets":["method_input:targets#/methods/targets/args/properties/scrapePool"]},
{"run":0,"category":4,"type":[5,940],"secret":["no",0,"model"],"personal":["no",0,"model"],"restricted":"no","targets":["method_input:targets#/methods/targets/args/properties/state"]},
{"run":0,"secret":["no",10,"contents"],"personal":["no",10,"contents"],"restricted":"no","targets":["method_input:tsdb_status#/methods/tsdb_status/args"]},
{"run":0,"secret":["no",10,"schema"],"personal":["no",10,"schema"],"restricted":"no","targets":["method_input:tsdb_status#/methods/tsdb_status/args/additionalProperties"]},
{"run":0,"category":1,"type":[1,920],"secret":["no",0,"model"],"personal":["no",0,"model"],"restricted":"no","targets":["method_input:tsdb_status#/methods/tsdb_status/args/properties/limit"]},
{"run":0,"secret":["unresolved",10,"contents"],"personal":["unresolved",30,"contents"],"restricted":"unresolved","targets":["method_result:alerts#/methods/alerts/returns"]},
{"run":0,"secret":["unresolved",10,"contents"],"personal":["unresolved",10,"contents"],"restricted":"unresolved","targets":["method_result:alerts#/methods/alerts/returns/$defs/Alert"]},
{"run":0,"secret":["no",30,"schema"],"personal":["no",40,"schema"],"restricted":"no","targets":["method_result:alerts#/methods/alerts/returns/$defs/Alert/additionalProperties"]},
{"run":0,"category":0,"type":[0,1000],"secret":["no",0,"model"],"personal":["no",0,"model"],"restricted":"no","targets":["method_result:alerts#/methods/alerts/returns/$defs/Alert/properties/activeAt"]},
{"run":0,"secret":["unresolved",30,"contents"],"personal":["unresolved",60,"contents"],"restricted":"unresolved","targets":["method_result:alerts#/methods/alerts/returns/$defs/Alert/properties/annotations"]},
{"run":0,"category":0,"type":[0,980],"secret":["no",0,"model"],"personal":["no",0,"model"],"restricted":"no","targets":["method_result:alerts#/methods/alerts/returns/$defs/Alert/properties/keepFiringSince"]},
{"run":0,"secret":["unresolved",10,"contents"],"personal":["unresolved",60,"contents"],"restricted":"unresolved","targets":["method_result:alerts#/methods/alerts/returns/$defs/Alert/properties/labels"]},
{"run":0,"category":4,"secret":["no",0,"model"],"personal":["no",0,"model"],"restricted":"no","targets":["method_result:alerts#/methods/alerts/returns/$defs/Alert/properties/state"]},
{"run":0,"category":7,"secret":["no",10,"model"],"personal":["no",10,"model"],"restricted":"no","targets":["method_result:alerts#/methods/alerts/returns/$defs/Alert/properties/value"]},
{"run":0,"secret":["unresolved",0,"contents"],"personal":["unresolved",20,"contents"],"restricted":"unresolved","targets":["method_result:alerts#/methods/alerts/returns/$defs/AlertDiscovery"]},
{"run":0,"secret":["no",20,"schema"],"personal":["no",30,"schema"],"restricted":"no","targets":["method_result:alerts#/methods/alerts/returns/$defs/AlertDiscovery/additionalProperties"]},
{"run":0,"secret":["unresolved",10,"contents"],"personal":["unresolved",20,"contents"],"restricted":"unresolved","targets":["method_result:alerts#/methods/alerts/returns/$defs/AlertDiscovery/properties/alerts"]},
{"run":0,"secret":["unresolved",10,"contents"],"personal":["unresolved",10,"contents"],"restricted":"unresolved","targets":["method_result:alerts#/methods/alerts/returns/$defs/AlertDiscovery/properties/alerts/items"]},
{"run":0,"secret":["unresolved",10,"contents"],"personal":["unresolved",10,"contents"],"restricted":"unresolved","targets":["method_result:alerts#/methods/alerts/returns/$defs/AlertsOutputBody"]},
{"run":0,"secret":["no",30,"schema"],"personal":["no",30,"schema"],"restricted":"no","targets":["method_result:alerts#/methods/alerts/returns/$defs/AlertsOutputBody/additionalProperties"]},
{"run":0,"secret":["unresolved",20,"contents"],"personal":["unresolved",10,"contents"],"restricted":"unresolved","targets":["method_result:alerts#/methods/alerts/returns/$defs/AlertsOutputBody/properties/data"]},
{"run":0,"secret":["no",10,"contents"],"personal":["no",20,"contents"],"restricted":"no","targets":["method_result:alerts#/methods/alerts/returns/$defs/AlertsOutputBody/properties/infos"]},
{"run":0,"category":8,"secret":["no",10,"model"],"personal":["no",20,"model"],"restricted":"no","targets":["method_result:alerts#/methods/alerts/returns/$defs/AlertsOutputBody/properties/infos/items"]},
{"run":0,"category":4,"type":[5,700],"secret":["no",0,"contents"],"personal":["no",0,"contents"],"restricted":"no","targets":["method_result:alerts#/methods/alerts/returns/$defs/AlertsOutputBody/properties/status"]},
{"run":0,"category":8,"secret":["no",10,"contents"],"personal":["no",10,"contents"],"restricted":"no","targets":["method_result:alerts#/methods/alerts/returns/$defs/AlertsOutputBody/properties/warnings"]},
{"run":0,"category":8,"type":[8,710],"secret":["no",10,"model"],"personal":["no",10,"model"],"restricted":"no","targets":["method_result:alerts#/methods/alerts/returns/$defs/AlertsOutputBody/properties/warnings/items"]},
{"run":0,"category":4,"type":[5,720],"secret":["no",0,"model"],"personal":["no",0,"model"],"restricted":"no","targets":["method_result:alerts#/methods/alerts/returns/$defs/AlertsOutputBodyStatus"]},
{"run":0,"secret":["unresolved",10,"contents"],"personal":["unresolved",50,"contents"],"restricted":"unresolved","targets":["method_result:alerts#/methods/alerts/returns/$defs/Labels","method_result:query#/methods/query/returns/$defs/Labels","method_result:query_range#/methods/query_range/returns/$defs/Labels","method_result:series#/methods/series/returns/$defs/Labels","method_result:targets#/methods/targets/returns/$defs/Labels"]},
{"run":0,"category":8,"secret":["no",20,"model"],"personal":["no",40,"model"],"restricted":"unresolved","targets":["method_result:alerts#/methods/alerts/returns/$defs/Labels/additionalProperties","method_result:query#/methods/query/returns/$defs/Labels/additionalProperties","method_result:query_range#/methods/query_range/returns/$defs/Labels/additionalProperties","method_result:series#/methods/series/returns/$defs/Labels/additionalProperties","method_result:targets#/methods/targets/returns/$defs/Labels/additionalProperties"]},
{"run":0,"secret":["no",10,"contents"],"personal":["yes",10,"contents"],"restricted":"yes","reasons":[1],"targets":["method_result:build_info#/methods/build_info/returns"]},
{"run":0,"secret":["no",0,"contents"],"personal":["yes",0,"contents"],"restricted":"yes","reasons":[1],"targets":["method_result:build_info#/methods/build_info/returns/$defs/PrometheusVersion"]},
{"run":0,"secret":["no",10,"schema"],"personal":["no",10,"schema"],"restricted":"no","targets":["method_result:build_info#/methods/build_info/returns/$defs/PrometheusVersion/additionalProperties"]},
{"run":0,"category":9,"type":[9,1000],"secret":["no",0,"model"],"personal":["no",10,"model"],"restricted":"no","targets":["method_result:build_info#/methods/build_info/returns/$defs/PrometheusVersion/properties/branch"]},
{"run":0,"category":0,"secret":["no",0,"model"],"personal":["no",10,"model"],"restricted":"no","targets":["method_result:build_info#/methods/build_info/returns/$defs/PrometheusVersion/properties/buildDate"]},
{"run":0,"category":3,"type":[10,730],"secret":["no",10,"panel"],"personal":["yes",850,"panel"],"restricted":"yes","reasons":[1],"targets":["method_result:build_info#/methods/build_info/returns/$defs/PrometheusVersion/properties/buildUser"]},
{"run":0,"category":3,"type":[11,990],"secret":["no",10,"model"],"personal":["no",0,"model"],"restricted":"no","targets":["method_result:build_info#/methods/build_info/returns/$defs/PrometheusVersion/properties/goVersion"]},
{"run":0,"category":9,"secret":["no",0,"model"],"personal":["no",10,"model"],"restricted":"no","targets":["method_result:build_info#/methods/build_info/returns/$defs/PrometheusVersion/properties/revision"]},
{"run":0,"category":3,"type":[11,1000],"secret":["no",0,"model"],"personal":["no",0,"model"],"restricted":"no","targets":["method_result:build_info#/methods/build_info/returns/$defs/PrometheusVersion/properties/version"]},
{"run":0,"secret":["no",10,"contents"],"personal":["yes",0,"contents"],"restricted":"yes","reasons":[1],"targets":["method_result:build_info#/methods/build_info/returns/$defs/StatusBuildInfoOutputBody"]},
{"run":0,"secret":["no",20,"schema"],"personal":["no",20,"schema"],"restricted":"no","targets":["method_result:build_info#/methods/build_info/returns/$defs/StatusBuildInfoOutputBody/additionalProperties"]},
{"run":0,"secret":["no",0,"contents"],"personal":["yes",0,"contents"],"restricted":"yes","reasons":[1],"targets":["method_result:build_info#/methods/build_info/returns/$defs/StatusBuildInfoOutputBody/properties/data"]},
{"run":0,"secret":["no",10,"contents"],"personal":["no",10,"contents"],"restricted":"no","targets":["method_result:build_info#/methods/build_info/returns/$defs/StatusBuildInfoOutputBody/properties/infos"]},
{"run":0,"category":8,"secret":["no",10,"model"],"personal":["no",20,"model"],"restricted":"no","targets":["method_result:build_info#/methods/build_info/returns/$defs/StatusBuildInfoOutputBody/properties/infos/items"]},
{"run":0,"category":4,"type":[5,760],"secret":["no",0,"contents"],"personal":["no",0,"contents"],"restricted":"no","targets":["method_result:build_info#/methods/build_info/returns/$defs/StatusBuildInfoOutputBody/properties/status"]},
{"run":0,"secret":["no",0,"contents"],"personal":["no",10,"contents"],"restricted":"no","targets":["method_result:build_info#/methods/build_info/returns/$defs/StatusBuildInfoOutputBody/properties/warnings"]},
{"run":0,"category":8,"secret":["no",10,"model"],"personal":["no",10,"model"],"restricted":"no","targets":["method_result:build_info#/methods/build_info/returns/$defs/StatusBuildInfoOutputBody/properties/warnings/items"]},
{"run":0,"category":4,"secret":["no",0,"model"],"personal":["no",0,"model"],"restricted":"no","targets":["method_result:build_info#/methods/build_info/returns/$defs/StatusBuildInfoOutputBodyStatus"]},
{"run":0,"secret":["unresolved",10,"contents"],"personal":["unresolved",30,"contents"],"restricted":"unresolved","targets":["method_result:label_values#/methods/label_values/returns"]},
{"run":0,"secret":["unresolved",10,"contents"],"personal":["unresolved",10,"contents"],"restricted":"unresolved","targets":["method_result:label_values#/methods/label_values/returns/$defs/LabelValuesOutputBody"]},
{"run":0,"secret":["no",10,"schema"],"personal":["no",10,"schema"],"restricted":"no","targets":["method_result:label_values#/methods/label_values/returns/$defs/LabelValuesOutputBody/additionalProperties"]},
{"run":0,"category":4,"type":[12,810],"secret":["no",10,"contents"],"personal":["no",20,"contents"],"restricted":"no","targets":["method_result:label_values#/methods/label_values/returns/$defs/LabelValuesOutputBody/properties/data"]},
{"run":0,"category":4,"secret":["no",10,"model"],"personal":["no",20,"model"],"restricted":"no","targets":["method_result:label_values#/methods/label_values/returns/$defs/LabelValuesOutputBody/properties/data/items"]},
{"run":0,"secret":["no",10,"contents"],"personal":["no",10,"contents"],"restricted":"no","targets":["method_result:label_values#/methods/label_values/returns/$defs/LabelValuesOutputBody/properties/infos"]},
{"run":0,"category":8,"secret":["no",10,"model"],"personal":["no",20,"model"],"restricted":"no","targets":["method_result:label_values#/methods/label_values/returns/$defs/LabelValuesOutputBody/properties/infos/items"]},
{"run":0,"category":4,"type":[5,830],"secret":["no",0,"contents"],"personal":["no",0,"contents"],"restricted":"no","targets":["method_result:label_values#/methods/label_values/returns/$defs/LabelValuesOutputBody/properties/status"]},
{"run":0,"category":8,"secret":["unresolved",10,"contents"],"personal":["unresolved",10,"contents"],"restricted":"unresolved","targets":["method_result:label_values#/methods/label_values/returns/$defs/LabelValuesOutputBody/properties/warnings"]},
{"run":0,"category":8,"secret":["no",10,"model"],"personal":["no",10,"model"],"restricted":"no","targets":["method_result:label_values#/methods/label_values/returns/$defs/LabelValuesOutputBody/properties/warnings/items"]},
{"run":0,"category":4,"secret":["no",0,"model"],"personal":["no",0,"model"],"restricted":"no","targets":["method_result:label_values#/methods/label_values/returns/$defs/LabelValuesOutputBodyStatus"]},
{"run":0,"secret":["unresolved",10,"contents"],"personal":["unresolved",20,"contents"],"restricted":"unresolved","targets":["method_result:labels#/methods/labels/returns"]},
{"run":0,"secret":["unresolved",10,"contents"],"personal":["unresolved",10,"contents"],"restricted":"unresolved","targets":["method_result:labels#/methods/labels/returns/$defs/LabelsOutputBody"]},
{"run":0,"secret":["no",10,"schema"],"personal":["no",20,"schema"],"restricted":"no","targets":["method_result:labels#/methods/labels/returns/$defs/LabelsOutputBody/additionalProperties"]},
{"run":0,"secret":["no",10,"contents"],"personal":["no",10,"contents"],"restricted":"no","targets":["method_result:labels#/methods/labels/returns/$defs/LabelsOutputBody/properties/data"]},
{"run":0,"category":4,"secret":["no",10,"model"],"personal":["no",20,"model"],"restricted":"no","targets":["method_result:labels#/methods/labels/returns/$defs/LabelsOutputBody/properties/data/items"]},
{"run":0,"secret":["no",10,"contents"],"personal":["no",10,"contents"],"restricted":"no","targets":["method_result:labels#/methods/labels/returns/$defs/LabelsOutputBody/properties/infos"]},
{"run":0,"category":8,"secret":["no",10,"model"],"personal":["no",40,"model"],"restricted":"no","targets":["method_result:labels#/methods/labels/returns/$defs/LabelsOutputBody/properties/infos/items"]},
{"run":0,"category":4,"type":[5,830],"secret":["no",0,"contents"],"personal":["no",0,"contents"],"restricted":"no","targets":["method_result:labels#/methods/labels/returns/$defs/LabelsOutputBody/properties/status"]},
{"run":0,"category":8,"secret":["unresolved",10,"contents"],"personal":["unresolved",10,"contents"],"restricted":"unresolved","targets":["method_result:labels#/methods/labels/returns/$defs/LabelsOutputBody/properties/warnings"]},
{"run":0,"category":8,"secret":["no",10,"model"],"personal":["no",10,"model"],"restricted":"no","targets":["method_result:labels#/methods/labels/returns/$defs/LabelsOutputBody/properties/warnings/items"]},
{"run":0,"category":4,"secret":["no",0,"model"],"personal":["no",0,"model"],"restricted":"no","targets":["method_result:labels#/methods/labels/returns/$defs/LabelsOutputBodyStatus"]},
{"run":0,"secret":["unresolved",10,"contents"],"personal":["unresolved",10,"contents"],"restricted":"unresolved","targets":["method_result:metadata#/methods/metadata/returns"]},
{"run":0,"secret":["no",10,"contents"],"personal":["no",10,"contents"],"restricted":"no","targets":["method_result:metadata#/methods/metadata/returns/$defs/Metadata"]},
{"run":0,"secret":["no",40,"schema"],"personal":["no",20,"schema"],"restricted":"no","targets":["method_result:metadata#/methods/metadata/returns/$defs/Metadata/additionalProperties"]},
{"run":0,"category":8,"type":[8,910],"secret":["no",0,"model"],"personal":["no",10,"model"],"restricted":"no","targets":["method_result:metadata#/methods/metadata/returns/$defs/Metadata/properties/help"]},
{"run":0,"category":4,"type":[5,990],"secret":["no",0,"model"],"personal":["no",0,"model"],"restricted":"no","targets":["method_result:metadata#/methods/metadata/returns/$defs/Metadata/properties/type"]},
{"run":0,"category":7,"secret":["no",0,"model"],"personal":["no",0,"model"],"restricted":"no","targets":["method_result:metadata#/methods/metadata/returns/$defs/Metadata/properties/unit"]},
{"run":0,"secret":["unresolved",10,"contents"],"personal":["unresolved",10,"contents"],"restricted":"unresolved","targets":["method_result:metadata#/methods/metadata/returns/$defs/MetadataOutputBody"]},
{"run":0,"secret":["no",30,"schema"],"personal":["no",20,"schema"],"restricted":"no","targets":["method_result:metadata#/methods/metadata/returns/$defs/MetadataOutputBody/additionalProperties"]},
{"run":0,"secret":["unresolved",10,"contents"],"personal":["unresolved",10,"contents"],"restricted":"unresolved","targets":["method_result:metadata#/methods/metadata/returns/$defs/MetadataOutputBody/properties/data"]},
{"run":0,"secret":["unresolved",30,"contents"],"personal":["unresolved",20,"contents"],"restricted":"unresolved","targets":["method_result:metadata#/methods/metadata/returns/$defs/MetadataOutputBody/properties/data/additionalProperties"]},
{"run":0,"secret":["no",10,"contents"],"personal":["no",10,"contents"],"restricted":"no","targets":["method_result:metadata#/methods/metadata/returns/$defs/MetadataOutputBody/properties/data/additionalProperties/items"]},
{"run":0,"secret":["no",10,"contents"],"personal":["no",10,"contents"],"restricted":"no","targets":["method_result:metadata#/methods/metadata/returns/$defs/MetadataOutputBody/properties/infos"]},
{"run":0,"category":8,"secret":["no",20,"model"],"personal":["no",30,"model"],"restricted":"no","targets":["method_result:metadata#/methods/metadata/returns/$defs/MetadataOutputBody/properties/infos/items"]},
{"run":0,"category":4,"secret":["no",0,"contents"],"personal":["no",0,"contents"],"restricted":"no","targets":["method_result:metadata#/methods/metadata/returns/$defs/MetadataOutputBody/properties/status"]},
{"run":0,"category":8,"secret":["unresolved",10,"contents"],"personal":["unresolved",10,"contents"],"restricted":"unresolved","targets":["method_result:metadata#/methods/metadata/returns/$defs/MetadataOutputBody/properties/warnings"]},
{"run":0,"category":8,"secret":["no",10,"model"],"personal":["no",10,"model"],"restricted":"no","targets":["method_result:metadata#/methods/metadata/returns/$defs/MetadataOutputBody/properties/warnings/items"]},
{"run":0,"category":5,"secret":["no",0,"model"],"personal":["no",0,"model"],"restricted":"no","targets":["method_result:metadata#/methods/metadata/returns/$defs/MetadataOutputBodyStatus"]},
{"run":0,"secret":["unresolved",20,"contents"],"personal":["unresolved",20,"contents"],"restricted":"unresolved","targets":["method_result:query#/methods/query/returns"]},
{"run":0,"secret":["no",0,"contents"],"personal":["no",0,"contents"],"restricted":"no","targets":["method_result:query#/methods/query/returns/$defs/ActualCost","method_result:query_range#/methods/query_range/returns/$defs/ActualCost"]},
{"run":0,"secret":["no",10,"schema"],"personal":["no",10,"schema"],"restricted":"no","targets":["method_result:query#/methods/query/returns/$defs/ActualCost/additionalProperties","method_result:query_range#/methods/query_range/returns/$defs/ActualCost/additionalProperties"]},
{"run":0,"category":1,"type":[13,920],"secret":["no",0,"model"],"personal":["no",0,"model"],"restricted":"no","targets":["method_result:query#/methods/query/returns/$defs/ActualCost/properties/peakSamples","method_result:query_range#/methods/query_range/returns/$defs/ActualCost/properties/peakSamples"]},
{"run":0,"category":1,"type":[13,1000],"secret":["no",0,"model"],"personal":["no",0,"model"],"restricted":"no","targets":["method_result:query#/methods/query/returns/$defs/ActualCost/properties/samplesRead","method_result:query_range#/methods/query_range/returns/$defs/ActualCost/properties/samplesRead"]},
{"run":0,"category":1,"type":[13,1000],"secret":["no",0,"model"],"personal":["no",0,"model"],"restricted":"no","targets":["method_result:query#/methods/query/returns/$defs/ActualCost/properties/seriesTouched","method_result:query_range#/methods/query_range/returns/$defs/ActualCost/properties/seriesTouched"]},
{"run":0,"secret":["no",0,"contents"],"personal":["no",0,"contents"],"restricted":"no","targets":["method_result:query#/methods/query/returns/$defs/CostEstimate","method_result:query_range#/methods/query_range/returns/$defs/CostEstimate"]},
{"run":0,"secret":["no",10,"schema"],"personal":["no",10,"schema"],"restricted":"no","targets":["method_result:query#/methods/query/returns/$defs/CostEstimate/additionalProperties","method_result:query_range#/methods/query_range/returns/$defs/CostEstimate/additionalProperties"]},
{"run":0,"category":1,"type":[13,1000],"secret":["no",0,"model"],"personal":["no",0,"model"],"restricted":"no","targets":["method_result:query#/methods/query/returns/$defs/CostEstimate/properties/samplesRead","method_result:query_range#/methods/query_range/returns/$defs/CostEstimate/properties/samplesRead"]},
{"run":0,"category":1,"type":[13,1000],"secret":["no",0,"model"],"personal":["no",0,"model"],"restricted":"no","targets":["method_result:query#/methods/query/returns/$defs/CostEstimate/properties/seriesTouched","method_result:query_range#/methods/query_range/returns/$defs/CostEstimate/properties/seriesTouched"]},
{"run":0,"secret":["unresolved",0,"contents"],"personal":["unresolved",10,"contents"],"restricted":"unresolved","targets":["method_result:query#/methods/query/returns/$defs/FloatSample","method_result:query_range#/methods/query_range/returns/$defs/FloatSample"]},
{"run":0,"secret":["no",10,"schema"],"personal":["no",20,"schema"],"restricted":"no","targets":["method_result:query#/methods/query/returns/$defs/FloatSample/additionalProperties","method_result:query_range#/methods/query_range/returns/$defs/FloatSample/additionalProperties"]},
{"run":0,"secret":["unresolved",10,"contents"],"personal":["unresolved",30,"contents"],"restricted":"unresolved","targets":["method_result:query#/methods/query/returns/$defs/FloatSample/properties/metric","method_result:query_range#/methods/query_range/returns/$defs/FloatSample/properties/metric"]},
{"run":0,"secret":["no",0,"contents"],"personal":["no",10,"contents"],"restricted":"no","targets":["method_result:query#/methods/query/returns/$defs/FloatSample/properties/value","method_result:query_range#/methods/query_range/returns/$defs/FloatSample/properties/value"]},
{"run":0,"secret":["no",10,"contents"],"personal":["no",10,"contents"],"restricted":"no","targets":["method_result:query#/methods/query/returns/$defs/FloatSample/properties/value/items","method_result:query_range#/methods/query_range/returns/$defs/FloatSample/properties/value/items"]},
{"run":0,"secret":["no",0,"contents"],"personal":["no",10,"contents"],"restricted":"no","targets":["method_result:query#/methods/query/returns/$defs/FloatSampleValueItem","method_result:query_range#/methods/query_range/returns/$defs/FloatSampleValueItem"]},
{"run":0,"category":10,"type":[14,940],"secret":["no",0,"model"],"personal":["no",0,"model"],"restricted":"no","targets":["method_result:query#/methods/query/returns/$defs/FloatSampleValueItem/anyOf/0","method_result:query_range#/methods/query_range/returns/$defs/FloatSampleValueItem/anyOf/0"]},
{"run":0,"category":10,"secret":["no",10,"model"],"personal":["no",30,"model"],"restricted":"no","targets":["method_result:query#/methods/query/returns/$defs/FloatSampleValueItem/anyOf/1","method_result:query_range#/methods/query_range/returns/$defs/FloatSampleValueItem/anyOf/1"]},
{"run":0,"secret":["unresolved",10,"contents"],"personal":["unresolved",10,"contents"],"restricted":"unresolved","targets":["method_result:query#/methods/query/returns/$defs/FloatSeries","method_result:query_range#/methods/query_range/returns/$defs/FloatSeries"]},
{"run":0,"secret":["no",10,"schema"],"personal":["no",10,"schema"],"restricted":"no","targets":["method_result:query#/methods/query/returns/$defs/FloatSeries/additionalProperties","method_result:query_range#/methods/query_range/returns/$defs/FloatSeries/additionalProperties"]},
{"run":0,"secret":["unresolved",10,"contents"],"personal":["unresolved",30,"contents"],"restricted":"unresolved","targets":["method_result:query#/methods/query/returns/$defs/FloatSeries/properties/metric","method_result:query_range#/methods/query_range/returns/$defs/FloatSeries/properties/metric"]},
{"run":0,"secret":["no",0,"contents"],"personal":["no",10,"contents"],"restricted":"no","targets":["method_result:query#/methods/query/returns/$defs/FloatSeries/properties/values","method_result:query_range#/methods/query_range/returns/$defs/FloatSeries/properties/values"]},
{"run":0,"category":10,"type":[14,820],"secret":["no",0,"contents"],"personal":["no",10,"contents"],"restricted":"no","targets":["method_result:query#/methods/query/returns/$defs/FloatSeries/properties/values/items","method_result:query_range#/methods/query_range/returns/$defs/FloatSeries/properties/values/items"]},
{"run":0,"secret":["no",0,"contents"],"personal":["no",0,"contents"],"restricted":"no","targets":["method_result:query#/methods/query/returns/$defs/FloatSeries/properties/values/items/items","method_result:query_range#/methods/query_range/returns/$defs/FloatSeries/properties/values/items/items"]},
{"run":0,"secret":["no",0,"contents"],"personal":["no",10,"contents"],"restricted":"no","targets":["method_result:query#/methods/query/returns/$defs/FloatSeriesValuesItemItem","method_result:query_range#/methods/query_range/returns/$defs/FloatSeriesValuesItemItem"]},
{"run":0,"category":10,"type":[14,910],"secret":["no",0,"model"],"personal":["no",0,"model"],"restricted":"no","targets":["method_result:query#/methods/query/returns/$defs/FloatSeriesValuesItemItem/anyOf/0","method_result:query_range#/methods/query_range/returns/$defs/FloatSeriesValuesItemItem/anyOf/0"]},
{"run":0,"category":10,"secret":["no",10,"model"],"personal":["no",20,"model"],"restricted":"no","targets":["method_result:query#/methods/query/returns/$defs/FloatSeriesValuesItemItem/anyOf/1","method_result:query_range#/methods/query_range/returns/$defs/FloatSeriesValuesItemItem/anyOf/1"]},
{"run":0,"secret":["unresolved",0,"contents"],"personal":["unresolved",10,"contents"],"restricted":"unresolved","targets":["method_result:query#/methods/query/returns/$defs/HistogramSample","method_result:query_range#/methods/query_range/returns/$defs/HistogramSample"]},
{"run":0,"secret":["no",10,"schema"],"personal":["no",10,"schema"],"restricted":"no","targets":["method_result:query#/methods/query/returns/$defs/HistogramSample/additionalProperties","method_result:query_range#/methods/query_range/returns/$defs/HistogramSample/additionalProperties"]},
{"run":0,"secret":["no",0,"contents"],"personal":["no",10,"contents"],"restricted":"no","targets":["method_result:query#/methods/query/returns/$defs/HistogramSample/properties/histogram","method_result:query_range#/methods/query_range/returns/$defs/HistogramSample/properties/histogram"]},
{"run":0,"secret":["no",0,"contents"],"personal":["no",10,"contents"],"restricted":"no","targets":["method_result:query#/methods/query/returns/$defs/HistogramSample/properties/histogram/items","method_result:query_range#/methods/query_range/returns/$defs/HistogramSample/properties/histogram/items"]},
{"run":0,"secret":["unresolved",10,"contents"],"personal":["unresolved",30,"contents"],"restricted":"unresolved","targets":["method_result:query#/methods/query/returns/$defs/HistogramSample/properties/metric","method_result:query_range#/methods/query_range/returns/$defs/HistogramSample/properties/metric"]},
{"run":0,"secret":["no",0,"contents"],"personal":["no",0,"contents"],"restricted":"no","targets":["method_result:query#/methods/query/returns/$defs/HistogramSampleHistogramItem","method_result:query_range#/methods/query_range/returns/$defs/HistogramSampleHistogramItem"]},
{"run":0,"category":10,"secret":["no",0,"model"],"personal":["no",10,"model"],"restricted":"no","targets":["method_result:query#/methods/query/returns/$defs/HistogramSampleHistogramItem/anyOf/0","method_result:query_range#/methods/query_range/returns/$defs/HistogramSampleHistogramItem/anyOf/0"]},
{"run":0,"secret":["no",0,"contents"],"personal":["no",10,"contents"],"restricted":"no","targets":["method_result:query#/methods/query/returns/$defs/HistogramSampleHistogramItem/anyOf/1","method_result:query_range#/methods/query_range/returns/$defs/HistogramSampleHistogramItem/anyOf/1"]},
{"run":0,"secret":["unresolved",0,"contents"],"personal":["unresolved",10,"contents"],"restricted":"unresolved","targets":["method_result:query#/methods/query/returns/$defs/HistogramSeries","method_result:query_range#/methods/query_range/returns/$defs/HistogramSeries"]},
{"run":0,"secret":["no",10,"schema"],"personal":["no",10,"schema"],"restricted":"no","targets":["method_result:query#/methods/query/returns/$defs/HistogramSeries/additionalProperties","method_result:query_range#/methods/query_range/returns/$defs/HistogramSeries/additionalProperties"]},
{"run":0,"secret":["no",0,"contents"],"personal":["no",10,"contents"],"restricted":"no","targets":["method_result:query#/methods/query/returns/$defs/HistogramSeries/properties/histograms","method_result:query_range#/methods/query_range/returns/$defs/HistogramSeries/properties/histograms"]},
{"run":0,"secret":["no",0,"contents"],"personal":["no",0,"contents"],"restricted":"no","targets":["method_result:query#/methods/query/returns/$defs/HistogramSeries/properties/histograms/items","method_result:query_range#/methods/query_range/returns/$defs/HistogramSeries/properties/histograms/items"]},
{"run":0,"secret":["no",0,"contents"],"personal":["no",0,"contents"],"restricted":"no","targets":["method_result:query#/methods/query/returns/$defs/HistogramSeries/properties/histograms/items/items","method_result:query_range#/methods/query_range/returns/$defs/HistogramSeries/properties/histograms/items/items"]},
{"run":0,"secret":["unresolved",10,"contents"],"personal":["unresolved",20,"contents"],"restricted":"unresolved","targets":["method_result:query#/methods/query/returns/$defs/HistogramSeries/properties/metric","method_result:query_range#/methods/query_range/returns/$defs/HistogramSeries/properties/metric"]},
{"run":0,"secret":["no",0,"contents"],"personal":["no",10,"contents"],"restricted":"no","targets":["method_result:query#/methods/query/returns/$defs/HistogramSeriesHistogramsItemItem","method_result:query_range#/methods/query_range/returns/$defs/HistogramSeriesHistogramsItemItem"]},
{"run":0,"category":10,"type":[14,780],"secret":["no",0,"model"],"personal":["no",0,"model"],"restricted":"no","targets":["method_result:query#/methods/query/returns/$defs/HistogramSeriesHistogramsItemItem/anyOf/0","method_result:query_range#/methods/query_range/returns/$defs/HistogramSeriesHistogramsItemItem/anyOf/0"]},
{"run":0,"secret":["no",0,"contents"],"personal":["no",10,"contents"],"restricted":"no","targets":["method_result:query#/methods/query/returns/$defs/HistogramSeriesHistogramsItemItem/anyOf/1","method_result:query_range#/methods/query_range/returns/$defs/HistogramSeriesHistogramsItemItem/anyOf/1"]},
{"run":0,"secret":["no",0,"contents"],"personal":["no",0,"contents"],"restricted":"no","targets":["method_result:query#/methods/query/returns/$defs/HistogramValue","method_result:query_range#/methods/query_range/returns/$defs/HistogramValue"]},
{"run":0,"secret":["no",10,"schema"],"personal":["no",10,"schema"],"restricted":"no","targets":["method_result:query#/methods/query/returns/$defs/HistogramValue/additionalProperties","method_result:query_range#/methods/query_range/returns/$defs/HistogramValue/additionalProperties"]},
{"run":0,"secret":["no",0,"contents"],"personal":["no",0,"contents"],"restricted":"no","targets":["method_result:query#/methods/query/returns/$defs/HistogramValue/properties/buckets","method_result:query_range#/methods/query_range/returns/$defs/HistogramValue/properties/buckets"]},
{"run":0,"secret":["no",0,"contents"],"personal":["no",10,"contents"],"restricted":"no","targets":["method_result:query#/methods/query/returns/$defs/HistogramValue/properties/buckets/items","method_result:query_range#/methods/query_range/returns/$defs/HistogramValue/properties/buckets/items"]},
{"run":0,"secret":["no",0,"contents"],"personal":["no",0,"contents"],"restricted":"no","targets":["method_result:query#/methods/query/returns/$defs/HistogramValue/properties/buckets/items/items","method_result:query_range#/methods/query_range/returns/$defs/HistogramValue/properties/buckets/items/items"]},
{"run":0,"category":1,"type":[13,1000],"secret":["no",0,"model"],"personal":["no",0,"model"],"restricted":"no","targets":["method_result:query#/methods/query/returns/$defs/HistogramValue/properties/count","method_result:query_range#/methods/query_range/returns/$defs/HistogramValue/properties/count"]},
{"run":0,"category":10,"type":[14,710],"secret":["no",0,"model"],"personal":["no",0,"model"],"restricted":"no","targets":["method_result:query#/methods/query/returns/$defs/HistogramValue/properties/sum","method_result:query_range#/methods/query_range/returns/$defs/HistogramValue/properties/sum"]},
{"run":0,"secret":["no",0,"contents"],"personal":["no",0,"contents"],"restricted":"no","targets":["method_result:query#/methods/query/returns/$defs/HistogramValueBucketsItemItem","method_result:query_range#/methods/query_range/returns/$defs/HistogramValueBucketsItemItem"]},
{"run":0,"category":10,"secret":["no",0,"model"],"personal":["no",10,"model"],"restricted":"no","targets":["method_result:query#/methods/query/returns/$defs/HistogramValueBucketsItemItem/anyOf/0","method_result:query_range#/methods/query_range/returns/$defs/HistogramValueBucketsItemItem/anyOf/0"]},
{"run":0,"category":10,"secret":["no",10,"model"],"personal":["no",20,"model"],"restricted":"no","targets":["method_result:query#/methods/query/returns/$defs/HistogramValueBucketsItemItem/anyOf/1","method_result:query_range#/methods/query_range/returns/$defs/HistogramValueBucketsItemItem/anyOf/1"]},
{"run":0,"secret":["no",0,"contents"],"personal":["no",0,"contents"],"restricted":"no","targets":["method_result:query#/methods/query/returns/$defs/QueryCostComparison","method_result:query_range#/methods/query_range/returns/$defs/QueryCostComparison"]},
{"run":0,"secret":["no",10,"schema"],"personal":["no",20,"schema"],"restricted":"no","targets":["method_result:query#/methods/query/returns/$defs/QueryCostComparison/additionalProperties","method_result:query_range#/methods/query_range/returns/$defs/QueryCostComparison/additionalProperties"]},
{"run":0,"secret":["no",0,"contents"],"personal":["no",10,"contents"],"restricted":"no","targets":["method_result:query#/methods/query/returns/$defs/QueryCostComparison/properties/actual","method_result:query_range#/methods/query_range/returns/$defs/QueryCostComparison/properties/actual"]},
{"run":0,"secret":["no",0,"contents"],"personal":["no",0,"contents"],"restricted":"no","targets":["method_result:query#/methods/query/returns/$defs/QueryCostComparison/properties/estimated","method_result:query_range#/methods/query_range/returns/$defs/QueryCostComparison/properties/estimated"]},
{"run":0,"secret":["unresolved",10,"contents"],"personal":["unresolved",10,"contents"],"restricted":"unresolved","targets":["method_result:query#/methods/query/returns/$defs/QueryData","method_result:query_range#/methods/query_range/returns/$defs/QueryData"]},
{"run":0,"secret":["unresolved",0,"contents"],"personal":["unresolved",10,"contents"],"restricted":"unresolved","targets":["method_result:query#/methods/query/returns/$defs/QueryData/anyOf/0","method_result:query_range#/methods/query_range/returns/$defs/QueryData/anyOf/0"]},
{"run":0,"secret":["unresolved",0,"contents"],"personal":["unresolved",10,"contents"],"restricted":"unresolved","targets":["method_result:query#/methods/query/returns/$defs/QueryData/anyOf/1","method_result:query_range#/methods/query_range/returns/$defs/QueryData/anyOf/1"]},
{"run":0,"secret":["no",10,"contents"],"personal":["no",10,"contents"],"restricted":"no","targets":["method_result:query#/methods/query/returns/$defs/QueryData/anyOf/2","method_result:query_range#/methods/query_range/returns/$defs/QueryData/anyOf/2"]},
{"run":0,"category":8,"type":[15,710],"secret":["no",20,"contents"],"personal":["no",20,"contents"],"restricted":"no","targets":["method_result:query#/methods/query/returns/$defs/QueryData/anyOf/3","method_result:query_range#/methods/query_range/returns/$defs/QueryData/anyOf/3"]},
{"run":0,"secret":["unresolved",0,"contents"],"personal":["unresolved",10,"contents"],"restricted":"unresolved","targets":["method_result:query#/methods/query/returns/$defs/QueryDataMatrix","method_result:query_range#/methods/query_range/returns/$defs/QueryDataMatrix"]},
{"run":0,"secret":["no",10,"schema"],"personal":["no",10,"schema"],"restricted":"no","targets":["method_result:query#/methods/query/returns/$defs/QueryDataMatrix/additionalProperties","method_result:query_range#/methods/query_range/returns/$defs/QueryDataMatrix/additionalProperties"]},
{"run":0,"category":0,"secret":["no",0,"contents"],"personal":["no",0,"contents"],"restricted":"no","targets":["method_result:query#/methods/query/returns/$defs/QueryDataMatrix/properties/cost","method_result:query_range#/methods/query_range/returns/$defs/QueryDataMatrix/properties/cost"]},
{"run":0,"secret":["no",0,"contents"],"personal":["no",10,"contents"],"restricted":"no","targets":["method_result:query#/methods/query/returns/$defs/QueryDataMatrix/properties/cost/anyOf/0","method_result:query_range#/methods/query_range/returns/$defs/QueryDataMatrix/properties/cost/anyOf/0"]},
{"run":0,"category":9,"secret":["no",0,"schema"],"personal":["no",10,"schema"],"restricted":"no","targets":["method_result:query#/methods/query/returns/$defs/QueryDataMatrix/properties/cost/anyOf/1","method_result:query_range#/methods/query_range/returns/$defs/QueryDataMatrix/properties/cost/anyOf/1"]},
{"run":0,"secret":["unresolved",10,"contents"],"personal":["unresolved",20,"contents"],"restricted":"unresolved","targets":["method_result:query#/methods/query/returns/$defs/QueryDataMatrix/properties/result","method_result:query_range#/methods/query_range/returns/$defs/QueryDataMatrix/properties/result"]},
{"run":0,"secret":["unresolved",10,"contents"],"personal":["unresolved",10,"contents"],"restricted":"unresolved","targets":["method_result:query#/methods/query/returns/$defs/QueryDataMatrix/properties/result/items","method_result:query_range#/methods/query_range/returns/$defs/QueryDataMatrix/properties/result/items"]},
{"run":0,"category":4,"type":[5,1000],"secret":["no",0,"contents"],"personal":["no",0,"contents"],"restricted":"no","targets":["method_result:query#/methods/query/returns/$defs/QueryDataMatrix/properties/resultType","method_result:query_range#/methods/query_range/returns/$defs/QueryDataMatrix/properties/resultType"]},
{"run":0,"secret":["no",10,"contents"],"personal":["no",10,"contents"],"restricted":"no","targets":["method_result:query#/methods/query/returns/$defs/QueryDataMatrix/properties/stats","method_result:query_range#/methods/query_range/returns/$defs/QueryDataMatrix/properties/stats"]},
{"run":0,"secret":["no",10,"contents"],"personal":["no",10,"contents"],"restricted":"no","targets":["method_result:query#/methods/query/returns/$defs/QueryDataMatrix/properties/stats/anyOf/0","method_result:query_range#/methods/query_range/returns/$defs/QueryDataMatrix/properties/stats/anyOf/0"]},
{"run":0,"category":9,"secret":["no",0,"schema"],"personal":["no",10,"schema"],"restricted":"no","targets":["method_result:query#/methods/query/returns/$defs/QueryDataMatrix/properties/stats/anyOf/1","method_result:query_range#/methods/query_range/returns/$defs/QueryDataMatrix/properties/stats/anyOf/1"]},
{"run":0,"secret":["unresolved",10,"contents"],"personal":["unresolved",10,"contents"],"restricted":"unresolved","targets":["method_result:query#/methods/query/returns/$defs/QueryDataMatrixResultItem","method_result:query_range#/methods/query_range/returns/$defs/QueryDataMatrixResultItem"]},
{"run":0,"secret":["unresolved",10,"contents"],"personal":["unresolved",10,"contents"],"restricted":"unresolved","targets":["method_result:query#/methods/query/returns/$defs/QueryDataMatrixResultItem/anyOf/0","method_result:query_range#/methods/query_range/returns/$defs/QueryDataMatrixResultItem/anyOf/0"]},
{"run":0,"secret":["unresolved",0,"contents"],"personal":["unresolved",10,"contents"],"restricted":"unresolved","targets":["method_result:query#/methods/query/returns/$defs/QueryDataMatrixResultItem/anyOf/1","method_result:query_range#/methods/query_range/returns/$defs/QueryDataMatrixResultItem/anyOf/1"]},
{"run":0,"category":4,"type":[5,1000],"secret":["no",0,"model"],"personal":["no",10,"model"],"restricted":"no","targets":["method_result:query#/methods/query/returns/$defs/QueryDataMatrixResultType","method_result:query_range#/methods/query_range/returns/$defs/QueryDataMatrixResultType"]},
{"run":0,"secret":["no",0,"contents"],"personal":["no",10,"contents"],"restricted":"no","targets":["method_result:query#/methods/query/returns/$defs/QueryDataScalar","method_result:query_range#/methods/query_range/returns/$defs/QueryDataScalar"]},
{"run":0,"secret":["no",10,"schema"],"personal":["no",10,"schema"],"restricted":"no","targets":["method_result:query#/methods/query/returns/$defs/QueryDataScalar/additionalProperties","method_result:query_range#/methods/query_range/returns/$defs/QueryDataScalar/additionalProperties"]},
{"run":0,"category":0,"secret":["no",0,"contents"],"personal":["no",0,"contents"],"restricted":"no","targets":["method_result:query#/methods/query/returns/$defs/QueryDataScalar/properties/cost","method_result:query_range#/methods/query_range/returns/$defs/QueryDataScalar/properties/cost"]},
{"run":0,"secret":["no",0,"contents"],"personal":["no",10,"contents"],"restricted":"no","targets":["method_result:query#/methods/query/returns/$defs/QueryDataScalar/properties/cost/anyOf/0","method_result:query_range#/methods/query_range/returns/$defs/QueryDataScalar/properties/cost/anyOf/0"]},
{"run":0,"category":4,"secret":["no",0,"schema"],"personal":["no",10,"schema"],"restricted":"no","targets":["method_result:query#/methods/query/returns/$defs/QueryDataScalar/properties/cost/anyOf/1","method_result:query_range#/methods/query_range/returns/$defs/QueryDataScalar/properties/cost/anyOf/1"]},
{"run":0,"category":10,"type":[14,990],"secret":["no",10,"contents"],"personal":["no",20,"contents"],"restricted":"no","targets":["method_result:query#/methods/query/returns/$defs/QueryDataScalar/properties/result","method_result:query_range#/methods/query_range/returns/$defs/QueryDataScalar/properties/result"]},
{"run":0,"secret":["no",10,"contents"],"personal":["no",20,"contents"],"restricted":"no","targets":["method_result:query#/methods/query/returns/$defs/QueryDataScalar/properties/result/items","method_result:query_range#/methods/query_range/returns/$defs/QueryDataScalar/properties/result/items"]},
{"run":0,"category":4,"type":[5,1000],"secret":["no",0,"contents"],"personal":["no",0,"contents"],"restricted":"no","targets":["method_result:query#/methods/query/returns/$defs/QueryDataScalar/properties/resultType","method_result:query_range#/methods/query_range/returns/$defs/QueryDataScalar/properties/resultType"]},
{"run":0,"secret":["no",0,"contents"],"personal":["no",10,"contents"],"restricted":"no","targets":["method_result:query#/methods/query/returns/$defs/QueryDataScalar/properties/stats","method_result:query_range#/methods/query_range/returns/$defs/QueryDataScalar/properties/stats"]},
{"run":0,"secret":["no",0,"contents"],"personal":["no",0,"contents"],"restricted":"no","targets":["method_result:query#/methods/query/returns/$defs/QueryDataScalar/properties/stats/anyOf/0","method_result:query_range#/methods/query_range/returns/$defs/QueryDataScalar/properties/stats/anyOf/0"]},
{"run":0,"secret":["no",10,"schema"],"personal":["no",10,"schema"],"restricted":"no","targets":["method_result:query#/methods/query/returns/$defs/QueryDataScalar/properties/stats/anyOf/1","method_result:query_range#/methods/query_range/returns/$defs/QueryDataScalar/properties/stats/anyOf/1"]},
{"run":0,"secret":["no",0,"contents"],"personal":["no",10,"contents"],"restricted":"no","targets":["method_result:query#/methods/query/returns/$defs/QueryDataScalarResultItem","method_result:query_range#/methods/query_range/returns/$defs/QueryDataScalarResultItem"]},
{"run":0,"category":10,"type":[14,810],"secret":["no",0,"model"],"personal":["no",10,"model"],"restricted":"no","targets":["method_result:query#/methods/query/returns/$defs/QueryDataScalarResultItem/anyOf/0","method_result:query_range#/methods/query_range/returns/$defs/QueryDataScalarResultItem/anyOf/0"]},
{"run":0,"category":10,"secret":["no",20,"model"],"personal":["no",40,"model"],"restricted":"no","targets":["method_result:query#/methods/query/returns/$defs/QueryDataScalarResultItem/anyOf/1","method_result:query_range#/methods/query_range/returns/$defs/QueryDataScalarResultItem/anyOf/1"]},
{"run":0,"category":4,"type":[5,1000],"secret":["no",0,"model"],"personal":["no",0,"model"],"restricted":"no","targets":["method_result:query#/methods/query/returns/$defs/QueryDataScalarResultType","method_result:query_range#/methods/query_range/returns/$defs/QueryDataScalarResultType"]},
{"run":0,"secret":["no",10,"contents"],"personal":["no",20,"contents"],"restricted":"no","targets":["method_result:query#/methods/query/returns/$defs/QueryDataString","method_result:query_range#/methods/query_range/returns/$defs/QueryDataString"]},
{"run":0,"secret":["no",10,"schema"],"personal":["no",20,"schema"],"restricted":"no","targets":["method_result:query#/methods/query/returns/$defs/QueryDataString/additionalProperties","method_result:query_range#/methods/query_range/returns/$defs/QueryDataString/additionalProperties"]},
{"run":0,"category":0,"secret":["no",0,"contents"],"personal":["no",0,"contents"],"restricted":"no","targets":["method_result:query#/methods/query/returns/$defs/QueryDataString/properties/cost","method_result:query_range#/methods/query_range/returns/$defs/QueryDataString/properties/cost"]},
{"run":0,"secret":["no",0,"contents"],"personal":["no",10,"contents"],"restricted":"no","targets":["method_result:query#/methods/query/returns/$defs/QueryDataString/properties/cost/anyOf/0","method_result:query_range#/methods/query_range/returns/$defs/QueryDataString/properties/cost/anyOf/0"]},
{"run":0,"category":9,"secret":["no",10,"schema"],"personal":["no",0,"schema"],"restricted":"no","targets":["method_result:query#/methods/query/returns/$defs/QueryDataString/properties/cost/anyOf/1","method_result:query_range#/methods/query_range/returns/$defs/QueryDataString/properties/cost/anyOf/1"]},
{"run":0,"secret":["no",20,"contents"],"personal":["no",30,"contents"],"restricted":"no","targets":["method_result:query#/methods/query/returns/$defs/QueryDataString/properties/result","method_result:query_range#/methods/query_range/returns/$defs/QueryDataString/properties/result"]},
{"run":0,"secret":["no",10,"contents"],"personal":["no",10,"contents"],"restricted":"no","targets":["method_result:query#/methods/query/returns/$defs/QueryDataString/properties/result/items","method_result:query_range#/methods/query_range/returns/$defs/QueryDataString/properties/result/items"]},
{"run":0,"category":4,"type":[5,1000],"secret":["no",0,"contents"],"personal":["no",0,"contents"],"restricted":"no","targets":["method_result:query#/methods/query/returns/$defs/QueryDataString/properties/resultType","method_result:query_range#/methods/query_range/returns/$defs/QueryDataString/properties/resultType"]},
{"run":0,"secret":["no",0,"contents"],"personal":["no",10,"contents"],"restricted":"no","targets":["method_result:query#/methods/query/returns/$defs/QueryDataString/properties/stats","method_result:query_range#/methods/query_range/returns/$defs/QueryDataString/properties/stats"]},
{"run":0,"secret":["no",10,"contents"],"personal":["no",10,"contents"],"restricted":"no","targets":["method_result:query#/methods/query/returns/$defs/QueryDataString/properties/stats/anyOf/0","method_result:query_range#/methods/query_range/returns/$defs/QueryDataString/properties/stats/anyOf/0"]},
{"run":0,"category":9,"secret":["no",10,"schema"],"personal":["no",10,"schema"],"restricted":"no","targets":["method_result:query#/methods/query/returns/$defs/QueryDataString/properties/stats/anyOf/1","method_result:query_range#/methods/query_range/returns/$defs/QueryDataString/properties/stats/anyOf/1"]},
{"run":0,"secret":["no",10,"contents"],"personal":["no",10,"contents"],"restricted":"no","targets":["method_result:query#/methods/query/returns/$defs/QueryDataStringResultItem","method_result:query_range#/methods/query_range/returns/$defs/QueryDataStringResultItem"]},
{"run":0,"category":10,"type":[14,820],"secret":["no",0,"model"],"personal":["no",10,"model"],"restricted":"no","targets":["method_result:query#/methods/query/returns/$defs/QueryDataStringResultItem/anyOf/0","method_result:query_range#/methods/query_range/returns/$defs/QueryDataStringResultItem/anyOf/0"]},
{"run":0,"category":10,"secret":["no",20,"model"],"personal":["no",50,"model"],"restricted":"no","targets":["method_result:query#/methods/query/returns/$defs/QueryDataStringResultItem/anyOf/1","method_result:query_range#/methods/query_range/returns/$defs/QueryDataStringResultItem/anyOf/1"]},
{"run":0,"category":8,"secret":["no",10,"model"],"personal":["no",20,"model"],"restricted":"no","targets":["method_result:query#/methods/query/returns/$defs/QueryDataStringResultType","method_result:query_range#/methods/query_range/returns/$defs/QueryDataStringResultType"]},
{"run":0,"secret":["unresolved",10,"contents"],"personal":["unresolved",10,"contents"],"restricted":"unresolved","targets":["method_result:query#/methods/query/returns/$defs/QueryDataVector","method_result:query_range#/methods/query_range/returns/$defs/QueryDataVector"]},
{"run":0,"secret":["no",10,"schema"],"personal":["no",20,"schema"],"restricted":"no","targets":["method_result:query#/methods/query/returns/$defs/QueryDataVector/additionalProperties","method_result:query_range#/methods/query_range/returns/$defs/QueryDataVector/additionalProperties"]},
{"run":0,"category":0,"secret":["no",0,"contents"],"personal":["no",0,"contents"],"restricted":"no","targets":["method_result:query#/methods/query/returns/$defs/QueryDataVector/properties/cost","method_result:query_range#/methods/query_range/returns/$defs/QueryDataVector/properties/cost"]},
{"run":0,"secret":["no",0,"contents"],"personal":["no",10,"contents"],"restricted":"no","targets":["method_result:query#/methods/query/returns/$defs/QueryDataVector/properties/cost/anyOf/0","method_result:query_range#/methods/query_range/returns/$defs/QueryDataVector/properties/cost/anyOf/0"]},
{"run":0,"category":9,"secret":["no",0,"schema"],"personal":["no",0,"schema"],"restricted":"no","targets":["method_result:query#/methods/query/returns/$defs/QueryDataVector/properties/cost/anyOf/1","method_result:query_range#/methods/query_range/returns/$defs/QueryDataVector/properties/cost/anyOf/1"]},
{"run":0,"secret":["unresolved",10,"contents"],"personal":["unresolved",10,"contents"],"restricted":"unresolved","targets":["method_result:query#/methods/query/returns/$defs/QueryDataVector/properties/result","method_result:query_range#/methods/query_range/returns/$defs/QueryDataVector/properties/result"]},
{"run":0,"secret":["unresolved",10,"contents"],"personal":["unresolved",10,"contents"],"restricted":"unresolved","targets":["method_result:query#/methods/query/returns/$defs/QueryDataVector/properties/result/items","method_result:query_range#/methods/query_range/returns/$defs/QueryDataVector/properties/result/items"]},
{"run":0,"category":4,"type":[5,1000],"secret":["no",0,"contents"],"personal":["no",0,"contents"],"restricted":"no","targets":["method_result:query#/methods/query/returns/$defs/QueryDataVector/properties/resultType","method_result:query_range#/methods/query_range/returns/$defs/QueryDataVector/properties/resultType"]},
{"run":0,"secret":["no",0,"contents"],"personal":["no",10,"contents"],"restricted":"no","targets":["method_result:query#/methods/query/returns/$defs/QueryDataVector/properties/stats","method_result:query_range#/methods/query_range/returns/$defs/QueryDataVector/properties/stats"]},
{"run":0,"secret":["no",0,"contents"],"personal":["no",10,"contents"],"restricted":"no","targets":["method_result:query#/methods/query/returns/$defs/QueryDataVector/properties/stats/anyOf/0","method_result:query_range#/methods/query_range/returns/$defs/QueryDataVector/properties/stats/anyOf/0"]},
{"run":0,"secret":["no",10,"schema"],"personal":["no",10,"schema"],"restricted":"no","targets":["method_result:query#/methods/query/returns/$defs/QueryDataVector/properties/stats/anyOf/1","method_result:query_range#/methods/query_range/returns/$defs/QueryDataVector/properties/stats/anyOf/1"]},
{"run":0,"secret":["unresolved",10,"contents"],"personal":["unresolved",10,"contents"],"restricted":"unresolved","targets":["method_result:query#/methods/query/returns/$defs/QueryDataVectorResultItem","method_result:query_range#/methods/query_range/returns/$defs/QueryDataVectorResultItem"]},
{"run":0,"secret":["unresolved",0,"contents"],"personal":["unresolved",10,"contents"],"restricted":"unresolved","targets":["method_result:query#/methods/query/returns/$defs/QueryDataVectorResultItem/anyOf/0","method_result:query_range#/methods/query_range/returns/$defs/QueryDataVectorResultItem/anyOf/0"]},
{"run":0,"secret":["unresolved",0,"contents"],"personal":["unresolved",10,"contents"],"restricted":"unresolved","targets":["method_result:query#/methods/query/returns/$defs/QueryDataVectorResultItem/anyOf/1","method_result:query_range#/methods/query_range/returns/$defs/QueryDataVectorResultItem/anyOf/1"]},
{"run":0,"category":4,"type":[5,990],"secret":["no",0,"model"],"personal":["no",0,"model"],"restricted":"no","targets":["method_result:query#/methods/query/returns/$defs/QueryDataVectorResultType","method_result:query_range#/methods/query_range/returns/$defs/QueryDataVectorResultType"]},
{"run":0,"secret":["unresolved",10,"contents"],"personal":["unresolved",10,"contents"],"restricted":"unresolved","targets":["method_result:query#/methods/query/returns/$defs/QueryOutputBody"]},
{"run":0,"secret":["no",20,"schema"],"personal":["no",20,"schema"],"restricted":"no","targets":["method_result:query#/methods/query/returns/$defs/QueryOutputBody/additionalProperties"]},
{"run":0,"secret":["unresolved",20,"contents"],"personal":["unresolved",10,"contents"],"restricted":"unresolved","targets":["method_result:query#/methods/query/returns/$defs/QueryOutputBody/properties/data"]},
{"run":0,"secret":["no",10,"contents"],"personal":["no",10,"contents"],"restricted":"no","targets":["method_result:query#/methods/query/returns/$defs/QueryOutputBody/properties/infos"]},
{"run":0,"category":8,"secret":["no",10,"model"],"personal":["no",20,"model"],"restricted":"no","targets":["method_result:query#/methods/query/returns/$defs/QueryOutputBody/properties/infos/items"]},
{"run":0,"category":4,"type":[5,880],"secret":["no",0,"contents"],"personal":["no",0,"contents"],"restricted":"no","targets":["method_result:query#/methods/query/returns/$defs/QueryOutputBody/properties/status"]},
{"run":0,"category":8,"secret":["no",10,"contents"],"personal":["no",10,"contents"],"restricted":"no","targets":["method_result:query#/methods/query/returns/$defs/QueryOutputBody/properties/warnings"]},
{"run":0,"category":8,"type":[8,710],"secret":["no",10,"model"],"personal":["no",10,"model"],"restricted":"no","targets":["method_result:query#/methods/query/returns/$defs/QueryOutputBody/properties/warnings/items"]},
{"run":0,"category":4,"type":[5,810],"secret":["no",0,"model"],"personal":["no",0,"model"],"restricted":"no","targets":["method_result:query#/methods/query/returns/$defs/QueryOutputBodyStatus"]},
{"run":0,"secret":["no",0,"contents"],"personal":["no",0,"contents"],"restricted":"no","targets":["method_result:query#/methods/query/returns/$defs/QueryStats","method_result:query_range#/methods/query_range/returns/$defs/QueryStats"]},
{"run":0,"secret":["no",0,"contents"],"personal":["no",10,"contents"],"restricted":"no","targets":["method_result:query#/methods/query/returns/$defs/QueryStats/properties/samples","method_result:query_range#/methods/query_range/returns/$defs/QueryStats/properties/samples"]},
{"run":0,"secret":["no",10,"contents"],"personal":["no",10,"contents"],"restricted":"no","targets":["method_result:query#/methods/query/returns/$defs/QueryStats/properties/samples/anyOf/0","method_result:query_range#/methods/query_range/returns/$defs/QueryStats/properties/samples/anyOf/0"]},
{"run":0,"category":10,"type":[14,830],"secret":["no",10,"schema"],"personal":["no",10,"schema"],"restricted":"no","targets":["method_result:query#/methods/query/returns/$defs/QueryStats/properties/samples/anyOf/1","method_result:query_range#/methods/query_range/returns/$defs/QueryStats/properties/samples/anyOf/1"]},
{"run":0,"secret":["no",0,"contents"],"personal":["no",0,"contents"],"restricted":"no","targets":["method_result:query#/methods/query/returns/$defs/QueryStats/properties/timings","method_result:query_range#/methods/query_range/returns/$defs/QueryStats/properties/timings"]},
{"run":0,"secret":["no",0,"contents"],"personal":["no",10,"contents"],"restricted":"no","targets":["method_result:query#/methods/query/returns/$defs/QueryStats/properties/timings/anyOf/0","method_result:query_range#/methods/query_range/returns/$defs/QueryStats/properties/timings/anyOf/0"]},
{"run":0,"category":0,"secret":["no",10,"schema"],"personal":["no",0,"schema"],"restricted":"no","targets":["method_result:query#/methods/query/returns/$defs/QueryStats/properties/timings/anyOf/1","method_result:query_range#/methods/query_range/returns/$defs/QueryStats/properties/timings/anyOf/1"]},
{"run":0,"secret":["no",0,"contents"],"personal":["no",10,"contents"],"restricted":"no","targets":["method_result:query#/methods/query/returns/$defs/QueryStatsSamples","method_result:query_range#/methods/query_range/returns/$defs/QueryStatsSamples"]},
{"run":0,"category":1,"type":[13,980],"secret":["no",0,"model"],"personal":["no",0,"model"],"restricted":"no","targets":["method_result:query#/methods/query/returns/$defs/QueryStatsSamples/properties/peakSamples","method_result:query_range#/methods/query_range/returns/$defs/QueryStatsSamples/properties/peakSamples"]},
{"run":0,"category":1,"type":[13,1000],"secret":["no",0,"model"],"personal":["no",0,"model"],"restricted":"no","targets":["method_result:query#/methods/query/returns/$defs/QueryStatsSamples/properties/samplesRead","method_result:query_range#/methods/query_range/returns/$defs/QueryStatsSamples/properties/samplesRead"]},
{"run":0,"category":1,"type":[13,990],"secret":["no",0,"contents"],"personal":["no",0,"contents"],"restricted":"no","targets":["method_result:query#/methods/query/returns/$defs/QueryStatsSamples/properties/samplesReadPerStep","method_result:query_range#/methods/query_range/returns/$defs/QueryStatsSamples/properties/samplesReadPerStep"]},
{"run":0,"category":1,"type":[13,780],"secret":["no",0,"contents"],"personal":["no",0,"contents"],"restricted":"no","targets":["method_result:query#/methods/query/returns/$defs/QueryStatsSamples/properties/samplesReadPerStep/items","method_result:query_range#/methods/query_range/returns/$defs/QueryStatsSamples/properties/samplesReadPerStep/items"]},
{"run":0,"category":1,"type":[13,890],"secret":["no",0,"model"],"personal":["no",0,"model"],"restricted":"no","targets":["method_result:query#/methods/query/returns/$defs/QueryStatsSamples/properties/samplesReadPerStep/items/items","method_result:query_range#/methods/query_range/returns/$defs/QueryStatsSamples/properties/samplesReadPerStep/items/items"]},
{"run":0,"category":1,"type":[13,1000],"secret":["no",0,"model"],"personal":["no",0,"model"],"restricted":"no","targets":["method_result:query#/methods/query/returns/$defs/QueryStatsSamples/properties/seriesTouched","method_result:query_range#/methods/query_range/returns/$defs/QueryStatsSamples/properties/seriesTouched"]},
{"run":0,"category":1,"type":[13,1000],"secret":["no",0,"model"],"personal":["no",0,"model"],"restricted":"no","targets":["method_result:query#/methods/query/returns/$defs/QueryStatsSamples/properties/totalQueryableSamples","method_result:query_range#/methods/query_range/returns/$defs/QueryStatsSamples/properties/totalQueryableSamples"]},
{"run":0,"secret":["no",0,"contents"],"personal":["no",0,"contents"],"restricted":"no","targets":["method_result:query#/methods/query/returns/$defs/QueryStatsSamples/properties/totalQueryableSamplesPerStep","method_result:query_range#/methods/query_range/returns/$defs/QueryStatsSamples/properties/totalQueryableSamplesPerStep"]},
{"run":0,"category":1,"type":[13,920],"secret":["no",0,"contents"],"personal":["no",0,"contents"],"restricted":"no","targets":["method_result:query#/methods/query/returns/$defs/QueryStatsSamples/properties/totalQueryableSamplesPerStep/items","method_result:query_range#/methods/query_range/returns/$defs/QueryStatsSamples/properties/totalQueryableSamplesPerStep/items"]},
{"run":0,"category":1,"type":[13,920],"secret":["no",0,"model"],"personal":["no",0,"model"],"restricted":"no","targets":["method_result:query#/methods/query/returns/$defs/QueryStatsSamples/properties/totalQueryableSamplesPerStep/items/items","method_result:query_range#/methods/query_range/returns/$defs/QueryStatsSamples/properties/totalQueryableSamplesPerStep/items/items"]},
{"run":0,"secret":["no",0,"contents"],"personal":["no",0,"contents"],"restricted":"no","targets":["method_result:query#/methods/query/returns/$defs/QueryStatsTimings","method_result:query_range#/methods/query_range/returns/$defs/QueryStatsTimings"]},
{"run":0,"category":0,"type":[4,880],"secret":["no",0,"model"],"personal":["no",0,"model"],"restricted":"no","targets":["method_result:query#/methods/query/returns/$defs/QueryStatsTimings/properties/evalTotalTime","method_result:query_range#/methods/query_range/returns/$defs/QueryStatsTimings/properties/evalTotalTime"]},
{"run":0,"category":0,"type":[4,910],"secret":["no",0,"model"],"personal":["no",0,"model"],"restricted":"no","targets":["method_result:query#/methods/query/returns/$defs/QueryStatsTimings/properties/execQueueTime","method_result:query_range#/methods/query_range/returns/$defs/QueryStatsTimings/properties/execQueueTime"]},
{"run":0,"category":0,"type":[4,960],"secret":["no",0,"model"],"personal":["no",0,"model"],"restricted":"no","targets":["method_result:query#/methods/query/returns/$defs/QueryStatsTimings/properties/execTotalTime","method_result:query_range#/methods/query_range/returns/$defs/QueryStatsTimings/properties/execTotalTime"]},
{"run":0,"category":0,"type":[4,960],"secret":["no",0,"model"],"personal":["no",0,"model"],"restricted":"no","targets":["method_result:query#/methods/query/returns/$defs/QueryStatsTimings/properties/innerEvalTime","method_result:query_range#/methods/query_range/returns/$defs/QueryStatsTimings/properties/innerEvalTime"]},
{"run":0,"category":0,"type":[4,940],"secret":["no",0,"model"],"personal":["no",0,"model"],"restricted":"no","targets":["method_result:query#/methods/query/returns/$defs/QueryStatsTimings/properties/queryPreparationTime","method_result:query_range#/methods/query_range/returns/$defs/QueryStatsTimings/properties/queryPreparationTime"]},
{"run":0,"category":0,"type":[4,940],"secret":["no",0,"model"],"personal":["no",0,"model"],"restricted":"no","targets":["method_result:query#/methods/query/returns/$defs/QueryStatsTimings/properties/resultSortTime","method_result:query_range#/methods/query_range/returns/$defs/QueryStatsTimings/properties/resultSortTime"]},
{"run":0,"secret":["unresolved",10,"contents"],"personal":["unresolved",10,"contents"],"restricted":"unresolved","targets":["method_result:query_range#/methods/query_range/returns"]},
{"run":0,"secret":["unresolved",0,"contents"],"personal":["unresolved",10,"contents"],"restricted":"unresolved","targets":["method_result:query_range#/methods/query_range/returns/$defs/QueryRangeOutputBody"]},
{"run":0,"secret":["no",10,"schema"],"personal":["no",10,"schema"],"restricted":"no","targets":["method_result:query_range#/methods/query_range/returns/$defs/QueryRangeOutputBody/additionalProperties"]},
{"run":0,"secret":["unresolved",10,"contents"],"personal":["unresolved",10,"contents"],"restricted":"unresolved","targets":["method_result:query_range#/methods/query_range/returns/$defs/QueryRangeOutputBody/properties/data"]},
{"run":0,"secret":["no",10,"contents"],"personal":["no",10,"contents"],"restricted":"no","targets":["method_result:query_range#/methods/query_range/returns/$defs/QueryRangeOutputBody/properties/infos"]},
{"run":0,"category":8,"secret":["no",10,"model"],"personal":["no",10,"model"],"restricted":"no","targets":["method_result:query_range#/methods/query_range/returns/$defs/QueryRangeOutputBody/properties/infos/items"]},
{"run":0,"category":4,"type":[5,950],"secret":["no",0,"contents"],"personal":["no",0,"contents"],"restricted":"no","targets":["method_result:query_range#/methods/query_range/returns/$defs/QueryRangeOutputBody/properties/status"]},
{"run":0,"category":8,"secret":["unresolved",0,"contents"],"personal":["unresolved",10,"contents"],"restricted":"unresolved","targets":["method_result:query_range#/methods/query_range/returns/$defs/QueryRangeOutputBody/properties/warnings"]},
{"run":0,"category":8,"secret":["no",10,"model"],"personal":["no",10,"model"],"restricted":"no","targets":["method_result:query_range#/methods/query_range/returns/$defs/QueryRangeOutputBody/properties/warnings/items"]},
{"run":0,"category":4,"secret":["no",0,"model"],"personal":["no",0,"model"],"restricted":"no","targets":["method_result:query_range#/methods/query_range/returns/$defs/QueryRangeOutputBodyStatus"]},
{"run":0,"secret":["unresolved",10,"contents"],"personal":["unresolved",10,"contents"],"restricted":"unresolved","targets":["method_result:rules#/methods/rules/returns"]},
{"run":0,"secret":["unresolved",10,"contents"],"personal":["unresolved",0,"contents"],"restricted":"unresolved","targets":["method_result:rules#/methods/rules/returns/$defs/RuleDiscovery"]},
{"run":0,"secret":["no",30,"schema"],"personal":["no",20,"schema"],"restricted":"no","targets":["method_result:rules#/methods/rules/returns/$defs/RuleDiscovery/additionalProperties"]},
{"run":0,"category":3,"type":[7,1000],"secret":["no",10,"model"],"personal":["no",0,"model"],"restricted":"no","targets":["method_result:rules#/methods/rules/returns/$defs/RuleDiscovery/properties/groupNextToken"]},
{"run":0,"secret":["unresolved",10,"contents"],"personal":["unresolved",10,"contents"],"restricted":"unresolved","targets":["method_result:rules#/methods/rules/returns/$defs/RuleDiscovery/properties/groups"]},
{"run":0,"secret":["unresolved",10,"contents"],"personal":["unresolved",0,"contents"],"restricted":"unresolved","targets":["method_result:rules#/methods/rules/returns/$defs/RuleDiscovery/properties/groups/items"]},
{"run":0,"secret":["unresolved",10,"contents"],"personal":["unresolved",0,"contents"],"restricted":"unresolved","targets":["method_result:rules#/methods/rules/returns/$defs/RuleGroup"]},
{"run":0,"secret":["no",20,"schema"],"personal":["no",10,"schema"],"restricted":"no","targets":["method_result:rules#/methods/rules/returns/$defs/RuleGroup/additionalProperties"]},
{"run":0,"category":0,"type":[4,980],"secret":["no",0,"model"],"personal":["no",0,"model"],"restricted":"no","targets":["method_result:rules#/methods/rules/returns/$defs/RuleGroup/properties/evaluationTime"]},
{"run":0,"category":5,"secret":["no",10,"model"],"personal":["no",0,"model"],"restricted":"unresolved","targets":["method_result:rules#/methods/rules/returns/$defs/RuleGroup/properties/file"]},
{"run":0,"category":0,"type":[4,950],"secret":["no",0,"model"],"personal":["no",0,"model"],"restricted":"no","targets":["method_result:rules#/methods/rules/returns/$defs/RuleGroup/properties/interval"]},
{"run":0,"category":0,"type":[0,1000],"secret":["no",0,"model"],"personal":["no",0,"model"],"restricted":"no","targets":["method_result:rules#/methods/rules/returns/$defs/RuleGroup/properties/lastEvaluation"]},
{"run":0,"category":1,"type":[1,900],"secret":["no",0,"model"],"personal":["no",0,"model"],"restricted":"no","targets":["method_result:rules#/methods/rules/returns/$defs/RuleGroup/properties/limit"]},
{"run":0,"category":3,"type":[3,1000],"secret":["no",0,"model"],"personal":["no",10,"model"],"restricted":"no","targets":["method_result:rules#/methods/rules/returns/$defs/RuleGroup/properties/name"]},
{"run":0,"secret":["unresolved",10,"contents"],"personal":["unresolved",10,"contents"],"restricted":"unresolved","targets":["method_result:rules#/methods/rules/returns/$defs/RuleGroup/properties/rules"]},
{"run":0,"secret":["unresolved",20,"contents"],"personal":["unresolved",10,"contents"],"restricted":"unresolved","targets":["method_result:rules#/methods/rules/returns/$defs/RuleGroup/properties/rules/items"]},
{"run":0,"secret":["no",40,"model"],"personal":["no",30,"model"],"restricted":"unresolved","targets":["method_result:rules#/methods/rules/returns/$defs/RuleGroup/properties/rules/items/additionalProperties"]},
{"run":0,"secret":["unresolved",10,"contents"],"personal":["unresolved",0,"contents"],"restricted":"unresolved","targets":["method_result:rules#/methods/rules/returns/$defs/RulesOutputBody"]},
{"run":0,"secret":["no",20,"schema"],"personal":["no",20,"schema"],"restricted":"no","targets":["method_result:rules#/methods/rules/returns/$defs/RulesOutputBody/additionalProperties"]},
{"run":0,"secret":["unresolved",20,"contents"],"personal":["unresolved",10,"contents"],"restricted":"unresolved","targets":["method_result:rules#/methods/rules/returns/$defs/RulesOutputBody/properties/data"]},
{"run":0,"secret":["no",10,"contents"],"personal":["no",10,"contents"],"restricted":"no","targets":["method_result:rules#/methods/rules/returns/$defs/RulesOutputBody/properties/infos"]},
{"run":0,"category":8,"secret":["no",20,"model"],"personal":["no",10,"model"],"restricted":"no","targets":["method_result:rules#/methods/rules/returns/$defs/RulesOutputBody/properties/infos/items"]},
{"run":0,"category":4,"type":[5,800],"secret":["no",0,"contents"],"personal":["no",0,"contents"],"restricted":"no","targets":["method_result:rules#/methods/rules/returns/$defs/RulesOutputBody/properties/status"]},
{"run":0,"category":8,"secret":["no",0,"contents"],"personal":["no",10,"contents"],"restricted":"no","targets":["method_result:rules#/methods/rules/returns/$defs/RulesOutputBody/properties/warnings"]},
{"run":0,"category":8,"secret":["no",10,"model"],"personal":["no",10,"model"],"restricted":"no","targets":["method_result:rules#/methods/rules/returns/$defs/RulesOutputBody/properties/warnings/items"]},
{"run":0,"category":4,"secret":["no",0,"model"],"personal":["no",0,"model"],"restricted":"no","targets":["method_result:rules#/methods/rules/returns/$defs/RulesOutputBodyStatus"]},
{"run":0,"secret":["no",20,"contents"],"personal":["no",10,"contents"],"restricted":"yes","reasons":[2],"targets":["method_result:runtime_info#/methods/runtime_info/returns"]},
{"run":0,"secret":["no",10,"contents"],"personal":["no",10,"contents"],"restricted":"yes","reasons":[2],"targets":["method_result:runtime_info#/methods/runtime_info/returns/$defs/RuntimeInfo"]},
{"run":0,"secret":["no",30,"schema"],"personal":["no",20,"schema"],"restricted":"no","targets":["method_result:runtime_info#/methods/runtime_info/returns/$defs/RuntimeInfo/additionalProperties"]},
{"run":0,"category":5,"type":[6,1000],"secret":["no",10,"model"],"personal":["no",10,"model"],"restricted":"no","targets":["method_result:runtime_info#/methods/runtime_info/returns/$defs/RuntimeInfo/properties/CWD"]},
{"run":0,"category":5,"type":[16,910],"secret":["no",20,"model"],"personal":["no",0,"model"],"restricted":"no","targets":["method_result:runtime_info#/methods/runtime_info/returns/$defs/RuntimeInfo/properties/GODEBUG"]},
{"run":0,"category":5,"secret":["no",0,"model"],"personal":["no",0,"model"],"restricted":"no","targets":["method_result:runtime_info#/methods/runtime_info/returns/$defs/RuntimeInfo/properties/GOGC"]},
{"run":0,"category":1,"type":[13,920],"secret":["no",0,"model"],"personal":["no",0,"model"],"restricted":"no","targets":["method_result:runtime_info#/methods/runtime_info/returns/$defs/RuntimeInfo/properties/GOMAXPROCS"]},
{"run":0,"category":1,"type":[1,740],"secret":["no",0,"model"],"personal":["no",0,"model"],"restricted":"no","targets":["method_result:runtime_info#/methods/runtime_info/returns/$defs/RuntimeInfo/properties/GOMEMLIMIT"]},
{"run":0,"category":1,"type":[13,1000],"secret":["no",10,"model"],"personal":["no",0,"model"],"restricted":"no","targets":["method_result:runtime_info#/methods/runtime_info/returns/$defs/RuntimeInfo/properties/corruptionCount"]},
{"run":0,"category":1,"type":[13,1000],"secret":["no",0,"model"],"personal":["no",0,"model"],"restricted":"no","targets":["method_result:runtime_info#/methods/runtime_info/returns/$defs/RuntimeInfo/properties/goroutineCount"]},
{"run":0,"category":5,"type":[17,1000],"secret":["no",10,"model"],"personal":["no",10,"model"],"restricted":"yes","reasons":[2],"targets":["method_result:runtime_info#/methods/runtime_info/returns/$defs/RuntimeInfo/properties/hostname"]},
{"run":0,"category":0,"type":[0,990],"secret":["no",0,"model"],"personal":["no",0,"model"],"restricted":"no","targets":["method_result:runtime_info#/methods/runtime_info/returns/$defs/RuntimeInfo/properties/lastConfigTime"]},
{"run":0,"category":4,"secret":["no",10,"schema"],"personal":["no",0,"schema"],"restricted":"no","targets":["method_result:runtime_info#/methods/runtime_info/returns/$defs/RuntimeInfo/properties/reloadConfigSuccess"]},
{"run":0,"category":0,"type":[0,930],"secret":["no",10,"model"],"personal":["no",0,"model"],"restricted":"no","targets":["method_result:runtime_info#/methods/runtime_info/returns/$defs/RuntimeInfo/properties/serverTime"]},
{"run":0,"category":0,"type":[0,980],"secret":["no",0,"model"],"personal":["no",0,"model"],"restricted":"no","targets":["method_result:runtime_info#/methods/runtime_info/returns/$defs/RuntimeInfo/properties/startTime"]},
{"run":0,"category":11,"secret":["no",0,"model"],"personal":["no",0,"model"],"restricted":"no","targets":["method_result:runtime_info#/methods/runtime_info/returns/$defs/RuntimeInfo/properties/storageRetention"]},
{"run":0,"secret":["no",10,"contents"],"personal":["no",10,"contents"],"restricted":"yes","reasons":[2],"targets":["method_result:runtime_info#/methods/runtime_info/returns/$defs/StatusRuntimeInfoOutputBody"]},
{"run":0,"secret":["no",30,"schema"],"personal":["no",20,"schema"],"restricted":"no","targets":["method_result:runtime_info#/methods/runtime_info/returns/$defs/StatusRuntimeInfoOutputBody/additionalProperties"]},
{"run":0,"secret":["no",20,"contents"],"personal":["no",10,"contents"],"restricted":"yes","reasons":[2],"targets":["method_result:runtime_info#/methods/runtime_info/returns/$defs/StatusRuntimeInfoOutputBody/properties/data"]},
{"run":0,"secret":["no",10,"contents"],"personal":["no",10,"contents"],"restricted":"no","targets":["method_result:runtime_info#/methods/runtime_info/returns/$defs/StatusRuntimeInfoOutputBody/properties/infos"]},
{"run":0,"category":8,"secret":["no",20,"model"],"personal":["no",20,"model"],"restricted":"no","targets":["method_result:runtime_info#/methods/runtime_info/returns/$defs/StatusRuntimeInfoOutputBody/properties/infos/items"]},
{"run":0,"category":4,"secret":["no",0,"contents"],"personal":["no",0,"contents"],"restricted":"no","targets":["method_result:runtime_info#/methods/runtime_info/returns/$defs/StatusRuntimeInfoOutputBody/properties/status"]},
{"run":0,"category":8,"secret":["no",10,"contents"],"personal":["no",10,"contents"],"restricted":"no","targets":["method_result:runtime_info#/methods/runtime_info/returns/$defs/StatusRuntimeInfoOutputBody/properties/warnings"]},
{"run":0,"category":8,"secret":["no",10,"model"],"personal":["no",10,"model"],"restricted":"no","targets":["method_result:runtime_info#/methods/runtime_info/returns/$defs/StatusRuntimeInfoOutputBody/properties/warnings/items"]},
{"run":0,"category":4,"secret":["no",0,"model"],"personal":["no",0,"model"],"restricted":"no","targets":["method_result:runtime_info#/methods/runtime_info/returns/$defs/StatusRuntimeInfoOutputBodyStatus"]},
{"run":0,"secret":["unresolved",30,"contents"],"personal":["unresolved",10,"contents"],"restricted":"unresolved","targets":["method_result:scrape_pools#/methods/scrape_pools/returns"]},
{"run":0,"secret":["no",50,"contents"],"personal":["no",10,"contents"],"restricted":"no","targets":["method_result:scrape_pools#/methods/scrape_pools/returns/$defs/ScrapePoolsDiscovery"]},
{"run":0,"secret":["no",40,"schema"],"personal":["no",10,"schema"],"restricted":"no","targets":["method_result:scrape_pools#/methods/scrape_pools/returns/$defs/ScrapePoolsDiscovery/additionalProperties"]},
{"run":0,"secret":["no",80,"contents"],"personal":["no",10,"contents"],"restricted":"no","targets":["method_result:scrape_pools#/methods/scrape_pools/returns/$defs/ScrapePoolsDiscovery/properties/scrapePools"]},
{"run":0,"category":3,"secret":["no",20,"model"],"personal":["no",10,"model"],"restricted":"no","targets":["method_result:scrape_pools#/methods/scrape_pools/returns/$defs/ScrapePoolsDiscovery/properties/scrapePools/items"]},
{"run":0,"secret":["unresolved",20,"contents"],"personal":["unresolved",10,"contents"],"restricted":"unresolved","targets":["method_result:scrape_pools#/methods/scrape_pools/returns/$defs/ScrapePoolsOutputBody"]},
{"run":0,"secret":["no",30,"schema"],"personal":["no",10,"schema"],"restricted":"no","targets":["method_result:scrape_pools#/methods/scrape_pools/returns/$defs/ScrapePoolsOutputBody/additionalProperties"]},
{"run":0,"secret":["no",40,"contents"],"personal":["no",10,"contents"],"restricted":"no","targets":["method_result:scrape_pools#/methods/scrape_pools/returns/$defs/ScrapePoolsOutputBody/properties/data"]},
{"run":0,"secret":["no",20,"contents"],"personal":["no",10,"contents"],"restricted":"no","targets":["method_result:scrape_pools#/methods/scrape_pools/returns/$defs/ScrapePoolsOutputBody/properties/infos"]},
{"run":0,"category":3,"secret":["no",20,"model"],"personal":["no",20,"model"],"restricted":"no","targets":["method_result:scrape_pools#/methods/scrape_pools/returns/$defs/ScrapePoolsOutputBody/properties/infos/items"]},
{"run":0,"category":4,"secret":["no",0,"contents"],"personal":["no",0,"contents"],"restricted":"no","targets":["method_result:scrape_pools#/methods/scrape_pools/returns/$defs/ScrapePoolsOutputBody/properties/status"]},
{"run":0,"category":8,"secret":["unresolved",10,"contents"],"personal":["unresolved",10,"contents"],"restricted":"unresolved","targets":["method_result:scrape_pools#/methods/scrape_pools/returns/$defs/ScrapePoolsOutputBody/properties/warnings"]},
{"run":0,"category":8,"secret":["no",10,"model"],"personal":["no",10,"model"],"restricted":"no","targets":["method_result:scrape_pools#/methods/scrape_pools/returns/$defs/ScrapePoolsOutputBody/properties/warnings/items"]},
{"run":0,"category":4,"secret":["no",0,"model"],"personal":["no",0,"model"],"restricted":"no","targets":["method_result:scrape_pools#/methods/scrape_pools/returns/$defs/ScrapePoolsOutputBodyStatus"]},
{"run":0,"secret":["unresolved",10,"contents"],"personal":["unresolved",10,"contents"],"restricted":"unresolved","targets":["method_result:series#/methods/series/returns"]},
{"run":0,"secret":["unresolved",10,"contents"],"personal":["unresolved",10,"contents"],"restricted":"unresolved","targets":["method_result:series#/methods/series/returns/$defs/SeriesOutputBody"]},
{"run":0,"secret":["no",20,"schema"],"personal":["no",20,"schema"],"restricted":"no","targets":["method_result:series#/methods/series/returns/$defs/SeriesOutputBody/additionalProperties"]},
{"run":0,"secret":["unresolved",10,"contents"],"personal":["unresolved",20,"contents"],"restricted":"unresolved","targets":["method_result:series#/methods/series/returns/$defs/SeriesOutputBody/properties/data"]},
{"run":0,"secret":["unresolved",10,"contents"],"personal":["unresolved",30,"contents"],"restricted":"unresolved","targets":["method_result:series#/methods/series/returns/$defs/SeriesOutputBody/properties/data/items"]},
{"run":0,"secret":["no",10,"contents"],"personal":["no",10,"contents"],"restricted":"no","targets":["method_result:series#/methods/series/returns/$defs/SeriesOutputBody/properties/infos"]},
{"run":0,"category":8,"secret":["no",20,"model"],"personal":["no",20,"model"],"restricted":"no","targets":["method_result:series#/methods/series/returns/$defs/SeriesOutputBody/properties/infos/items"]},
{"run":0,"category":4,"type":[5,870],"secret":["no",0,"contents"],"personal":["no",0,"contents"],"restricted":"no","targets":["method_result:series#/methods/series/returns/$defs/SeriesOutputBody/properties/status"]},
{"run":0,"secret":["no",10,"contents"],"personal":["no",10,"contents"],"restricted":"no","targets":["method_result:series#/methods/series/returns/$defs/SeriesOutputBody/properties/warnings"]},
{"run":0,"category":8,"secret":["no",10,"model"],"personal":["no",10,"model"],"restricted":"no","targets":["method_result:series#/methods/series/returns/$defs/SeriesOutputBody/properties/warnings/items"]},
{"run":0,"category":5,"secret":["no",0,"model"],"personal":["no",0,"model"],"restricted":"no","targets":["method_result:series#/methods/series/returns/$defs/SeriesOutputBodyStatus"]},
{"run":0,"secret":["unresolved",20,"contents"],"personal":["unresolved",10,"contents"],"restricted":"unresolved","targets":["method_result:targets#/methods/targets/returns"]},
{"run":0,"secret":["unresolved",20,"contents"],"personal":["unresolved",10,"contents"],"restricted":"unresolved","targets":["method_result:targets#/methods/targets/returns/$defs/DroppedTarget"]},
{"run":0,"secret":["no",30,"schema"],"personal":["no",20,"schema"],"restricted":"no","targets":["method_result:targets#/methods/targets/returns/$defs/DroppedTarget/additionalProperties"]},
{"run":0,"secret":["unresolved",50,"contents"],"personal":["unresolved",30,"contents"],"restricted":"unresolved","targets":["method_result:targets#/methods/targets/returns/$defs/DroppedTarget/properties/discoveredLabels"]},
{"run":0,"category":3,"type":[3,980],"secret":["no",0,"model"],"personal":["no",10,"model"],"restricted":"no","targets":["method_result:targets#/methods/targets/returns/$defs/DroppedTarget/properties/scrapePool"]},
{"run":0,"secret":["unresolved",30,"contents"],"personal":["unresolved",10,"contents"],"restricted":"unresolved","targets":["method_result:targets#/methods/targets/returns/$defs/Target"]},
{"run":0,"secret":["no",30,"schema"],"personal":["no",20,"schema"],"restricted":"no","targets":["method_result:targets#/methods/targets/returns/$defs/Target/additionalProperties"]},
{"run":0,"secret":["unresolved",30,"contents"],"personal":["unresolved",30,"contents"],"restricted":"unresolved","targets":["method_result:targets#/methods/targets/returns/$defs/Target/properties/discoveredLabels"]},
{"run":0,"category":3,"type":[18,1000],"secret":["no",30,"model"],"personal":["no",20,"model"],"restricted":"no","targets":["method_result:targets#/methods/targets/returns/$defs/Target/properties/globalUrl"]},
{"run":0,"category":4,"type":[5,930],"secret":["no",0,"model"],"personal":["no",0,"model"],"restricted":"no","targets":["method_result:targets#/methods/targets/returns/$defs/Target/properties/health"]},
{"run":0,"secret":["unresolved",30,"contents"],"personal":["unresolved",30,"contents"],"restricted":"unresolved","targets":["method_result:targets#/methods/targets/returns/$defs/Target/properties/labels"]},
{"run":0,"category":8,"secret":["no",50,"model"],"personal":["no",10,"model"],"restricted":"unresolved","targets":["method_result:targets#/methods/targets/returns/$defs/Target/properties/lastError"]},
{"run":0,"category":0,"type":[0,1000],"secret":["no",0,"model"],"personal":["no",0,"model"],"restricted":"no","targets":["method_result:targets#/methods/targets/returns/$defs/Target/properties/lastScrape"]},
{"run":0,"category":0,"type":[4,980],"secret":["no",0,"model"],"personal":["no",0,"model"],"restricted":"no","targets":["method_result:targets#/methods/targets/returns/$defs/Target/properties/lastScrapeDuration"]},
{"run":0,"category":0,"type":[4,1000],"secret":["no",0,"model"],"personal":["no",0,"model"],"restricted":"no","targets":["method_result:targets#/methods/targets/returns/$defs/Target/properties/scrapeInterval"]},
{"run":0,"category":3,"type":[3,980],"secret":["no",0,"model"],"personal":["no",10,"model"],"restricted":"no","targets":["method_result:targets#/methods/targets/returns/$defs/Target/properties/scrapePool"]},
{"run":0,"category":0,"type":[4,1000],"secret":["no",0,"model"],"personal":["no",0,"model"],"restricted":"no","targets":["method_result:targets#/methods/targets/returns/$defs/Target/properties/scrapeTimeout"]},
{"run":0,"category":3,"type":[18,1000],"secret":["no",80,"model"],"personal":["no",10,"model"],"restricted":"no","targets":["method_result:targets#/methods/targets/returns/$defs/Target/properties/scrapeUrl"]},
{"run":0,"secret":["unresolved",10,"contents"],"personal":["unresolved",10,"contents"],"restricted":"unresolved","targets":["method_result:targets#/methods/targets/returns/$defs/TargetDiscovery"]},
{"run":0,"secret":["no",40,"schema"],"personal":["no",20,"schema"],"restricted":"no","targets":["method_result:targets#/methods/targets/returns/$defs/TargetDiscovery/additionalProperties"]},
{"run":0,"secret":["unresolved",30,"contents"],"personal":["unresolved",10,"contents"],"restricted":"unresolved","targets":["method_result:targets#/methods/targets/returns/$defs/TargetDiscovery/properties/activeTargets"]},
{"run":0,"secret":["unresolved",30,"contents"],"personal":["unresolved",10,"contents"],"restricted":"unresolved","targets":["method_result:targets#/methods/targets/returns/$defs/TargetDiscovery/properties/activeTargets/items"]},
{"run":0,"secret":["unresolved",0,"contents"],"personal":["unresolved",0,"contents"],"restricted":"unresolved","targets":["method_result:targets#/methods/targets/returns/$defs/TargetDiscovery/properties/droppedTargetCounts"]},
{"run":0,"category":1,"type":[13,1000],"secret":["no",0,"model"],"personal":["no",0,"model"],"restricted":"unresolved","targets":["method_result:targets#/methods/targets/returns/$defs/TargetDiscovery/properties/droppedTargetCounts/additionalProperties"]},
{"run":0,"secret":["unresolved",30,"contents"],"personal":["unresolved",10,"contents"],"restricted":"unresolved","targets":["method_result:targets#/methods/targets/returns/$defs/TargetDiscovery/properties/droppedTargets"]},
{"run":0,"secret":["unresolved",40,"contents"],"personal":["unresolved",20,"contents"],"restricted":"unresolved","targets":["method_result:targets#/methods/targets/returns/$defs/TargetDiscovery/properties/droppedTargets/items"]},
{"run":0,"secret":["unresolved",10,"contents"],"personal":["unresolved",10,"contents"],"restricted":"unresolved","targets":["method_result:targets#/methods/targets/returns/$defs/TargetsOutputBody"]},
{"run":0,"secret":["no",30,"schema"],"personal":["no",20,"schema"],"restricted":"no","targets":["method_result:targets#/methods/targets/returns/$defs/TargetsOutputBody/additionalProperties"]},
{"run":0,"secret":["unresolved",30,"contents"],"personal":["unresolved",10,"contents"],"restricted":"unresolved","targets":["method_result:targets#/methods/targets/returns/$defs/TargetsOutputBody/properties/data"]},
{"run":0,"secret":["no",20,"contents"],"personal":["no",10,"contents"],"restricted":"no","targets":["method_result:targets#/methods/targets/returns/$defs/TargetsOutputBody/properties/infos"]},
{"run":0,"category":8,"secret":["no",30,"model"],"personal":["no",20,"model"],"restricted":"no","targets":["method_result:targets#/methods/targets/returns/$defs/TargetsOutputBody/properties/infos/items"]},
{"run":0,"category":4,"secret":["no",0,"contents"],"personal":["no",0,"contents"],"restricted":"no","targets":["method_result:targets#/methods/targets/returns/$defs/TargetsOutputBody/properties/status"]},
{"run":0,"category":8,"secret":["unresolved",10,"contents"],"personal":["unresolved",0,"contents"],"restricted":"unresolved","targets":["method_result:targets#/methods/targets/returns/$defs/TargetsOutputBody/properties/warnings"]},
{"run":0,"category":8,"type":[8,700],"secret":["no",10,"model"],"personal":["no",10,"model"],"restricted":"no","targets":["method_result:targets#/methods/targets/returns/$defs/TargetsOutputBody/properties/warnings/items"]},
{"run":0,"category":4,"secret":["no",0,"model"],"personal":["no",0,"model"],"restricted":"no","targets":["method_result:targets#/methods/targets/returns/$defs/TargetsOutputBodyStatus"]},
{"run":0,"secret":["no",10,"contents"],"personal":["no",10,"contents"],"restricted":"no","targets":["method_result:tsdb_status#/methods/tsdb_status/returns"]},
{"run":0,"secret":["no",0,"contents"],"personal":["no",0,"contents"],"restricted":"no","targets":["method_result:tsdb_status#/methods/tsdb_status/returns/$defs/HeadStats"]},
{"run":0,"secret":["no",10,"schema"],"personal":["no",10,"schema"],"restricted":"no","targets":["method_result:tsdb_status#/methods/tsdb_status/returns/$defs/HeadStats/additionalProperties"]},
{"run":0,"category":1,"type":[13,1000],"secret":["no",0,"model"],"personal":["no",0,"model"],"restricted":"no","targets":["method_result:tsdb_status#/methods/tsdb_status/returns/$defs/HeadStats/properties/chunkCount"]},
{"run":0,"category":0,"type":[0,960],"secret":["no",0,"model"],"personal":["no",0,"model"],"restricted":"no","targets":["method_result:tsdb_status#/methods/tsdb_status/returns/$defs/HeadStats/properties/maxTime"]},
{"run":0,"category":0,"type":[0,1000],"secret":["no",0,"model"],"personal":["no",0,"model"],"restricted":"no","targets":["method_result:tsdb_status#/methods/tsdb_status/returns/$defs/HeadStats/properties/minTime"]},
{"run":0,"category":1,"type":[13,1000],"secret":["no",0,"model"],"personal":["no",0,"model"],"restricted":"no","targets":["method_result:tsdb_status#/methods/tsdb_status/returns/$defs/HeadStats/properties/numLabelPairs"]},
{"run":0,"category":1,"type":[13,1000],"secret":["no",0,"model"],"personal":["no",0,"model"],"restricted":"no","targets":["method_result:tsdb_status#/methods/tsdb_status/returns/$defs/HeadStats/properties/numSeries"]},
{"run":0,"secret":["no",0,"contents"],"personal":["no",0,"contents"],"restricted":"no","targets":["method_result:tsdb_status#/methods/tsdb_status/returns/$defs/StatusTsdbOutputBody"]},
{"run":0,"secret":["no",20,"schema"],"personal":["no",20,"schema"],"restricted":"no","targets":["method_result:tsdb_status#/methods/tsdb_status/returns/$defs/StatusTsdbOutputBody/additionalProperties"]},
{"run":0,"secret":["no",10,"contents"],"personal":["no",10,"contents"],"restricted":"no","targets":["method_result:tsdb_status#/methods/tsdb_status/returns/$defs/StatusTsdbOutputBody/properties/data"]},
{"run":0,"secret":["no",10,"contents"],"personal":["no",10,"contents"],"restricted":"no","targets":["method_result:tsdb_status#/methods/tsdb_status/returns/$defs/StatusTsdbOutputBody/properties/infos"]},
{"run":0,"category":8,"secret":["no",10,"model"],"personal":["no",10,"model"],"restricted":"no","targets":["method_result:tsdb_status#/methods/tsdb_status/returns/$defs/StatusTsdbOutputBody/properties/infos/items"]},
{"run":0,"category":4,"type":[5,700],"secret":["no",0,"contents"],"personal":["no",0,"contents"],"restricted":"no","targets":["method_result:tsdb_status#/methods/tsdb_status/returns/$defs/StatusTsdbOutputBody/properties/status"]},
{"run":0,"secret":["no",10,"contents"],"personal":["no",10,"contents"],"restricted":"no","targets":["method_result:tsdb_status#/methods/tsdb_status/returns/$defs/StatusTsdbOutputBody/properties/warnings"]},
{"run":0,"category":8,"type":[8,710],"secret":["no",10,"model"],"personal":["no",10,"model"],"restricted":"no","targets":["method_result:tsdb_status#/methods/tsdb_status/returns/$defs/StatusTsdbOutputBody/properties/warnings/items"]},
{"run":0,"category":4,"secret":["no",0,"model"],"personal":["no",0,"model"],"restricted":"no","targets":["method_result:tsdb_status#/methods/tsdb_status/returns/$defs/StatusTsdbOutputBodyStatus"]},
{"run":0,"secret":["no",10,"contents"],"personal":["no",0,"contents"],"restricted":"no","targets":["method_result:tsdb_status#/methods/tsdb_status/returns/$defs/TsdbStat"]},
{"run":0,"secret":["no",20,"schema"],"personal":["no",10,"schema"],"restricted":"no","targets":["method_result:tsdb_status#/methods/tsdb_status/returns/$defs/TsdbStat/additionalProperties"]},
{"run":0,"category":3,"type":[3,880],"secret":["no",0,"model"],"personal":["no",10,"model"],"restricted":"no","targets":["method_result:tsdb_status#/methods/tsdb_status/returns/$defs/TsdbStat/properties/name"]},
{"run":0,"category":1,"type":[13,700],"secret":["no",0,"model"],"personal":["no",0,"model"],"restricted":"no","targets":["method_result:tsdb_status#/methods/tsdb_status/returns/$defs/TsdbStat/properties/value"]},
{"run":0,"secret":["no",10,"contents"],"personal":["no",0,"contents"],"restricted":"no","targets":["method_result:tsdb_status#/methods/tsdb_status/returns/$defs/TsdbStatus"]},
{"run":0,"secret":["no",30,"schema"],"personal":["no",10,"schema"],"restricted":"no","targets":["method_result:tsdb_status#/methods/tsdb_status/returns/$defs/TsdbStatus/additionalProperties"]},
{"run":0,"secret":["no",0,"contents"],"personal":["no",0,"contents"],"restricted":"no","targets":["method_result:tsdb_status#/methods/tsdb_status/returns/$defs/TsdbStatus/properties/headStats"]},
{"run":0,"secret":["no",0,"contents"],"personal":["no",10,"contents"],"restricted":"no","targets":["method_result:tsdb_status#/methods/tsdb_status/returns/$defs/TsdbStatus/properties/labelValueCountByLabelName"]},
{"run":0,"secret":["no",0,"contents"],"personal":["no",10,"contents"],"restricted":"no","targets":["method_result:tsdb_status#/methods/tsdb_status/returns/$defs/TsdbStatus/properties/labelValueCountByLabelName/items"]},
{"run":0,"secret":["no",0,"contents"],"personal":["no",0,"contents"],"restricted":"no","targets":["method_result:tsdb_status#/methods/tsdb_status/returns/$defs/TsdbStatus/properties/memoryInBytesByLabelName"]},
{"run":0,"secret":["no",0,"contents"],"personal":["no",10,"contents"],"restricted":"no","targets":["method_result:tsdb_status#/methods/tsdb_status/returns/$defs/TsdbStatus/properties/memoryInBytesByLabelName/items"]},
{"run":0,"secret":["no",0,"contents"],"personal":["no",10,"contents"],"restricted":"no","targets":["method_result:tsdb_status#/methods/tsdb_status/returns/$defs/TsdbStatus/properties/seriesCountByLabelValuePair"]},
{"run":0,"secret":["no",0,"contents"],"personal":["no",10,"contents"],"restricted":"no","targets":["method_result:tsdb_status#/methods/tsdb_status/returns/$defs/TsdbStatus/properties/seriesCountByLabelValuePair/items"]},
{"run":0,"secret":["no",0,"contents"],"personal":["no",10,"contents"],"restricted":"no","targets":["method_result:tsdb_status#/methods/tsdb_status/returns/$defs/TsdbStatus/properties/seriesCountByMetricName"]},
{"run":0,"secret":["no",0,"contents"],"personal":["no",0,"contents"],"restricted":"no","targets":["method_result:tsdb_status#/methods/tsdb_status/returns/$defs/TsdbStatus/properties/seriesCountByMetricName/items"]},
{"run":0,"category":3,"type":[18,990],"secret":["no",20,"model"],"personal":["no",0,"model"],"restricted":"no","targets":["state#/fields/endpoint"]},
{"run":0,"category":4,"secret":["no",0,"schema"],"personal":["no",0,"schema"],"restricted":"no","targets":["state#/fields/reload_config_success"]},
{"run":0,"category":3,"type":[11,790],"secret":["no",10,"model"],"personal":["no",0,"model"],"restricted":"no","targets":["state#/fields/revision"]},
{"run":0,"category":0,"type":[0,990],"secret":["no",0,"model"],"personal":["no",0,"model"],"restricted":"no","targets":["state#/fields/start_time"]},
{"run":0,"category":11,"secret":["no",0,"model"],"personal":["no",0,"model"],"restricted":"no","targets":["state#/fields/storage_retention"]},
{"run":0,"category":1,"type":[13,1000],"secret":["no",0,"model"],"personal":["no",0,"model"],"restricted":"no","targets":["state#/fields/targets_down"]},
{"run":0,"category":1,"type":[13,1000],"secret":["no",0,"model"],"personal":["no",0,"model"],"restricted":"no","targets":["state#/fields/targets_total"]},
{"run":0,"category":1,"type":[13,1000],"secret":["no",0,"model"],"personal":["no",0,"model"],"restricted":"no","targets":["state#/fields/targets_unknown"]},
{"run":0,"category":1,"type":[13,1000],"secret":["no",0,"model"],"personal":["no",0,"model"],"restricted":"no","targets":["state#/fields/targets_up"]},
{"run":0,"category":3,"type":[11,1000],"secret":["no",10,"model"],"personal":["no",0,"model"],"restricted":"no","targets":["state#/fields/version"]}
]}"####,
    }
}
// End source-owned Jev field context.
