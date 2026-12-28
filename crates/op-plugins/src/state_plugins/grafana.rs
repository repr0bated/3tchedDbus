//! Grafana HTTP API plugin — read-only.
//!
//! Every method input and output is a type generated from Grafana's official
//! OpenAPI document pinned at `grafana/grafana` tag v13.3.1
//! (`public/openapi3.json`). See `grafana/openapi/` (vendored spec,
//! provenance, selection, errata) and the generated `grafana/api_types.rs`;
//! nothing here restates an API shape.
//! Reference: <https://grafana.com/docs/grafana/latest/developers/http_api/>.
//!
//! The server root comes from `GRAFANA_URL` (deploy-time environment, default
//! `http://100.96.0.5:3000`, see deploy/monitoring) and an optional
//! `GRAFANA_API_TOKEN` (a Viewer service-account token, sent as a bearer
//! token); neither is ever taken from method input. Calls are bounded by a
//! timeout, a response size and an item limit; violations are typed
//! `UpstreamCallError`s (see `methods`).

use super::plugin_scaffold_helpers::method_decl_from_schemars_with_output;
use anyhow::Result;
use async_trait::async_trait;
use op_state::{ApplyResult, Checkpoint, DiffMetadata, PluginCapabilities, StateDiff, StatePlugin};
use op_state_store::{PluginSchema, SideEffect};
use schemars::JsonSchema;
use serde::{Deserialize, Serialize};
use simd_json::OwnedValue as Value;

#[path = "grafana/api_types.rs"]
pub mod api_types;
#[path = "grafana/methods.rs"]
pub mod methods;

use api_types as api;
pub use methods::{current_state, dispatch_grafana_method, enforce_result_limits};

// =============================================================================
// PLUGIN ENTRY: identity and typed schema seed
// =============================================================================

const PLUGIN_NAME: &str = "grafana";
const PLUGIN_VERSION: &str = "1.0.0";
const PLUGIN_CATEGORY: &str = "service";
const PLUGIN_DESCRIPTION: &str = "Grafana HTTP API (read-only): health, dashboards, folders, data sources, annotations and alert rules";
const PLUGIN_DISPLAY_NAME: &str = "GB.Grafana";
const READ_CAPABILITY: &str = "grafana.read";

/// Observed Grafana server summary, read from the generated `HealthResponse`.
#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize, JsonSchema)]
#[schemars(extend("x-oscal-subid" = "sch.service.plugin.grafana.schema@v1"))]
#[schemars(extend("x-oscal-category" = "service"))]
pub struct GrafanaState {
    /// Configured server root (`GRAFANA_URL`).
    pub endpoint: String,
    /// `/api/health` version.
    #[serde(default)]
    pub version: Option<String>,
    /// `/api/health` commit.
    #[serde(default)]
    pub commit: Option<String>,
    /// `/api/health` database status (`ok` when healthy).
    #[serde(default)]
    pub database: Option<String>,
}

// =============================================================================
// PLUGIN BODY: upstream-backed behavior only
// =============================================================================

pub struct GrafanaPlugin;

impl Default for GrafanaPlugin {
    fn default() -> Self {
        Self
    }
}

impl GrafanaPlugin {
    pub fn new() -> Self {
        Self
    }

    pub(crate) fn exemplar_state() -> GrafanaState {
        GrafanaState {
            endpoint: methods::grafana_url(),
            ..GrafanaState::default()
        }
    }
}

#[async_trait]
impl StatePlugin for GrafanaPlugin {
    fn name(&self) -> &str {
        PLUGIN_NAME
    }

    fn version(&self) -> &str {
        PLUGIN_VERSION
    }

    fn schema(&self) -> Option<PluginSchema> {
        let mut schema = grafana_schema();
        super::common::oscal::ensure_category_metadata_fields(&mut schema);
        Some(schema.subsidiary(|capability| matches!(capability, "grafana.read")))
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
            &format!("obs.service.grafana.{subject}.get@v1"),
        ),
    );
}

pub(crate) fn grafana_schema() -> PluginSchema {
    let root = serde_json::to_value(schemars::schema_for!(GrafanaState))
        .expect("schemars schema serializes to JSON");
    let mut schema = super::schemars_adapter::plugin_schema_from_json(
        PLUGIN_NAME,
        PLUGIN_VERSION,
        PLUGIN_DESCRIPTION,
        &root,
    );
    schema.category = PLUGIN_CATEGORY.to_string();
    if let Ok(defaults) = simd_json::serde::to_owned_value(GrafanaPlugin::exemplar_state()) {
        super::schemars_adapter::apply_state_defaults(&mut schema, &defaults);
    }
    schema.display_name = Some(PLUGIN_DISPLAY_NAME.to_string());
    schema.subids.insert(
        "__schema__".to_string(),
        "sch.service.plugin.grafana.schema@v1".to_string(),
    );

    read_method::<api::HealthInput, api::HealthOutput>(&mut schema, "health", "health");
    read_method::<api::SearchInput, api::SearchOutput>(&mut schema, "search", "search");
    read_method::<api::GetDashboardByUidInput, api::GetDashboardByUidOutput>(
        &mut schema,
        "get_dashboard_by_uid",
        "dashboard",
    );
    read_method::<api::GetDashboardTagsInput, api::GetDashboardTagsOutput>(
        &mut schema,
        "get_dashboard_tags",
        "dashboard-tags",
    );
    read_method::<api::ListDatasourcesInput, api::ListDatasourcesOutput>(
        &mut schema,
        "list_datasources",
        "datasources",
    );
    read_method::<api::GetDatasourceByUidInput, api::GetDatasourceByUidOutput>(
        &mut schema,
        "get_datasource_by_uid",
        "datasource",
    );
    read_method::<api::CheckDatasourceHealthInput, api::CheckDatasourceHealthOutput>(
        &mut schema,
        "check_datasource_health",
        "datasource-health",
    );
    read_method::<api::ListFoldersInput, api::ListFoldersOutput>(
        &mut schema,
        "list_folders",
        "folders",
    );
    read_method::<api::GetFolderByUidInput, api::GetFolderByUidOutput>(
        &mut schema,
        "get_folder_by_uid",
        "folder",
    );
    read_method::<api::GetCurrentOrgInput, api::GetCurrentOrgOutput>(
        &mut schema,
        "get_current_org",
        "org",
    );
    read_method::<api::GetAnnotationsInput, api::GetAnnotationsOutput>(
        &mut schema,
        "get_annotations",
        "annotations",
    );
    read_method::<api::ListAlertRulesInput, api::ListAlertRulesOutput>(
        &mut schema,
        "list_alert_rules",
        "alert-rules",
    );

    let granted: Vec<&str> = api::OPERATIONS.iter().map(|op| op.method).collect();
    schema.capabilities.insert(
        READ_CAPABILITY.to_string(),
        op_state_store::CapabilityDecl {
            id: READ_CAPABILITY.to_string(),
            description: format!("Grants: {}.", granted.join(", ")),
        },
    );
    schema.public_state.paths = vec![
        "/endpoint".to_string(),
        "/version".to_string(),
        "/commit".to_string(),
        "/database".to_string(),
    ];
    schema
}

inventory::submit! {
    crate::default_registry::PluginReg::new(PLUGIN_NAME, |_ctx| std::sync::Arc::new(GrafanaPlugin::new()))
}

// Source-owned Jev field context. Candidate classifications require review.
inventory::submit! {
    op_blob::field_context::PluginFieldContexts {
        plugin_id: "grafana",
        contract_sha256: "b6fb4482a35a8fc99646cb41151638f174f59721258848cbe932bee9e5bb8395",
        annotations_json: r####"{"version":2,"runs":[{"model":"jev-1.16.0","questions_sha256":"ccbfe5b0f3852cf895b03e49d8f616019e7b471535a6ecde2ba77def254c27a3","date":"2026-12-28"}],"categories":["identifiers_references","enumerations_sets_choice","temporal_date_time","quantities","observability_audit_governance","security_secrets_cryptography","ui_presentation_expressions","devops_cloud_sre","text_markup_structured_content","contact_identity","coding_vcs_software_architecture"],"types":["enum","record_ref","timestamp","limit","tag_list","permission","count","query","name","uri","email","handle","display_text","actor_ref","postal_address","country_code","organization","version","feature_flag","slug","structured_doc","git_oid","duration","alert_rule","uuid","explanation"],"restricted_reasons":["personal","recorded_content"],"labels":[
{"run":0,"secret":["no",20,"contents"],"personal":["no",10,"contents"],"restricted":"no","targets":["method_input:check_datasource_health#/methods/check_datasource_health/args"]},
{"run":0,"secret":["no",30,"schema"],"personal":["no",20,"schema"],"restricted":"no","targets":["method_input:check_datasource_health#/methods/check_datasource_health/args/additionalProperties"]},
{"run":0,"category":0,"secret":["no",10,"model"],"personal":["no",20,"model"],"restricted":"no","targets":["method_input:check_datasource_health#/methods/check_datasource_health/args/properties/uid"]},
{"run":0,"secret":["no",20,"contents"],"personal":["yes",80,"contents"],"restricted":"yes","reasons":[0],"targets":["method_input:get_annotations#/methods/get_annotations/args"]},
{"run":0,"category":1,"type":[0,960],"secret":["no",0,"model"],"personal":["no",10,"model"],"restricted":"no","targets":["method_input:get_annotations#/methods/get_annotations/args/$defs/GetAnnotationsInputType"]},
{"run":0,"secret":["no",30,"schema"],"personal":["no",40,"schema"],"restricted":"no","targets":["method_input:get_annotations#/methods/get_annotations/args/additionalProperties"]},
{"run":0,"category":0,"type":[1,970],"secret":["no",0,"model"],"personal":["no",0,"model"],"restricted":"no","targets":["method_input:get_annotations#/methods/get_annotations/args/properties/alertId"]},
{"run":0,"category":0,"secret":["no",10,"model"],"personal":["no",0,"model"],"restricted":"no","targets":["method_input:get_annotations#/methods/get_annotations/args/properties/alertUID"]},
{"run":0,"category":0,"type":[1,990],"secret":["no",0,"model"],"personal":["no",0,"model"],"restricted":"no","targets":["method_input:get_annotations#/methods/get_annotations/args/properties/dashboardId"]},
{"run":0,"category":0,"secret":["no",10,"model"],"personal":["no",0,"model"],"restricted":"no","targets":["method_input:get_annotations#/methods/get_annotations/args/properties/dashboardUID"]},
{"run":0,"category":2,"type":[2,1000],"secret":["no",0,"model"],"personal":["no",0,"model"],"restricted":"no","targets":["method_input:get_annotations#/methods/get_annotations/args/properties/from"]},
{"run":0,"category":3,"type":[3,960],"secret":["no",0,"model"],"personal":["no",0,"model"],"restricted":"no","targets":["method_input:get_annotations#/methods/get_annotations/args/properties/limit"]},
{"run":0,"category":1,"type":[0,830],"secret":["no",0,"schema"],"personal":["no",0,"schema"],"restricted":"no","targets":["method_input:get_annotations#/methods/get_annotations/args/properties/matchAny"]},
{"run":0,"category":0,"secret":["no",0,"model"],"personal":["no",0,"model"],"restricted":"no","targets":["method_input:get_annotations#/methods/get_annotations/args/properties/panelId"]},
{"run":0,"category":1,"type":[4,1000],"secret":["no",0,"contents"],"personal":["no",10,"contents"],"restricted":"no","targets":["method_input:get_annotations#/methods/get_annotations/args/properties/tags"]},
{"run":0,"category":1,"type":[4,900],"secret":["no",10,"model"],"personal":["no",30,"model"],"restricted":"no","targets":["method_input:get_annotations#/methods/get_annotations/args/properties/tags/items"]},
{"run":0,"category":2,"type":[2,1000],"secret":["no",0,"model"],"personal":["no",0,"model"],"restricted":"no","targets":["method_input:get_annotations#/methods/get_annotations/args/properties/to"]},
{"run":0,"category":1,"type":[0,990],"secret":["no",0,"contents"],"personal":["no",0,"contents"],"restricted":"no","targets":["method_input:get_annotations#/methods/get_annotations/args/properties/type"]},
{"run":0,"category":1,"type":[0,810],"secret":["no",10,"contents"],"personal":["no",30,"contents"],"restricted":"no","targets":["method_input:get_annotations#/methods/get_annotations/args/properties/type/anyOf/0"]},
{"run":0,"secret":["no",10,"schema"],"personal":["no",10,"schema"],"restricted":"no","targets":["method_input:get_annotations#/methods/get_annotations/args/properties/type/anyOf/1"]},
{"run":0,"category":4,"secret":["no",10,"panel"],"personal":["yes",980,"panel"],"restricted":"yes","reasons":[0],"targets":["method_input:get_annotations#/methods/get_annotations/args/properties/userId"]},
{"run":0,"category":4,"secret":["no",10,"panel"],"personal":["yes",980,"panel"],"restricted":"yes","reasons":[0],"targets":["method_input:get_annotations#/methods/get_annotations/args/properties/userUID"]},
{"run":0,"secret":["no",20,"contents"],"personal":["no",30,"contents"],"restricted":"no","targets":["method_input:get_current_org#/methods/get_current_org/args"]},
{"run":0,"secret":["no",20,"schema"],"personal":["no",30,"schema"],"restricted":"no","targets":["method_input:get_current_org#/methods/get_current_org/args/additionalProperties"]},
{"run":0,"secret":["no",20,"contents"],"personal":["no",10,"contents"],"restricted":"no","targets":["method_input:get_dashboard_by_uid#/methods/get_dashboard_by_uid/args"]},
{"run":0,"secret":["no",20,"schema"],"personal":["no",20,"schema"],"restricted":"no","targets":["method_input:get_dashboard_by_uid#/methods/get_dashboard_by_uid/args/additionalProperties"]},
{"run":0,"category":0,"secret":["no",10,"model"],"personal":["no",10,"model"],"restricted":"no","targets":["method_input:get_dashboard_by_uid#/methods/get_dashboard_by_uid/args/properties/uid"]},
{"run":0,"secret":["no",10,"contents"],"personal":["no",10,"contents"],"restricted":"no","targets":["method_input:get_dashboard_tags#/methods/get_dashboard_tags/args"]},
{"run":0,"secret":["no",10,"schema"],"personal":["no",20,"schema"],"restricted":"no","targets":["method_input:get_dashboard_tags#/methods/get_dashboard_tags/args/additionalProperties"]},
{"run":0,"secret":["no",20,"contents"],"personal":["no",10,"contents"],"restricted":"no","targets":["method_input:get_datasource_by_uid#/methods/get_datasource_by_uid/args"]},
{"run":0,"secret":["no",20,"schema"],"personal":["no",10,"schema"],"restricted":"no","targets":["method_input:get_datasource_by_uid#/methods/get_datasource_by_uid/args/additionalProperties"]},
{"run":0,"category":0,"secret":["no",10,"model"],"personal":["no",10,"model"],"restricted":"no","targets":["method_input:get_datasource_by_uid#/methods/get_datasource_by_uid/args/properties/uid"]},
{"run":0,"secret":["no",20,"contents"],"personal":["no",10,"contents"],"restricted":"no","targets":["method_input:get_folder_by_uid#/methods/get_folder_by_uid/args"]},
{"run":0,"secret":["no",20,"schema"],"personal":["no",20,"schema"],"restricted":"no","targets":["method_input:get_folder_by_uid#/methods/get_folder_by_uid/args/additionalProperties"]},
{"run":0,"category":0,"secret":["no",10,"model"],"personal":["no",0,"model"],"restricted":"no","targets":["method_input:get_folder_by_uid#/methods/get_folder_by_uid/args/properties/folder_uid"]},
{"run":0,"secret":["no",10,"contents"],"personal":["no",10,"contents"],"restricted":"no","targets":["method_input:health#/methods/health/args"]},
{"run":0,"secret":["no",10,"schema"],"personal":["no",20,"schema"],"restricted":"no","targets":["method_input:health#/methods/health/args/additionalProperties"]},
{"run":0,"secret":["no",10,"contents"],"personal":["no",20,"contents"],"restricted":"no","targets":["method_input:list_alert_rules#/methods/list_alert_rules/args"]},
{"run":0,"secret":["no",20,"schema"],"personal":["no",30,"schema"],"restricted":"no","targets":["method_input:list_alert_rules#/methods/list_alert_rules/args/additionalProperties"]},
{"run":0,"secret":["no",20,"contents"],"personal":["no",20,"contents"],"restricted":"no","targets":["method_input:list_datasources#/methods/list_datasources/args"]},
{"run":0,"secret":["no",40,"schema"],"personal":["no",20,"schema"],"restricted":"no","targets":["method_input:list_datasources#/methods/list_datasources/args/additionalProperties"]},
{"run":0,"secret":["no",10,"contents"],"personal":["no",20,"contents"],"restricted":"no","targets":["method_input:list_folders#/methods/list_folders/args"]},
{"run":0,"category":5,"type":[5,700],"secret":["no",0,"model"],"personal":["no",10,"model"],"restricted":"no","targets":["method_input:list_folders#/methods/list_folders/args/$defs/ListFoldersInputPermission"]},
{"run":0,"secret":["no",20,"schema"],"personal":["no",20,"schema"],"restricted":"no","targets":["method_input:list_folders#/methods/list_folders/args/additionalProperties"]},
{"run":0,"category":3,"type":[3,840],"secret":["no",0,"model"],"personal":["no",0,"model"],"restricted":"no","targets":["method_input:list_folders#/methods/list_folders/args/properties/limit"]},
{"run":0,"category":3,"type":[6,760],"secret":["no",0,"model"],"personal":["no",0,"model"],"restricted":"no","targets":["method_input:list_folders#/methods/list_folders/args/properties/page"]},
{"run":0,"category":0,"secret":["no",0,"model"],"personal":["no",0,"model"],"restricted":"no","targets":["method_input:list_folders#/methods/list_folders/args/properties/parentUid"]},
{"run":0,"category":1,"secret":["no",0,"contents"],"personal":["no",10,"contents"],"restricted":"no","targets":["method_input:list_folders#/methods/list_folders/args/properties/permission"]},
{"run":0,"secret":["no",30,"contents"],"personal":["no",60,"contents"],"restricted":"yes","reasons":[1],"targets":["method_input:search#/methods/search/args"]},
{"run":0,"category":5,"type":[5,720],"secret":["no",0,"model"],"personal":["no",10,"model"],"restricted":"no","targets":["method_input:search#/methods/search/args/$defs/SearchInputPermission"]},
{"run":0,"category":1,"type":[0,720],"secret":["no",0,"model"],"personal":["no",0,"model"],"restricted":"no","targets":["method_input:search#/methods/search/args/$defs/SearchInputSort"]},
{"run":0,"category":1,"type":[0,990],"secret":["no",0,"model"],"personal":["no",0,"model"],"restricted":"no","targets":["method_input:search#/methods/search/args/$defs/SearchInputType"]},
{"run":0,"secret":["no",20,"schema"],"personal":["no",40,"schema"],"restricted":"no","targets":["method_input:search#/methods/search/args/additionalProperties"]},
{"run":0,"category":0,"type":[1,900],"secret":["no",0,"contents"],"personal":["no",0,"contents"],"restricted":"no","targets":["method_input:search#/methods/search/args/properties/dashboardIds"]},
{"run":0,"category":0,"type":[1,970],"secret":["no",0,"model"],"personal":["no",10,"model"],"restricted":"no","targets":["method_input:search#/methods/search/args/properties/dashboardIds/items"]},
{"run":0,"category":0,"secret":["no",10,"contents"],"personal":["no",0,"contents"],"restricted":"no","targets":["method_input:search#/methods/search/args/properties/dashboardUIDs"]},
{"run":0,"category":0,"secret":["no",10,"model"],"personal":["no",10,"model"],"restricted":"no","targets":["method_input:search#/methods/search/args/properties/dashboardUIDs/items"]},
{"run":0,"category":1,"secret":["no",0,"schema"],"personal":["no",0,"schema"],"restricted":"no","targets":["method_input:search#/methods/search/args/properties/deleted"]},
{"run":0,"category":0,"type":[1,980],"secret":["no",0,"contents"],"personal":["no",0,"contents"],"restricted":"no","targets":["method_input:search#/methods/search/args/properties/folderIds"]},
{"run":0,"category":0,"type":[1,990],"secret":["no",10,"model"],"personal":["no",10,"model"],"restricted":"no","targets":["method_input:search#/methods/search/args/properties/folderIds/items"]},
{"run":0,"category":0,"secret":["no",0,"contents"],"personal":["no",0,"contents"],"restricted":"no","targets":["method_input:search#/methods/search/args/properties/folderUIDs"]},
{"run":0,"category":0,"secret":["no",10,"model"],"personal":["no",10,"model"],"restricted":"no","targets":["method_input:search#/methods/search/args/properties/folderUIDs/items"]},
{"run":0,"category":3,"type":[3,820],"secret":["no",0,"model"],"personal":["no",0,"model"],"restricted":"no","targets":["method_input:search#/methods/search/args/properties/limit"]},
{"run":0,"category":3,"type":[6,780],"secret":["no",0,"model"],"personal":["no",0,"model"],"restricted":"no","targets":["method_input:search#/methods/search/args/properties/page"]},
{"run":0,"category":1,"secret":["no",0,"contents"],"personal":["no",10,"contents"],"restricted":"no","targets":["method_input:search#/methods/search/args/properties/permission"]},
{"run":0,"category":6,"type":[7,1000],"secret":["no",10,"model"],"personal":["no",60,"model"],"restricted":"yes","reasons":[1],"targets":["method_input:search#/methods/search/args/properties/query"]},
{"run":0,"secret":["no",0,"contents"],"personal":["no",0,"contents"],"restricted":"no","targets":["method_input:search#/methods/search/args/properties/sort"]},
{"run":0,"category":7,"secret":["no",0,"schema"],"personal":["no",0,"schema"],"restricted":"no","targets":["method_input:search#/methods/search/args/properties/starred"]},
{"run":0,"category":1,"type":[4,1000],"secret":["no",0,"contents"],"personal":["no",10,"contents"],"restricted":"no","targets":["method_input:search#/methods/search/args/properties/tag"]},
{"run":0,"category":1,"type":[4,810],"secret":["no",10,"model"],"personal":["no",20,"model"],"restricted":"no","targets":["method_input:search#/methods/search/args/properties/tag/items"]},
{"run":0,"category":1,"type":[0,1000],"secret":["no",0,"contents"],"personal":["no",0,"contents"],"restricted":"no","targets":["method_input:search#/methods/search/args/properties/type"]},
{"run":0,"category":1,"type":[0,920],"secret":["no",10,"contents"],"personal":["no",30,"contents"],"restricted":"no","targets":["method_input:search#/methods/search/args/properties/type/anyOf/0"]},
{"run":0,"category":1,"type":[0,710],"secret":["no",10,"schema"],"personal":["no",10,"schema"],"restricted":"no","targets":["method_input:search#/methods/search/args/properties/type/anyOf/1"]},
{"run":0,"secret":["unresolved",10,"contents"],"personal":["unresolved",10,"contents"],"restricted":"unresolved","targets":["method_result:check_datasource_health#/methods/check_datasource_health/returns"]},
{"run":0,"secret":["unresolved",60,"contents"],"personal":["unresolved",20,"contents"],"restricted":"unresolved","targets":["method_result:check_datasource_health#/methods/check_datasource_health/returns/properties/details"]},
{"run":0,"secret":["no",50,"model"],"personal":["no",20,"model"],"restricted":"unresolved","targets":["method_result:check_datasource_health#/methods/check_datasource_health/returns/properties/details/additionalProperties"]},
{"run":0,"category":8,"secret":["no",20,"model"],"personal":["no",10,"model"],"restricted":"no","targets":["method_result:check_datasource_health#/methods/check_datasource_health/returns/properties/message"]},
{"run":0,"category":1,"type":[0,970],"secret":["no",0,"model"],"personal":["no",0,"model"],"restricted":"no","targets":["method_result:check_datasource_health#/methods/check_datasource_health/returns/properties/status"]},
{"run":0,"secret":["no",20,"contents"],"personal":["yes",70,"contents"],"restricted":"yes","reasons":[0],"targets":["method_result:get_annotations#/methods/get_annotations/returns"]},
{"run":0,"secret":["no",20,"contents"],"personal":["yes",90,"contents"],"restricted":"yes","reasons":[0],"targets":["method_result:get_annotations#/methods/get_annotations/returns/$defs/Annotation"]},
{"run":0,"category":0,"type":[1,960],"secret":["no",0,"model"],"personal":["no",10,"model"],"restricted":"no","targets":["method_result:get_annotations#/methods/get_annotations/returns/$defs/Annotation/properties/alertId"]},
{"run":0,"category":0,"type":[8,810],"secret":["no",0,"model"],"personal":["no",20,"model"],"restricted":"no","targets":["method_result:get_annotations#/methods/get_annotations/returns/$defs/Annotation/properties/alertName"]},
{"run":0,"category":0,"type":[9,960],"secret":["no",10,"panel"],"personal":["yes",940,"panel"],"restricted":"yes","reasons":[0],"targets":["method_result:get_annotations#/methods/get_annotations/returns/$defs/Annotation/properties/avatarUrl"]},
{"run":0,"category":2,"type":[2,1000],"secret":["no",0,"model"],"personal":["no",10,"model"],"restricted":"no","targets":["method_result:get_annotations#/methods/get_annotations/returns/$defs/Annotation/properties/created"]},
{"run":0,"category":0,"type":[1,970],"secret":["no",0,"model"],"personal":["no",0,"model"],"restricted":"no","targets":["method_result:get_annotations#/methods/get_annotations/returns/$defs/Annotation/properties/dashboardId"]},
{"run":0,"category":0,"secret":["no",10,"model"],"personal":["no",10,"model"],"restricted":"no","targets":["method_result:get_annotations#/methods/get_annotations/returns/$defs/Annotation/properties/dashboardUID"]},
{"run":0,"secret":["unresolved",30,"contents"],"personal":["unresolved",50,"contents"],"restricted":"unresolved","targets":["method_result:get_annotations#/methods/get_annotations/returns/$defs/Annotation/properties/data"]},
{"run":0,"secret":["unresolved",40,"contents"],"personal":["unresolved",60,"contents"],"restricted":"unresolved","targets":["method_result:get_annotations#/methods/get_annotations/returns/$defs/Annotation/properties/data/anyOf/0"]},
{"run":0,"category":8,"secret":["no",20,"schema"],"personal":["no",20,"schema"],"restricted":"no","targets":["method_result:get_annotations#/methods/get_annotations/returns/$defs/Annotation/properties/data/anyOf/1"]},
{"run":0,"category":9,"type":[10,1000],"secret":["no",20,"panel"],"personal":["yes",990,"panel"],"restricted":"yes","reasons":[0],"targets":["method_result:get_annotations#/methods/get_annotations/returns/$defs/Annotation/properties/email"]},
{"run":0,"category":0,"type":[1,940],"secret":["no",10,"model"],"personal":["no",80,"model"],"restricted":"no","targets":["method_result:get_annotations#/methods/get_annotations/returns/$defs/Annotation/properties/id"]},
{"run":0,"category":0,"type":[11,990],"secret":["no",10,"panel"],"personal":["yes",980,"panel"],"restricted":"yes","reasons":[0],"targets":["method_result:get_annotations#/methods/get_annotations/returns/$defs/Annotation/properties/login"]},
{"run":0,"category":1,"secret":["no",10,"model"],"personal":["no",40,"model"],"restricted":"no","targets":["method_result:get_annotations#/methods/get_annotations/returns/$defs/Annotation/properties/newState"]},
{"run":0,"category":0,"secret":["no",0,"model"],"personal":["no",0,"model"],"restricted":"no","targets":["method_result:get_annotations#/methods/get_annotations/returns/$defs/Annotation/properties/panelId"]},
{"run":0,"category":1,"secret":["no",10,"model"],"personal":["no",40,"model"],"restricted":"no","targets":["method_result:get_annotations#/methods/get_annotations/returns/$defs/Annotation/properties/prevState"]},
{"run":0,"secret":["no",10,"contents"],"personal":["no",50,"contents"],"restricted":"no","targets":["method_result:get_annotations#/methods/get_annotations/returns/$defs/Annotation/properties/tags"]},
{"run":0,"category":1,"type":[4,800],"secret":["no",10,"model"],"personal":["no",30,"model"],"restricted":"no","targets":["method_result:get_annotations#/methods/get_annotations/returns/$defs/Annotation/properties/tags/items"]},
{"run":0,"category":8,"type":[12,770],"secret":["no",20,"model"],"personal":["no",120,"model"],"restricted":"no","targets":["method_result:get_annotations#/methods/get_annotations/returns/$defs/Annotation/properties/text"]},
{"run":0,"category":2,"type":[2,1000],"secret":["no",0,"model"],"personal":["no",10,"model"],"restricted":"no","targets":["method_result:get_annotations#/methods/get_annotations/returns/$defs/Annotation/properties/time"]},
{"run":0,"category":2,"type":[2,1000],"secret":["no",0,"model"],"personal":["no",10,"model"],"restricted":"no","targets":["method_result:get_annotations#/methods/get_annotations/returns/$defs/Annotation/properties/timeEnd"]},
{"run":0,"category":2,"type":[2,1000],"secret":["no",0,"model"],"personal":["no",10,"model"],"restricted":"no","targets":["method_result:get_annotations#/methods/get_annotations/returns/$defs/Annotation/properties/updated"]},
{"run":0,"category":4,"type":[13,780],"secret":["no",10,"panel"],"personal":["yes",990,"panel"],"restricted":"yes","reasons":[0],"targets":["method_result:get_annotations#/methods/get_annotations/returns/$defs/Annotation/properties/userId"]},
{"run":0,"category":4,"secret":["no",10,"panel"],"personal":["yes",990,"panel"],"restricted":"yes","reasons":[0],"targets":["method_result:get_annotations#/methods/get_annotations/returns/$defs/Annotation/properties/userUID"]},
{"run":0,"secret":["unresolved",20,"contents"],"personal":["unresolved",90,"contents"],"restricted":"unresolved","targets":["method_result:get_annotations#/methods/get_annotations/returns/$defs/Json","method_result:get_dashboard_by_uid#/methods/get_dashboard_by_uid/returns/$defs/Json","method_result:get_datasource_by_uid#/methods/get_datasource_by_uid/returns/$defs/Json","method_result:list_datasources#/methods/list_datasources/returns/$defs/Json"]},
{"run":0,"secret":["no",60,"model"],"personal":["no",60,"model"],"restricted":"unresolved","targets":["method_result:get_annotations#/methods/get_annotations/returns/$defs/Json/additionalProperties","method_result:get_dashboard_by_uid#/methods/get_dashboard_by_uid/returns/$defs/Json/additionalProperties","method_result:get_datasource_by_uid#/methods/get_datasource_by_uid/returns/$defs/Json/additionalProperties","method_result:list_datasources#/methods/list_datasources/returns/$defs/Json/additionalProperties"]},
{"run":0,"secret":["no",10,"contents"],"personal":["yes",150,"contents"],"restricted":"yes","reasons":[0],"targets":["method_result:get_annotations#/methods/get_annotations/returns/items"]},
{"run":0,"secret":["no",20,"contents"],"personal":["no",20,"contents"],"restricted":"no","targets":["method_result:get_current_org#/methods/get_current_org/returns"]},
{"run":0,"secret":["no",10,"contents"],"personal":["no",40,"contents"],"restricted":"no","targets":["method_result:get_current_org#/methods/get_current_org/returns/$defs/Address"]},
{"run":0,"category":9,"type":[14,1000],"secret":["no",0,"model"],"personal":["no",60,"model"],"restricted":"no","targets":["method_result:get_current_org#/methods/get_current_org/returns/$defs/Address/properties/address1"]},
{"run":0,"category":9,"type":[14,980],"secret":["no",0,"model"],"personal":["no",40,"model"],"restricted":"no","targets":["method_result:get_current_org#/methods/get_current_org/returns/$defs/Address/properties/address2"]},
{"run":0,"category":9,"type":[14,740],"secret":["no",0,"model"],"personal":["no",20,"model"],"restricted":"no","targets":["method_result:get_current_org#/methods/get_current_org/returns/$defs/Address/properties/city"]},
{"run":0,"category":9,"type":[15,940],"secret":["no",0,"model"],"personal":["no",10,"model"],"restricted":"no","targets":["method_result:get_current_org#/methods/get_current_org/returns/$defs/Address/properties/country"]},
{"run":0,"category":9,"type":[14,830],"secret":["no",0,"model"],"personal":["no",10,"model"],"restricted":"no","targets":["method_result:get_current_org#/methods/get_current_org/returns/$defs/Address/properties/state"]},
{"run":0,"category":9,"type":[14,1000],"secret":["no",0,"model"],"personal":["no",30,"model"],"restricted":"no","targets":["method_result:get_current_org#/methods/get_current_org/returns/$defs/Address/properties/zipCode"]},
{"run":0,"secret":["no",10,"contents"],"personal":["no",20,"contents"],"restricted":"no","targets":["method_result:get_current_org#/methods/get_current_org/returns/$defs/OrgDetailsDto"]},
{"run":0,"secret":["no",10,"contents"],"personal":["no",30,"contents"],"restricted":"no","targets":["method_result:get_current_org#/methods/get_current_org/returns/$defs/OrgDetailsDto/properties/address"]},
{"run":0,"secret":["no",10,"contents"],"personal":["no",40,"contents"],"restricted":"no","targets":["method_result:get_current_org#/methods/get_current_org/returns/$defs/OrgDetailsDto/properties/address/anyOf/0"]},
{"run":0,"category":9,"type":[14,720],"secret":["no",0,"schema"],"personal":["no",20,"schema"],"restricted":"no","targets":["method_result:get_current_org#/methods/get_current_org/returns/$defs/OrgDetailsDto/properties/address/anyOf/1"]},
{"run":0,"category":0,"type":[1,980],"secret":["no",0,"model"],"personal":["no",0,"model"],"restricted":"no","targets":["method_result:get_current_org#/methods/get_current_org/returns/$defs/OrgDetailsDto/properties/id"]},
{"run":0,"category":9,"type":[16,950],"secret":["no",0,"model"],"personal":["no",10,"model"],"restricted":"no","targets":["method_result:get_current_org#/methods/get_current_org/returns/$defs/OrgDetailsDto/properties/name"]},
{"run":0,"secret":["no",30,"contents"],"personal":["yes",40,"contents"],"restricted":"yes","reasons":[0],"targets":["method_result:get_dashboard_by_uid#/methods/get_dashboard_by_uid/returns"]},
{"run":0,"secret":["no",10,"contents"],"personal":["no",30,"contents"],"restricted":"no","targets":["method_result:get_dashboard_by_uid#/methods/get_dashboard_by_uid/returns/$defs/AnnotationActions"]},
{"run":0,"category":5,"type":[5,890],"secret":["no",10,"schema"],"personal":["no",10,"schema"],"restricted":"no","targets":["method_result:get_dashboard_by_uid#/methods/get_dashboard_by_uid/returns/$defs/AnnotationActions/properties/canAdd"]},
{"run":0,"category":5,"type":[5,890],"secret":["no",10,"schema"],"personal":["no",20,"schema"],"restricted":"no","targets":["method_result:get_dashboard_by_uid#/methods/get_dashboard_by_uid/returns/$defs/AnnotationActions/properties/canDelete"]},
{"run":0,"category":5,"type":[5,910],"secret":["no",10,"schema"],"personal":["no",10,"schema"],"restricted":"no","targets":["method_result:get_dashboard_by_uid#/methods/get_dashboard_by_uid/returns/$defs/AnnotationActions/properties/canEdit"]},
{"run":0,"secret":["no",10,"contents"],"personal":["no",70,"contents"],"restricted":"no","targets":["method_result:get_dashboard_by_uid#/methods/get_dashboard_by_uid/returns/$defs/AnnotationPermission"]},
{"run":0,"secret":["no",20,"contents"],"personal":["no",30,"contents"],"restricted":"no","targets":["method_result:get_dashboard_by_uid#/methods/get_dashboard_by_uid/returns/$defs/AnnotationPermission/properties/dashboard"]},
{"run":0,"secret":["no",10,"contents"],"personal":["no",20,"contents"],"restricted":"no","targets":["method_result:get_dashboard_by_uid#/methods/get_dashboard_by_uid/returns/$defs/AnnotationPermission/properties/dashboard/anyOf/0"]},
{"run":0,"category":5,"secret":["no",10,"schema"],"personal":["no",10,"schema"],"restricted":"no","targets":["method_result:get_dashboard_by_uid#/methods/get_dashboard_by_uid/returns/$defs/AnnotationPermission/properties/dashboard/anyOf/1"]},
{"run":0,"secret":["no",20,"contents"],"personal":["yes",50,"contents"],"restricted":"yes","reasons":[0],"targets":["method_result:get_dashboard_by_uid#/methods/get_dashboard_by_uid/returns/$defs/DashboardFullWithMeta"]},
{"run":0,"secret":["unresolved",30,"contents"],"personal":["unresolved",10,"contents"],"restricted":"unresolved","targets":["method_result:get_dashboard_by_uid#/methods/get_dashboard_by_uid/returns/$defs/DashboardFullWithMeta/properties/dashboard"]},
{"run":0,"secret":["unresolved",30,"contents"],"personal":["unresolved",80,"contents"],"restricted":"unresolved","targets":["method_result:get_dashboard_by_uid#/methods/get_dashboard_by_uid/returns/$defs/DashboardFullWithMeta/properties/dashboard/anyOf/0"]},
{"run":0,"category":8,"secret":["no",10,"schema"],"personal":["no",20,"schema"],"restricted":"no","targets":["method_result:get_dashboard_by_uid#/methods/get_dashboard_by_uid/returns/$defs/DashboardFullWithMeta/properties/dashboard/anyOf/1"]},
{"run":0,"secret":["no",10,"contents"],"personal":["yes",50,"contents"],"restricted":"yes","reasons":[0],"targets":["method_result:get_dashboard_by_uid#/methods/get_dashboard_by_uid/returns/$defs/DashboardFullWithMeta/properties/meta"]},
{"run":0,"secret":["no",10,"contents"],"personal":["yes",170,"contents"],"restricted":"yes","reasons":[0],"targets":["method_result:get_dashboard_by_uid#/methods/get_dashboard_by_uid/returns/$defs/DashboardFullWithMeta/properties/meta/anyOf/0"]},
{"run":0,"category":10,"secret":["no",10,"schema"],"personal":["no",20,"schema"],"restricted":"no","targets":["method_result:get_dashboard_by_uid#/methods/get_dashboard_by_uid/returns/$defs/DashboardFullWithMeta/properties/meta/anyOf/1"]},
{"run":0,"secret":["no",10,"contents"],"personal":["yes",80,"contents"],"restricted":"yes","reasons":[0],"targets":["method_result:get_dashboard_by_uid#/methods/get_dashboard_by_uid/returns/$defs/DashboardMeta"]},
{"run":0,"secret":["no",10,"contents"],"personal":["no",50,"contents"],"restricted":"no","targets":["method_result:get_dashboard_by_uid#/methods/get_dashboard_by_uid/returns/$defs/DashboardMeta/properties/annotationsPermissions"]},
{"run":0,"secret":["no",10,"contents"],"personal":["no",90,"contents"],"restricted":"no","targets":["method_result:get_dashboard_by_uid#/methods/get_dashboard_by_uid/returns/$defs/DashboardMeta/properties/annotationsPermissions/anyOf/0"]},
{"run":0,"category":5,"secret":["no",10,"schema"],"personal":["no",20,"schema"],"restricted":"no","targets":["method_result:get_dashboard_by_uid#/methods/get_dashboard_by_uid/returns/$defs/DashboardMeta/properties/annotationsPermissions/anyOf/1"]},
{"run":0,"category":0,"type":[17,880],"secret":["no",0,"model"],"personal":["no",0,"model"],"restricted":"no","targets":["method_result:get_dashboard_by_uid#/methods/get_dashboard_by_uid/returns/$defs/DashboardMeta/properties/apiVersion"]},
{"run":0,"category":5,"type":[5,950],"secret":["no",10,"schema"],"personal":["no",190,"schema"],"restricted":"no","targets":["method_result:get_dashboard_by_uid#/methods/get_dashboard_by_uid/returns/$defs/DashboardMeta/properties/canAdmin"]},
{"run":0,"category":5,"type":[5,880],"secret":["no",10,"schema"],"personal":["no",10,"schema"],"restricted":"no","targets":["method_result:get_dashboard_by_uid#/methods/get_dashboard_by_uid/returns/$defs/DashboardMeta/properties/canDelete"]},
{"run":0,"category":5,"type":[5,920],"secret":["no",10,"schema"],"personal":["no",30,"schema"],"restricted":"no","targets":["method_result:get_dashboard_by_uid#/methods/get_dashboard_by_uid/returns/$defs/DashboardMeta/properties/canEdit"]},
{"run":0,"category":5,"type":[5,880],"secret":["no",10,"schema"],"personal":["no",10,"schema"],"restricted":"no","targets":["method_result:get_dashboard_by_uid#/methods/get_dashboard_by_uid/returns/$defs/DashboardMeta/properties/canSave"]},
{"run":0,"category":5,"type":[5,820],"secret":["no",0,"schema"],"personal":["no",30,"schema"],"restricted":"no","targets":["method_result:get_dashboard_by_uid#/methods/get_dashboard_by_uid/returns/$defs/DashboardMeta/properties/canStar"]},
{"run":0,"category":2,"type":[2,1000],"secret":["no",0,"model"],"personal":["no",10,"model"],"restricted":"no","targets":["method_result:get_dashboard_by_uid#/methods/get_dashboard_by_uid/returns/$defs/DashboardMeta/properties/created"]},
{"run":0,"category":4,"type":[13,980],"secret":["no",10,"panel"],"personal":["yes",920,"panel"],"restricted":"yes","reasons":[0],"targets":["method_result:get_dashboard_by_uid#/methods/get_dashboard_by_uid/returns/$defs/DashboardMeta/properties/createdBy"]},
{"run":0,"category":2,"type":[2,940],"secret":["no",10,"model"],"personal":["no",0,"model"],"restricted":"no","targets":["method_result:get_dashboard_by_uid#/methods/get_dashboard_by_uid/returns/$defs/DashboardMeta/properties/expires"]},
{"run":0,"category":0,"type":[1,1000],"secret":["no",0,"model"],"personal":["no",0,"model"],"restricted":"no","targets":["method_result:get_dashboard_by_uid#/methods/get_dashboard_by_uid/returns/$defs/DashboardMeta/properties/folderId"]},
{"run":0,"category":8,"type":[12,980],"secret":["no",0,"model"],"personal":["no",10,"model"],"restricted":"no","targets":["method_result:get_dashboard_by_uid#/methods/get_dashboard_by_uid/returns/$defs/DashboardMeta/properties/folderTitle"]},
{"run":0,"category":0,"type":[1,730],"secret":["no",0,"model"],"personal":["no",0,"model"],"restricted":"no","targets":["method_result:get_dashboard_by_uid#/methods/get_dashboard_by_uid/returns/$defs/DashboardMeta/properties/folderUid"]},
{"run":0,"category":0,"type":[9,1000],"secret":["no",10,"model"],"personal":["no",10,"model"],"restricted":"no","targets":["method_result:get_dashboard_by_uid#/methods/get_dashboard_by_uid/returns/$defs/DashboardMeta/properties/folderUrl"]},
{"run":0,"category":5,"type":[5,700],"secret":["no",0,"schema"],"personal":["no",0,"schema"],"restricted":"no","targets":["method_result:get_dashboard_by_uid#/methods/get_dashboard_by_uid/returns/$defs/DashboardMeta/properties/hasAcl"]},
{"run":0,"category":1,"secret":["no",0,"schema"],"personal":["no",0,"schema"],"restricted":"no","targets":["method_result:get_dashboard_by_uid#/methods/get_dashboard_by_uid/returns/$defs/DashboardMeta/properties/isFolder"]},
{"run":0,"category":1,"secret":["no",0,"schema"],"personal":["no",0,"schema"],"restricted":"no","targets":["method_result:get_dashboard_by_uid#/methods/get_dashboard_by_uid/returns/$defs/DashboardMeta/properties/isSnapshot"]},
{"run":0,"category":1,"secret":["no",0,"schema"],"personal":["no",0,"schema"],"restricted":"no","targets":["method_result:get_dashboard_by_uid#/methods/get_dashboard_by_uid/returns/$defs/DashboardMeta/properties/provisioned"]},
{"run":0,"category":0,"type":[1,790],"secret":["no",10,"model"],"personal":["no",10,"model"],"restricted":"no","targets":["method_result:get_dashboard_by_uid#/methods/get_dashboard_by_uid/returns/$defs/DashboardMeta/properties/provisionedExternalId"]},
{"run":0,"category":7,"type":[18,720],"secret":["no",10,"schema"],"personal":["no",0,"schema"],"restricted":"no","targets":["method_result:get_dashboard_by_uid#/methods/get_dashboard_by_uid/returns/$defs/DashboardMeta/properties/publicDashboardEnabled"]},
{"run":0,"category":0,"type":[19,1000],"secret":["no",10,"model"],"personal":["no",10,"model"],"restricted":"no","targets":["method_result:get_dashboard_by_uid#/methods/get_dashboard_by_uid/returns/$defs/DashboardMeta/properties/slug"]},
{"run":0,"category":1,"type":[0,1000],"secret":["no",0,"model"],"personal":["no",0,"model"],"restricted":"no","targets":["method_result:get_dashboard_by_uid#/methods/get_dashboard_by_uid/returns/$defs/DashboardMeta/properties/type"]},
{"run":0,"category":2,"type":[2,1000],"secret":["no",0,"model"],"personal":["no",10,"model"],"restricted":"no","targets":["method_result:get_dashboard_by_uid#/methods/get_dashboard_by_uid/returns/$defs/DashboardMeta/properties/updated"]},
{"run":0,"category":4,"type":[13,970],"secret":["no",10,"panel"],"personal":["yes",940,"panel"],"restricted":"yes","reasons":[0],"targets":["method_result:get_dashboard_by_uid#/methods/get_dashboard_by_uid/returns/$defs/DashboardMeta/properties/updatedBy"]},
{"run":0,"category":0,"type":[9,1000],"secret":["no",10,"model"],"personal":["no",10,"model"],"restricted":"no","targets":["method_result:get_dashboard_by_uid#/methods/get_dashboard_by_uid/returns/$defs/DashboardMeta/properties/url"]},
{"run":0,"category":0,"type":[17,1000],"secret":["no",0,"model"],"personal":["no",0,"model"],"restricted":"no","targets":["method_result:get_dashboard_by_uid#/methods/get_dashboard_by_uid/returns/$defs/DashboardMeta/properties/version"]},
{"run":0,"secret":["no",10,"contents"],"personal":["no",10,"contents"],"restricted":"no","targets":["method_result:get_dashboard_tags#/methods/get_dashboard_tags/returns"]},
{"run":0,"secret":["no",10,"contents"],"personal":["no",10,"contents"],"restricted":"no","targets":["method_result:get_dashboard_tags#/methods/get_dashboard_tags/returns/$defs/DashboardTagCloudItem"]},
{"run":0,"category":3,"type":[6,1000],"secret":["no",0,"model"],"personal":["no",0,"model"],"restricted":"no","targets":["method_result:get_dashboard_tags#/methods/get_dashboard_tags/returns/$defs/DashboardTagCloudItem/properties/count"]},
{"run":0,"category":8,"secret":["no",10,"model"],"personal":["no",20,"model"],"restricted":"no","targets":["method_result:get_dashboard_tags#/methods/get_dashboard_tags/returns/$defs/DashboardTagCloudItem/properties/term"]},
{"run":0,"secret":["no",10,"contents"],"personal":["no",10,"contents"],"restricted":"no","targets":["method_result:get_dashboard_tags#/methods/get_dashboard_tags/returns/items"]},
{"run":0,"secret":["unresolved",300,"contents"],"personal":["unresolved",10,"contents"],"restricted":"unresolved","targets":["method_result:get_datasource_by_uid#/methods/get_datasource_by_uid/returns"]},
{"run":0,"secret":["unresolved",320,"contents"],"personal":["unresolved",10,"contents"],"restricted":"unresolved","targets":["method_result:get_datasource_by_uid#/methods/get_datasource_by_uid/returns/$defs/DataSource"]},
{"run":0,"category":1,"type":[0,820],"secret":["no",90,"contents"],"personal":["no",10,"contents"],"restricted":"no","targets":["method_result:get_datasource_by_uid#/methods/get_datasource_by_uid/returns/$defs/DataSource/properties/access"]},
{"run":0,"secret":["no",50,"contents"],"personal":["no",50,"contents"],"restricted":"no","targets":["method_result:get_datasource_by_uid#/methods/get_datasource_by_uid/returns/$defs/DataSource/properties/access/anyOf/0"]},
{"run":0,"category":5,"secret":["no",20,"schema"],"personal":["no",20,"schema"],"restricted":"no","targets":["method_result:get_datasource_by_uid#/methods/get_datasource_by_uid/returns/$defs/DataSource/properties/access/anyOf/1"]},
{"run":0,"secret":["no",30,"contents"],"personal":["no",60,"contents"],"restricted":"no","targets":["method_result:get_datasource_by_uid#/methods/get_datasource_by_uid/returns/$defs/DataSource/properties/accessControl"]},
{"run":0,"secret":["no",50,"contents"],"personal":["no",110,"contents"],"restricted":"no","targets":["method_result:get_datasource_by_uid#/methods/get_datasource_by_uid/returns/$defs/DataSource/properties/accessControl/anyOf/0"]},
{"run":0,"category":5,"secret":["no",20,"schema"],"personal":["no",30,"schema"],"restricted":"no","targets":["method_result:get_datasource_by_uid#/methods/get_datasource_by_uid/returns/$defs/DataSource/properties/accessControl/anyOf/1"]},
{"run":0,"category":7,"secret":["no",10,"schema"],"personal":["no",0,"schema"],"restricted":"no","targets":["method_result:get_datasource_by_uid#/methods/get_datasource_by_uid/returns/$defs/DataSource/properties/basicAuth"]},
{"run":0,"category":0,"type":[11,1000],"secret":["no",40,"model"],"personal":["no",250,"model"],"restricted":"unresolved","targets":["method_result:get_datasource_by_uid#/methods/get_datasource_by_uid/returns/$defs/DataSource/properties/basicAuthUser"]},
{"run":0,"category":0,"type":[8,930],"secret":["no",20,"model"],"personal":["no",0,"model"],"restricted":"no","targets":["method_result:get_datasource_by_uid#/methods/get_datasource_by_uid/returns/$defs/DataSource/properties/database"]},
{"run":0,"category":0,"type":[1,990],"secret":["no",10,"model"],"personal":["no",0,"model"],"restricted":"no","targets":["method_result:get_datasource_by_uid#/methods/get_datasource_by_uid/returns/$defs/DataSource/properties/id"]},
{"run":0,"category":1,"secret":["no",0,"schema"],"personal":["no",0,"schema"],"restricted":"no","targets":["method_result:get_datasource_by_uid#/methods/get_datasource_by_uid/returns/$defs/DataSource/properties/isDefault"]},
{"run":0,"secret":["unresolved",650,"contents"],"personal":["unresolved",30,"contents"],"restricted":"unresolved","targets":["method_result:get_datasource_by_uid#/methods/get_datasource_by_uid/returns/$defs/DataSource/properties/jsonData"]},
{"run":0,"secret":["unresolved",640,"contents"],"personal":["unresolved",30,"contents"],"restricted":"unresolved","targets":["method_result:get_datasource_by_uid#/methods/get_datasource_by_uid/returns/$defs/DataSource/properties/jsonData/anyOf/0"]},
{"run":0,"category":8,"type":[20,910],"secret":["no",30,"schema"],"personal":["no",10,"schema"],"restricted":"no","targets":["method_result:get_datasource_by_uid#/methods/get_datasource_by_uid/returns/$defs/DataSource/properties/jsonData/anyOf/1"]},
{"run":0,"category":0,"type":[8,990],"secret":["no",0,"model"],"personal":["no",10,"model"],"restricted":"no","targets":["method_result:get_datasource_by_uid#/methods/get_datasource_by_uid/returns/$defs/DataSource/properties/name"]},
{"run":0,"category":0,"type":[1,970],"secret":["no",0,"model"],"personal":["no",10,"model"],"restricted":"no","targets":["method_result:get_datasource_by_uid#/methods/get_datasource_by_uid/returns/$defs/DataSource/properties/orgId"]},
{"run":0,"category":7,"secret":["no",0,"schema"],"personal":["no",0,"schema"],"restricted":"no","targets":["method_result:get_datasource_by_uid#/methods/get_datasource_by_uid/returns/$defs/DataSource/properties/readOnly"]},
{"run":0,"secret":["no",30,"contents"],"personal":["no",10,"contents"],"restricted":"no","targets":["method_result:get_datasource_by_uid#/methods/get_datasource_by_uid/returns/$defs/DataSource/properties/secureJsonFields"]},
{"run":0,"category":1,"secret":["no",20,"schema"],"personal":["no",0,"schema"],"restricted":"no","targets":["method_result:get_datasource_by_uid#/methods/get_datasource_by_uid/returns/$defs/DataSource/properties/secureJsonFields/additionalProperties"]},
{"run":0,"category":1,"type":[0,760],"secret":["no",0,"model"],"personal":["no",0,"model"],"restricted":"no","targets":["method_result:get_datasource_by_uid#/methods/get_datasource_by_uid/returns/$defs/DataSource/properties/type"]},
{"run":0,"category":0,"type":[9,970],"secret":["no",0,"model"],"personal":["no",0,"model"],"restricted":"no","targets":["method_result:get_datasource_by_uid#/methods/get_datasource_by_uid/returns/$defs/DataSource/properties/typeLogoUrl"]},
{"run":0,"category":0,"secret":["no",10,"model"],"personal":["no",0,"model"],"restricted":"no","targets":["method_result:get_datasource_by_uid#/methods/get_datasource_by_uid/returns/$defs/DataSource/properties/uid"]},
{"run":0,"category":0,"type":[9,1000],"secret":["no",40,"model"],"personal":["no",10,"model"],"restricted":"no","targets":["method_result:get_datasource_by_uid#/methods/get_datasource_by_uid/returns/$defs/DataSource/properties/url"]},
{"run":0,"category":0,"type":[11,940],"secret":["no",20,"panel"],"personal":["unresolved",440,"panel"],"restricted":"unresolved","targets":["method_result:get_datasource_by_uid#/methods/get_datasource_by_uid/returns/$defs/DataSource/properties/user"]},
{"run":0,"category":0,"type":[17,1000],"secret":["no",0,"model"],"personal":["no",0,"model"],"restricted":"no","targets":["method_result:get_datasource_by_uid#/methods/get_datasource_by_uid/returns/$defs/DataSource/properties/version"]},
{"run":0,"category":7,"secret":["no",10,"schema"],"personal":["no",0,"schema"],"restricted":"no","targets":["method_result:get_datasource_by_uid#/methods/get_datasource_by_uid/returns/$defs/DataSource/properties/withCredentials"]},
{"run":0,"category":1,"secret":["no",100,"panel"],"personal":["no",40,"panel"],"restricted":"no","targets":["method_result:get_datasource_by_uid#/methods/get_datasource_by_uid/returns/$defs/DsAccess","method_result:list_datasources#/methods/list_datasources/returns/$defs/DsAccess"]},
{"run":0,"secret":["no",10,"contents"],"personal":["no",50,"contents"],"restricted":"no","targets":["method_result:get_datasource_by_uid#/methods/get_datasource_by_uid/returns/$defs/Metadata","method_result:get_folder_by_uid#/methods/get_folder_by_uid/returns/$defs/Metadata"]},
{"run":0,"category":7,"secret":["no",10,"schema"],"personal":["no",10,"schema"],"restricted":"no","targets":["method_result:get_datasource_by_uid#/methods/get_datasource_by_uid/returns/$defs/Metadata/additionalProperties","method_result:get_folder_by_uid#/methods/get_folder_by_uid/returns/$defs/Metadata/additionalProperties"]},
{"run":0,"secret":["no",10,"contents"],"personal":["yes",10,"contents"],"restricted":"yes","reasons":[0],"targets":["method_result:get_folder_by_uid#/methods/get_folder_by_uid/returns"]},
{"run":0,"secret":["no",10,"contents"],"personal":["yes",10,"contents"],"restricted":"yes","reasons":[0],"targets":["method_result:get_folder_by_uid#/methods/get_folder_by_uid/returns/$defs/Folder"]},
{"run":0,"secret":["no",20,"contents"],"personal":["no",80,"contents"],"restricted":"no","targets":["method_result:get_folder_by_uid#/methods/get_folder_by_uid/returns/$defs/Folder/properties/accessControl"]},
{"run":0,"secret":["no",20,"contents"],"personal":["no",110,"contents"],"restricted":"no","targets":["method_result:get_folder_by_uid#/methods/get_folder_by_uid/returns/$defs/Folder/properties/accessControl/anyOf/0"]},
{"run":0,"category":5,"type":[5,720],"secret":["no",10,"schema"],"personal":["no",50,"schema"],"restricted":"no","targets":["method_result:get_folder_by_uid#/methods/get_folder_by_uid/returns/$defs/Folder/properties/accessControl/anyOf/1"]},
{"run":0,"category":5,"type":[5,930],"secret":["no",10,"schema"],"personal":["no",30,"schema"],"restricted":"no","targets":["method_result:get_folder_by_uid#/methods/get_folder_by_uid/returns/$defs/Folder/properties/canAdmin"]},
{"run":0,"category":5,"type":[5,870],"secret":["no",10,"schema"],"personal":["no",10,"schema"],"restricted":"no","targets":["method_result:get_folder_by_uid#/methods/get_folder_by_uid/returns/$defs/Folder/properties/canDelete"]},
{"run":0,"category":5,"type":[5,910],"secret":["no",10,"schema"],"personal":["no",10,"schema"],"restricted":"no","targets":["method_result:get_folder_by_uid#/methods/get_folder_by_uid/returns/$defs/Folder/properties/canEdit"]},
{"run":0,"category":5,"type":[5,870],"secret":["no",10,"schema"],"personal":["no",10,"schema"],"restricted":"no","targets":["method_result:get_folder_by_uid#/methods/get_folder_by_uid/returns/$defs/Folder/properties/canSave"]},
{"run":0,"category":2,"type":[2,990],"secret":["no",0,"model"],"personal":["no",10,"model"],"restricted":"no","targets":["method_result:get_folder_by_uid#/methods/get_folder_by_uid/returns/$defs/Folder/properties/created"]},
{"run":0,"category":4,"type":[13,980],"secret":["no",10,"panel"],"personal":["yes",900,"panel"],"restricted":"yes","reasons":[0],"targets":["method_result:get_folder_by_uid#/methods/get_folder_by_uid/returns/$defs/Folder/properties/createdBy"]},
{"run":0,"category":5,"type":[5,710],"secret":["no",0,"schema"],"personal":["no",0,"schema"],"restricted":"no","targets":["method_result:get_folder_by_uid#/methods/get_folder_by_uid/returns/$defs/Folder/properties/hasAcl"]},
{"run":0,"category":0,"type":[1,980],"secret":["no",10,"model"],"personal":["no",0,"model"],"restricted":"no","targets":["method_result:get_folder_by_uid#/methods/get_folder_by_uid/returns/$defs/Folder/properties/id"]},
{"run":0,"category":0,"secret":["unresolved",10,"contents"],"personal":["unresolved",350,"contents"],"restricted":"unresolved","targets":["method_result:get_folder_by_uid#/methods/get_folder_by_uid/returns/$defs/Folder/properties/managedBy"]},
{"run":0,"category":1,"type":[0,970],"secret":["unresolved",10,"contents"],"personal":["unresolved",270,"contents"],"restricted":"unresolved","targets":["method_result:get_folder_by_uid#/methods/get_folder_by_uid/returns/$defs/Folder/properties/managedBy/anyOf/0"]},
{"run":0,"category":10,"secret":["no",10,"schema"],"personal":["no",190,"schema"],"restricted":"no","targets":["method_result:get_folder_by_uid#/methods/get_folder_by_uid/returns/$defs/Folder/properties/managedBy/anyOf/1"]},
{"run":0,"category":0,"type":[1,980],"secret":["no",0,"model"],"personal":["no",0,"model"],"restricted":"no","targets":["method_result:get_folder_by_uid#/methods/get_folder_by_uid/returns/$defs/Folder/properties/orgId"]},
{"run":0,"category":0,"type":[1,890],"secret":["no",0,"model"],"personal":["no",0,"model"],"restricted":"no","targets":["method_result:get_folder_by_uid#/methods/get_folder_by_uid/returns/$defs/Folder/properties/parentUid"]},
{"run":0,"secret":["no",0,"contents"],"personal":["yes",0,"contents"],"restricted":"yes","reasons":[0],"targets":["method_result:get_folder_by_uid#/methods/get_folder_by_uid/returns/$defs/Folder/properties/parents"]},
{"run":0,"secret":["no",0,"contents"],"personal":["yes",0,"contents"],"restricted":"yes","reasons":[0],"targets":["method_result:get_folder_by_uid#/methods/get_folder_by_uid/returns/$defs/Folder/properties/parents/items"]},
{"run":0,"category":8,"type":[12,970],"secret":["no",0,"model"],"personal":["no",10,"model"],"restricted":"no","targets":["method_result:get_folder_by_uid#/methods/get_folder_by_uid/returns/$defs/Folder/properties/title"]},
{"run":0,"category":0,"secret":["no",10,"model"],"personal":["no",10,"model"],"restricted":"no","targets":["method_result:get_folder_by_uid#/methods/get_folder_by_uid/returns/$defs/Folder/properties/uid"]},
{"run":0,"category":2,"type":[2,1000],"secret":["no",0,"model"],"personal":["no",10,"model"],"restricted":"no","targets":["method_result:get_folder_by_uid#/methods/get_folder_by_uid/returns/$defs/Folder/properties/updated"]},
{"run":0,"category":4,"type":[13,990],"secret":["no",0,"panel"],"personal":["yes",920,"panel"],"restricted":"yes","reasons":[0],"targets":["method_result:get_folder_by_uid#/methods/get_folder_by_uid/returns/$defs/Folder/properties/updatedBy"]},
{"run":0,"category":0,"type":[9,990],"secret":["no",20,"model"],"personal":["no",10,"model"],"restricted":"no","targets":["method_result:get_folder_by_uid#/methods/get_folder_by_uid/returns/$defs/Folder/properties/url"]},
{"run":0,"category":0,"type":[17,1000],"secret":["no",0,"model"],"personal":["no",0,"model"],"restricted":"no","targets":["method_result:get_folder_by_uid#/methods/get_folder_by_uid/returns/$defs/Folder/properties/version"]},
{"run":0,"category":1,"type":[0,990],"secret":["no",0,"model"],"personal":["no",80,"model"],"restricted":"no","targets":["method_result:get_folder_by_uid#/methods/get_folder_by_uid/returns/$defs/ManagerKind","method_result:list_folders#/methods/list_folders/returns/$defs/ManagerKind"]},
{"run":0,"secret":["no",10,"contents"],"personal":["no",10,"contents"],"restricted":"no","targets":["method_result:health#/methods/health/returns"]},
{"run":0,"secret":["no",10,"contents"],"personal":["no",10,"contents"],"restricted":"no","targets":["method_result:health#/methods/health/returns/$defs/HealthResponse"]},
{"run":0,"category":0,"secret":["no",20,"model"],"personal":["no",10,"model"],"restricted":"no","targets":["method_result:health#/methods/health/returns/$defs/HealthResponse/properties/apiserver"]},
{"run":0,"category":10,"type":[21,990],"secret":["no",0,"model"],"personal":["no",10,"model"],"restricted":"no","targets":["method_result:health#/methods/health/returns/$defs/HealthResponse/properties/commit"]},
{"run":0,"category":0,"secret":["no",20,"model"],"personal":["no",10,"model"],"restricted":"no","targets":["method_result:health#/methods/health/returns/$defs/HealthResponse/properties/database"]},
{"run":0,"category":10,"type":[21,960],"secret":["no",10,"model"],"personal":["no",10,"model"],"restricted":"no","targets":["method_result:health#/methods/health/returns/$defs/HealthResponse/properties/enterpriseCommit"]},
{"run":0,"category":0,"type":[17,1000],"secret":["no",10,"model"],"personal":["no",0,"model"],"restricted":"no","targets":["method_result:health#/methods/health/returns/$defs/HealthResponse/properties/version"]},
{"run":0,"secret":["unresolved",20,"contents"],"personal":["unresolved",20,"contents"],"restricted":"unresolved","targets":["method_result:list_alert_rules#/methods/list_alert_rules/returns"]},
{"run":0,"secret":["unresolved",10,"contents"],"personal":["unresolved",10,"contents"],"restricted":"unresolved","targets":["method_result:list_alert_rules#/methods/list_alert_rules/returns/$defs/AlertQuery"]},
{"run":0,"category":0,"type":[1,740],"secret":["no",10,"model"],"personal":["no",0,"model"],"restricted":"no","targets":["method_result:list_alert_rules#/methods/list_alert_rules/returns/$defs/AlertQuery/properties/datasourceUid"]},
{"run":0,"secret":["unresolved",20,"contents"],"personal":["unresolved",10,"contents"],"restricted":"unresolved","targets":["method_result:list_alert_rules#/methods/list_alert_rules/returns/$defs/AlertQuery/properties/model"]},
{"run":0,"secret":["no",50,"model"],"personal":["no",40,"model"],"restricted":"unresolved","targets":["method_result:list_alert_rules#/methods/list_alert_rules/returns/$defs/AlertQuery/properties/model/additionalProperties"]},
{"run":0,"category":1,"type":[0,880],"secret":["no",0,"model"],"personal":["no",0,"model"],"restricted":"no","targets":["method_result:list_alert_rules#/methods/list_alert_rules/returns/$defs/AlertQuery/properties/queryType"]},
{"run":0,"category":0,"secret":["no",0,"model"],"personal":["no",10,"model"],"restricted":"no","targets":["method_result:list_alert_rules#/methods/list_alert_rules/returns/$defs/AlertQuery/properties/refId"]},
{"run":0,"secret":["no",0,"contents"],"personal":["no",0,"contents"],"restricted":"no","targets":["method_result:list_alert_rules#/methods/list_alert_rules/returns/$defs/AlertQuery/properties/relativeTimeRange"]},
{"run":0,"secret":["no",0,"contents"],"personal":["no",0,"contents"],"restricted":"no","targets":["method_result:list_alert_rules#/methods/list_alert_rules/returns/$defs/AlertQuery/properties/relativeTimeRange/anyOf/0"]},
{"run":0,"category":2,"type":[22,700],"secret":["no",0,"schema"],"personal":["no",0,"schema"],"restricted":"no","targets":["method_result:list_alert_rules#/methods/list_alert_rules/returns/$defs/AlertQuery/properties/relativeTimeRange/anyOf/1"]},
{"run":0,"secret":["no",50,"contents"],"personal":["no",90,"contents"],"restricted":"no","targets":["method_result:list_alert_rules#/methods/list_alert_rules/returns/$defs/AlertRuleNotificationSettings"]},
{"run":0,"category":0,"secret":["no",0,"contents"],"personal":["no",0,"contents"],"restricted":"no","targets":["method_result:list_alert_rules#/methods/list_alert_rules/returns/$defs/AlertRuleNotificationSettings/properties/active_time_intervals"]},
{"run":0,"category":2,"secret":["no",0,"model"],"personal":["no",0,"model"],"restricted":"no","targets":["method_result:list_alert_rules#/methods/list_alert_rules/returns/$defs/AlertRuleNotificationSettings/properties/active_time_intervals/items"]},
{"run":0,"category":1,"type":[4,950],"secret":["no",0,"contents"],"personal":["no",10,"contents"],"restricted":"no","targets":["method_result:list_alert_rules#/methods/list_alert_rules/returns/$defs/AlertRuleNotificationSettings/properties/group_by"]},
{"run":0,"category":1,"secret":["no",0,"model"],"personal":["no",60,"model"],"restricted":"no","targets":["method_result:list_alert_rules#/methods/list_alert_rules/returns/$defs/AlertRuleNotificationSettings/properties/group_by/items"]},
{"run":0,"category":2,"type":[22,1000],"secret":["no",0,"model"],"personal":["no",0,"model"],"restricted":"no","targets":["method_result:list_alert_rules#/methods/list_alert_rules/returns/$defs/AlertRuleNotificationSettings/properties/group_interval"]},
{"run":0,"category":2,"type":[22,1000],"secret":["no",0,"model"],"personal":["no",0,"model"],"restricted":"no","targets":["method_result:list_alert_rules#/methods/list_alert_rules/returns/$defs/AlertRuleNotificationSettings/properties/group_wait"]},
{"run":0,"category":0,"secret":["no",0,"contents"],"personal":["no",0,"contents"],"restricted":"no","targets":["method_result:list_alert_rules#/methods/list_alert_rules/returns/$defs/AlertRuleNotificationSettings/properties/mute_time_intervals"]},
{"run":0,"category":0,"secret":["no",0,"model"],"personal":["no",0,"model"],"restricted":"no","targets":["method_result:list_alert_rules#/methods/list_alert_rules/returns/$defs/AlertRuleNotificationSettings/properties/mute_time_intervals/items"]},
{"run":0,"category":0,"type":[8,860],"secret":["no",0,"model"],"personal":["no",10,"model"],"restricted":"no","targets":["method_result:list_alert_rules#/methods/list_alert_rules/returns/$defs/AlertRuleNotificationSettings/properties/policy"]},
{"run":0,"category":0,"type":[8,930],"secret":["no",10,"model"],"personal":["no",90,"model"],"restricted":"no","targets":["method_result:list_alert_rules#/methods/list_alert_rules/returns/$defs/AlertRuleNotificationSettings/properties/receiver"]},
{"run":0,"category":2,"type":[22,1000],"secret":["no",0,"model"],"personal":["no",0,"model"],"restricted":"no","targets":["method_result:list_alert_rules#/methods/list_alert_rules/returns/$defs/AlertRuleNotificationSettings/properties/repeat_interval"]},
{"run":0,"category":2,"type":[22,1000],"secret":["no",0,"model"],"personal":["no",0,"model"],"restricted":"no","targets":["method_result:list_alert_rules#/methods/list_alert_rules/returns/$defs/Duration"]},
{"run":0,"category":1,"type":[0,800],"secret":["no",10,"model"],"personal":["no",20,"model"],"restricted":"no","targets":["method_result:list_alert_rules#/methods/list_alert_rules/returns/$defs/Provenance"]},
{"run":0,"secret":["unresolved",10,"contents"],"personal":["unresolved",0,"contents"],"restricted":"unresolved","targets":["method_result:list_alert_rules#/methods/list_alert_rules/returns/$defs/ProvisionedAlertRule"]},
{"run":0,"secret":["unresolved",40,"contents"],"personal":["unresolved",40,"contents"],"restricted":"unresolved","targets":["method_result:list_alert_rules#/methods/list_alert_rules/returns/$defs/ProvisionedAlertRule/properties/annotations"]},
{"run":0,"category":8,"secret":["no",40,"model"],"personal":["no",70,"model"],"restricted":"unresolved","targets":["method_result:list_alert_rules#/methods/list_alert_rules/returns/$defs/ProvisionedAlertRule/properties/annotations/additionalProperties"]},
{"run":0,"category":7,"type":[23,870],"secret":["no",10,"model"],"personal":["no",10,"model"],"restricted":"no","targets":["method_result:list_alert_rules#/methods/list_alert_rules/returns/$defs/ProvisionedAlertRule/properties/condition"]},
{"run":0,"secret":["unresolved",60,"contents"],"personal":["unresolved",30,"contents"],"restricted":"unresolved","targets":["method_result:list_alert_rules#/methods/list_alert_rules/returns/$defs/ProvisionedAlertRule/properties/data"]},
{"run":0,"secret":["unresolved",20,"contents"],"personal":["unresolved",10,"contents"],"restricted":"unresolved","targets":["method_result:list_alert_rules#/methods/list_alert_rules/returns/$defs/ProvisionedAlertRule/properties/data/items"]},
{"run":0,"category":1,"type":[0,990],"secret":["no",0,"contents"],"personal":["no",0,"contents"],"restricted":"no","targets":["method_result:list_alert_rules#/methods/list_alert_rules/returns/$defs/ProvisionedAlertRule/properties/execErrState"]},
{"run":0,"category":0,"type":[1,710],"secret":["no",0,"model"],"personal":["no",0,"model"],"restricted":"no","targets":["method_result:list_alert_rules#/methods/list_alert_rules/returns/$defs/ProvisionedAlertRule/properties/folderUID"]},
{"run":0,"category":2,"type":[22,930],"secret":["no",0,"model"],"personal":["no",10,"model"],"restricted":"no","targets":["method_result:list_alert_rules#/methods/list_alert_rules/returns/$defs/ProvisionedAlertRule/properties/for"]},
{"run":0,"category":0,"type":[1,960],"secret":["no",0,"model"],"personal":["no",0,"model"],"restricted":"no","targets":["method_result:list_alert_rules#/methods/list_alert_rules/returns/$defs/ProvisionedAlertRule/properties/id"]},
{"run":0,"category":1,"secret":["no",0,"schema"],"personal":["no",0,"schema"],"restricted":"no","targets":["method_result:list_alert_rules#/methods/list_alert_rules/returns/$defs/ProvisionedAlertRule/properties/isPaused"]},
{"run":0,"category":2,"type":[22,990],"secret":["no",0,"model"],"personal":["no",0,"model"],"restricted":"no","targets":["method_result:list_alert_rules#/methods/list_alert_rules/returns/$defs/ProvisionedAlertRule/properties/keep_firing_for"]},
{"run":0,"secret":["unresolved",10,"contents"],"personal":["unresolved",60,"contents"],"restricted":"unresolved","targets":["method_result:list_alert_rules#/methods/list_alert_rules/returns/$defs/ProvisionedAlertRule/properties/labels"]},
{"run":0,"category":1,"secret":["no",20,"model"],"personal":["no",60,"model"],"restricted":"unresolved","targets":["method_result:list_alert_rules#/methods/list_alert_rules/returns/$defs/ProvisionedAlertRule/properties/labels/additionalProperties"]},
{"run":0,"category":3,"type":[6,1000],"secret":["no",0,"model"],"personal":["no",0,"model"],"restricted":"no","targets":["method_result:list_alert_rules#/methods/list_alert_rules/returns/$defs/ProvisionedAlertRule/properties/missingSeriesEvalsToResolve"]},
{"run":0,"category":1,"type":[0,990],"secret":["no",0,"contents"],"personal":["no",0,"contents"],"restricted":"no","targets":["method_result:list_alert_rules#/methods/list_alert_rules/returns/$defs/ProvisionedAlertRule/properties/noDataState"]},
{"run":0,"secret":["no",80,"contents"],"personal":["no",190,"contents"],"restricted":"no","targets":["method_result:list_alert_rules#/methods/list_alert_rules/returns/$defs/ProvisionedAlertRule/properties/notification_settings"]},
{"run":0,"secret":["no",80,"contents"],"personal":["no",140,"contents"],"restricted":"no","targets":["method_result:list_alert_rules#/methods/list_alert_rules/returns/$defs/ProvisionedAlertRule/properties/notification_settings/anyOf/0"]},
{"run":0,"category":7,"secret":["no",10,"schema"],"personal":["no",10,"schema"],"restricted":"no","targets":["method_result:list_alert_rules#/methods/list_alert_rules/returns/$defs/ProvisionedAlertRule/properties/notification_settings/anyOf/1"]},
{"run":0,"category":0,"type":[1,960],"secret":["no",0,"model"],"personal":["no",10,"model"],"restricted":"no","targets":["method_result:list_alert_rules#/methods/list_alert_rules/returns/$defs/ProvisionedAlertRule/properties/orgID"]},
{"run":0,"secret":["unresolved",10,"contents"],"personal":["unresolved",80,"contents"],"restricted":"unresolved","targets":["method_result:list_alert_rules#/methods/list_alert_rules/returns/$defs/ProvisionedAlertRule/properties/provenance"]},
{"run":0,"secret":["unresolved",10,"contents"],"personal":["unresolved",250,"contents"],"restricted":"unresolved","targets":["method_result:list_alert_rules#/methods/list_alert_rules/returns/$defs/ProvisionedAlertRule/properties/provenance/anyOf/0"]},
{"run":0,"category":10,"secret":["no",10,"schema"],"personal":["no",20,"schema"],"restricted":"no","targets":["method_result:list_alert_rules#/methods/list_alert_rules/returns/$defs/ProvisionedAlertRule/properties/provenance/anyOf/1"]},
{"run":0,"secret":["unresolved",50,"contents"],"personal":["unresolved",20,"contents"],"restricted":"unresolved","targets":["method_result:list_alert_rules#/methods/list_alert_rules/returns/$defs/ProvisionedAlertRule/properties/record"]},
{"run":0,"secret":["unresolved",70,"contents"],"personal":["unresolved",40,"contents"],"restricted":"unresolved","targets":["method_result:list_alert_rules#/methods/list_alert_rules/returns/$defs/ProvisionedAlertRule/properties/record/anyOf/0"]},
{"run":0,"category":7,"secret":["no",10,"schema"],"personal":["no",10,"schema"],"restricted":"no","targets":["method_result:list_alert_rules#/methods/list_alert_rules/returns/$defs/ProvisionedAlertRule/properties/record/anyOf/1"]},
{"run":0,"secret":["no",0,"contents"],"personal":["no",10,"contents"],"restricted":"no","targets":["method_result:list_alert_rules#/methods/list_alert_rules/returns/$defs/ProvisionedAlertRule/properties/ruleGroup"]},
{"run":0,"category":8,"type":[12,950],"secret":["no",0,"contents"],"personal":["no",10,"contents"],"restricted":"no","targets":["method_result:list_alert_rules#/methods/list_alert_rules/returns/$defs/ProvisionedAlertRule/properties/title"]},
{"run":0,"category":0,"type":[24,730],"secret":["no",10,"contents"],"personal":["no",10,"contents"],"restricted":"no","targets":["method_result:list_alert_rules#/methods/list_alert_rules/returns/$defs/ProvisionedAlertRule/properties/uid"]},
{"run":0,"category":0,"secret":["no",10,"contents"],"personal":["no",10,"contents"],"restricted":"no","targets":["method_result:list_alert_rules#/methods/list_alert_rules/returns/$defs/ProvisionedAlertRule/properties/uid/anyOf/0"]},
{"run":0,"category":0,"secret":["no",10,"schema"],"personal":["no",10,"schema"],"restricted":"no","targets":["method_result:list_alert_rules#/methods/list_alert_rules/returns/$defs/ProvisionedAlertRule/properties/uid/anyOf/1"]},
{"run":0,"category":2,"type":[2,990],"secret":["no",0,"model"],"personal":["no",10,"model"],"restricted":"no","targets":["method_result:list_alert_rules#/methods/list_alert_rules/returns/$defs/ProvisionedAlertRule/properties/updated"]},
{"run":0,"category":1,"type":[0,980],"secret":["no",0,"model"],"personal":["no",0,"model"],"restricted":"no","targets":["method_result:list_alert_rules#/methods/list_alert_rules/returns/$defs/ProvisionedAlertRuleExecErrState"]},
{"run":0,"category":1,"type":[0,970],"secret":["no",0,"model"],"personal":["no",0,"model"],"restricted":"no","targets":["method_result:list_alert_rules#/methods/list_alert_rules/returns/$defs/ProvisionedAlertRuleNoDataState"]},
{"run":0,"category":0,"type":[8,890],"secret":["no",0,"model"],"personal":["no",10,"model"],"restricted":"no","targets":["method_result:list_alert_rules#/methods/list_alert_rules/returns/$defs/ProvisionedAlertRuleRuleGroup"]},
{"run":0,"category":8,"type":[12,920],"secret":["no",0,"model"],"personal":["no",10,"model"],"restricted":"no","targets":["method_result:list_alert_rules#/methods/list_alert_rules/returns/$defs/ProvisionedAlertRuleTitle"]},
{"run":0,"category":0,"secret":["no",0,"model"],"personal":["no",0,"model"],"restricted":"no","targets":["method_result:list_alert_rules#/methods/list_alert_rules/returns/$defs/ProvisionedAlertRuleUid"]},
{"run":0,"secret":["unresolved",10,"contents"],"personal":["unresolved",10,"contents"],"restricted":"unresolved","targets":["method_result:list_alert_rules#/methods/list_alert_rules/returns/$defs/ProvisionedAlertRules"]},
{"run":0,"secret":["unresolved",30,"contents"],"personal":["unresolved",10,"contents"],"restricted":"unresolved","targets":["method_result:list_alert_rules#/methods/list_alert_rules/returns/$defs/ProvisionedAlertRules/items"]},
{"run":0,"secret":["unresolved",10,"contents"],"personal":["unresolved",10,"contents"],"restricted":"unresolved","targets":["method_result:list_alert_rules#/methods/list_alert_rules/returns/$defs/Record"]},
{"run":0,"category":6,"secret":["no",0,"model"],"personal":["no",0,"model"],"restricted":"unresolved","targets":["method_result:list_alert_rules#/methods/list_alert_rules/returns/$defs/Record/properties/from"]},
{"run":0,"category":0,"type":[8,940],"secret":["no",0,"model"],"personal":["no",10,"model"],"restricted":"no","targets":["method_result:list_alert_rules#/methods/list_alert_rules/returns/$defs/Record/properties/metric"]},
{"run":0,"category":0,"type":[1,860],"secret":["no",10,"model"],"personal":["no",0,"model"],"restricted":"no","targets":["method_result:list_alert_rules#/methods/list_alert_rules/returns/$defs/Record/properties/target_datasource_uid"]},
{"run":0,"secret":["no",0,"contents"],"personal":["no",0,"contents"],"restricted":"no","targets":["method_result:list_alert_rules#/methods/list_alert_rules/returns/$defs/RelativeTimeRange"]},
{"run":0,"category":2,"secret":["no",0,"contents"],"personal":["no",0,"contents"],"restricted":"no","targets":["method_result:list_alert_rules#/methods/list_alert_rules/returns/$defs/RelativeTimeRange/properties/from"]},
{"run":0,"category":2,"type":[22,1000],"secret":["no",0,"contents"],"personal":["no",0,"contents"],"restricted":"no","targets":["method_result:list_alert_rules#/methods/list_alert_rules/returns/$defs/RelativeTimeRange/properties/from/anyOf/0"]},
{"run":0,"category":2,"secret":["no",0,"schema"],"personal":["no",10,"schema"],"restricted":"no","targets":["method_result:list_alert_rules#/methods/list_alert_rules/returns/$defs/RelativeTimeRange/properties/from/anyOf/1"]},
{"run":0,"category":2,"secret":["no",0,"contents"],"personal":["no",0,"contents"],"restricted":"no","targets":["method_result:list_alert_rules#/methods/list_alert_rules/returns/$defs/RelativeTimeRange/properties/to"]},
{"run":0,"category":2,"type":[22,1000],"secret":["no",0,"contents"],"personal":["no",0,"contents"],"restricted":"no","targets":["method_result:list_alert_rules#/methods/list_alert_rules/returns/$defs/RelativeTimeRange/properties/to/anyOf/0"]},
{"run":0,"category":2,"secret":["no",0,"schema"],"personal":["no",10,"schema"],"restricted":"no","targets":["method_result:list_alert_rules#/methods/list_alert_rules/returns/$defs/RelativeTimeRange/properties/to/anyOf/1"]},
{"run":0,"secret":["unresolved",110,"contents"],"personal":["unresolved",10,"contents"],"restricted":"unresolved","targets":["method_result:list_datasources#/methods/list_datasources/returns"]},
{"run":0,"secret":["unresolved",30,"contents"],"personal":["unresolved",10,"contents"],"restricted":"unresolved","targets":["method_result:list_datasources#/methods/list_datasources/returns/$defs/DataSourceList"]},
{"run":0,"secret":["unresolved",40,"contents"],"personal":["unresolved",10,"contents"],"restricted":"unresolved","targets":["method_result:list_datasources#/methods/list_datasources/returns/$defs/DataSourceList/items"]},
{"run":0,"secret":["unresolved",50,"contents"],"personal":["unresolved",10,"contents"],"restricted":"unresolved","targets":["method_result:list_datasources#/methods/list_datasources/returns/$defs/DataSourceListItemDto"]},
{"run":0,"category":1,"secret":["no",10,"contents"],"personal":["no",10,"contents"],"restricted":"no","targets":["method_result:list_datasources#/methods/list_datasources/returns/$defs/DataSourceListItemDto/properties/access"]},
{"run":0,"category":5,"secret":["no",10,"contents"],"personal":["no",20,"contents"],"restricted":"no","targets":["method_result:list_datasources#/methods/list_datasources/returns/$defs/DataSourceListItemDto/properties/access/anyOf/0"]},
{"run":0,"category":10,"secret":["no",10,"schema"],"personal":["no",10,"schema"],"restricted":"no","targets":["method_result:list_datasources#/methods/list_datasources/returns/$defs/DataSourceListItemDto/properties/access/anyOf/1"]},
{"run":0,"category":1,"secret":["no",10,"schema"],"personal":["no",0,"schema"],"restricted":"no","targets":["method_result:list_datasources#/methods/list_datasources/returns/$defs/DataSourceListItemDto/properties/basicAuth"]},
{"run":0,"category":0,"type":[8,930],"secret":["no",10,"model"],"personal":["no",10,"model"],"restricted":"no","targets":["method_result:list_datasources#/methods/list_datasources/returns/$defs/DataSourceListItemDto/properties/database"]},
{"run":0,"category":0,"type":[1,990],"secret":["no",10,"model"],"personal":["no",0,"model"],"restricted":"no","targets":["method_result:list_datasources#/methods/list_datasources/returns/$defs/DataSourceListItemDto/properties/id"]},
{"run":0,"category":7,"secret":["no",0,"schema"],"personal":["no",0,"schema"],"restricted":"no","targets":["method_result:list_datasources#/methods/list_datasources/returns/$defs/DataSourceListItemDto/properties/isDefault"]},
{"run":0,"secret":["unresolved",410,"contents"],"personal":["unresolved",20,"contents"],"restricted":"unresolved","targets":["method_result:list_datasources#/methods/list_datasources/returns/$defs/DataSourceListItemDto/properties/jsonData"]},
{"run":0,"secret":["unresolved",290,"contents"],"personal":["unresolved",30,"contents"],"restricted":"unresolved","targets":["method_result:list_datasources#/methods/list_datasources/returns/$defs/DataSourceListItemDto/properties/jsonData/anyOf/0"]},
{"run":0,"category":8,"type":[20,840],"secret":["no",20,"schema"],"personal":["no",10,"schema"],"restricted":"no","targets":["method_result:list_datasources#/methods/list_datasources/returns/$defs/DataSourceListItemDto/properties/jsonData/anyOf/1"]},
{"run":0,"category":0,"type":[8,980],"secret":["no",0,"model"],"personal":["no",10,"model"],"restricted":"no","targets":["method_result:list_datasources#/methods/list_datasources/returns/$defs/DataSourceListItemDto/properties/name"]},
{"run":0,"category":0,"type":[1,970],"secret":["no",10,"model"],"personal":["no",10,"model"],"restricted":"no","targets":["method_result:list_datasources#/methods/list_datasources/returns/$defs/DataSourceListItemDto/properties/orgId"]},
{"run":0,"category":7,"secret":["no",10,"schema"],"personal":["no",0,"schema"],"restricted":"no","targets":["method_result:list_datasources#/methods/list_datasources/returns/$defs/DataSourceListItemDto/properties/readOnly"]},
{"run":0,"category":1,"secret":["no",0,"model"],"personal":["no",0,"model"],"restricted":"no","targets":["method_result:list_datasources#/methods/list_datasources/returns/$defs/DataSourceListItemDto/properties/type"]},
{"run":0,"category":0,"type":[9,960],"secret":["no",10,"model"],"personal":["no",0,"model"],"restricted":"no","targets":["method_result:list_datasources#/methods/list_datasources/returns/$defs/DataSourceListItemDto/properties/typeLogoUrl"]},
{"run":0,"category":0,"secret":["no",10,"model"],"personal":["no",0,"model"],"restricted":"no","targets":["method_result:list_datasources#/methods/list_datasources/returns/$defs/DataSourceListItemDto/properties/typeName"]},
{"run":0,"category":0,"secret":["no",10,"model"],"personal":["no",10,"model"],"restricted":"no","targets":["method_result:list_datasources#/methods/list_datasources/returns/$defs/DataSourceListItemDto/properties/uid"]},
{"run":0,"category":0,"type":[9,1000],"secret":["no",20,"model"],"personal":["no",10,"model"],"restricted":"no","targets":["method_result:list_datasources#/methods/list_datasources/returns/$defs/DataSourceListItemDto/properties/url"]},
{"run":0,"category":0,"type":[11,960],"secret":["no",40,"panel"],"personal":["unresolved",480,"panel"],"restricted":"unresolved","targets":["method_result:list_datasources#/methods/list_datasources/returns/$defs/DataSourceListItemDto/properties/user"]},
{"run":0,"secret":["unresolved",10,"contents"],"personal":["unresolved",20,"contents"],"restricted":"unresolved","targets":["method_result:list_folders#/methods/list_folders/returns"]},
{"run":0,"secret":["unresolved",10,"contents"],"personal":["unresolved",20,"contents"],"restricted":"unresolved","targets":["method_result:list_folders#/methods/list_folders/returns/$defs/FolderSearchHit"]},
{"run":0,"category":0,"type":[1,980],"secret":["no",0,"model"],"personal":["no",0,"model"],"restricted":"no","targets":["method_result:list_folders#/methods/list_folders/returns/$defs/FolderSearchHit/properties/id"]},
{"run":0,"category":0,"secret":["unresolved",10,"contents"],"personal":["unresolved",380,"contents"],"restricted":"unresolved","targets":["method_result:list_folders#/methods/list_folders/returns/$defs/FolderSearchHit/properties/managedBy"]},
{"run":0,"category":1,"type":[0,980],"secret":["unresolved",10,"contents"],"personal":["unresolved",210,"contents"],"restricted":"unresolved","targets":["method_result:list_folders#/methods/list_folders/returns/$defs/FolderSearchHit/properties/managedBy/anyOf/0"]},
{"run":0,"category":10,"secret":["no",10,"schema"],"personal":["no",110,"schema"],"restricted":"no","targets":["method_result:list_folders#/methods/list_folders/returns/$defs/FolderSearchHit/properties/managedBy/anyOf/1"]},
{"run":0,"category":0,"type":[1,890],"secret":["no",0,"model"],"personal":["no",0,"model"],"restricted":"no","targets":["method_result:list_folders#/methods/list_folders/returns/$defs/FolderSearchHit/properties/parentUid"]},
{"run":0,"category":8,"type":[12,960],"secret":["no",0,"model"],"personal":["no",10,"model"],"restricted":"no","targets":["method_result:list_folders#/methods/list_folders/returns/$defs/FolderSearchHit/properties/title"]},
{"run":0,"category":0,"secret":["no",10,"model"],"personal":["no",0,"model"],"restricted":"no","targets":["method_result:list_folders#/methods/list_folders/returns/$defs/FolderSearchHit/properties/uid"]},
{"run":0,"secret":["unresolved",10,"contents"],"personal":["unresolved",30,"contents"],"restricted":"unresolved","targets":["method_result:list_folders#/methods/list_folders/returns/items"]},
{"run":0,"secret":["no",70,"contents"],"personal":["no",50,"contents"],"restricted":"no","targets":["method_result:search#/methods/search/returns"]},
{"run":0,"secret":["no",10,"contents"],"personal":["no",40,"contents"],"restricted":"no","targets":["method_result:search#/methods/search/returns/$defs/Hit"]},
{"run":0,"category":8,"type":[25,960],"secret":["no",10,"model"],"personal":["no",20,"model"],"restricted":"no","targets":["method_result:search#/methods/search/returns/$defs/Hit/properties/description"]},
{"run":0,"category":0,"type":[1,1000],"secret":["no",0,"model"],"personal":["no",0,"model"],"restricted":"no","targets":["method_result:search#/methods/search/returns/$defs/Hit/properties/folderId"]},
{"run":0,"category":8,"type":[12,950],"secret":["no",0,"model"],"personal":["no",10,"model"],"restricted":"no","targets":["method_result:search#/methods/search/returns/$defs/Hit/properties/folderTitle"]},
{"run":0,"category":0,"secret":["no",10,"model"],"personal":["no",0,"model"],"restricted":"no","targets":["method_result:search#/methods/search/returns/$defs/Hit/properties/folderUid"]},
{"run":0,"category":0,"type":[9,1000],"secret":["no",10,"model"],"personal":["no",10,"model"],"restricted":"no","targets":["method_result:search#/methods/search/returns/$defs/Hit/properties/folderUrl"]},
{"run":0,"category":0,"type":[1,960],"secret":["no",10,"model"],"personal":["no",10,"model"],"restricted":"no","targets":["method_result:search#/methods/search/returns/$defs/Hit/properties/id"]},
{"run":0,"category":1,"secret":["no",0,"schema"],"personal":["no",0,"schema"],"restricted":"no","targets":["method_result:search#/methods/search/returns/$defs/Hit/properties/isDeleted"]},
{"run":0,"category":7,"secret":["no",0,"schema"],"personal":["no",10,"schema"],"restricted":"no","targets":["method_result:search#/methods/search/returns/$defs/Hit/properties/isStarred"]},
{"run":0,"category":0,"type":[1,960],"secret":["no",10,"model"],"personal":["no",10,"model"],"restricted":"no","targets":["method_result:search#/methods/search/returns/$defs/Hit/properties/orgId"]},
{"run":0,"category":2,"type":[2,770],"secret":["no",0,"model"],"personal":["no",0,"model"],"restricted":"no","targets":["method_result:search#/methods/search/returns/$defs/Hit/properties/permanentlyDeleteDate"]},
{"run":0,"category":0,"type":[19,1000],"secret":["no",10,"model"],"personal":["no",10,"model"],"restricted":"no","targets":["method_result:search#/methods/search/returns/$defs/Hit/properties/slug"]},
{"run":0,"category":1,"secret":["no",0,"model"],"personal":["no",10,"model"],"restricted":"no","targets":["method_result:search#/methods/search/returns/$defs/Hit/properties/sortMeta"]},
{"run":0,"category":0,"secret":["no",0,"model"],"personal":["no",20,"model"],"restricted":"no","targets":["method_result:search#/methods/search/returns/$defs/Hit/properties/sortMetaName"]},
{"run":0,"category":1,"type":[4,1000],"secret":["no",0,"contents"],"personal":["no",10,"contents"],"restricted":"no","targets":["method_result:search#/methods/search/returns/$defs/Hit/properties/tags"]},
{"run":0,"category":1,"type":[4,800],"secret":["no",10,"model"],"personal":["no",20,"model"],"restricted":"no","targets":["method_result:search#/methods/search/returns/$defs/Hit/properties/tags/items"]},
{"run":0,"category":8,"type":[12,980],"secret":["no",10,"model"],"personal":["no",20,"model"],"restricted":"no","targets":["method_result:search#/methods/search/returns/$defs/Hit/properties/title"]},
{"run":0,"category":1,"type":[0,1000],"secret":["no",0,"contents"],"personal":["no",10,"contents"],"restricted":"no","targets":["method_result:search#/methods/search/returns/$defs/Hit/properties/type"]},
{"run":0,"category":1,"type":[0,990],"secret":["no",10,"contents"],"personal":["no",20,"contents"],"restricted":"no","targets":["method_result:search#/methods/search/returns/$defs/Hit/properties/type/anyOf/0"]},
{"run":0,"secret":["no",10,"schema"],"personal":["no",10,"schema"],"restricted":"no","targets":["method_result:search#/methods/search/returns/$defs/Hit/properties/type/anyOf/1"]},
{"run":0,"category":0,"secret":["no",10,"model"],"personal":["no",20,"model"],"restricted":"no","targets":["method_result:search#/methods/search/returns/$defs/Hit/properties/uid"]},
{"run":0,"category":0,"type":[9,990],"secret":["no",20,"model"],"personal":["no",10,"model"],"restricted":"no","targets":["method_result:search#/methods/search/returns/$defs/Hit/properties/uri"]},
{"run":0,"category":0,"type":[9,1000],"secret":["no",20,"model"],"personal":["no",10,"model"],"restricted":"no","targets":["method_result:search#/methods/search/returns/$defs/Hit/properties/url"]},
{"run":0,"secret":["no",10,"contents"],"personal":["no",40,"contents"],"restricted":"no","targets":["method_result:search#/methods/search/returns/$defs/HitList"]},
{"run":0,"secret":["no",20,"contents"],"personal":["no",40,"contents"],"restricted":"no","targets":["method_result:search#/methods/search/returns/$defs/HitList/items"]},
{"run":0,"category":1,"type":[0,1000],"secret":["no",0,"model"],"personal":["no",10,"model"],"restricted":"no","targets":["method_result:search#/methods/search/returns/$defs/HitType"]},
{"run":0,"category":10,"type":[21,1000],"secret":["no",0,"model"],"personal":["no",10,"model"],"restricted":"no","targets":["state#/fields/commit"]},
{"run":0,"category":1,"type":[0,770],"secret":["no",0,"model"],"personal":["no",0,"model"],"restricted":"no","targets":["state#/fields/database"]},
{"run":0,"category":0,"type":[9,990],"secret":["no",10,"model"],"personal":["no",10,"model"],"restricted":"no","targets":["state#/fields/endpoint"]},
{"run":0,"category":0,"type":[17,1000],"secret":["no",10,"model"],"personal":["no",0,"model"],"restricted":"no","targets":["state#/fields/version"]}
]}"####,
    }
}
// End source-owned Jev field context.
