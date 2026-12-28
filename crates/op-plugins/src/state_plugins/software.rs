use anyhow::{Context, Result};
use async_trait::async_trait;
use op_state::{ApplyResult, Checkpoint, DiffMetadata, PluginCapabilities, StateDiff, StatePlugin};
use op_state_store::{CapabilityDecl, PluginSchema};
use serde::{Deserialize, Serialize};
use serde_json::Value as JsonValue;
use simd_json::OwnedValue as Value;
use simd_json::prelude::*;

use super::plugin_scaffold_helpers::method_decl_from_schemars_with_output;

#[derive(Debug, Clone, Serialize, Deserialize, Default, schemars::JsonSchema)]
pub struct SoftwareState {
    #[serde(default)]
    pub packages: Vec<PackageInfo>,
}

#[derive(Debug, Clone, Serialize, Deserialize, schemars::JsonSchema)]
pub struct PackageInfo {
    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"software","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":360,"context":"application_component","ip":[70,930],"pii":[50,950]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"89c04b9314b2ca8043fd9ffb98a6563331165f573752d6ed50adfc552df1e9f5","st":[66,480,3],"unstructured":"yes","semantic_type_hint":"unknown"} */ pub name: String,
    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"software","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":310,"context":"application_component","ip":[20,980],"pii":[20,980]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"6af6362ffb34240c68f7dfe6d7eaae26a21408f114f575df1258ca9edc7b539f","st":[76,960,1],"unstructured":"yes","semantic_type_hint":"version"} */ pub version: String,
    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"software","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":240,"context":"code_schema","ip":[20,980],"pii":[20,990]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"3ab7dcd1ea427d024210c4aa535009c778ba68a524f4a96a60965a4a00c57f40","st":[66,700,3],"unstructured":"yes","semantic_type_hint":"text"} */ pub architecture: String,
    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"software","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":300,"context":"structural_metadata","ip":[10,990],"pii":[20,990]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"identifier","source_fingerprint":"c795740f426bb3d554efe37798230ee7abdb9b34291576cd0461d423253e1173","st":[57,910,3],"unstructured":"yes","semantic_type_hint":"resource_identifier"} */ pub package_id: String,
    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"software","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":270,"context":"application_component","ip":[0,1000],"pii":[30,980]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"observed_state","source_fingerprint":"d8b751a7ec53ff1a7abc8e4ce5bbd0893ba9438c339c75f670dd2469fba6449c","st":[64,960,1],"unstructured":"yes","semantic_type_hint":"status"} */ pub status: String,
    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"software","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":310,"context":"code_schema","ip":[10,990],"pii":[40,970]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"2039ef0be11574c427262cf23dfb68a9c192969a6efb5b2c41a2a34e9d14ad60","st":[66,750,3],"unstructured":"yes","semantic_type_hint":"text"} */ pub manager: String,
}

/// Input struct for Install method.
/// See: https://www.freedesktop.org/software/systemd/man/org.freedesktop.systemd1.html
#[derive(Debug, Clone, Serialize, Deserialize, schemars::JsonSchema)]
pub struct InstallInput {
    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"software","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":220,"context":"code_schema","ip":[0,1000],"pii":[30,980]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"8eff87a4577e2a1cd5a27f4d7ba0eb3e7c381dd9579a4f85d6630e978e93732f","st":[57,880,3],"unstructured":"yes","semantic_type_hint":"resource_identifier"} */ /// Package name to install
    pub name: String,
    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"software","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":270,"context":"code_schema","ip":[0,1000],"pii":[20,990]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"19849f4abcaf7b728318be371dc563a8c5e2b4ad8589d8770a58517cd5f8ceea","st":[76,960,1],"unstructured":"yes","semantic_type_hint":"version"} */ /// Package version (optional)
    pub version: Option<String>,
    #[serde(default)]
    pub architecture: Option<String>,
}

/// Input struct for Uninstall method.
#[derive(Debug, Clone, Serialize, Deserialize, schemars::JsonSchema)]
pub struct UninstallInput {
    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"software","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":200,"context":"workflow_operation","ip":[0,1000],"pii":[30,970]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"bde1bd184ca4f23036b66e566385f7a51743e8d8fa3114a2bf2757e145a5ff89","st":[57,830,3],"unstructured":"yes","semantic_type_hint":"resource_identifier"} */ /// Package name to uninstall
    pub name: String,
    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"software","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":360,"context":"workflow_operation","ip":[0,1000],"pii":[10,990]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"action","source_fingerprint":"d3cf5b813aaee43c98148383d9560c1b1964c881b4708e1434647fcedc2086e8","st":[1,1000,3],"unstructured":"no","semantic_type_hint":"boolean_flag"} */ /// Force removal even if dependent
    #[serde(default)]
    pub force: bool,
    #[serde(default)]
    pub architecture: Option<String>,
}

/// Input struct for Update method.
#[derive(Debug, Clone, Serialize, Deserialize, schemars::JsonSchema)]
pub struct UpdateInput {
    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"software","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":210,"context":"code_schema","ip":[10,1000],"pii":[20,980]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"43af8c9471c30e184fb55ee4c832b6dfdc6fc06b293883c778bad8f87f35b541","st":[57,890,3],"unstructured":"yes","semantic_type_hint":"resource_identifier"} */ /// Package name to update
    pub name: String,
    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"software","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":220,"context":"infrastructure","ip":[0,1000],"pii":[20,990]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"7b8afe16b354cdcf74211e64123617322b33611a25f4b3600073371015dca3f4","st":[76,960,1],"unstructured":"yes","semantic_type_hint":"version"} */ /// Target version (optional, defaults to latest)
    pub version: Option<String>,
    #[serde(default)]
    pub architecture: Option<String>,
}

/// Input struct for GetInfo method.
#[derive(Debug, Clone, Serialize, Deserialize, schemars::JsonSchema)]
pub struct GetInfoInput {
    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"software","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":290,"context":"infrastructure","ip":[10,990],"pii":[20,980]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"a812873c9d14998319ead99cddff44d27670bbd38aa635091db1d871846298ca","st":[57,810,3],"unstructured":"yes","semantic_type_hint":"resource_identifier"} */ /// Package name to query
    pub name: String,
    #[serde(default)]
    pub architecture: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize, schemars::JsonSchema)]
pub struct PackageMutationOutput {
    pub operation: String,
    pub package_id: String,
    pub transaction: String,
    pub exit_code: u32,
    pub runtime_ms: u32,
}

#[derive(Debug, Clone, Serialize, Deserialize, schemars::JsonSchema)]
pub struct GetInfoOutput {
    pub packages: Vec<PackageInfo>,
    pub candidates: Vec<String>,
    pub transaction: String,
}

/// Published schema state for the `software` plugin.
#[derive(Debug, Clone, Serialize, Deserialize, schemars::JsonSchema)]
#[schemars(extend("x-oscal-subid" = "sch.software.plugin.software.schema@v1"))]
#[schemars(extend("x-oscal-category" = "software"))]
pub struct SoftwareSchemaState {
    #[schemars(
        description = "Package list",
        extend("x-oscal-subid" = "obs.software.plugin.software.packages@v1")
    )]
    pub packages: Vec<PackageInfo>,
}

pub struct SoftwarePlugin;

impl Default for SoftwarePlugin {
    fn default() -> Self {
        Self
    }
}

impl SoftwarePlugin {
    pub fn new() -> Self {
        Self
    }
}

#[async_trait]
impl StatePlugin for SoftwarePlugin {
    fn name(&self) -> &str {
        "software"
    }

    fn version(&self) -> &str {
        "2.0.0"
    }

    fn schema(&self) -> Option<op_state_store::PluginSchema> {
        Some(
            software_schema()
                .subsidiary(|capability| matches!(capability, "software.read" | "software.write")),
        )
    }

    async fn calculate_diff(&self, _current: &Value, _desired: &Value) -> Result<StateDiff> {
        Ok(StateDiff {
            plugin: self.name().to_string(),
            actions: vec![],
            metadata: DiffMetadata {
                timestamp: chrono::Utc::now().timestamp(),
                current_hash: "unknown".to_string(),
                desired_hash: "unknown".to_string(),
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
            plugin: self.name().to_string(),
            timestamp: chrono::Utc::now().timestamp(),
            state_snapshot: Value::null(),
            backend_checkpoint: None,
        })
    }

    async fn rollback(&self, _checkpoint: &Checkpoint) -> Result<()> {
        Ok(())
    }

    fn capabilities(&self) -> PluginCapabilities {
        PluginCapabilities {
            supports_rollback: true,
            supports_checkpoints: true,
            supports_verification: true,
            atomic_operations: false,
        }
    }
}

// PackageKit filter values are bitfields: each PkFilterEnum ordinal selects a bit.
// Source: PackageKit lib/pk-enum.h and org.freedesktop.PackageKit.Transaction.xml.
const FILTER_NONE: u64 = 1 << 1;
const FILTER_INSTALLED: u64 = 1 << 2;
const FILTER_NOT_INSTALLED: u64 = 1 << 3;
const FILTER_NEWEST: u64 = 1 << 16;

const INFO_INSTALLED: u32 = 1;
const INFO_AVAILABLE: u32 = 2;
const INFO_LOW: u32 = 3;
const INFO_ENHANCEMENT: u32 = 4;
const INFO_NORMAL: u32 = 5;
const INFO_BUGFIX: u32 = 6;
const INFO_IMPORTANT: u32 = 7;
const INFO_SECURITY: u32 = 8;
const INFO_BLOCKED: u32 = 9;
const INFO_CRITICAL: u32 = 25;

#[derive(Debug, Clone)]
struct PackageIdParts {
    name: String,
    version: String,
    architecture: String,
    data: String,
}

#[derive(Clone, Copy)]
enum CandidateKind {
    Installed,
    Available,
    Update,
}

fn validate_name(name: &str) -> Result<()> {
    if name.is_empty()
        || name.contains(';')
        || name.chars().any(char::is_control)
        || name.trim() != name
    {
        anyhow::bail!("invalid package name")
    }
    Ok(())
}

fn package_parts(id: &str) -> Result<PackageIdParts> {
    let fields = id.split(';').collect::<Vec<_>>();
    if fields.len() != 4
        || fields[0].is_empty()
        || fields[1].is_empty()
        || fields[2].is_empty()
        || fields[3].is_empty()
        || fields
            .iter()
            .any(|field| field.chars().any(char::is_control))
    {
        anyhow::bail!("invalid PackageKit package ID: {id:?}")
    }
    Ok(PackageIdParts {
        name: fields[0].to_string(),
        version: fields[1].to_string(),
        architecture: fields[2].to_string(),
        data: fields[3].to_string(),
    })
}

fn is_update_info(info: u32) -> bool {
    matches!(
        info,
        INFO_LOW
            | INFO_ENHANCEMENT
            | INFO_NORMAL
            | INFO_BUGFIX
            | INFO_IMPORTANT
            | INFO_SECURITY
            | INFO_CRITICAL
    )
}

fn candidate_matches(
    candidate: &super::packagekit::PackageKitPackage,
    parts: &PackageIdParts,
    kind: CandidateKind,
) -> bool {
    match kind {
        CandidateKind::Installed => {
            candidate.info == INFO_INSTALLED && parts.data.starts_with("installed")
        }
        CandidateKind::Available => {
            candidate.info == INFO_AVAILABLE && !parts.data.starts_with("installed")
        }
        CandidateKind::Update => is_update_info(candidate.info),
    }
}

async fn resolve_one(
    conn: &zbus::Connection,
    name: &str,
    version: Option<&str>,
    architecture: Option<&str>,
    filter: u64,
    kind: CandidateKind,
) -> Result<String> {
    validate_name(name)?;
    let response = super::packagekit::dispatch_packagekit_method_with_connection(
        conn,
        "resolve",
        &serde_json::json!({"filter": filter, "packages": [name]}),
    )
    .await?;
    let response: super::packagekit::PackageKitResult =
        serde_json::from_value(response).context("decode PackageKit resolve result")?;
    select_package_id(&response.package_details, name, version, architecture, kind)
}

fn select_package_id(
    candidates: &[super::packagekit::PackageKitPackage],
    name: &str,
    version: Option<&str>,
    architecture: Option<&str>,
    kind: CandidateKind,
) -> Result<String> {
    validate_name(name)?;
    let mut matches = Vec::new();
    for candidate in candidates {
        let parts = package_parts(&candidate.package_id)?;
        if parts.name == name
            && version.is_none_or(|value| value == parts.version)
            && architecture.is_none_or(|value| value == parts.architecture)
            && candidate_matches(candidate, &parts, kind)
        {
            matches.push(candidate.package_id.clone());
        }
    }
    matches.sort();
    matches.dedup();
    if matches.len() != 1 {
        anyhow::bail!("PackageKit selection for {name} is ambiguous or unavailable")
    }
    Ok(matches.remove(0))
}

fn mutation_output(operation: &str, package_id: String, response: JsonValue) -> Result<JsonValue> {
    let receipt: super::packagekit::PackageKitResult =
        serde_json::from_value(response).context("decode completed PackageKit transaction")?;
    Ok(serde_json::to_value(PackageMutationOutput {
        operation: operation.to_string(),
        package_id,
        transaction: receipt.transaction,
        exit_code: receipt.exit_code,
        runtime_ms: receipt.runtime_ms,
    })?)
}

pub async fn dispatch_software_method(method: &str, args: &JsonValue) -> Result<JsonValue> {
    let conn = zbus::Connection::system()
        .await
        .context("connect to PackageKit system bus")?;
    dispatch_software_method_with_connection(&conn, method, args).await
}

pub(crate) async fn dispatch_software_method_with_connection(
    conn: &zbus::Connection,
    method: &str,
    args: &JsonValue,
) -> Result<JsonValue> {
    match method {
        "get_info" => {
            let input: GetInfoInput = serde_json::from_value(args.clone())?;
            validate_name(&input.name)?;
            let response = super::packagekit::dispatch_packagekit_method_with_connection(
                conn,
                "resolve",
                &serde_json::json!({"filter": FILTER_NONE, "packages": [input.name]}),
            )
            .await?;
            let response: super::packagekit::PackageKitResult =
                serde_json::from_value(response).context("decode PackageKit resolve result")?;
            let mut packages = Vec::new();
            let mut candidates = Vec::new();
            for candidate in response.package_details {
                let parts = package_parts(&candidate.package_id)?;
                if parts.name == input.name
                    && input
                        .architecture
                        .as_deref()
                        .is_none_or(|value| value == parts.architecture)
                {
                    let status = if candidate.info == INFO_INSTALLED
                        && parts.data.starts_with("installed")
                    {
                        "installed"
                    } else if candidate.info == INFO_AVAILABLE
                        && !parts.data.starts_with("installed")
                    {
                        "available"
                    } else if candidate.info == INFO_BLOCKED {
                        "blocked"
                    } else if is_update_info(candidate.info) {
                        "update"
                    } else {
                        "other"
                    };
                    candidates.push(candidate.package_id.clone());
                    packages.push(PackageInfo {
                        name: parts.name,
                        version: parts.version,
                        architecture: parts.architecture,
                        package_id: candidate.package_id,
                        status: status.to_string(),
                        manager: "packagekit".into(),
                    });
                }
            }
            if packages.is_empty() {
                anyhow::bail!("PackageKit returned no matching package")
            }
            packages.sort_by(|left, right| left.package_id.cmp(&right.package_id));
            candidates.sort();
            candidates.dedup();
            Ok(serde_json::to_value(GetInfoOutput {
                packages,
                candidates,
                transaction: response.transaction,
            })?)
        }
        "install" => {
            let input: InstallInput = serde_json::from_value(args.clone())?;
            let filter = if input.version.is_some() {
                FILTER_NOT_INSTALLED
            } else {
                FILTER_NOT_INSTALLED | FILTER_NEWEST
            };
            let id = resolve_one(
                conn,
                &input.name,
                input.version.as_deref(),
                input.architecture.as_deref(),
                filter,
                CandidateKind::Available,
            )
            .await?;
            let receipt = super::packagekit::dispatch_packagekit_method_with_connection(
                conn,
                "install_packages",
                &serde_json::json!({"transaction_flags":0u64,"package_ids":[id]}),
            )
            .await?;
            mutation_output(method, id, receipt)
        }
        "uninstall" => {
            let input: UninstallInput = serde_json::from_value(args.clone())?;
            let id = resolve_one(
                conn,
                &input.name,
                None,
                input.architecture.as_deref(),
                FILTER_INSTALLED,
                CandidateKind::Installed,
            )
            .await?;
            let receipt = super::packagekit::dispatch_packagekit_method_with_connection(conn, "remove_packages", &serde_json::json!({"transaction_flags":0u64,"package_ids":[id],"allow_deps":input.force,"autoremove":false})).await?;
            mutation_output(method, id, receipt)
        }
        "update" => {
            let input: UpdateInput = serde_json::from_value(args.clone())?;
            validate_name(&input.name)?;
            let response = super::packagekit::dispatch_packagekit_method_with_connection(
                conn,
                "get_updates",
                &serde_json::json!({"filter": FILTER_NONE}),
            )
            .await?;
            let response: super::packagekit::PackageKitResult =
                serde_json::from_value(response).context("decode PackageKit update result")?;
            let id = select_package_id(
                &response.package_details,
                &input.name,
                input.version.as_deref(),
                input.architecture.as_deref(),
                CandidateKind::Update,
            )?;
            let receipt = super::packagekit::dispatch_packagekit_method_with_connection(
                conn,
                "update_packages",
                &serde_json::json!({"transaction_flags":0u64,"package_ids":[id]}),
            )
            .await?;
            mutation_output(method, id, receipt)
        }
        _ => anyhow::bail!("unknown software method: {method}"),
    }
}

pub(crate) fn software_schema() -> PluginSchema {
    let mut schema = super::schemars_adapter::plugin_schema_from_json(
        "software",
        "2.0.0",
        "Software package inventory",
        &serde_json::to_value(schemars::schema_for!(SoftwareSchemaState)).unwrap(),
    );
    schema.subids.insert(
        "__schema__".to_string(),
        "sch.software.plugin.software.schema@v1".to_string(),
    );
    super::schemars_adapter::apply_state_defaults(
        &mut schema,
        &simd_json::serde::to_owned_value(&SoftwareState::default()).unwrap(),
    );

    // Package operations are backed by org.freedesktop.PackageKit transactions.
    schema.methods.insert(
        "install".to_string(),
        method_decl_from_schemars_with_output::<InstallInput, PackageMutationOutput>(
            "Install",
            op_state_store::SideEffect::Mutation,
            false,
            "software.write",
            "mut.software.plugin.software.install@v1",
        ),
    );

    // Uninstall method
    schema.methods.insert(
        "uninstall".to_string(),
        method_decl_from_schemars_with_output::<UninstallInput, PackageMutationOutput>(
            "Uninstall",
            op_state_store::SideEffect::Mutation,
            false,
            "software.write",
            "mut.software.plugin.software.uninstall@v1",
        ),
    );

    // Update method
    schema.methods.insert(
        "update".to_string(),
        method_decl_from_schemars_with_output::<UpdateInput, PackageMutationOutput>(
            "Update",
            op_state_store::SideEffect::Mutation,
            false,
            "software.write",
            "mut.software.plugin.software.update@v1",
        ),
    );

    // GetInfo method
    schema.methods.insert(
        "get_info".to_string(),
        method_decl_from_schemars_with_output::<GetInfoInput, GetInfoOutput>(
            "GetInfo",
            op_state_store::SideEffect::Read,
            true,
            "software.read",
            "obs.software.plugin.software.get-info@v1",
        ),
    );

    schema.capabilities.insert(
        "software.write".to_string(),
        CapabilityDecl {
            id: "software.write".to_string(),
            description: "Grants: install, uninstall, update.".to_string(),
        },
    );
    schema.capabilities.insert(
        "software.read".to_string(),
        CapabilityDecl {
            id: "software.read".to_string(),
            description: "Grants: get_info.".to_string(),
        },
    );

    schema
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;
    use std::sync::{Arc, Mutex};
    use tokio::time::{Duration, timeout};
    use zbus::{
        Guid, connection::Builder, object_server::SignalContext, zvariant::OwnedObjectPath,
    };

    const TX_PATH: &str = "/org/freedesktop/PackageKit/transactions/software_test";
    type Calls = Arc<Mutex<Vec<RecordedCall>>>;

    #[derive(Clone, Copy)]
    enum FixtureMode {
        Normal,
        Ambiguous,
        Malformed,
        BackendError,
    }

    #[derive(Debug, Clone, PartialEq, Eq)]
    struct RecordedCall {
        method: String,
        flags: u64,
        package_ids: Vec<String>,
        allow_deps: bool,
        autoremove: bool,
    }

    #[derive(Clone)]
    struct FixtureState {
        mode: FixtureMode,
        calls: Calls,
    }

    #[derive(Clone)]
    struct RootFixture {
        _state: FixtureState,
    }

    #[derive(Clone)]
    struct TransactionFixture {
        state: FixtureState,
    }

    impl TransactionFixture {
        fn record(
            &self,
            method: &str,
            flags: u64,
            package_ids: Vec<String>,
            allow_deps: bool,
            autoremove: bool,
        ) {
            self.state.calls.lock().unwrap().push(RecordedCall {
                method: method.to_string(),
                flags,
                package_ids,
                allow_deps,
                autoremove,
            });
        }

        async fn finish(ctxt: &SignalContext<'_>) -> zbus::fdo::Result<()> {
            Self::finished(ctxt, 1, 17).await?;
            Ok(())
        }

        async fn emit_package(
            ctxt: &SignalContext<'_>,
            info: u32,
            package_id: &str,
        ) -> zbus::fdo::Result<()> {
            Self::package(ctxt, info, package_id, "fixture package").await?;
            Ok(())
        }
    }

    #[zbus::interface(name = "org.freedesktop.PackageKit")]
    impl RootFixture {
        async fn create_transaction(&self) -> OwnedObjectPath {
            OwnedObjectPath::try_from(TX_PATH).unwrap()
        }
    }

    #[zbus::interface(name = "org.freedesktop.PackageKit.Transaction")]
    impl TransactionFixture {
        async fn resolve(
            &self,
            #[zbus(signal_context)] ctxt: SignalContext<'_>,
            filter: u64,
            packages: Vec<String>,
        ) -> zbus::fdo::Result<()> {
            self.record("Resolve", filter, packages, false, false);
            match self.state.mode {
                FixtureMode::Malformed => {
                    Self::emit_package(&ctxt, INFO_AVAILABLE, "malformed").await?;
                }
                FixtureMode::Ambiguous => {
                    Self::emit_package(&ctxt, INFO_AVAILABLE, "demo;2.0;x86_64;repo-a").await?;
                    Self::emit_package(&ctxt, INFO_AVAILABLE, "demo;2.0;x86_64;repo-b").await?;
                }
                FixtureMode::Normal | FixtureMode::BackendError => {
                    if filter == FILTER_INSTALLED {
                        Self::emit_package(
                            &ctxt,
                            INFO_INSTALLED,
                            "demo;1.0;x86_64;installed:fixture",
                        )
                        .await?;
                    } else if filter & FILTER_NOT_INSTALLED != 0 {
                        if filter & FILTER_NEWEST == 0 {
                            Self::emit_package(&ctxt, INFO_AVAILABLE, "demo;1.0;x86_64;fixture")
                                .await?;
                        }
                        Self::emit_package(&ctxt, INFO_AVAILABLE, "demo;2.0;x86_64;fixture")
                            .await?;
                        Self::emit_package(&ctxt, INFO_AVAILABLE, "demo;2.0;aarch64;fixture")
                            .await?;
                    } else {
                        Self::emit_package(
                            &ctxt,
                            INFO_INSTALLED,
                            "demo;1.0;x86_64;installed:fixture",
                        )
                        .await?;
                        Self::emit_package(&ctxt, INFO_AVAILABLE, "demo;2.0;x86_64;fixture")
                            .await?;
                    }
                }
            }
            Self::finish(&ctxt).await
        }

        async fn get_updates(
            &self,
            #[zbus(signal_context)] ctxt: SignalContext<'_>,
            filter: u64,
        ) -> zbus::fdo::Result<()> {
            self.record("GetUpdates", filter, Vec::new(), false, false);
            Self::emit_package(&ctxt, INFO_SECURITY, "demo;2.0;x86_64;updates").await?;
            Self::emit_package(&ctxt, INFO_BLOCKED, "demo;3.0;x86_64;updates").await?;
            Self::finish(&ctxt).await
        }

        async fn install_packages(
            &self,
            #[zbus(signal_context)] ctxt: SignalContext<'_>,
            flags: u64,
            package_ids: Vec<String>,
        ) -> zbus::fdo::Result<()> {
            self.record("InstallPackages", flags, package_ids, false, false);
            if matches!(self.state.mode, FixtureMode::BackendError) {
                Self::error_code(&ctxt, 42, "installation failed").await?;
            } else {
                Self::finish(&ctxt).await?;
            }
            Ok(())
        }

        async fn remove_packages(
            &self,
            #[zbus(signal_context)] ctxt: SignalContext<'_>,
            flags: u64,
            package_ids: Vec<String>,
            allow_deps: bool,
            autoremove: bool,
        ) -> zbus::fdo::Result<()> {
            self.record("RemovePackages", flags, package_ids, allow_deps, autoremove);
            Self::finish(&ctxt).await
        }

        async fn update_packages(
            &self,
            #[zbus(signal_context)] ctxt: SignalContext<'_>,
            flags: u64,
            package_ids: Vec<String>,
        ) -> zbus::fdo::Result<()> {
            self.record("UpdatePackages", flags, package_ids, false, false);
            Self::finish(&ctxt).await
        }

        #[zbus(signal)]
        async fn package(
            ctxt: &SignalContext<'_>,
            info: u32,
            package_id: &str,
            summary: &str,
        ) -> zbus::Result<()>;

        #[zbus(signal)]
        async fn error_code(ctxt: &SignalContext<'_>, code: u32, details: &str)
        -> zbus::Result<()>;

        #[zbus(signal)]
        async fn finished(ctxt: &SignalContext<'_>, exit: u32, runtime: u32) -> zbus::Result<()>;
    }

    async fn fixture(mode: FixtureMode) -> (zbus::Connection, zbus::Connection, Calls) {
        let (server_stream, client_stream) = tokio::net::UnixStream::pair().unwrap();
        let calls = Arc::new(Mutex::new(Vec::new()));
        let state = FixtureState {
            mode,
            calls: calls.clone(),
        };
        let server = Builder::unix_stream(server_stream)
            .server(Guid::generate())
            .unwrap()
            .p2p()
            .serve_at(
                "/org/freedesktop/PackageKit",
                RootFixture {
                    _state: state.clone(),
                },
            )
            .unwrap()
            .serve_at(TX_PATH, TransactionFixture { state })
            .unwrap()
            .build();
        let client = Builder::unix_stream(client_stream).p2p().build();
        let (_server, client) = timeout(Duration::from_secs(5), async {
            tokio::try_join!(server, client)
        })
        .await
        .unwrap()
        .unwrap();
        (_server, client, calls)
    }

    #[test]
    fn package_selection_requires_one_valid_exact_candidate() {
        let candidates = vec![
            super::super::packagekit::PackageKitPackage {
                info: INFO_AVAILABLE,
                package_id: "demo;1.0;x86_64;repo".to_string(),
                summary: String::new(),
            },
            super::super::packagekit::PackageKitPackage {
                info: INFO_AVAILABLE,
                package_id: "demo;2.0;x86_64;repo".to_string(),
                summary: String::new(),
            },
        ];
        assert!(
            select_package_id(&candidates, "demo", None, None, CandidateKind::Available).is_err()
        );
        assert_eq!(
            select_package_id(
                &candidates,
                "demo",
                Some("2.0"),
                Some("x86_64"),
                CandidateKind::Available
            )
            .unwrap(),
            "demo;2.0;x86_64;repo"
        );
        let malformed = [super::super::packagekit::PackageKitPackage {
            info: INFO_AVAILABLE,
            package_id: "corrupt".to_string(),
            summary: String::new(),
        }];
        assert!(
            select_package_id(&malformed, "demo", None, None, CandidateKind::Available).is_err()
        );
        assert!(select_package_id(&[], "demo", None, None, CandidateKind::Available).is_err());
    }

    #[tokio::test]
    async fn all_four_methods_use_exact_packagekit_transactions() {
        let (_server, conn, calls) = fixture(FixtureMode::Normal).await;
        let info: GetInfoOutput = serde_json::from_value(
            dispatch_software_method_with_connection(
                &conn,
                "get_info",
                &json!({"name":"demo", "architecture":"x86_64"}),
            )
            .await
            .unwrap(),
        )
        .unwrap();
        assert_eq!(info.packages.len(), 2);
        assert_eq!(info.packages[0].status, "installed");
        assert_eq!(info.packages[0].architecture, "x86_64");
        assert_eq!(info.packages[1].status, "available");

        let install: PackageMutationOutput = serde_json::from_value(
            dispatch_software_method_with_connection(
                &conn,
                "install",
                &json!({"name":"demo", "version":null, "architecture":"x86_64"}),
            )
            .await
            .unwrap(),
        )
        .unwrap();
        assert_eq!(install.package_id, "demo;2.0;x86_64;fixture");
        assert_eq!(install.exit_code, 1);

        let uninstall: PackageMutationOutput = serde_json::from_value(
            dispatch_software_method_with_connection(
                &conn,
                "uninstall",
                &json!({"name":"demo", "force":true, "architecture":"x86_64"}),
            )
            .await
            .unwrap(),
        )
        .unwrap();
        assert_eq!(uninstall.package_id, "demo;1.0;x86_64;installed:fixture");

        let update: PackageMutationOutput = serde_json::from_value(
            dispatch_software_method_with_connection(
                &conn,
                "update",
                &json!({"name":"demo", "version":null, "architecture":"x86_64"}),
            )
            .await
            .unwrap(),
        )
        .unwrap();
        assert_eq!(update.package_id, "demo;2.0;x86_64;updates");

        let calls = calls.lock().unwrap();
        assert_eq!(calls[0].method, "Resolve");
        assert_eq!(calls[0].flags, FILTER_NONE);
        assert_eq!(calls[1].flags, FILTER_NOT_INSTALLED | FILTER_NEWEST);
        assert_eq!(calls[2].method, "InstallPackages");
        assert_eq!(calls[3].flags, FILTER_INSTALLED);
        assert_eq!(calls[4].method, "RemovePackages");
        assert!(calls[4].allow_deps);
        assert!(!calls[4].autoremove);
        assert_eq!(calls[5].method, "GetUpdates");
        assert_eq!(calls[5].flags, FILTER_NONE);
        assert_eq!(calls[6].method, "UpdatePackages");
    }

    #[tokio::test]
    async fn exact_version_and_architecture_select_before_install() {
        let (_server, conn, calls) = fixture(FixtureMode::Normal).await;
        let result: PackageMutationOutput = serde_json::from_value(
            dispatch_software_method_with_connection(
                &conn,
                "install",
                &json!({"name":"demo", "version":"1.0", "architecture":"x86_64"}),
            )
            .await
            .unwrap(),
        )
        .unwrap();
        assert_eq!(result.package_id, "demo;1.0;x86_64;fixture");
        let calls = calls.lock().unwrap();
        assert_eq!(calls[0].flags, FILTER_NOT_INSTALLED);
        assert_eq!(calls[1].package_ids, ["demo;1.0;x86_64;fixture"]);
    }

    #[tokio::test]
    async fn ambiguous_and_malformed_candidates_never_reach_mutation() {
        for mode in [FixtureMode::Ambiguous, FixtureMode::Malformed] {
            let (_server, conn, calls) = fixture(mode).await;
            let result = dispatch_software_method_with_connection(
                &conn,
                "install",
                &json!({"name":"demo", "version":null, "architecture":"x86_64"}),
            )
            .await;
            assert!(result.is_err());
            let calls = calls.lock().unwrap();
            assert_eq!(calls.len(), 1);
            assert_eq!(calls[0].method, "Resolve");
        }
    }

    #[tokio::test]
    async fn backend_error_is_not_reported_as_completed_install() {
        let (_server, conn, calls) = fixture(FixtureMode::BackendError).await;
        let error = dispatch_software_method_with_connection(
            &conn,
            "install",
            &json!({"name":"demo", "version":null, "architecture":"x86_64"}),
        )
        .await
        .unwrap_err();
        assert!(error.to_string().contains("PackageKit error 42"));
        assert_eq!(calls.lock().unwrap().len(), 2);
    }

    #[test]
    fn all_subids_are_valid() {
        let raw = serde_json::to_value(schemars::schema_for!(SoftwareSchemaState)).unwrap();
        let mut subids = Vec::new();
        collect_subids(&raw, &mut subids);
        for subid in subids {
            assert!(
                crate::state_plugins::common::oscal::validate_subid(&subid).is_ok(),
                "invalid subid: {subid}"
            );
        }
    }

    fn collect_subids(value: &serde_json::Value, out: &mut Vec<String>) {
        if let Some(obj) = value.as_object() {
            if let Some(subid) = obj.get("x-oscal-subid").and_then(|v| v.as_str()) {
                out.push(subid.to_string());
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
}

// Self-registration: the plugin registry discovers this via inventory
// (single source of the catalog; no central dispatch list).
inventory::submit! {
    crate::default_registry::PluginReg::new("software", |_ctx| std::sync::Arc::new(SoftwarePlugin::new()))
}

// Source-owned Jev field context. Candidate classifications require review.
inventory::submit! {
    op_blob::field_context::PluginFieldContexts {
        plugin_id: "software",
        contract_sha256: "aa470e23a7a4799a427a728fcf1135e43aa31081237f779c7a76d1d7e081067f",
        annotations_json: r####"{
"group#89c04b9314b2ca8043fd9ffb98a6563331165f573752d6ed50adfc552df1e9f5":{"direct_pii":"unresolved","domain":"software","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":360,"context":"application_component","ip":[70,930],"pii":[50,950]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"89c04b9314b2ca8043fd9ffb98a6563331165f573752d6ed50adfc552df1e9f5","st":[66,480,3],"unstructured":"yes","targets":["method_result:get_info#/methods/get_info/returns/$defs/PackageInfo/properties/name"]},
"group#6af6362ffb34240c68f7dfe6d7eaae26a21408f114f575df1258ca9edc7b539f":{"direct_pii":"unresolved","domain":"software","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":310,"context":"application_component","ip":[20,980],"pii":[20,980]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"6af6362ffb34240c68f7dfe6d7eaae26a21408f114f575df1258ca9edc7b539f","st":[76,960,1],"unstructured":"yes","targets":["method_result:get_info#/methods/get_info/returns/$defs/PackageInfo/properties/version"]},
"group#3ab7dcd1ea427d024210c4aa535009c778ba68a524f4a96a60965a4a00c57f40":{"direct_pii":"unresolved","domain":"software","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":240,"context":"code_schema","ip":[20,980],"pii":[20,990]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"3ab7dcd1ea427d024210c4aa535009c778ba68a524f4a96a60965a4a00c57f40","st":[66,700,3],"unstructured":"yes","targets":["method_result:get_info#/methods/get_info/returns/$defs/PackageInfo/properties/architecture"]},
"group#c795740f426bb3d554efe37798230ee7abdb9b34291576cd0461d423253e1173":{"direct_pii":"unresolved","domain":"software","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":300,"context":"structural_metadata","ip":[10,990],"pii":[20,990]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"identifier","source_fingerprint":"c795740f426bb3d554efe37798230ee7abdb9b34291576cd0461d423253e1173","st":[57,910,3],"unstructured":"yes","targets":["method_result:get_info#/methods/get_info/returns/$defs/PackageInfo/properties/package_id"]},
"group#d8b751a7ec53ff1a7abc8e4ce5bbd0893ba9438c339c75f670dd2469fba6449c":{"direct_pii":"unresolved","domain":"software","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":270,"context":"application_component","ip":[0,1000],"pii":[30,980]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"observed_state","source_fingerprint":"d8b751a7ec53ff1a7abc8e4ce5bbd0893ba9438c339c75f670dd2469fba6449c","st":[64,960,1],"unstructured":"yes","targets":["method_result:get_info#/methods/get_info/returns/$defs/PackageInfo/properties/status"]},
"group#2039ef0be11574c427262cf23dfb68a9c192969a6efb5b2c41a2a34e9d14ad60":{"direct_pii":"unresolved","domain":"software","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":310,"context":"code_schema","ip":[10,990],"pii":[40,970]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"2039ef0be11574c427262cf23dfb68a9c192969a6efb5b2c41a2a34e9d14ad60","st":[66,750,3],"unstructured":"yes","targets":["method_result:get_info#/methods/get_info/returns/$defs/PackageInfo/properties/manager"]},
"group#8eff87a4577e2a1cd5a27f4d7ba0eb3e7c381dd9579a4f85d6630e978e93732f":{"direct_pii":"unresolved","domain":"software","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":220,"context":"code_schema","ip":[0,1000],"pii":[30,980]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"8eff87a4577e2a1cd5a27f4d7ba0eb3e7c381dd9579a4f85d6630e978e93732f","st":[57,880,3],"unstructured":"yes","targets":["method_input:install#/methods/install/args/properties/name"]},
"group#19849f4abcaf7b728318be371dc563a8c5e2b4ad8589d8770a58517cd5f8ceea":{"direct_pii":"unresolved","domain":"software","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":270,"context":"code_schema","ip":[0,1000],"pii":[20,990]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"19849f4abcaf7b728318be371dc563a8c5e2b4ad8589d8770a58517cd5f8ceea","st":[76,960,1],"unstructured":"yes","targets":["method_input:install#/methods/install/args/properties/version"]},
"group#bde1bd184ca4f23036b66e566385f7a51743e8d8fa3114a2bf2757e145a5ff89":{"direct_pii":"unresolved","domain":"software","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":200,"context":"workflow_operation","ip":[0,1000],"pii":[30,970]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"bde1bd184ca4f23036b66e566385f7a51743e8d8fa3114a2bf2757e145a5ff89","st":[57,830,3],"unstructured":"yes","targets":["method_input:uninstall#/methods/uninstall/args/properties/name"]},
"group#d3cf5b813aaee43c98148383d9560c1b1964c881b4708e1434647fcedc2086e8":{"direct_pii":"unresolved","domain":"software","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":360,"context":"workflow_operation","ip":[0,1000],"pii":[10,990]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"action","source_fingerprint":"d3cf5b813aaee43c98148383d9560c1b1964c881b4708e1434647fcedc2086e8","st":[1,1000,3],"unstructured":"no","targets":["method_input:uninstall#/methods/uninstall/args/properties/force"]},
"group#43af8c9471c30e184fb55ee4c832b6dfdc6fc06b293883c778bad8f87f35b541":{"direct_pii":"unresolved","domain":"software","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":210,"context":"code_schema","ip":[10,1000],"pii":[20,980]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"43af8c9471c30e184fb55ee4c832b6dfdc6fc06b293883c778bad8f87f35b541","st":[57,890,3],"unstructured":"yes","targets":["method_input:update#/methods/update/args/properties/name"]},
"group#7b8afe16b354cdcf74211e64123617322b33611a25f4b3600073371015dca3f4":{"direct_pii":"unresolved","domain":"software","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":220,"context":"infrastructure","ip":[0,1000],"pii":[20,990]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"7b8afe16b354cdcf74211e64123617322b33611a25f4b3600073371015dca3f4","st":[76,960,1],"unstructured":"yes","targets":["method_input:update#/methods/update/args/properties/version"]},
"group#a812873c9d14998319ead99cddff44d27670bbd38aa635091db1d871846298ca":{"direct_pii":"unresolved","domain":"software","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":290,"context":"infrastructure","ip":[10,990],"pii":[20,980]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"a812873c9d14998319ead99cddff44d27670bbd38aa635091db1d871846298ca","st":[57,810,3],"unstructured":"yes","targets":["method_input:get_info#/methods/get_info/args/properties/name"]},
"group#5396f52198a8030f57e657b517db4b94a1713f751025dbf638530bed58c23229":{"direct_pii":"unresolved","domain":"software","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":530,"context":"infrastructure","ip":[30,970],"pii":[40,970]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"container","source_fingerprint":"5396f52198a8030f57e657b517db4b94a1713f751025dbf638530bed58c23229","st":[3,980,3],"unstructured":"yes","targets":["state#/fields/packages"]},
"group#ba2552027eba5d7d8252d40032d179030187a91e1d2299427490406f2c5de8c2":{"direct_pii":"unresolved","domain":"software","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":540,"context":"structural_metadata","ip":[30,980],"pii":[80,920]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"container","source_fingerprint":"ba2552027eba5d7d8252d40032d179030187a91e1d2299427490406f2c5de8c2","st":[65,970,3],"unstructured":"yes","targets":["state#/fields/packages/field_type/array"]},
"group#41b05bfe9c52b3e26b3bf614420ba0244b0dc4ba1f487b0f4d37a116a1dadeda":{"direct_pii":"unresolved","domain":"software","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":320,"context":"infrastructure","ip":[10,990],"pii":[20,980]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"41b05bfe9c52b3e26b3bf614420ba0244b0dc4ba1f487b0f4d37a116a1dadeda","st":[66,440,3],"unstructured":"yes","targets":["state#/fields/packages/field_type/array/object/architecture"]},
"group#9ee70375fe2ba5a22bfbff06246d6c006e27889e72e37ab910c9a1b8a2442f94":{"direct_pii":"unresolved","domain":"software","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":460,"context":"infrastructure","ip":[20,990],"pii":[220,790]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"9ee70375fe2ba5a22bfbff06246d6c006e27889e72e37ab910c9a1b8a2442f94","st":[66,650,3],"unstructured":"yes","targets":["state#/fields/packages/field_type/array/object/manager"]},
"group#20b73da72a1b545e19f7b2ca528ae3176f58283b1935f00e38ccb4a2ec99f1a7":{"direct_pii":"unresolved","domain":"software","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":420,"context":"infrastructure","ip":[30,970],"pii":[60,950]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"20b73da72a1b545e19f7b2ca528ae3176f58283b1935f00e38ccb4a2ec99f1a7","st":[66,790,3],"unstructured":"yes","targets":["state#/fields/packages/field_type/array/object/name"]},
"group#aa297863678d760b6a17b57b1a16c249456f48d2312b6df64ebca146e255d14a":{"direct_pii":"unresolved","domain":"software","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":310,"context":"infrastructure","ip":[30,980],"pii":[30,980]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"identifier","source_fingerprint":"aa297863678d760b6a17b57b1a16c249456f48d2312b6df64ebca146e255d14a","st":[57,900,3],"unstructured":"yes","targets":["state#/fields/packages/field_type/array/object/package_id"]},
"group#e1a5446e38b79dcc7b915c36e0d959e552b7ef09579f12e6fa50ab85e58eb5f2":{"direct_pii":"unresolved","domain":"software","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":370,"context":"infrastructure","ip":[10,990],"pii":[40,970]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"observed_state","source_fingerprint":"e1a5446e38b79dcc7b915c36e0d959e552b7ef09579f12e6fa50ab85e58eb5f2","st":[64,960,1],"unstructured":"yes","targets":["state#/fields/packages/field_type/array/object/status"]},
"group#927f64c7138cb12d6017af849d26e1bb87e1477503ebbc2a3440674c79e20adf":{"direct_pii":"unresolved","domain":"software","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":420,"context":"infrastructure","ip":[10,990],"pii":[20,980]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"927f64c7138cb12d6017af849d26e1bb87e1477503ebbc2a3440674c79e20adf","st":[76,960,1],"unstructured":"yes","targets":["state#/fields/packages/field_type/array/object/version"]},
"group#d49e30187b9352f91e8227ebf22c14ac1ea8982bbdba03defbc85946ad2ebda2":{"direct_pii":"unresolved","domain":"software","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":720,"context":"code_schema","ip":[40,970],"pii":[50,960]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"container","source_fingerprint":"d49e30187b9352f91e8227ebf22c14ac1ea8982bbdba03defbc85946ad2ebda2","st":[65,1000,2],"unstructured":"yes","targets":["method_input:get_info#/methods/get_info/args"]},
"group#5b12f7f85127b02056ae5ee62f640ae021c0c11015c9a31a8330169afb4b93a2":{"direct_pii":"unresolved","domain":"software","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":580,"context":"code_schema","ip":[30,970],"pii":[30,970]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"5b12f7f85127b02056ae5ee62f640ae021c0c11015c9a31a8330169afb4b93a2","st":[70,390,3],"unstructured":"yes","targets":["method_input:get_info#/methods/get_info/args/properties/architecture"]},
"group#edd8b6930a055a67a1b2203a2e4813596cb6c9d2d51762d1369ae1cc9f626229":{"direct_pii":"unresolved","domain":"software","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":660,"context":"code_schema","ip":[40,970],"pii":[60,950]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"container","source_fingerprint":"edd8b6930a055a67a1b2203a2e4813596cb6c9d2d51762d1369ae1cc9f626229","st":[65,1000,2],"unstructured":"yes","targets":["method_result:get_info#/methods/get_info/returns"]},
"group#60ee7afed598de779aa5a94f705823b3645a715f31a9ef946c1cf23f427290b7":{"direct_pii":"unresolved","domain":"software","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":810,"context":"code_schema","ip":[30,970],"pii":[70,930]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"container","source_fingerprint":"60ee7afed598de779aa5a94f705823b3645a715f31a9ef946c1cf23f427290b7","st":[65,840,3],"unstructured":"yes","targets":["method_result:get_info#/methods/get_info/returns/$defs/PackageInfo"]},
"group#31f9b30717fc5a6f694930240c6f4e7e411f0a6702bb71507f32571c16f83cd8":{"direct_pii":"unresolved","domain":"software","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":310,"context":"code_schema","ip":[10,990],"pii":[40,970]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"container","source_fingerprint":"31f9b30717fc5a6f694930240c6f4e7e411f0a6702bb71507f32571c16f83cd8","st":[3,980,3],"unstructured":"yes","targets":["method_result:get_info#/methods/get_info/returns/properties/candidates"]},
"group#c41c32e6f4dbe435a95d6fc16f438f334e0ee011e024032dc2065df4baff535a":{"direct_pii":"unresolved","domain":"software","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":380,"context":"infrastructure","ip":[10,990],"pii":[60,950]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"c41c32e6f4dbe435a95d6fc16f438f334e0ee011e024032dc2065df4baff535a","st":[66,460,3],"unstructured":"yes","targets":["method_result:get_info#/methods/get_info/returns/properties/candidates/items"]},
"group#a6c742fc9a279b030abc145b72e3c9b6e17984e21bf5eb850e75d16d2b69ac06":{"direct_pii":"unresolved","domain":"software","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":590,"context":"code_schema","ip":[20,990],"pii":[40,970]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"container","source_fingerprint":"a6c742fc9a279b030abc145b72e3c9b6e17984e21bf5eb850e75d16d2b69ac06","st":[3,970,3],"unstructured":"yes","targets":["method_result:get_info#/methods/get_info/returns/properties/packages"]},
"group#ce8eb78ff4f4e9c47873b2b11fd53c6740b0d36df49dd02d499188b30ea6a8f2":{"direct_pii":"unresolved","domain":"software","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":400,"context":"code_schema","ip":[10,990],"pii":[50,960]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"ce8eb78ff4f4e9c47873b2b11fd53c6740b0d36df49dd02d499188b30ea6a8f2","st":[59,1000,2],"unstructured":"unresolved","targets":["method_result:get_info#/methods/get_info/returns/properties/packages/items"]},
"group#ce23f9b7e3d1d9b37c57fcd1f037e3e902ebaef257db93ff245939ee26285d71":{"direct_pii":"unresolved","domain":"software","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":300,"context":"structural_metadata","ip":[10,990],"pii":[60,950]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"ce23f9b7e3d1d9b37c57fcd1f037e3e902ebaef257db93ff245939ee26285d71","st":[24,620,3],"unstructured":"yes","targets":["method_result:get_info#/methods/get_info/returns/properties/transaction"]},
"group#fa3fe135a211cfb75a74dcc666e5a3606610475faa2ed83bb6d692f039f1b483":{"direct_pii":"unresolved","domain":"software","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":730,"context":"code_schema","ip":[10,990],"pii":[50,960]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"container","source_fingerprint":"fa3fe135a211cfb75a74dcc666e5a3606610475faa2ed83bb6d692f039f1b483","st":[65,1000,2],"unstructured":"unresolved","targets":["method_input:install#/methods/install/args"]},
"group#0cab5b41ecbcaec03d4c6817b9e68d0a6afd839b2fa9682f8d6c337a5e8d28e5":{"direct_pii":"unresolved","domain":"software","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":410,"context":"code_schema","ip":[10,1000],"pii":[20,990]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"configuration","source_fingerprint":"0cab5b41ecbcaec03d4c6817b9e68d0a6afd839b2fa9682f8d6c337a5e8d28e5","st":[70,360,3],"unstructured":"yes","targets":["method_input:install#/methods/install/args/properties/architecture"]},
"group#5c96bf4bad221c2610958e949de8c05a59e607026095f634238e6ac8d96020aa":{"direct_pii":"unresolved","domain":"software","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":580,"context":"code_schema","ip":[10,990],"pii":[50,960]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"container","source_fingerprint":"5c96bf4bad221c2610958e949de8c05a59e607026095f634238e6ac8d96020aa","st":[65,1000,2],"unstructured":"unresolved","targets":["method_result:install#/methods/install/returns"]},
"group#ea3ad11c9e3667640831b9350711e4cfa8e2e1d9538c37ecd13bcef804a3489b":{"direct_pii":"unresolved","domain":"software","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":530,"context":"workflow_operation","ip":[0,1000],"pii":[10,990]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"outcome","source_fingerprint":"ea3ad11c9e3667640831b9350711e4cfa8e2e1d9538c37ecd13bcef804a3489b","st":[30,790,3],"unstructured":"no","targets":["method_result:install#/methods/install/returns/properties/exit_code"]},
"group#32ad45d4e159c123096348c09027ea9c6279ddb6e3b6ce375de060a53c6d1169":{"direct_pii":"unresolved","domain":"software","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":600,"context":"workflow_operation","ip":[10,1000],"pii":[30,980]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"action","source_fingerprint":"32ad45d4e159c123096348c09027ea9c6279ddb6e3b6ce375de060a53c6d1169","st":[66,440,3],"unstructured":"yes","targets":["method_result:install#/methods/install/returns/properties/operation"]},
"group#154c5b89c66f873a00629448e22ff50ef6fb11d6b342e829cc693cfa4102cf71":{"direct_pii":"unresolved","domain":"software","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":220,"context":"workflow_operation","ip":[10,990],"pii":[40,970]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"identifier","source_fingerprint":"154c5b89c66f873a00629448e22ff50ef6fb11d6b342e829cc693cfa4102cf71","st":[57,930,3],"unstructured":"yes","targets":["method_result:install#/methods/install/returns/properties/package_id"]},
"group#4258122b4cb8c87a8c37b1059c41a48bb751b6fce8916d7cee1f6ad235a95d25":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":500,"context":"workflow_operation","ip":[0,1000],"pii":[10,990]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"measurement","source_fingerprint":"4258122b4cb8c87a8c37b1059c41a48bb751b6fce8916d7cee1f6ad235a95d25","st":[17,850,3],"unstructured":"no","targets":["method_result:install#/methods/install/returns/properties/runtime_ms"]},
"group#4a5e83ffaccc4a4f0fe15e65e7049b2e0e2da92b4991bbd2bc17d92d30fac743":{"direct_pii":"unresolved","domain":"software","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":420,"context":"workflow_operation","ip":[0,1000],"pii":[40,960]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"4a5e83ffaccc4a4f0fe15e65e7049b2e0e2da92b4991bbd2bc17d92d30fac743","st":[24,690,3],"unstructured":"yes","targets":["method_result:install#/methods/install/returns/properties/transaction"]},
"group#70efa065fa383ec48aebe719bc950468125b37fdcbecdaa0e53f0927f83a25d5":{"direct_pii":"unresolved","domain":"software","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":720,"context":"code_schema","ip":[10,990],"pii":[30,980]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"container","source_fingerprint":"70efa065fa383ec48aebe719bc950468125b37fdcbecdaa0e53f0927f83a25d5","st":[65,1000,2],"unstructured":"yes","targets":["method_input:uninstall#/methods/uninstall/args"]},
"group#e4d4bbd795045cf7736527d4f5089253b632bc744e7c4e44a690b3f57779a6bd":{"direct_pii":"unresolved","domain":"software","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":560,"context":"code_schema","ip":[0,1000],"pii":[20,990]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"configuration","source_fingerprint":"e4d4bbd795045cf7736527d4f5089253b632bc744e7c4e44a690b3f57779a6bd","st":[66,370,3],"unstructured":"yes","targets":["method_input:uninstall#/methods/uninstall/args/properties/architecture"]},
"group#ebcc3d03034e8a7658fc8459b338b3e5254f314612212b1076b9753943e313ee":{"direct_pii":"unresolved","domain":"software","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":560,"context":"code_schema","ip":[10,990],"pii":[40,970]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"container","source_fingerprint":"ebcc3d03034e8a7658fc8459b338b3e5254f314612212b1076b9753943e313ee","st":[65,1000,2],"unstructured":"yes","targets":["method_result:uninstall#/methods/uninstall/returns"]},
"group#d67baaa9f6c6f30075f5b4a3b1355d16626de321e70cc27b09120a19d94eab34":{"direct_pii":"unresolved","domain":"software","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":410,"context":"workflow_operation","ip":[0,1000],"pii":[10,990]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"outcome","source_fingerprint":"d67baaa9f6c6f30075f5b4a3b1355d16626de321e70cc27b09120a19d94eab34","st":[30,780,3],"unstructured":"no","targets":["method_result:uninstall#/methods/uninstall/returns/properties/exit_code"]},
"group#2fa0db87446ad69bd3f4a1289df8be8de76d4565aa1abf083941ce9e7869c2ce":{"direct_pii":"unresolved","domain":"software","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":510,"context":"workflow_operation","ip":[10,990],"pii":[20,980]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"action","source_fingerprint":"2fa0db87446ad69bd3f4a1289df8be8de76d4565aa1abf083941ce9e7869c2ce","st":[4,400,3],"unstructured":"yes","targets":["method_result:uninstall#/methods/uninstall/returns/properties/operation"]},
"group#193f764e0c5272a85f6854f12b3c4f97f7e7c4400a796c54184d402858c576bf":{"direct_pii":"unresolved","domain":"software","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":290,"context":"code_schema","ip":[10,990],"pii":[30,980]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"193f764e0c5272a85f6854f12b3c4f97f7e7c4400a796c54184d402858c576bf","st":[57,920,3],"unstructured":"yes","targets":["method_result:uninstall#/methods/uninstall/returns/properties/package_id"]},
"group#c1a6b3bac994ba2a5d791c16074b0de85923d459a5e5d86aff43721d560c0a68":{"direct_pii":"unresolved","domain":"software","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":620,"context":"workflow_operation","ip":[0,1000],"pii":[10,990]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"measurement","source_fingerprint":"c1a6b3bac994ba2a5d791c16074b0de85923d459a5e5d86aff43721d560c0a68","st":[17,840,3],"unstructured":"no","targets":["method_result:uninstall#/methods/uninstall/returns/properties/runtime_ms"]},
"group#5311423d919dcb809e29881787d4b1cfc0f7eddd0e7af2fcfbff0ba68396ced9":{"direct_pii":"unresolved","domain":"software","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":480,"context":"workflow_operation","ip":[10,990],"pii":[80,920]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"5311423d919dcb809e29881787d4b1cfc0f7eddd0e7af2fcfbff0ba68396ced9","st":[24,800,3],"unstructured":"yes","targets":["method_result:uninstall#/methods/uninstall/returns/properties/transaction"]},
"group#c753d29ede0ae436360cfa8003a942982ccc197cbbde182b0409d0a89288186a":{"direct_pii":"unresolved","domain":"software","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":710,"context":"code_schema","ip":[20,980],"pii":[80,930]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"container","source_fingerprint":"c753d29ede0ae436360cfa8003a942982ccc197cbbde182b0409d0a89288186a","st":[65,1000,2],"unstructured":"yes","targets":["method_input:update#/methods/update/args"]},
"group#75898e97b04273482b1d1dbabe284535f1b9a26f93ed2f006eaffd6439033691":{"direct_pii":"unresolved","domain":"software","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":580,"context":"code_schema","ip":[10,990],"pii":[20,990]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"configuration","source_fingerprint":"75898e97b04273482b1d1dbabe284535f1b9a26f93ed2f006eaffd6439033691","st":[70,310,3],"unstructured":"yes","targets":["method_input:update#/methods/update/args/properties/architecture"]},
"group#a66a88b17acbb60dcee69d16ab334f67af52c4320d03d6f7b861100443b5fd76":{"direct_pii":"unresolved","domain":"software","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":300,"context":"code_schema","ip":[10,990],"pii":[70,940]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"container","source_fingerprint":"a66a88b17acbb60dcee69d16ab334f67af52c4320d03d6f7b861100443b5fd76","st":[65,1000,2],"unstructured":"yes","targets":["method_result:update#/methods/update/returns"]},
"group#ca5351717d930ba1f210bdd15a8277c4b79d7b504c6dc64379b6461652ef5fe7":{"direct_pii":"unresolved","domain":"software","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":600,"context":"workflow_operation","ip":[0,1000],"pii":[20,990]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"outcome","source_fingerprint":"ca5351717d930ba1f210bdd15a8277c4b79d7b504c6dc64379b6461652ef5fe7","st":[30,750,3],"unstructured":"no","targets":["method_result:update#/methods/update/returns/properties/exit_code"]},
"group#996953536ad89e44793360f631b9b73b61743ed713bc2f0506095147712a1c93":{"direct_pii":"unresolved","domain":"software","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":790,"context":"workflow_operation","ip":[0,1000],"pii":[30,980]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"action","source_fingerprint":"996953536ad89e44793360f631b9b73b61743ed713bc2f0506095147712a1c93","st":[66,630,3],"unstructured":"yes","targets":["method_result:update#/methods/update/returns/properties/operation"]},
"group#403c5507b8a76857ffee893873fbc2f82f467f9af56f5a348508aeabf1c40e0d":{"direct_pii":"unresolved","domain":"software","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":390,"context":"structural_metadata","ip":[10,990],"pii":[20,980]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"403c5507b8a76857ffee893873fbc2f82f467f9af56f5a348508aeabf1c40e0d","st":[57,820,3],"unstructured":"yes","targets":["method_result:update#/methods/update/returns/properties/package_id"]},
"group#de5535a850d5f657f8edd81bd0243147a06370807dda75034fe3138f03dddad6":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":630,"context":"workflow_operation","ip":[0,1000],"pii":[20,990]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"de5535a850d5f657f8edd81bd0243147a06370807dda75034fe3138f03dddad6","st":[17,890,3],"unstructured":"no","targets":["method_result:update#/methods/update/returns/properties/runtime_ms"]},
"group#51de1c9e0963eee603acc699e6f50d953584f493d10d8e906faa296ac48b0e9a":{"direct_pii":"unresolved","domain":"software","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":480,"context":"workflow_operation","ip":[10,990],"pii":[80,930]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"51de1c9e0963eee603acc699e6f50d953584f493d10d8e906faa296ac48b0e9a","st":[24,830,3],"unstructured":"yes","targets":["method_result:update#/methods/update/returns/properties/transaction"]}
}"####,
    }
}
// End source-owned Jev field context.
