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
    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"software","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":360,"context":"application_component","ip":[70,930],"pii":[50,950]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"45125565bffbdabe7585c82d3c4b43839549abc8569b07c0fe982cb3f19bf9ca","st":[66,480,3],"unstructured":"yes","semantic_type_hint":"unknown"} */ pub name: String,
    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"software","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":310,"context":"application_component","ip":[20,980],"pii":[20,980]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"6fb9ee5890c5f65d0fb6be8dcb9632bab547d19da7448eaf3e6834d5ace75675","st":[76,960,1],"unstructured":"yes","semantic_type_hint":"version"} */ pub version: String,
    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"software","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":240,"context":"code_schema","ip":[20,980],"pii":[20,990]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"436de7b919ad1431261b92db26790032b4c3387946f5057fa9a8ac063c511936","st":[66,700,3],"unstructured":"yes","semantic_type_hint":"text"} */ pub architecture: String,
    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"software","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":300,"context":"structural_metadata","ip":[10,990],"pii":[20,990]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"identifier","source_fingerprint":"9b4ac7d490bcfa8dea68d4ad5c02d1ed54cdb07c3b444211f7f68cece4315cfd","st":[57,910,3],"unstructured":"yes","semantic_type_hint":"resource_identifier"} */ pub package_id: String,
    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"software","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":270,"context":"application_component","ip":[0,1000],"pii":[30,980]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"observed_state","source_fingerprint":"99c84e83620dfcaf1485612f27f076da43ea1dc74fea04b2e401aca637c719f6","st":[64,960,1],"unstructured":"yes","semantic_type_hint":"status"} */ pub status: String,
    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"software","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":310,"context":"code_schema","ip":[10,990],"pii":[40,970]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"b64c7d32b82e784245a225d23163164f6621a0a5c92bc510f9c1810afc313089","st":[66,750,3],"unstructured":"yes","semantic_type_hint":"text"} */ pub manager: String,
}

/// Input struct for Install method.
/// See: https://www.freedesktop.org/software/systemd/man/org.freedesktop.systemd1.html
#[derive(Debug, Clone, Serialize, Deserialize, schemars::JsonSchema)]
pub struct InstallInput {
    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"software","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":220,"context":"code_schema","ip":[0,1000],"pii":[30,980]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"7a9971680858fc715ea4c2c7bece2f093efd221a53b3303c5b2f08a7def337d8","st":[57,880,3],"unstructured":"yes","semantic_type_hint":"resource_identifier"} */ /// Package name to install
    pub name: String,
    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"software","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":270,"context":"code_schema","ip":[0,1000],"pii":[20,990]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"946f67f55d08a04cb1ead6e3fabe026b162edec8c587718653af70c6850183bf","st":[76,960,1],"unstructured":"yes","semantic_type_hint":"version"} */ /// Package version (optional)
    pub version: Option<String>,
    #[serde(default)]
    pub architecture: Option<String>,
}

/// Input struct for Uninstall method.
#[derive(Debug, Clone, Serialize, Deserialize, schemars::JsonSchema)]
pub struct UninstallInput {
    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"software","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":200,"context":"workflow_operation","ip":[0,1000],"pii":[30,970]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"3345dba8cce00aac7257d22d08a81e74cb6f15e46ad28da8c9326a225f9de1e8","st":[57,830,3],"unstructured":"yes","semantic_type_hint":"resource_identifier"} */ /// Package name to uninstall
    pub name: String,
    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"software","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":360,"context":"workflow_operation","ip":[0,1000],"pii":[10,990]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"action","source_fingerprint":"93529a1b52c3ca78e90897aab62f5569878be20dca5ce007ba62ca95c8b99462","st":[1,1000,3],"unstructured":"no","semantic_type_hint":"boolean_flag"} */ /// Force removal even if dependent
    #[serde(default)]
    pub force: bool,
    #[serde(default)]
    pub architecture: Option<String>,
}

/// Input struct for Update method.
#[derive(Debug, Clone, Serialize, Deserialize, schemars::JsonSchema)]
pub struct UpdateInput {
    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"software","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":210,"context":"code_schema","ip":[10,1000],"pii":[20,980]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"2e856594b94b80d85fc985fb35547a722b07f8adba881732187809fb2ad7ab5a","st":[57,890,3],"unstructured":"yes","semantic_type_hint":"resource_identifier"} */ /// Package name to update
    pub name: String,
    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"software","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":220,"context":"infrastructure","ip":[0,1000],"pii":[20,990]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"be4473a3d5d3e15e958d8966cd44c5248feaa513e22e7ac9a967da5fd50904a2","st":[76,960,1],"unstructured":"yes","semantic_type_hint":"version"} */ /// Target version (optional, defaults to latest)
    pub version: Option<String>,
    #[serde(default)]
    pub architecture: Option<String>,
}

/// Input struct for GetInfo method.
#[derive(Debug, Clone, Serialize, Deserialize, schemars::JsonSchema)]
pub struct GetInfoInput {
    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"software","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":290,"context":"infrastructure","ip":[10,990],"pii":[20,980]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"11ec86dd2a6e9da8d223881d6f87ee096edd96a8139b2e3b598c4dc4e1e10561","st":[57,810,3],"unstructured":"yes","semantic_type_hint":"resource_identifier"} */ /// Package name to query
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
"group#45125565bffbdabe7585c82d3c4b43839549abc8569b07c0fe982cb3f19bf9ca":{"direct_pii":"unresolved","domain":"software","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":360,"context":"application_component","ip":[70,930],"pii":[50,950]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"45125565bffbdabe7585c82d3c4b43839549abc8569b07c0fe982cb3f19bf9ca","st":[66,480,3],"unstructured":"yes","targets":["method_result:get_info#/methods/get_info/returns/$defs/PackageInfo/properties/name"]},
"group#6fb9ee5890c5f65d0fb6be8dcb9632bab547d19da7448eaf3e6834d5ace75675":{"direct_pii":"unresolved","domain":"software","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":310,"context":"application_component","ip":[20,980],"pii":[20,980]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"6fb9ee5890c5f65d0fb6be8dcb9632bab547d19da7448eaf3e6834d5ace75675","st":[76,960,1],"unstructured":"yes","targets":["method_result:get_info#/methods/get_info/returns/$defs/PackageInfo/properties/version"]},
"group#436de7b919ad1431261b92db26790032b4c3387946f5057fa9a8ac063c511936":{"direct_pii":"unresolved","domain":"software","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":240,"context":"code_schema","ip":[20,980],"pii":[20,990]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"436de7b919ad1431261b92db26790032b4c3387946f5057fa9a8ac063c511936","st":[66,700,3],"unstructured":"yes","targets":["method_result:get_info#/methods/get_info/returns/$defs/PackageInfo/properties/architecture"]},
"group#9b4ac7d490bcfa8dea68d4ad5c02d1ed54cdb07c3b444211f7f68cece4315cfd":{"direct_pii":"unresolved","domain":"software","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":300,"context":"structural_metadata","ip":[10,990],"pii":[20,990]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"identifier","source_fingerprint":"9b4ac7d490bcfa8dea68d4ad5c02d1ed54cdb07c3b444211f7f68cece4315cfd","st":[57,910,3],"unstructured":"yes","targets":["method_result:get_info#/methods/get_info/returns/$defs/PackageInfo/properties/package_id"]},
"group#99c84e83620dfcaf1485612f27f076da43ea1dc74fea04b2e401aca637c719f6":{"direct_pii":"unresolved","domain":"software","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":270,"context":"application_component","ip":[0,1000],"pii":[30,980]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"observed_state","source_fingerprint":"99c84e83620dfcaf1485612f27f076da43ea1dc74fea04b2e401aca637c719f6","st":[64,960,1],"unstructured":"yes","targets":["method_result:get_info#/methods/get_info/returns/$defs/PackageInfo/properties/status"]},
"group#b64c7d32b82e784245a225d23163164f6621a0a5c92bc510f9c1810afc313089":{"direct_pii":"unresolved","domain":"software","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":310,"context":"code_schema","ip":[10,990],"pii":[40,970]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"b64c7d32b82e784245a225d23163164f6621a0a5c92bc510f9c1810afc313089","st":[66,750,3],"unstructured":"yes","targets":["method_result:get_info#/methods/get_info/returns/$defs/PackageInfo/properties/manager"]},
"group#7a9971680858fc715ea4c2c7bece2f093efd221a53b3303c5b2f08a7def337d8":{"direct_pii":"unresolved","domain":"software","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":220,"context":"code_schema","ip":[0,1000],"pii":[30,980]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"7a9971680858fc715ea4c2c7bece2f093efd221a53b3303c5b2f08a7def337d8","st":[57,880,3],"unstructured":"yes","targets":["method_input:install#/methods/install/args/properties/name"]},
"group#946f67f55d08a04cb1ead6e3fabe026b162edec8c587718653af70c6850183bf":{"direct_pii":"unresolved","domain":"software","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":270,"context":"code_schema","ip":[0,1000],"pii":[20,990]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"946f67f55d08a04cb1ead6e3fabe026b162edec8c587718653af70c6850183bf","st":[76,960,1],"unstructured":"yes","targets":["method_input:install#/methods/install/args/properties/version"]},
"group#3345dba8cce00aac7257d22d08a81e74cb6f15e46ad28da8c9326a225f9de1e8":{"direct_pii":"unresolved","domain":"software","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":200,"context":"workflow_operation","ip":[0,1000],"pii":[30,970]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"3345dba8cce00aac7257d22d08a81e74cb6f15e46ad28da8c9326a225f9de1e8","st":[57,830,3],"unstructured":"yes","targets":["method_input:uninstall#/methods/uninstall/args/properties/name"]},
"group#93529a1b52c3ca78e90897aab62f5569878be20dca5ce007ba62ca95c8b99462":{"direct_pii":"unresolved","domain":"software","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":360,"context":"workflow_operation","ip":[0,1000],"pii":[10,990]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"action","source_fingerprint":"93529a1b52c3ca78e90897aab62f5569878be20dca5ce007ba62ca95c8b99462","st":[1,1000,3],"unstructured":"no","targets":["method_input:uninstall#/methods/uninstall/args/properties/force"]},
"group#2e856594b94b80d85fc985fb35547a722b07f8adba881732187809fb2ad7ab5a":{"direct_pii":"unresolved","domain":"software","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":210,"context":"code_schema","ip":[10,1000],"pii":[20,980]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"2e856594b94b80d85fc985fb35547a722b07f8adba881732187809fb2ad7ab5a","st":[57,890,3],"unstructured":"yes","targets":["method_input:update#/methods/update/args/properties/name"]},
"group#be4473a3d5d3e15e958d8966cd44c5248feaa513e22e7ac9a967da5fd50904a2":{"direct_pii":"unresolved","domain":"software","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":220,"context":"infrastructure","ip":[0,1000],"pii":[20,990]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"be4473a3d5d3e15e958d8966cd44c5248feaa513e22e7ac9a967da5fd50904a2","st":[76,960,1],"unstructured":"yes","targets":["method_input:update#/methods/update/args/properties/version"]},
"group#11ec86dd2a6e9da8d223881d6f87ee096edd96a8139b2e3b598c4dc4e1e10561":{"direct_pii":"unresolved","domain":"software","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":290,"context":"infrastructure","ip":[10,990],"pii":[20,980]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"11ec86dd2a6e9da8d223881d6f87ee096edd96a8139b2e3b598c4dc4e1e10561","st":[57,810,3],"unstructured":"yes","targets":["method_input:get_info#/methods/get_info/args/properties/name"]},
"group#daa70dfc8ac236467539d80aba6afaf4e3a80aed3548c5f0a49122b630472c94":{"direct_pii":"unresolved","domain":"software","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":530,"context":"infrastructure","ip":[30,970],"pii":[40,970]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"container","source_fingerprint":"daa70dfc8ac236467539d80aba6afaf4e3a80aed3548c5f0a49122b630472c94","st":[3,980,3],"unstructured":"yes","targets":["state#/fields/packages"]},
"group#9fb018e58ca17a5dfb45caa5c92153079f06247f5c8fb77cd22386504de795bb":{"direct_pii":"unresolved","domain":"software","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":540,"context":"structural_metadata","ip":[30,980],"pii":[80,920]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"container","source_fingerprint":"9fb018e58ca17a5dfb45caa5c92153079f06247f5c8fb77cd22386504de795bb","st":[65,970,3],"unstructured":"yes","targets":["state#/fields/packages/field_type/array"]},
"group#6ddd73809be9cb3e499a91d218f128799b6f6939282e8ce0a4b19bb09dc892e4":{"direct_pii":"unresolved","domain":"software","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":320,"context":"infrastructure","ip":[10,990],"pii":[20,980]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"6ddd73809be9cb3e499a91d218f128799b6f6939282e8ce0a4b19bb09dc892e4","st":[66,440,3],"unstructured":"yes","targets":["state#/fields/packages/field_type/array/object/architecture"]},
"group#1d89f741337d0708dd0b1fa77a16f1622a51d06a25ff6d5a49f19d7579f53ade":{"direct_pii":"unresolved","domain":"software","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":460,"context":"infrastructure","ip":[20,990],"pii":[220,790]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"1d89f741337d0708dd0b1fa77a16f1622a51d06a25ff6d5a49f19d7579f53ade","st":[66,650,3],"unstructured":"yes","targets":["state#/fields/packages/field_type/array/object/manager"]},
"group#ada10d3379c464ded68a5be837a360f4ad95c3bf7653e4ad960f2bab82559cdc":{"direct_pii":"unresolved","domain":"software","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":420,"context":"infrastructure","ip":[30,970],"pii":[60,950]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"ada10d3379c464ded68a5be837a360f4ad95c3bf7653e4ad960f2bab82559cdc","st":[66,790,3],"unstructured":"yes","targets":["state#/fields/packages/field_type/array/object/name"]},
"group#8f6d831435f16db1b856a02d30241f19b365dc4a475e7b7a481c60725c49162a":{"direct_pii":"unresolved","domain":"software","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":310,"context":"infrastructure","ip":[30,980],"pii":[30,980]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"identifier","source_fingerprint":"8f6d831435f16db1b856a02d30241f19b365dc4a475e7b7a481c60725c49162a","st":[57,900,3],"unstructured":"yes","targets":["state#/fields/packages/field_type/array/object/package_id"]},
"group#4e56c832754a44cee3c9c67e81109a02f66ef3b0a77da3507625b30172ebb911":{"direct_pii":"unresolved","domain":"software","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":370,"context":"infrastructure","ip":[10,990],"pii":[40,970]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"observed_state","source_fingerprint":"4e56c832754a44cee3c9c67e81109a02f66ef3b0a77da3507625b30172ebb911","st":[64,960,1],"unstructured":"yes","targets":["state#/fields/packages/field_type/array/object/status"]},
"group#943b71b14f8cd187a888dd36ec14d8b911c4f1e066790c94228563bfe423ce03":{"direct_pii":"unresolved","domain":"software","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":420,"context":"infrastructure","ip":[10,990],"pii":[20,980]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"943b71b14f8cd187a888dd36ec14d8b911c4f1e066790c94228563bfe423ce03","st":[76,960,1],"unstructured":"yes","targets":["state#/fields/packages/field_type/array/object/version"]},
"group#b5c3b93b1ac9d73c27b91989ce2b9f81bca7f67a46452b6ce449e7c4d315cb5d":{"direct_pii":"unresolved","domain":"software","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":720,"context":"code_schema","ip":[40,970],"pii":[50,960]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"container","source_fingerprint":"b5c3b93b1ac9d73c27b91989ce2b9f81bca7f67a46452b6ce449e7c4d315cb5d","st":[65,1000,2],"unstructured":"yes","targets":["method_input:get_info#/methods/get_info/args"]},
"group#f45b0760d48c17607f35d955fc6cc920edb17480147fe540f31bdbc4a8b97bc0":{"direct_pii":"unresolved","domain":"software","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":580,"context":"code_schema","ip":[30,970],"pii":[30,970]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"f45b0760d48c17607f35d955fc6cc920edb17480147fe540f31bdbc4a8b97bc0","st":[70,390,3],"unstructured":"yes","targets":["method_input:get_info#/methods/get_info/args/properties/architecture"]},
"group#04b1aebf59924955c1a9338d32adc5cd19e4f255a5f5f2cad395533277cb691a":{"direct_pii":"unresolved","domain":"software","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":660,"context":"code_schema","ip":[40,970],"pii":[60,950]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"container","source_fingerprint":"04b1aebf59924955c1a9338d32adc5cd19e4f255a5f5f2cad395533277cb691a","st":[65,1000,2],"unstructured":"yes","targets":["method_result:get_info#/methods/get_info/returns"]},
"group#e2ffd9722413841aa0444fb72afbfc360c912f62e7d87dc919d2b04ae86bfea6":{"direct_pii":"unresolved","domain":"software","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":810,"context":"code_schema","ip":[30,970],"pii":[70,930]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"container","source_fingerprint":"e2ffd9722413841aa0444fb72afbfc360c912f62e7d87dc919d2b04ae86bfea6","st":[65,840,3],"unstructured":"yes","targets":["method_result:get_info#/methods/get_info/returns/$defs/PackageInfo"]},
"group#b3fb956ea66df278e161f24418abddc27e980ebffba353f7b20c79831c06a148":{"direct_pii":"unresolved","domain":"software","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":310,"context":"code_schema","ip":[10,990],"pii":[40,970]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"container","source_fingerprint":"b3fb956ea66df278e161f24418abddc27e980ebffba353f7b20c79831c06a148","st":[3,980,3],"unstructured":"yes","targets":["method_result:get_info#/methods/get_info/returns/properties/candidates"]},
"group#c5637d57981e92ad777c75a9ae07fc8f8ebf63d098afaaabb7a58d09f533a519":{"direct_pii":"unresolved","domain":"software","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":380,"context":"infrastructure","ip":[10,990],"pii":[60,950]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"c5637d57981e92ad777c75a9ae07fc8f8ebf63d098afaaabb7a58d09f533a519","st":[66,460,3],"unstructured":"yes","targets":["method_result:get_info#/methods/get_info/returns/properties/candidates/items"]},
"group#52ac124ecb95c370897a65028d37e281a66b1045e67bf673eb7fbcd9115a6752":{"direct_pii":"unresolved","domain":"software","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":590,"context":"code_schema","ip":[20,990],"pii":[40,970]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"container","source_fingerprint":"52ac124ecb95c370897a65028d37e281a66b1045e67bf673eb7fbcd9115a6752","st":[3,970,3],"unstructured":"yes","targets":["method_result:get_info#/methods/get_info/returns/properties/packages"]},
"group#bd9385aedcc9a7078efb8f50fd1972369a4e007a11701256bc2cc97f48756783":{"direct_pii":"unresolved","domain":"software","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":400,"context":"code_schema","ip":[10,990],"pii":[50,960]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"bd9385aedcc9a7078efb8f50fd1972369a4e007a11701256bc2cc97f48756783","st":[59,1000,2],"unstructured":"unresolved","targets":["method_result:get_info#/methods/get_info/returns/properties/packages/items"]},
"group#846622bd8b3ab4d8f3cdb3239bd7382f24e268d07aa6598caf55a25b56f6034b":{"direct_pii":"unresolved","domain":"software","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":300,"context":"structural_metadata","ip":[10,990],"pii":[60,950]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"846622bd8b3ab4d8f3cdb3239bd7382f24e268d07aa6598caf55a25b56f6034b","st":[24,620,3],"unstructured":"yes","targets":["method_result:get_info#/methods/get_info/returns/properties/transaction"]},
"group#40bbedc73270efbddd027a05aada80d009e8727960cf320d01221602c12b65ca":{"direct_pii":"unresolved","domain":"software","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":730,"context":"code_schema","ip":[10,990],"pii":[50,960]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"container","source_fingerprint":"40bbedc73270efbddd027a05aada80d009e8727960cf320d01221602c12b65ca","st":[65,1000,2],"unstructured":"unresolved","targets":["method_input:install#/methods/install/args"]},
"group#b0b8a0e754e4a2db68eeca553f308e06d8a07584b4f450e7880871674bad077f":{"direct_pii":"unresolved","domain":"software","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":410,"context":"code_schema","ip":[10,1000],"pii":[20,990]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"configuration","source_fingerprint":"b0b8a0e754e4a2db68eeca553f308e06d8a07584b4f450e7880871674bad077f","st":[70,360,3],"unstructured":"yes","targets":["method_input:install#/methods/install/args/properties/architecture"]},
"group#bacc802e6a4fc3fc62fa7c97070f54538799450c66e58e1aeb2efca11303fcd5":{"direct_pii":"unresolved","domain":"software","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":580,"context":"code_schema","ip":[10,990],"pii":[50,960]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"container","source_fingerprint":"bacc802e6a4fc3fc62fa7c97070f54538799450c66e58e1aeb2efca11303fcd5","st":[65,1000,2],"unstructured":"unresolved","targets":["method_result:install#/methods/install/returns"]},
"group#2a14b107daa7749cadff4325c39d3846ae682413799d6dc11cec8322f968d4ca":{"direct_pii":"unresolved","domain":"software","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":530,"context":"workflow_operation","ip":[0,1000],"pii":[10,990]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"outcome","source_fingerprint":"2a14b107daa7749cadff4325c39d3846ae682413799d6dc11cec8322f968d4ca","st":[30,790,3],"unstructured":"no","targets":["method_result:install#/methods/install/returns/properties/exit_code"]},
"group#40a5ab4218c14cad0c5f25858360932e80c7e42829cbe1f06358ea9a8fdc7901":{"direct_pii":"unresolved","domain":"software","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":600,"context":"workflow_operation","ip":[10,1000],"pii":[30,980]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"action","source_fingerprint":"40a5ab4218c14cad0c5f25858360932e80c7e42829cbe1f06358ea9a8fdc7901","st":[66,440,3],"unstructured":"yes","targets":["method_result:install#/methods/install/returns/properties/operation"]},
"group#51b580866fb6bbad08f92b5f00699fb34108495515541cdd4fa9ec73284ceb91":{"direct_pii":"unresolved","domain":"software","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":220,"context":"workflow_operation","ip":[10,990],"pii":[40,970]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"identifier","source_fingerprint":"51b580866fb6bbad08f92b5f00699fb34108495515541cdd4fa9ec73284ceb91","st":[57,930,3],"unstructured":"yes","targets":["method_result:install#/methods/install/returns/properties/package_id"]},
"group#368c5fd006994abb67c00c82db16f8399f00088e6bddb8e254c12c5aca321632":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":500,"context":"workflow_operation","ip":[0,1000],"pii":[10,990]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"measurement","source_fingerprint":"368c5fd006994abb67c00c82db16f8399f00088e6bddb8e254c12c5aca321632","st":[17,850,3],"unstructured":"no","targets":["method_result:install#/methods/install/returns/properties/runtime_ms"]},
"group#268b25babb9e923360a042fcfda9c2ba6e34188a652e5e8a81adaded40c32e05":{"direct_pii":"unresolved","domain":"software","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":420,"context":"workflow_operation","ip":[0,1000],"pii":[40,960]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"268b25babb9e923360a042fcfda9c2ba6e34188a652e5e8a81adaded40c32e05","st":[24,690,3],"unstructured":"yes","targets":["method_result:install#/methods/install/returns/properties/transaction"]},
"group#c358794f3447a21678cdc3fc98c9facdcbdff98a838e823043ac52a58d6ba649":{"direct_pii":"unresolved","domain":"software","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":720,"context":"code_schema","ip":[10,990],"pii":[30,980]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"container","source_fingerprint":"c358794f3447a21678cdc3fc98c9facdcbdff98a838e823043ac52a58d6ba649","st":[65,1000,2],"unstructured":"yes","targets":["method_input:uninstall#/methods/uninstall/args"]},
"group#710e72800246cda86212a9fac310b929cc0054ff5091e4ae28144616165f5d9f":{"direct_pii":"unresolved","domain":"software","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":560,"context":"code_schema","ip":[0,1000],"pii":[20,990]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"configuration","source_fingerprint":"710e72800246cda86212a9fac310b929cc0054ff5091e4ae28144616165f5d9f","st":[66,370,3],"unstructured":"yes","targets":["method_input:uninstall#/methods/uninstall/args/properties/architecture"]},
"group#b86f23528af3bc3c57abbcb97c5b56c78aebe6e9b07edba33faa116e146d775b":{"direct_pii":"unresolved","domain":"software","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":560,"context":"code_schema","ip":[10,990],"pii":[40,970]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"container","source_fingerprint":"b86f23528af3bc3c57abbcb97c5b56c78aebe6e9b07edba33faa116e146d775b","st":[65,1000,2],"unstructured":"yes","targets":["method_result:uninstall#/methods/uninstall/returns"]},
"group#d59efb1c5edb1394d7fe50d86788d15a1f36b6653212573f8e4c797430bba0ec":{"direct_pii":"unresolved","domain":"software","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":410,"context":"workflow_operation","ip":[0,1000],"pii":[10,990]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"outcome","source_fingerprint":"d59efb1c5edb1394d7fe50d86788d15a1f36b6653212573f8e4c797430bba0ec","st":[30,780,3],"unstructured":"no","targets":["method_result:uninstall#/methods/uninstall/returns/properties/exit_code"]},
"group#e8e36ecb9b549249169a3d6d205ab5254bc4eaddf7b9643e8b39c41041069bbd":{"direct_pii":"unresolved","domain":"software","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":510,"context":"workflow_operation","ip":[10,990],"pii":[20,980]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"action","source_fingerprint":"e8e36ecb9b549249169a3d6d205ab5254bc4eaddf7b9643e8b39c41041069bbd","st":[4,400,3],"unstructured":"yes","targets":["method_result:uninstall#/methods/uninstall/returns/properties/operation"]},
"group#a4f2670f530610d138aa0c4fe7a4e4867b8e55d4737cc5b022a3181bef2ea7b9":{"direct_pii":"unresolved","domain":"software","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":290,"context":"code_schema","ip":[10,990],"pii":[30,980]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"a4f2670f530610d138aa0c4fe7a4e4867b8e55d4737cc5b022a3181bef2ea7b9","st":[57,920,3],"unstructured":"yes","targets":["method_result:uninstall#/methods/uninstall/returns/properties/package_id"]},
"group#98d86891ac85ee7d62b1dda849e32bd6c5d2664cfec4a6008cdba67eb13a24dc":{"direct_pii":"unresolved","domain":"software","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":620,"context":"workflow_operation","ip":[0,1000],"pii":[10,990]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"measurement","source_fingerprint":"98d86891ac85ee7d62b1dda849e32bd6c5d2664cfec4a6008cdba67eb13a24dc","st":[17,840,3],"unstructured":"no","targets":["method_result:uninstall#/methods/uninstall/returns/properties/runtime_ms"]},
"group#e6a86f3118b3cd7b65adb2213748b0805ed4d4c1a79de685668c8c087549088d":{"direct_pii":"unresolved","domain":"software","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":480,"context":"workflow_operation","ip":[10,990],"pii":[80,920]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"e6a86f3118b3cd7b65adb2213748b0805ed4d4c1a79de685668c8c087549088d","st":[24,800,3],"unstructured":"yes","targets":["method_result:uninstall#/methods/uninstall/returns/properties/transaction"]},
"group#af5cf80566b1d390d4d7a13061203f4b0179bc18e3f9831563caedf6e49756cc":{"direct_pii":"unresolved","domain":"software","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":710,"context":"code_schema","ip":[20,980],"pii":[80,930]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"container","source_fingerprint":"af5cf80566b1d390d4d7a13061203f4b0179bc18e3f9831563caedf6e49756cc","st":[65,1000,2],"unstructured":"yes","targets":["method_input:update#/methods/update/args"]},
"group#0866e8c23fc8cd3435e3c4b4a270774f615937d1549afa96f2df31c938b04118":{"direct_pii":"unresolved","domain":"software","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":580,"context":"code_schema","ip":[10,990],"pii":[20,990]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"configuration","source_fingerprint":"0866e8c23fc8cd3435e3c4b4a270774f615937d1549afa96f2df31c938b04118","st":[70,310,3],"unstructured":"yes","targets":["method_input:update#/methods/update/args/properties/architecture"]},
"group#f5fca21d848c5464ae14ecfd9bf61cd370450b17d8beff29670b171f37db3bc3":{"direct_pii":"unresolved","domain":"software","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":300,"context":"code_schema","ip":[10,990],"pii":[70,940]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"container","source_fingerprint":"f5fca21d848c5464ae14ecfd9bf61cd370450b17d8beff29670b171f37db3bc3","st":[65,1000,2],"unstructured":"yes","targets":["method_result:update#/methods/update/returns"]},
"group#ca2340c875338936c06dbf7f4bd01c4343eaed16f817fdd5b91d87b2b556dc25":{"direct_pii":"unresolved","domain":"software","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":600,"context":"workflow_operation","ip":[0,1000],"pii":[20,990]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"outcome","source_fingerprint":"ca2340c875338936c06dbf7f4bd01c4343eaed16f817fdd5b91d87b2b556dc25","st":[30,750,3],"unstructured":"no","targets":["method_result:update#/methods/update/returns/properties/exit_code"]},
"group#a1c256f8b8be4d4d447083212921aea9eaf37f61860ea81ba013cbb645b46214":{"direct_pii":"unresolved","domain":"software","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":790,"context":"workflow_operation","ip":[0,1000],"pii":[30,980]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"action","source_fingerprint":"a1c256f8b8be4d4d447083212921aea9eaf37f61860ea81ba013cbb645b46214","st":[66,630,3],"unstructured":"yes","targets":["method_result:update#/methods/update/returns/properties/operation"]},
"group#6f8349053d171fec99cc6cb7fef322a2ee1c0823f4e6be05c11295cf6e331d84":{"direct_pii":"unresolved","domain":"software","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":390,"context":"structural_metadata","ip":[10,990],"pii":[20,980]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"6f8349053d171fec99cc6cb7fef322a2ee1c0823f4e6be05c11295cf6e331d84","st":[57,820,3],"unstructured":"yes","targets":["method_result:update#/methods/update/returns/properties/package_id"]},
"group#2e349509aa71eaa6852f8d1f229f3569244f2efb18adf6490688cb0bbe07ff67":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":630,"context":"workflow_operation","ip":[0,1000],"pii":[20,990]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"2e349509aa71eaa6852f8d1f229f3569244f2efb18adf6490688cb0bbe07ff67","st":[17,890,3],"unstructured":"no","targets":["method_result:update#/methods/update/returns/properties/runtime_ms"]},
"group#3313667b92585e485fcd44a76cf1751cf45f48dd15d3d93a45e649d80af7ce9e":{"direct_pii":"unresolved","domain":"software","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":480,"context":"workflow_operation","ip":[10,990],"pii":[80,930]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"3313667b92585e485fcd44a76cf1751cf45f48dd15d3d93a45e649d80af7ce9e","st":[24,830,3],"unstructured":"yes","targets":["method_result:update#/methods/update/returns/properties/transaction"]}
}"####,
    }
}
// End source-owned Jev field context.
