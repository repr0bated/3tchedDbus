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
    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"software","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":360,"context":"application_component","ip":[70,930],"pii":[50,950]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"d8874439005367ca10b7a3f6f64a61460a4c75ab5626e474767196542eb2e5c4","unstructured":"yes"} */ pub name: String,
    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"software","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":310,"context":"application_component","ip":[20,980],"pii":[20,980]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"218cdc0a1a88b903f2705e4253409a27084918b2659ac9f96d64417a2b536c54","unstructured":"yes"} */ pub version: String,
    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"software","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":240,"context":"code_schema","ip":[20,980],"pii":[20,990]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"7303f1937d49017ebe006d70db8a6e76b82b552632a94ee49579652dc30edf18","unstructured":"yes"} */ pub architecture: String,
    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"software","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":300,"context":"structural_metadata","ip":[10,990],"pii":[20,990]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"identifier","source_fingerprint":"ba3b663d3b84d51b8d06092e4c5051a5bb9af96abc9b04fe594a4533ef098a17","unstructured":"yes"} */ pub package_id: String,
    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"software","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":270,"context":"application_component","ip":[0,1000],"pii":[30,980]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"observed_state","source_fingerprint":"d588bee54bd92af5fa90aa8850bf3a515920fbc3d9144b343867dce274be1c03","unstructured":"yes"} */ pub status: String,
    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"software","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":310,"context":"code_schema","ip":[10,990],"pii":[40,970]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"a61af3d2581d08a5d5bd7b6e872ecb40ee896b99dcb8d663fce2ab7a2d9dd4f4","unstructured":"yes"} */ pub manager: String,
}

/// Input struct for Install method.
/// See: https://www.freedesktop.org/software/systemd/man/org.freedesktop.systemd1.html
#[derive(Debug, Clone, Serialize, Deserialize, schemars::JsonSchema)]
pub struct InstallInput {
    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"software","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":220,"context":"code_schema","ip":[0,1000],"pii":[30,980]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"25855f2c146dced1f2b3a7bcf0e672ac1c90dcfe076404b1d3dd0588deac2ed3","unstructured":"yes"} */ /// Package name to install
    pub name: String,
    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"software","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":270,"context":"code_schema","ip":[0,1000],"pii":[20,990]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"ca0669ee30f0a94fac8d576f43a7af1eaeb8d211597a176bc3ad86bbea09d025","unstructured":"yes"} */ /// Package version (optional)
    pub version: Option<String>,
    #[serde(default)]
    pub architecture: Option<String>,
}

/// Input struct for Uninstall method.
#[derive(Debug, Clone, Serialize, Deserialize, schemars::JsonSchema)]
pub struct UninstallInput {
    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"software","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":200,"context":"workflow_operation","ip":[0,1000],"pii":[30,970]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"257dfc7050d4d41f6b71e4f774028ef65e103b8ae1a5423fc9a54ad21d35bcc7","unstructured":"yes"} */ /// Package name to uninstall
    pub name: String,
    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"software","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":360,"context":"workflow_operation","ip":[0,1000],"pii":[10,990]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"action","source_fingerprint":"f7d0012db226dc83f6d5cba7e52eada089348d66cfb996f44197dcd309e4c24d","unstructured":"no"} */ /// Force removal even if dependent
    #[serde(default)]
    pub force: bool,
    #[serde(default)]
    pub architecture: Option<String>,
}

/// Input struct for Update method.
#[derive(Debug, Clone, Serialize, Deserialize, schemars::JsonSchema)]
pub struct UpdateInput {
    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"software","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":210,"context":"code_schema","ip":[10,1000],"pii":[20,980]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"e4e321cdfe8536d1c7aa89f33ff3bd4cca26fced3a397a8bfa0878d457b1e985","unstructured":"yes"} */ /// Package name to update
    pub name: String,
    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"software","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":220,"context":"infrastructure","ip":[0,1000],"pii":[20,990]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"35862fbf2aad7cbd3fb4e0ffe5f1acc43d83094066a16069b630036359a8e6eb","unstructured":"yes"} */ /// Target version (optional, defaults to latest)
    pub version: Option<String>,
    #[serde(default)]
    pub architecture: Option<String>,
}

/// Input struct for GetInfo method.
#[derive(Debug, Clone, Serialize, Deserialize, schemars::JsonSchema)]
pub struct GetInfoInput {
    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"software","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":290,"context":"infrastructure","ip":[10,990],"pii":[20,980]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"83d97e217ee5d03eb582c3476a04289e16311b654978294cb4ba54e22165a852","unstructured":"yes"} */ /// Package name to query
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
"group#d8874439005367ca10b7a3f6f64a61460a4c75ab5626e474767196542eb2e5c4":{"direct_pii":"unresolved","domain":"software","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":360,"context":"application_component","ip":[70,930],"pii":[50,950]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"d8874439005367ca10b7a3f6f64a61460a4c75ab5626e474767196542eb2e5c4","unstructured":"yes","targets":["method_result:get_info#/methods/get_info/returns/$defs/PackageInfo/properties/name"]},
"group#218cdc0a1a88b903f2705e4253409a27084918b2659ac9f96d64417a2b536c54":{"direct_pii":"unresolved","domain":"software","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":310,"context":"application_component","ip":[20,980],"pii":[20,980]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"218cdc0a1a88b903f2705e4253409a27084918b2659ac9f96d64417a2b536c54","unstructured":"yes","targets":["method_result:get_info#/methods/get_info/returns/$defs/PackageInfo/properties/version"]},
"group#7303f1937d49017ebe006d70db8a6e76b82b552632a94ee49579652dc30edf18":{"direct_pii":"unresolved","domain":"software","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":240,"context":"code_schema","ip":[20,980],"pii":[20,990]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"7303f1937d49017ebe006d70db8a6e76b82b552632a94ee49579652dc30edf18","unstructured":"yes","targets":["method_result:get_info#/methods/get_info/returns/$defs/PackageInfo/properties/architecture"]},
"group#ba3b663d3b84d51b8d06092e4c5051a5bb9af96abc9b04fe594a4533ef098a17":{"direct_pii":"unresolved","domain":"software","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":300,"context":"structural_metadata","ip":[10,990],"pii":[20,990]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"identifier","source_fingerprint":"ba3b663d3b84d51b8d06092e4c5051a5bb9af96abc9b04fe594a4533ef098a17","unstructured":"yes","targets":["method_result:get_info#/methods/get_info/returns/$defs/PackageInfo/properties/package_id"]},
"group#d588bee54bd92af5fa90aa8850bf3a515920fbc3d9144b343867dce274be1c03":{"direct_pii":"unresolved","domain":"software","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":270,"context":"application_component","ip":[0,1000],"pii":[30,980]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"observed_state","source_fingerprint":"d588bee54bd92af5fa90aa8850bf3a515920fbc3d9144b343867dce274be1c03","unstructured":"yes","targets":["method_result:get_info#/methods/get_info/returns/$defs/PackageInfo/properties/status"]},
"group#a61af3d2581d08a5d5bd7b6e872ecb40ee896b99dcb8d663fce2ab7a2d9dd4f4":{"direct_pii":"unresolved","domain":"software","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":310,"context":"code_schema","ip":[10,990],"pii":[40,970]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"a61af3d2581d08a5d5bd7b6e872ecb40ee896b99dcb8d663fce2ab7a2d9dd4f4","unstructured":"yes","targets":["method_result:get_info#/methods/get_info/returns/$defs/PackageInfo/properties/manager"]},
"group#25855f2c146dced1f2b3a7bcf0e672ac1c90dcfe076404b1d3dd0588deac2ed3":{"direct_pii":"unresolved","domain":"software","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":220,"context":"code_schema","ip":[0,1000],"pii":[30,980]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"25855f2c146dced1f2b3a7bcf0e672ac1c90dcfe076404b1d3dd0588deac2ed3","unstructured":"yes","targets":["method_input:install#/methods/install/args/properties/name"]},
"group#ca0669ee30f0a94fac8d576f43a7af1eaeb8d211597a176bc3ad86bbea09d025":{"direct_pii":"unresolved","domain":"software","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":270,"context":"code_schema","ip":[0,1000],"pii":[20,990]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"ca0669ee30f0a94fac8d576f43a7af1eaeb8d211597a176bc3ad86bbea09d025","unstructured":"yes","targets":["method_input:install#/methods/install/args/properties/version"]},
"group#257dfc7050d4d41f6b71e4f774028ef65e103b8ae1a5423fc9a54ad21d35bcc7":{"direct_pii":"unresolved","domain":"software","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":200,"context":"workflow_operation","ip":[0,1000],"pii":[30,970]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"257dfc7050d4d41f6b71e4f774028ef65e103b8ae1a5423fc9a54ad21d35bcc7","unstructured":"yes","targets":["method_input:uninstall#/methods/uninstall/args/properties/name"]},
"group#f7d0012db226dc83f6d5cba7e52eada089348d66cfb996f44197dcd309e4c24d":{"direct_pii":"unresolved","domain":"software","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":360,"context":"workflow_operation","ip":[0,1000],"pii":[10,990]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"action","source_fingerprint":"f7d0012db226dc83f6d5cba7e52eada089348d66cfb996f44197dcd309e4c24d","unstructured":"no","targets":["method_input:uninstall#/methods/uninstall/args/properties/force"]},
"group#e4e321cdfe8536d1c7aa89f33ff3bd4cca26fced3a397a8bfa0878d457b1e985":{"direct_pii":"unresolved","domain":"software","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":210,"context":"code_schema","ip":[10,1000],"pii":[20,980]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"e4e321cdfe8536d1c7aa89f33ff3bd4cca26fced3a397a8bfa0878d457b1e985","unstructured":"yes","targets":["method_input:update#/methods/update/args/properties/name"]},
"group#35862fbf2aad7cbd3fb4e0ffe5f1acc43d83094066a16069b630036359a8e6eb":{"direct_pii":"unresolved","domain":"software","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":220,"context":"infrastructure","ip":[0,1000],"pii":[20,990]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"35862fbf2aad7cbd3fb4e0ffe5f1acc43d83094066a16069b630036359a8e6eb","unstructured":"yes","targets":["method_input:update#/methods/update/args/properties/version"]},
"group#83d97e217ee5d03eb582c3476a04289e16311b654978294cb4ba54e22165a852":{"direct_pii":"unresolved","domain":"software","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":290,"context":"infrastructure","ip":[10,990],"pii":[20,980]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"83d97e217ee5d03eb582c3476a04289e16311b654978294cb4ba54e22165a852","unstructured":"yes","targets":["method_input:get_info#/methods/get_info/args/properties/name"]},
"group#034525bc718efc2b15d6f417c45e732480051792f945e53594ad4fd8719e2f01":{"direct_pii":"unresolved","domain":"software","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":530,"context":"infrastructure","ip":[30,970],"pii":[40,970]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"container","source_fingerprint":"034525bc718efc2b15d6f417c45e732480051792f945e53594ad4fd8719e2f01","unstructured":"yes","targets":["state#/fields/packages"]},
"group#83c8b89c0578a6798b3e3c18a2f9c683272ed8fcba2eea92b319a408efee0330":{"direct_pii":"unresolved","domain":"software","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":540,"context":"structural_metadata","ip":[30,980],"pii":[80,920]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"container","source_fingerprint":"83c8b89c0578a6798b3e3c18a2f9c683272ed8fcba2eea92b319a408efee0330","unstructured":"yes","targets":["state#/fields/packages/field_type/array"]},
"group#104a15326104e1dd14d5ff090a9ec16ff5db3901bf7bbff43820d8ab7f626285":{"direct_pii":"unresolved","domain":"software","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":320,"context":"infrastructure","ip":[10,990],"pii":[20,980]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"104a15326104e1dd14d5ff090a9ec16ff5db3901bf7bbff43820d8ab7f626285","unstructured":"yes","targets":["state#/fields/packages/field_type/array/object/architecture"]},
"group#a124588cae608931c96c6a13dc92f03178fb59dbc814e94125de0d9f655a2ecb":{"direct_pii":"unresolved","domain":"software","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":460,"context":"infrastructure","ip":[20,990],"pii":[220,790]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"a124588cae608931c96c6a13dc92f03178fb59dbc814e94125de0d9f655a2ecb","unstructured":"yes","targets":["state#/fields/packages/field_type/array/object/manager"]},
"group#ed569f305ed64ccce1916c71e75ece783c8b4fec719d0e28674537edb517cc55":{"direct_pii":"unresolved","domain":"software","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":420,"context":"infrastructure","ip":[30,970],"pii":[60,950]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"ed569f305ed64ccce1916c71e75ece783c8b4fec719d0e28674537edb517cc55","unstructured":"yes","targets":["state#/fields/packages/field_type/array/object/name"]},
"group#a9caee676be3baab72f0eaae8f0071a4fa38ba193f1936101cf719184fbb1193":{"direct_pii":"unresolved","domain":"software","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":310,"context":"infrastructure","ip":[30,980],"pii":[30,980]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"identifier","source_fingerprint":"a9caee676be3baab72f0eaae8f0071a4fa38ba193f1936101cf719184fbb1193","unstructured":"yes","targets":["state#/fields/packages/field_type/array/object/package_id"]},
"group#0ac12f21684d379c1224c05e06537dfdd3ebdf26c6b7aa5e29c529fa27c5f2c6":{"direct_pii":"unresolved","domain":"software","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":370,"context":"infrastructure","ip":[10,990],"pii":[40,970]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"observed_state","source_fingerprint":"0ac12f21684d379c1224c05e06537dfdd3ebdf26c6b7aa5e29c529fa27c5f2c6","unstructured":"yes","targets":["state#/fields/packages/field_type/array/object/status"]},
"group#e008121349b407a8f15f8e5bc090100c181f0682524da24f5da6a1f729d85096":{"direct_pii":"unresolved","domain":"software","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":420,"context":"infrastructure","ip":[10,990],"pii":[20,980]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"e008121349b407a8f15f8e5bc090100c181f0682524da24f5da6a1f729d85096","unstructured":"yes","targets":["state#/fields/packages/field_type/array/object/version"]},
"group#826c512f0a2b603a08a607b58fccba81b36a3dbfd23167833a24bd5c0261e338":{"direct_pii":"unresolved","domain":"software","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":720,"context":"code_schema","ip":[40,970],"pii":[50,960]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"container","source_fingerprint":"826c512f0a2b603a08a607b58fccba81b36a3dbfd23167833a24bd5c0261e338","unstructured":"yes","targets":["method_input:get_info#/methods/get_info/args"]},
"group#8e485b58a047f4c0884b50c75b95cfbd2f2b9bc8c084ab7484b5245fa39950b2":{"direct_pii":"unresolved","domain":"software","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":580,"context":"code_schema","ip":[30,970],"pii":[30,970]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"8e485b58a047f4c0884b50c75b95cfbd2f2b9bc8c084ab7484b5245fa39950b2","unstructured":"yes","targets":["method_input:get_info#/methods/get_info/args/properties/architecture"]},
"group#75ffd370877000e7dfe72b8a542c67045fa69dd70d528d8a3914adb3c147d527":{"direct_pii":"unresolved","domain":"software","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":660,"context":"code_schema","ip":[40,970],"pii":[60,950]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"container","source_fingerprint":"75ffd370877000e7dfe72b8a542c67045fa69dd70d528d8a3914adb3c147d527","unstructured":"yes","targets":["method_result:get_info#/methods/get_info/returns"]},
"group#0f94948d033e95eb9de2c538ea1a91bece69e2600fb136337d1cff3a6f0b33f1":{"direct_pii":"unresolved","domain":"software","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":810,"context":"code_schema","ip":[30,970],"pii":[70,930]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"container","source_fingerprint":"0f94948d033e95eb9de2c538ea1a91bece69e2600fb136337d1cff3a6f0b33f1","unstructured":"yes","targets":["method_result:get_info#/methods/get_info/returns/$defs/PackageInfo"]},
"group#801698ea29265b7faa4a08365fad0013de6dd1c589b2cd156a4e201d3574f38f":{"direct_pii":"unresolved","domain":"software","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":310,"context":"code_schema","ip":[10,990],"pii":[40,970]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"container","source_fingerprint":"801698ea29265b7faa4a08365fad0013de6dd1c589b2cd156a4e201d3574f38f","unstructured":"yes","targets":["method_result:get_info#/methods/get_info/returns/properties/candidates"]},
"group#6cc470dbb76efcc5f39a33ab0989248d6e8c6e684318ec0557d47cb40edc339b":{"direct_pii":"unresolved","domain":"software","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":380,"context":"infrastructure","ip":[10,990],"pii":[60,950]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"6cc470dbb76efcc5f39a33ab0989248d6e8c6e684318ec0557d47cb40edc339b","unstructured":"yes","targets":["method_result:get_info#/methods/get_info/returns/properties/candidates/items"]},
"group#1252a133b43ab4f1748c293cd21180f24ffeece7685fc3b066f42f0378b501a6":{"direct_pii":"unresolved","domain":"software","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":590,"context":"code_schema","ip":[20,990],"pii":[40,970]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"container","source_fingerprint":"1252a133b43ab4f1748c293cd21180f24ffeece7685fc3b066f42f0378b501a6","unstructured":"yes","targets":["method_result:get_info#/methods/get_info/returns/properties/packages"]},
"group#ddacfe1c90da161cdb520b99b1c6c04e01414f4eab33e1fdc3f521f4bf094489":{"direct_pii":"unresolved","domain":"software","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":400,"context":"code_schema","ip":[10,990],"pii":[50,960]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"ddacfe1c90da161cdb520b99b1c6c04e01414f4eab33e1fdc3f521f4bf094489","unstructured":"unresolved","targets":["method_result:get_info#/methods/get_info/returns/properties/packages/items"]},
"group#23c8b5ec6b2288de90e6f08a58ba27cfd57cda52407a4ea03e0ab54fae8e9be0":{"direct_pii":"unresolved","domain":"software","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":300,"context":"structural_metadata","ip":[10,990],"pii":[60,950]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"23c8b5ec6b2288de90e6f08a58ba27cfd57cda52407a4ea03e0ab54fae8e9be0","unstructured":"yes","targets":["method_result:get_info#/methods/get_info/returns/properties/transaction"]},
"group#54f741e410c42f2bf4772ba32b9b2d27fecdbab1ae5b8de10d1d78bb79b5372a":{"direct_pii":"unresolved","domain":"software","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":730,"context":"code_schema","ip":[10,990],"pii":[50,960]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"container","source_fingerprint":"54f741e410c42f2bf4772ba32b9b2d27fecdbab1ae5b8de10d1d78bb79b5372a","unstructured":"unresolved","targets":["method_input:install#/methods/install/args"]},
"group#0cfc45601f1996b72eee04efcc060f4764e1953416627c480d42431819c94597":{"direct_pii":"unresolved","domain":"software","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":410,"context":"code_schema","ip":[10,1000],"pii":[20,990]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"configuration","source_fingerprint":"0cfc45601f1996b72eee04efcc060f4764e1953416627c480d42431819c94597","unstructured":"yes","targets":["method_input:install#/methods/install/args/properties/architecture"]},
"group#cf4190a9817e0d7f6f1bf6d83375346ebdaf59f888a4f8bed3786a4c43f9ee71":{"direct_pii":"unresolved","domain":"software","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":580,"context":"code_schema","ip":[10,990],"pii":[50,960]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"container","source_fingerprint":"cf4190a9817e0d7f6f1bf6d83375346ebdaf59f888a4f8bed3786a4c43f9ee71","unstructured":"unresolved","targets":["method_result:install#/methods/install/returns"]},
"group#163ce1bbb03ef2063ebb0b296d400660ce4618a863222c52ded2f3c785bb7ed7":{"direct_pii":"unresolved","domain":"software","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":530,"context":"workflow_operation","ip":[0,1000],"pii":[10,990]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"outcome","source_fingerprint":"163ce1bbb03ef2063ebb0b296d400660ce4618a863222c52ded2f3c785bb7ed7","unstructured":"no","targets":["method_result:install#/methods/install/returns/properties/exit_code"]},
"group#092735eb060fc0c85deb9290c14f8a1bbbd98222781e6b51765c2f5fdd76507b":{"direct_pii":"unresolved","domain":"software","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":600,"context":"workflow_operation","ip":[10,1000],"pii":[30,980]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"action","source_fingerprint":"092735eb060fc0c85deb9290c14f8a1bbbd98222781e6b51765c2f5fdd76507b","unstructured":"yes","targets":["method_result:install#/methods/install/returns/properties/operation"]},
"group#345b61e897b4813fc7c45545dd387208cb51f0198d97d3fdf39f5de8bd34a2c8":{"direct_pii":"unresolved","domain":"software","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":220,"context":"workflow_operation","ip":[10,990],"pii":[40,970]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"identifier","source_fingerprint":"345b61e897b4813fc7c45545dd387208cb51f0198d97d3fdf39f5de8bd34a2c8","unstructured":"yes","targets":["method_result:install#/methods/install/returns/properties/package_id"]},
"group#1b5354fd8c47d5bac3ae1c5bb500ae4e1ab67c8c15419a58b350695b2a22e9a9":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":500,"context":"workflow_operation","ip":[0,1000],"pii":[10,990]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"measurement","source_fingerprint":"1b5354fd8c47d5bac3ae1c5bb500ae4e1ab67c8c15419a58b350695b2a22e9a9","unstructured":"no","targets":["method_result:install#/methods/install/returns/properties/runtime_ms"]},
"group#9f391408eaa5d5dc08629694501b6b221371a446e6cbfe92d737c3067af9025d":{"direct_pii":"unresolved","domain":"software","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":420,"context":"workflow_operation","ip":[0,1000],"pii":[40,960]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"9f391408eaa5d5dc08629694501b6b221371a446e6cbfe92d737c3067af9025d","unstructured":"yes","targets":["method_result:install#/methods/install/returns/properties/transaction"]},
"group#7a10361ed9dc88312209bd30db4897bf18231206f390a795f146e22fb47776e9":{"direct_pii":"unresolved","domain":"software","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":720,"context":"code_schema","ip":[10,990],"pii":[30,980]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"container","source_fingerprint":"7a10361ed9dc88312209bd30db4897bf18231206f390a795f146e22fb47776e9","unstructured":"yes","targets":["method_input:uninstall#/methods/uninstall/args"]},
"group#2fdacf70e230548cea6c045e78b492a8b27553332816a35fab01b3b507dcb720":{"direct_pii":"unresolved","domain":"software","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":560,"context":"code_schema","ip":[0,1000],"pii":[20,990]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"configuration","source_fingerprint":"2fdacf70e230548cea6c045e78b492a8b27553332816a35fab01b3b507dcb720","unstructured":"yes","targets":["method_input:uninstall#/methods/uninstall/args/properties/architecture"]},
"group#01a7d5152cd1a397f92d1503658e08e7255102038bde93b6d4d25054c1d1f391":{"direct_pii":"unresolved","domain":"software","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":560,"context":"code_schema","ip":[10,990],"pii":[40,970]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"container","source_fingerprint":"01a7d5152cd1a397f92d1503658e08e7255102038bde93b6d4d25054c1d1f391","unstructured":"yes","targets":["method_result:uninstall#/methods/uninstall/returns"]},
"group#2a02152317c9a0c1a47bc0a8a5ee9644e65ffa1a23c34307d498f9b31dd1b465":{"direct_pii":"unresolved","domain":"software","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":410,"context":"workflow_operation","ip":[0,1000],"pii":[10,990]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"outcome","source_fingerprint":"2a02152317c9a0c1a47bc0a8a5ee9644e65ffa1a23c34307d498f9b31dd1b465","unstructured":"no","targets":["method_result:uninstall#/methods/uninstall/returns/properties/exit_code"]},
"group#27b9414af18bbc7a6f7f849cbfa7f9d1ca6325cd7f87c8d3ffaa6abec24d2355":{"direct_pii":"unresolved","domain":"software","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":510,"context":"workflow_operation","ip":[10,990],"pii":[20,980]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"action","source_fingerprint":"27b9414af18bbc7a6f7f849cbfa7f9d1ca6325cd7f87c8d3ffaa6abec24d2355","unstructured":"yes","targets":["method_result:uninstall#/methods/uninstall/returns/properties/operation"]},
"group#4191a40195da02895119d533e9c0d6331f6141fce4a18d34f4a2a69eba40eb6c":{"direct_pii":"unresolved","domain":"software","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":290,"context":"code_schema","ip":[10,990],"pii":[30,980]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"4191a40195da02895119d533e9c0d6331f6141fce4a18d34f4a2a69eba40eb6c","unstructured":"yes","targets":["method_result:uninstall#/methods/uninstall/returns/properties/package_id"]},
"group#bcaefc78e897e0b473543acb65a8723740b4cba9107c74b2fcacbf22c93df4c4":{"direct_pii":"unresolved","domain":"software","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":620,"context":"workflow_operation","ip":[0,1000],"pii":[10,990]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"measurement","source_fingerprint":"bcaefc78e897e0b473543acb65a8723740b4cba9107c74b2fcacbf22c93df4c4","unstructured":"no","targets":["method_result:uninstall#/methods/uninstall/returns/properties/runtime_ms"]},
"group#fe0bb5233d31c78ef1525e9feeccb8ce56a669dfc40cefe744e07aad58481913":{"direct_pii":"unresolved","domain":"software","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":480,"context":"workflow_operation","ip":[10,990],"pii":[80,920]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"fe0bb5233d31c78ef1525e9feeccb8ce56a669dfc40cefe744e07aad58481913","unstructured":"yes","targets":["method_result:uninstall#/methods/uninstall/returns/properties/transaction"]},
"group#08a7eb9ec3db5f4191a77d41fcfa5fc485b3e2609dbf54c7b2e560ca89a013c2":{"direct_pii":"unresolved","domain":"software","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":710,"context":"code_schema","ip":[20,980],"pii":[80,930]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"container","source_fingerprint":"08a7eb9ec3db5f4191a77d41fcfa5fc485b3e2609dbf54c7b2e560ca89a013c2","unstructured":"yes","targets":["method_input:update#/methods/update/args"]},
"group#8fab70231368c9b9534fca44695b5ef8e15ca82f9b905dc232b22314ea4fa138":{"direct_pii":"unresolved","domain":"software","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":580,"context":"code_schema","ip":[10,990],"pii":[20,990]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"configuration","source_fingerprint":"8fab70231368c9b9534fca44695b5ef8e15ca82f9b905dc232b22314ea4fa138","unstructured":"yes","targets":["method_input:update#/methods/update/args/properties/architecture"]},
"group#2353c75f9f90525f3fdd1fd34456bbe637bc487f5ac6ab86b9f38fd442b4eff0":{"direct_pii":"unresolved","domain":"software","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":300,"context":"code_schema","ip":[10,990],"pii":[70,940]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"container","source_fingerprint":"2353c75f9f90525f3fdd1fd34456bbe637bc487f5ac6ab86b9f38fd442b4eff0","unstructured":"yes","targets":["method_result:update#/methods/update/returns"]},
"group#b7a16569cd7f815c416cfc4f2d2cdefb081fedcc229a9549ca29ce7dffa24b0f":{"direct_pii":"unresolved","domain":"software","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":600,"context":"workflow_operation","ip":[0,1000],"pii":[20,990]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"outcome","source_fingerprint":"b7a16569cd7f815c416cfc4f2d2cdefb081fedcc229a9549ca29ce7dffa24b0f","unstructured":"no","targets":["method_result:update#/methods/update/returns/properties/exit_code"]},
"group#16f821f7e0a54e395b55f296219708fd4426ac66fa3bf3e708183ef95072f8d6":{"direct_pii":"unresolved","domain":"software","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":790,"context":"workflow_operation","ip":[0,1000],"pii":[30,980]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"action","source_fingerprint":"16f821f7e0a54e395b55f296219708fd4426ac66fa3bf3e708183ef95072f8d6","unstructured":"yes","targets":["method_result:update#/methods/update/returns/properties/operation"]},
"group#8df283f6afb83e83b2ab29b93610076a635fd0edf1453ea97f5f87bd2eb441fb":{"direct_pii":"unresolved","domain":"software","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":390,"context":"structural_metadata","ip":[10,990],"pii":[20,980]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"8df283f6afb83e83b2ab29b93610076a635fd0edf1453ea97f5f87bd2eb441fb","unstructured":"yes","targets":["method_result:update#/methods/update/returns/properties/package_id"]},
"group#a50607b2c9065a065a4c975a666a7152a4f63d3c72273385bc4bc9f6505723cf":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":630,"context":"workflow_operation","ip":[0,1000],"pii":[20,990]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"a50607b2c9065a065a4c975a666a7152a4f63d3c72273385bc4bc9f6505723cf","unstructured":"no","targets":["method_result:update#/methods/update/returns/properties/runtime_ms"]},
"group#ab392e429dc820716a451bc83c984607b863cfc507664a63c39b75866df59b24":{"direct_pii":"unresolved","domain":"software","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":480,"context":"workflow_operation","ip":[10,990],"pii":[80,930]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"ab392e429dc820716a451bc83c984607b863cfc507664a63c39b75866df59b24","unstructured":"yes","targets":["method_result:update#/methods/update/returns/properties/transaction"]}
}"####,
    }
}
// End source-owned Jev field context.
