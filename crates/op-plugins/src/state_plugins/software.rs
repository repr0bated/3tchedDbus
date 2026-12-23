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
    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"software","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"9736401bc2095a7b461d8070346fef4d74cf8cac73c81211b3a91f214902e53c","unstructured":"yes"} */ pub name: String,
    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"software","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"9368e4a5b35c5539b54c7acb421e4ee009e719d61dd77aff20c2bf3ec215a209","unstructured":"yes"} */ pub version: String,
    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"software","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"defb08548066bb27a7b01e2d4856a4d44945e18be324d563cc1a77dba302c05e","unstructured":"yes"} */ pub architecture: String,
    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"software","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"identifier","source_fingerprint":"7f22b253d461db1a6f0bdc0b681899e45e9a85bc1af6db1b14f8234ef5c9a13b","unstructured":"yes"} */ pub package_id: String,
    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"software","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"observed_state","source_fingerprint":"b2ec74a633a5cdba3c946a2fcac4e8741050aa8414bcf225a59b862169586aea","unstructured":"yes"} */ pub status: String,
    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"software","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"f3538b75ea695ee1f5aef4543c9a49e2481b9614a5c823a468e981eebad0c55c","unstructured":"yes"} */ pub manager: String,
}

/// Input struct for Install method.
/// See: https://www.freedesktop.org/software/systemd/man/org.freedesktop.systemd1.html
#[derive(Debug, Clone, Serialize, Deserialize, schemars::JsonSchema)]
pub struct InstallInput {
    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"software","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"ad25c9d38a4538168856b7f901a4adbfa4de2a1d05687ef4510bd6d87a036bb5","unstructured":"yes"} */ /// Package name to install
    pub name: String,
    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"software","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"133eb9d0e2187d7288fc9bdb8536bb05a42d3b9d07479d9049ca542a533fd9a3","unstructured":"yes"} */ /// Package version (optional)
    pub version: Option<String>,
    #[serde(default)]
    pub architecture: Option<String>,
}

/// Input struct for Uninstall method.
#[derive(Debug, Clone, Serialize, Deserialize, schemars::JsonSchema)]
pub struct UninstallInput {
    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"software","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"cc0ac72075105afb725db89328fefc7da688624222b3fbc5021fe0d68787535a","unstructured":"yes"} */ /// Package name to uninstall
    pub name: String,
    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"software","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"action","source_fingerprint":"911bd1ecd962496b8d238532934108cc688b22bc97545fc35f9a2693842115a1","unstructured":"no"} */ /// Force removal even if dependent
    #[serde(default)]
    pub force: bool,
    #[serde(default)]
    pub architecture: Option<String>,
}

/// Input struct for Update method.
#[derive(Debug, Clone, Serialize, Deserialize, schemars::JsonSchema)]
pub struct UpdateInput {
    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"software","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"182e76b49ec45219dcdaa732613919bb079f21fcfd3d84548c53faf9a925fb63","unstructured":"yes"} */ /// Package name to update
    pub name: String,
    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"software","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"4aac2afe60561376647540d66df07a1a13b578c7bbecf3cb5ac1e44a854e6fce","unstructured":"yes"} */ /// Target version (optional, defaults to latest)
    pub version: Option<String>,
    #[serde(default)]
    pub architecture: Option<String>,
}

/// Input struct for GetInfo method.
#[derive(Debug, Clone, Serialize, Deserialize, schemars::JsonSchema)]
pub struct GetInfoInput {
    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"software","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"71e58ae3a24ecf8d55d7b74dbb0bc742ae15e9ed8b997bab298830db6567d441","unstructured":"yes"} */ /// Package name to query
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
"group#9736401bc2095a7b461d8070346fef4d74cf8cac73c81211b3a91f214902e53c":{"direct_pii":"unresolved","domain":"software","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"9736401bc2095a7b461d8070346fef4d74cf8cac73c81211b3a91f214902e53c","unstructured":"yes","targets":["method_result:get_info#/methods/get_info/returns/$defs/PackageInfo/properties/name"]},
"group#9368e4a5b35c5539b54c7acb421e4ee009e719d61dd77aff20c2bf3ec215a209":{"direct_pii":"unresolved","domain":"software","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"9368e4a5b35c5539b54c7acb421e4ee009e719d61dd77aff20c2bf3ec215a209","unstructured":"yes","targets":["method_result:get_info#/methods/get_info/returns/$defs/PackageInfo/properties/version"]},
"group#defb08548066bb27a7b01e2d4856a4d44945e18be324d563cc1a77dba302c05e":{"direct_pii":"unresolved","domain":"software","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"defb08548066bb27a7b01e2d4856a4d44945e18be324d563cc1a77dba302c05e","unstructured":"yes","targets":["method_result:get_info#/methods/get_info/returns/$defs/PackageInfo/properties/architecture"]},
"group#7f22b253d461db1a6f0bdc0b681899e45e9a85bc1af6db1b14f8234ef5c9a13b":{"direct_pii":"unresolved","domain":"software","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"identifier","source_fingerprint":"7f22b253d461db1a6f0bdc0b681899e45e9a85bc1af6db1b14f8234ef5c9a13b","unstructured":"yes","targets":["method_result:get_info#/methods/get_info/returns/$defs/PackageInfo/properties/package_id"]},
"group#b2ec74a633a5cdba3c946a2fcac4e8741050aa8414bcf225a59b862169586aea":{"direct_pii":"unresolved","domain":"software","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"observed_state","source_fingerprint":"b2ec74a633a5cdba3c946a2fcac4e8741050aa8414bcf225a59b862169586aea","unstructured":"yes","targets":["method_result:get_info#/methods/get_info/returns/$defs/PackageInfo/properties/status"]},
"group#f3538b75ea695ee1f5aef4543c9a49e2481b9614a5c823a468e981eebad0c55c":{"direct_pii":"unresolved","domain":"software","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"f3538b75ea695ee1f5aef4543c9a49e2481b9614a5c823a468e981eebad0c55c","unstructured":"yes","targets":["method_result:get_info#/methods/get_info/returns/$defs/PackageInfo/properties/manager"]},
"group#ad25c9d38a4538168856b7f901a4adbfa4de2a1d05687ef4510bd6d87a036bb5":{"direct_pii":"unresolved","domain":"software","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"ad25c9d38a4538168856b7f901a4adbfa4de2a1d05687ef4510bd6d87a036bb5","unstructured":"yes","targets":["method_input:install#/methods/install/args/properties/name"]},
"group#133eb9d0e2187d7288fc9bdb8536bb05a42d3b9d07479d9049ca542a533fd9a3":{"direct_pii":"unresolved","domain":"software","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"133eb9d0e2187d7288fc9bdb8536bb05a42d3b9d07479d9049ca542a533fd9a3","unstructured":"yes","targets":["method_input:install#/methods/install/args/properties/version"]},
"group#cc0ac72075105afb725db89328fefc7da688624222b3fbc5021fe0d68787535a":{"direct_pii":"unresolved","domain":"software","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"cc0ac72075105afb725db89328fefc7da688624222b3fbc5021fe0d68787535a","unstructured":"yes","targets":["method_input:uninstall#/methods/uninstall/args/properties/name"]},
"group#911bd1ecd962496b8d238532934108cc688b22bc97545fc35f9a2693842115a1":{"direct_pii":"unresolved","domain":"software","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"action","source_fingerprint":"911bd1ecd962496b8d238532934108cc688b22bc97545fc35f9a2693842115a1","unstructured":"no","targets":["method_input:uninstall#/methods/uninstall/args/properties/force"]},
"group#182e76b49ec45219dcdaa732613919bb079f21fcfd3d84548c53faf9a925fb63":{"direct_pii":"unresolved","domain":"software","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"182e76b49ec45219dcdaa732613919bb079f21fcfd3d84548c53faf9a925fb63","unstructured":"yes","targets":["method_input:update#/methods/update/args/properties/name"]},
"group#4aac2afe60561376647540d66df07a1a13b578c7bbecf3cb5ac1e44a854e6fce":{"direct_pii":"unresolved","domain":"software","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"4aac2afe60561376647540d66df07a1a13b578c7bbecf3cb5ac1e44a854e6fce","unstructured":"yes","targets":["method_input:update#/methods/update/args/properties/version"]},
"group#71e58ae3a24ecf8d55d7b74dbb0bc742ae15e9ed8b997bab298830db6567d441":{"direct_pii":"unresolved","domain":"software","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"71e58ae3a24ecf8d55d7b74dbb0bc742ae15e9ed8b997bab298830db6567d441","unstructured":"yes","targets":["method_input:get_info#/methods/get_info/args/properties/name"]},
"group#1747e418c3803237ea964bf72689ef3bee15cfa3cb8746e0f3a513d41ef18baa":{"direct_pii":"unresolved","domain":"software","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"container","source_fingerprint":"1747e418c3803237ea964bf72689ef3bee15cfa3cb8746e0f3a513d41ef18baa","unstructured":"yes","targets":["state#/fields/packages"]},
"group#0a27bd1fb30fa17237d4fda5cc30a5e8be671c5a56a6ceb43c9093c925de2d4b":{"direct_pii":"unresolved","domain":"software","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"container","source_fingerprint":"0a27bd1fb30fa17237d4fda5cc30a5e8be671c5a56a6ceb43c9093c925de2d4b","unstructured":"yes","targets":["state#/fields/packages/field_type/array"]},
"group#9cb80fa16cfbceeb1113c97404095564e03d0fcec67c3cf8abc93b90ad2247a5":{"direct_pii":"unresolved","domain":"software","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"9cb80fa16cfbceeb1113c97404095564e03d0fcec67c3cf8abc93b90ad2247a5","unstructured":"yes","targets":["state#/fields/packages/field_type/array/object/architecture"]},
"group#927520d17c4ba2ef3672a67fea31e700a3c69631bf4520affd440553566ad93b":{"direct_pii":"unresolved","domain":"software","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"927520d17c4ba2ef3672a67fea31e700a3c69631bf4520affd440553566ad93b","unstructured":"yes","targets":["state#/fields/packages/field_type/array/object/manager"]},
"group#01c38291082daad6a44735bee6c40a3ad6f5a2197e0f5e745b580dc66018dde8":{"direct_pii":"unresolved","domain":"software","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"01c38291082daad6a44735bee6c40a3ad6f5a2197e0f5e745b580dc66018dde8","unstructured":"yes","targets":["state#/fields/packages/field_type/array/object/name"]},
"group#61540524282d64185b64f25fd416bc9a3b1b3a3526e79bc7175574a1d804541c":{"direct_pii":"unresolved","domain":"software","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"identifier","source_fingerprint":"61540524282d64185b64f25fd416bc9a3b1b3a3526e79bc7175574a1d804541c","unstructured":"yes","targets":["state#/fields/packages/field_type/array/object/package_id"]},
"group#ddc492c1b301b53e260c8d942f41e1b4f9bad27dcb38047f2704d690f5a5d47d":{"direct_pii":"unresolved","domain":"software","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"observed_state","source_fingerprint":"ddc492c1b301b53e260c8d942f41e1b4f9bad27dcb38047f2704d690f5a5d47d","unstructured":"yes","targets":["state#/fields/packages/field_type/array/object/status"]},
"group#e278fb7622199c5c6c31ec7fef7faad045e0d1670223871c17f77bf74c09f12a":{"direct_pii":"unresolved","domain":"software","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"e278fb7622199c5c6c31ec7fef7faad045e0d1670223871c17f77bf74c09f12a","unstructured":"yes","targets":["state#/fields/packages/field_type/array/object/version"]},
"group#514f5103849194859029eb0026846e401eab8f06b42e243525a1384ee43b1220":{"direct_pii":"unresolved","domain":"software","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"container","source_fingerprint":"514f5103849194859029eb0026846e401eab8f06b42e243525a1384ee43b1220","unstructured":"yes","targets":["method_input:get_info#/methods/get_info/args"]},
"group#4deda60d715b6640b5a1361b4e4ab13e48e73952941ac3dcba18d275af5b4c50":{"direct_pii":"unresolved","domain":"software","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"4deda60d715b6640b5a1361b4e4ab13e48e73952941ac3dcba18d275af5b4c50","unstructured":"yes","targets":["method_input:get_info#/methods/get_info/args/properties/architecture"]},
"group#a4932440e85d0bac40326fad9f36092bc265f235e6dbc7845eb2aa0fb0b8e0ff":{"direct_pii":"unresolved","domain":"software","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"container","source_fingerprint":"a4932440e85d0bac40326fad9f36092bc265f235e6dbc7845eb2aa0fb0b8e0ff","unstructured":"yes","targets":["method_result:get_info#/methods/get_info/returns"]},
"group#a3b3621699a85f957a44595eb90b45f533a8d46a2f60f1d3fbfc01aa5729ab06":{"direct_pii":"unresolved","domain":"software","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"container","source_fingerprint":"a3b3621699a85f957a44595eb90b45f533a8d46a2f60f1d3fbfc01aa5729ab06","unstructured":"yes","targets":["method_result:get_info#/methods/get_info/returns/$defs/PackageInfo"]},
"group#181aaad2dfd8e6874e6c4ac5eadcec3c33d92348f99d052471c704510153c161":{"direct_pii":"unresolved","domain":"software","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"container","source_fingerprint":"181aaad2dfd8e6874e6c4ac5eadcec3c33d92348f99d052471c704510153c161","unstructured":"yes","targets":["method_result:get_info#/methods/get_info/returns/properties/candidates"]},
"group#3490d662d4a390447f406e4aacff5aedfc0cbf941eda4c375da97fee6f6064f5":{"direct_pii":"unresolved","domain":"software","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"3490d662d4a390447f406e4aacff5aedfc0cbf941eda4c375da97fee6f6064f5","unstructured":"yes","targets":["method_result:get_info#/methods/get_info/returns/properties/candidates/items"]},
"group#eea55f15e1a224bf05699d6108e119594cddba457956107086df6e612c9a25bd":{"direct_pii":"unresolved","domain":"software","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"container","source_fingerprint":"eea55f15e1a224bf05699d6108e119594cddba457956107086df6e612c9a25bd","unstructured":"yes","targets":["method_result:get_info#/methods/get_info/returns/properties/packages"]},
"group#a05cff7a38de47a678c0e338f5366e03e22cf8edac1469277da52bfb7098ad2a":{"direct_pii":"unresolved","domain":"software","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"a05cff7a38de47a678c0e338f5366e03e22cf8edac1469277da52bfb7098ad2a","unstructured":"unresolved","targets":["method_result:get_info#/methods/get_info/returns/properties/packages/items"]},
"group#153081bbf98f180b6a6c835ba3a9bcc36ecf9646f90d83fd1efaf82f7900a28d":{"direct_pii":"unresolved","domain":"software","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"153081bbf98f180b6a6c835ba3a9bcc36ecf9646f90d83fd1efaf82f7900a28d","unstructured":"yes","targets":["method_result:get_info#/methods/get_info/returns/properties/transaction"]},
"group#a5333785f42ac27eaeb59fd75bc367d20658a33780175dac77f23ccc9f2d3e9d":{"direct_pii":"unresolved","domain":"software","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"container","source_fingerprint":"a5333785f42ac27eaeb59fd75bc367d20658a33780175dac77f23ccc9f2d3e9d","unstructured":"unresolved","targets":["method_input:install#/methods/install/args"]},
"group#89fe3a6076950dfbe9072f7b4e6996be29f20cce4063d69b0530b5c6a4a074d6":{"direct_pii":"unresolved","domain":"software","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"configuration","source_fingerprint":"89fe3a6076950dfbe9072f7b4e6996be29f20cce4063d69b0530b5c6a4a074d6","unstructured":"yes","targets":["method_input:install#/methods/install/args/properties/architecture"]},
"group#065d94f2816ed03bd51f703259a5ac45631a5f49e2b76ec8e6c422fa7e65d3f1":{"direct_pii":"unresolved","domain":"software","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"container","source_fingerprint":"065d94f2816ed03bd51f703259a5ac45631a5f49e2b76ec8e6c422fa7e65d3f1","unstructured":"unresolved","targets":["method_result:install#/methods/install/returns"]},
"group#d78d7eca5bfd520410c29eceb7f4399f3c4099a32ec43de0856e8a752d6cf7b7":{"direct_pii":"unresolved","domain":"software","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"outcome","source_fingerprint":"d78d7eca5bfd520410c29eceb7f4399f3c4099a32ec43de0856e8a752d6cf7b7","unstructured":"no","targets":["method_result:install#/methods/install/returns/properties/exit_code"]},
"group#03ad8d2ddf350b24560d0f44e88741ce0363e1a75733ce29b63f1b1daf71dd74":{"direct_pii":"unresolved","domain":"software","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"action","source_fingerprint":"03ad8d2ddf350b24560d0f44e88741ce0363e1a75733ce29b63f1b1daf71dd74","unstructured":"yes","targets":["method_result:install#/methods/install/returns/properties/operation"]},
"group#8278932472ad1b595fede36a708c615bca1455bccaa139d11366e32e2cd364e0":{"direct_pii":"unresolved","domain":"software","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"identifier","source_fingerprint":"8278932472ad1b595fede36a708c615bca1455bccaa139d11366e32e2cd364e0","unstructured":"yes","targets":["method_result:install#/methods/install/returns/properties/package_id"]},
"group#b118414fb8356f0b2d11974e214228c47215bc69f33c96c920e27fef3dbbb4d0":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"measurement","source_fingerprint":"b118414fb8356f0b2d11974e214228c47215bc69f33c96c920e27fef3dbbb4d0","unstructured":"no","targets":["method_result:install#/methods/install/returns/properties/runtime_ms"]},
"group#cf9fc56fbb4f5118eda6c0fe9301f1c023a79eb3ceb602ffd9c1b2185b87caf0":{"direct_pii":"unresolved","domain":"software","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"cf9fc56fbb4f5118eda6c0fe9301f1c023a79eb3ceb602ffd9c1b2185b87caf0","unstructured":"yes","targets":["method_result:install#/methods/install/returns/properties/transaction"]},
"group#5a405d3962c874085cb301711f607740b3705d5fa744ed112a10dd9546ee6387":{"direct_pii":"unresolved","domain":"software","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"container","source_fingerprint":"5a405d3962c874085cb301711f607740b3705d5fa744ed112a10dd9546ee6387","unstructured":"yes","targets":["method_input:uninstall#/methods/uninstall/args"]},
"group#e9aecdcb54d3743c6ee9d9270b144a16e1fb0ad301cfee1b8909377c993477de":{"direct_pii":"unresolved","domain":"software","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"configuration","source_fingerprint":"e9aecdcb54d3743c6ee9d9270b144a16e1fb0ad301cfee1b8909377c993477de","unstructured":"yes","targets":["method_input:uninstall#/methods/uninstall/args/properties/architecture"]},
"group#ec2ce37f7d6b0c97ec2e0e0747637c2205fc27397847ca16cd7530192e684940":{"direct_pii":"unresolved","domain":"software","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"container","source_fingerprint":"ec2ce37f7d6b0c97ec2e0e0747637c2205fc27397847ca16cd7530192e684940","unstructured":"yes","targets":["method_result:uninstall#/methods/uninstall/returns"]},
"group#e7d007a6d10fcc92eac668e525f88b9d63718f06e5f41fe26a1c69493860e185":{"direct_pii":"unresolved","domain":"software","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"outcome","source_fingerprint":"e7d007a6d10fcc92eac668e525f88b9d63718f06e5f41fe26a1c69493860e185","unstructured":"no","targets":["method_result:uninstall#/methods/uninstall/returns/properties/exit_code"]},
"group#5180d8b3fc7e6acee62d1737aea86c30409e304af4aa73b61a0dcf732bfb65e1":{"direct_pii":"unresolved","domain":"software","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"action","source_fingerprint":"5180d8b3fc7e6acee62d1737aea86c30409e304af4aa73b61a0dcf732bfb65e1","unstructured":"yes","targets":["method_result:uninstall#/methods/uninstall/returns/properties/operation"]},
"group#8211afe56dce41d2f734b5d0991bf1dcbca8b964b96c670b2a278c3a02deca67":{"direct_pii":"unresolved","domain":"software","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"8211afe56dce41d2f734b5d0991bf1dcbca8b964b96c670b2a278c3a02deca67","unstructured":"yes","targets":["method_result:uninstall#/methods/uninstall/returns/properties/package_id"]},
"group#be61c4996e634cbd95b987473bf81baf190e087281482ddf37c606fcaafbd1af":{"direct_pii":"unresolved","domain":"software","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"measurement","source_fingerprint":"be61c4996e634cbd95b987473bf81baf190e087281482ddf37c606fcaafbd1af","unstructured":"no","targets":["method_result:uninstall#/methods/uninstall/returns/properties/runtime_ms"]},
"group#a476f3baa7ede17ce1efe5bd9bdf92500c6c2dc3289408fddff8021901ab6bd8":{"direct_pii":"unresolved","domain":"software","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"a476f3baa7ede17ce1efe5bd9bdf92500c6c2dc3289408fddff8021901ab6bd8","unstructured":"yes","targets":["method_result:uninstall#/methods/uninstall/returns/properties/transaction"]},
"group#cba09150111ab148a656144a025eb966b9d94ae6cf82080fec50997ab4137828":{"direct_pii":"unresolved","domain":"software","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"container","source_fingerprint":"cba09150111ab148a656144a025eb966b9d94ae6cf82080fec50997ab4137828","unstructured":"yes","targets":["method_input:update#/methods/update/args"]},
"group#8b2170e0514b57086b262f81d942c05dd3984a3ec9a0cb55a0e75a04fe3dce0a":{"direct_pii":"unresolved","domain":"software","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"configuration","source_fingerprint":"8b2170e0514b57086b262f81d942c05dd3984a3ec9a0cb55a0e75a04fe3dce0a","unstructured":"yes","targets":["method_input:update#/methods/update/args/properties/architecture"]},
"group#e486e181a0d997a1aba410ce5e3bad8a893c3a2afdeb8e3e13a0b752a19d6c3e":{"direct_pii":"unresolved","domain":"software","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"container","source_fingerprint":"e486e181a0d997a1aba410ce5e3bad8a893c3a2afdeb8e3e13a0b752a19d6c3e","unstructured":"yes","targets":["method_result:update#/methods/update/returns"]},
"group#7bf5a1bf549fc249359edfce9a8449ce2871c9d7351a0c8054da46e913abfe16":{"direct_pii":"unresolved","domain":"software","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"outcome","source_fingerprint":"7bf5a1bf549fc249359edfce9a8449ce2871c9d7351a0c8054da46e913abfe16","unstructured":"no","targets":["method_result:update#/methods/update/returns/properties/exit_code"]},
"group#e7d3897d50b10fc2a2e09fefeb41f8dada6069621367ffec38eadaf33c9c3370":{"direct_pii":"unresolved","domain":"software","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"action","source_fingerprint":"e7d3897d50b10fc2a2e09fefeb41f8dada6069621367ffec38eadaf33c9c3370","unstructured":"yes","targets":["method_result:update#/methods/update/returns/properties/operation"]},
"group#90715c067ce1892a6475133ffae41c3c2dc1362f3856fe1c8a81b849aa3a31b2":{"direct_pii":"unresolved","domain":"software","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"90715c067ce1892a6475133ffae41c3c2dc1362f3856fe1c8a81b849aa3a31b2","unstructured":"yes","targets":["method_result:update#/methods/update/returns/properties/package_id"]},
"group#820debf0028c51e08beb57f4e874afcac25f3f637edb9cd901dc33176c1fa90f":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"820debf0028c51e08beb57f4e874afcac25f3f637edb9cd901dc33176c1fa90f","unstructured":"no","targets":["method_result:update#/methods/update/returns/properties/runtime_ms"]},
"group#4a2dafc35ed678cb05f70177215d3cfa7bcf383aec2a8802180882a46012ca8d":{"direct_pii":"unresolved","domain":"software","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"4a2dafc35ed678cb05f70177215d3cfa7bcf383aec2a8802180882a46012ca8d","unstructured":"yes","targets":["method_result:update#/methods/update/returns/properties/transaction"]}
}"####,
    }
}
// End source-owned Jev field context.
