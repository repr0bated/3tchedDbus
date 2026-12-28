//! PackageKit Plugin for op-dbus
//!
//! Manages system packages via PackageKit D-Bus interface
//! Provides declarative package installation/removal

use anyhow::{Context, Result};
use async_trait::async_trait;
use futures::StreamExt;
use serde::{Deserialize, Serialize};
use simd_json::OwnedValue as Value;
use simd_json::prelude::*;
use std::collections::HashMap;
use zbus::{proxy, zvariant::OwnedObjectPath};

use op_state::{
    ApplyResult, Checkpoint, DiffMetadata, PluginCapabilities, StateAction, StateDiff, StatePlugin,
};
use op_state_store::{Constraint, FieldSchema, FieldType, PluginSchema};

// PackageKit D-Bus interface
#[proxy(
    interface = "org.freedesktop.PackageKit",
    default_service = "org.freedesktop.PackageKit",
    default_path = "/org/freedesktop/PackageKit"
)]
trait PackageKit {
    /// Get transaction list
    async fn get_transaction_list(&self) -> zbus::Result<Vec<String>>;

    /// Create transaction
    async fn create_transaction(&self) -> zbus::Result<OwnedObjectPath>;
}

// Transaction interface
#[proxy(
    interface = "org.freedesktop.PackageKit.Transaction",
    default_service = "org.freedesktop.PackageKit"
)]
trait PackageKitTransaction {
    /// Install packages
    async fn install_packages(
        &self,
        transaction_flags: u64,
        package_ids: Vec<String>,
    ) -> zbus::Result<()>;

    /// Remove packages
    async fn remove_packages(
        &self,
        transaction_flags: u64,
        package_ids: Vec<String>,
        allow_deps: bool,
        autoremove: bool,
    ) -> zbus::Result<()>;

    /// Resolve packages
    async fn resolve(&self, filters: u64, packages: Vec<String>) -> zbus::Result<()>;
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct PackageState {
    pub ensure: String,           // "installed", "removed", "latest"
    pub provider: Option<String>, // "apt", "dnf", "pacman", etc.
    pub version: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct PackageKitState {
    pub version: u32,
    pub packages: HashMap<String, PackageState>,
}

#[derive(Debug, Clone)]
pub struct PackageKitPlugin;

impl Default for PackageKitPlugin {
    fn default() -> Self {
        Self::new()
    }
}

impl PackageKitPlugin {
    pub fn new() -> Self {
        Self
    }

    /// Install package via PackageKit D-Bus (AGENTS.md §4: no subprocess bypasses)
    async fn install_via_direct(&self, package_name: &str) -> Result<()> {
        let conn = zbus::Connection::system()
            .await
            .context("Failed to connect to D-Bus for PackageKit")?;
        let package_id = resolve_unique_package_id(&conn, package_name, (1 << 3) | (1 << 16), 2)
            .await
            .context("resolve available PackageKit package")?;
        dispatch_packagekit_on_connection(
            &conn,
            "install_packages",
            &serde_json::json!({
                "transaction_flags": 0u64, "package_ids": [package_id]
            }),
        )
        .await
        .context("PackageKit install transaction")?;
        Ok(())
    }

    /// Remove package via PackageKit D-Bus (AGENTS.md §4: no subprocess bypasses)
    async fn remove_via_direct(&self, package_name: &str) -> Result<()> {
        let conn = zbus::Connection::system()
            .await
            .context("Failed to connect to D-Bus for PackageKit")?;
        let package_id = resolve_unique_package_id(&conn, package_name, 1 << 2, 1)
            .await
            .context("resolve installed PackageKit package")?;
        dispatch_packagekit_on_connection(
            &conn,
            "remove_packages",
            &serde_json::json!({
                "transaction_flags": 0u64, "package_ids": [package_id],
                "allow_deps": false, "autoremove": false
            }),
        )
        .await
        .context("PackageKit remove transaction")?;
        Ok(())
    }

    /// Query installed state through PackageKit's canonical D-Bus interface.
    async fn package_installed(&self, package_name: &str) -> Result<bool> {
        let conn = zbus::Connection::system()
            .await
            .context("Failed to connect to D-Bus for PackageKit")?;
        let result = dispatch_packagekit_on_connection(
            &conn,
            "resolve",
            &serde_json::json!({"filter": 1u64 << 2, "packages": [package_name]}),
        )
        .await
        .context("resolve installed PackageKit package")?;
        let installed = result.package_details.as_slice().iter().any(|package| {
            package.info == 1
                && package
                    .package_id
                    .split(';')
                    .next()
                    .is_some_and(|name| name == package_name)
        });
        Ok(installed)
    }
}

#[async_trait]
impl StatePlugin for PackageKitPlugin {
    fn name(&self) -> &str {
        "packagekit"
    }

    fn version(&self) -> &str {
        "1.1.0"
    }

    fn schema(&self) -> Option<PluginSchema> {
        Some(
            packagekit_schema().subsidiary(|capability| {
                matches!(capability, "packagekit.admin" | "packagekit.read")
            }),
        )
    }

    async fn calculate_diff(&self, _current: &Value, desired: &Value) -> Result<StateDiff> {
        println!("PackageKit calculate_diff called with: {}", desired);
        let packages_obj = desired
            .get("packages")
            .ok_or_else(|| anyhow::anyhow!("missing packages field"))?;
        let packages: HashMap<String, PackageState> =
            simd_json::serde::from_owned_value(packages_obj.clone())?;
        let desired_state = PackageKitState {
            version: 1,
            packages,
        };

        let mut actions = Vec::new();

        for (package_name, package_config) in &desired_state.packages {
            let is_installed = self.package_installed(package_name).await?;

            match package_config.ensure.as_str() {
                "installed" if !is_installed => {
                    actions.push(StateAction::Create {
                        resource: package_name.clone(),
                        config: simd_json::json!({
                            "ensure": "installed",
                            "provider": package_config.provider,
                            "version": package_config.version
                        }),
                    });
                }
                "removed" if is_installed => {
                    actions.push(StateAction::Delete {
                        resource: package_name.clone(),
                    });
                }
                _ => {
                    actions.push(StateAction::NoOp {
                        resource: package_name.clone(),
                    });
                }
            }
        }

        Ok(StateDiff {
            plugin: self.name().to_string(),
            actions,
            metadata: DiffMetadata {
                timestamp: chrono::Utc::now().timestamp(),
                current_hash: "placeholder".to_string(),
                desired_hash: "placeholder".to_string(),
            },
        })
    }

    async fn apply_state(&self, diff: &StateDiff) -> Result<ApplyResult> {
        let mut changes_applied = Vec::new();
        let mut errors = Vec::new();

        for action in &diff.actions {
            match action {
                StateAction::Create {
                    resource,
                    config: _,
                } => match self.install_via_direct(resource).await {
                    Ok(()) => {
                        changes_applied.push(format!("✅ Installed package: {}", resource));
                    }
                    Err(e) => {
                        errors.push(format!("❌ Failed to install {}: {}", resource, e));
                    }
                },
                StateAction::Delete { resource } => match self.remove_via_direct(resource).await {
                    Ok(()) => {
                        changes_applied.push(format!("✅ Removed package: {}", resource));
                    }
                    Err(e) => {
                        errors.push(format!("❌ Failed to remove {}: {}", resource, e));
                    }
                },
                StateAction::Modify {
                    resource,
                    changes: _,
                } => {
                    changes_applied.push(format!(
                        "⚠️  Package {} modification not implemented",
                        resource
                    ));
                }
                StateAction::NoOp { resource } => {
                    changes_applied.push(format!("📦 Package {}: no action required", resource));
                }
            }
        }

        Ok(ApplyResult {
            success: errors.is_empty(),
            changes_applied,
            errors,
            checkpoint: None,
        })
    }

    async fn verify_state(&self, desired: &Value) -> Result<bool> {
        let packages_obj = desired
            .get("packages")
            .ok_or_else(|| anyhow::anyhow!("missing packages field"))?;
        let packages: HashMap<String, PackageState> =
            simd_json::serde::from_owned_value(packages_obj.clone())?;

        for (package_name, package_config) in &packages {
            let is_installed = self.package_installed(package_name).await?;

            match package_config.ensure.as_str() {
                "installed" if !is_installed => {
                    return Ok(false);
                }
                "removed" if is_installed => {
                    return Ok(false);
                }
                _ => {}
            }
        }

        Ok(true)
    }

    async fn create_checkpoint(&self) -> Result<Checkpoint> {
        Ok(Checkpoint {
            id: format!("{}-{}", self.name(), chrono::Utc::now().timestamp()),
            plugin: self.name().to_string(),
            timestamp: chrono::Utc::now().timestamp(),
            state_snapshot: simd_json::json!({}),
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
            atomic_operations: false,
        }
    }
}

// Self-registration: the plugin registry discovers this via inventory
// (single source of the catalog; no central dispatch list).
inventory::submit! {
    crate::default_registry::PluginReg::new("packagekit", |_ctx| std::sync::Arc::new(PackageKitPlugin::new()))
}

#[derive(Debug, Clone, Serialize, Deserialize, schemars::JsonSchema)]
pub struct ResolvePackagesInput {
    pub filter: u64,
    pub packages: Vec<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize, schemars::JsonSchema)]
pub struct InstallPackagesInput {
    pub transaction_flags: u64,
    pub package_ids: Vec<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize, schemars::JsonSchema)]
pub struct RemovePackagesInput {
    pub transaction_flags: u64,
    pub package_ids: Vec<String>,
    pub allow_deps: bool,
    pub autoremove: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize, schemars::JsonSchema)]
pub struct UpdatePackagesInput {
    pub transaction_flags: u64,
    pub package_ids: Vec<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize, schemars::JsonSchema)]
pub struct GetUpdatesInput {
    pub filter: u64,
}

#[derive(Debug, Clone, Serialize, Deserialize, schemars::JsonSchema)]
pub struct SearchNamesInput {
    pub filter: u64,
    pub values: Vec<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize, schemars::JsonSchema)]
pub struct PackageKitPackage {
    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"software","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":370,"context":"infrastructure","ip":[0,1000],"pii":[10,990]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"89a17c00d065b9f25db753eeadd15dd630ff9e2970fa783c8b417b8f96bf7665","st":[19,590,3],"unstructured":"no","semantic_type_hint":"unknown"} */ /// PkInfoEnum value supplied by the Package signal.
    pub info: u32,
    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"software","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":540,"context":"infrastructure","ip":[10,990],"pii":[20,990]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"5dece8e1950498b79849194fb78fc4d91cac066f80784171ff3a1dfd427c102d","st":[57,850,3],"unstructured":"yes","semantic_type_hint":"resource_identifier"} */ pub package_id: String,
    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"software","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":580,"context":"infrastructure","ip":[10,990],"pii":[60,940]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"content","source_fingerprint":"1e385540a0ccfe592f43a26d033dfa2ea7a633b7dd1e3707db413b1cb8545f30","st":[14,630,3],"unstructured":"yes","semantic_type_hint":"unknown"} */ pub summary: String,
}

#[derive(Debug, Clone, Serialize, Deserialize, schemars::JsonSchema)]
pub struct PackageKitResult {
    pub transaction: String,
    pub packages: Vec<String>,
    pub package_details: Vec<PackageKitPackage>,
    pub exit_code: u32,
    pub runtime_ms: u32,
}

async fn resolve_unique_package_id(
    conn: &zbus::Connection,
    package_name: &str,
    filter: u64,
    expected_info: u32,
) -> Result<String> {
    if package_name.is_empty()
        || package_name.contains(';')
        || package_name.trim() != package_name
        || package_name.chars().any(char::is_control)
    {
        anyhow::bail!("invalid package name");
    }
    let result = dispatch_packagekit_on_connection(
        conn,
        "resolve",
        &serde_json::json!({"filter": filter, "packages": [package_name]}),
    )
    .await?;
    let mut matches = result
        .package_details
        .into_iter()
        .filter_map(|package| {
            let fields = package.package_id.split(';').collect::<Vec<_>>();
            (package.info == expected_info
                && fields.len() == 4
                && fields[0] == package_name
                && !fields[1].is_empty()
                && !fields[2].is_empty()
                && !fields[3].is_empty())
            .then_some(package.package_id)
        })
        .collect::<Vec<_>>();
    matches.sort();
    matches.dedup();
    if matches.len() != 1 {
        anyhow::bail!("PackageKit selection for {package_name} is ambiguous or unavailable");
    }
    Ok(matches.remove(0))
}

async fn dispatch_packagekit_on_connection(
    conn: &zbus::Connection,
    method: &str,
    args: &serde_json::Value,
) -> Result<PackageKitResult> {
    dispatch_packagekit_on_connection_with_deadline(
        conn,
        method,
        args,
        std::time::Duration::from_secs(120),
    )
    .await
}

pub(crate) async fn dispatch_packagekit_method_with_connection(
    conn: &zbus::Connection,
    method: &str,
    args: &serde_json::Value,
) -> Result<serde_json::Value> {
    Ok(serde_json::to_value(
        dispatch_packagekit_on_connection(conn, method, args).await?,
    )?)
}

async fn dispatch_packagekit_on_connection_with_deadline(
    conn: &zbus::Connection,
    method: &str,
    args: &serde_json::Value,
    deadline: std::time::Duration,
) -> Result<PackageKitResult> {
    let root = tokio::time::timeout(
        deadline,
        zbus::Proxy::new(
            conn,
            "org.freedesktop.PackageKit",
            "/org/freedesktop/PackageKit",
            "org.freedesktop.PackageKit",
        ),
    )
    .await
    .context("PackageKit root proxy timeout")??;
    let path: OwnedObjectPath = tokio::time::timeout(deadline, root.call("CreateTransaction", &()))
        .await
        .context("PackageKit CreateTransaction timeout")?
        .context("PackageKit CreateTransaction")?;
    let tx = tokio::time::timeout(
        deadline,
        zbus::Proxy::new(
            conn,
            "org.freedesktop.PackageKit",
            &path,
            "org.freedesktop.PackageKit.Transaction",
        ),
    )
    .await
    .context("PackageKit transaction proxy timeout")??;
    // One ordered stream is required: separate streams can observe Finished
    // before queued Package/ErrorCode messages and report a false success.
    let mut signals = tx.receive_all_signals().await?;
    let mut package_ids = Vec::new();
    let mut package_details = Vec::new();
    match method {
        "get_packages" => {
            let input: GetUpdatesInput = serde_json::from_value(args.clone())?;
            tokio::time::timeout(
                deadline,
                tx.call::<_, _, ()>("GetPackages", &(input.filter,)),
            )
            .await
            .context("PackageKit GetPackages timeout")??;
        }
        "resolve" => {
            let input: ResolvePackagesInput = serde_json::from_value(args.clone())?;
            tokio::time::timeout(
                deadline,
                tx.call::<_, _, ()>("Resolve", &(input.filter, input.packages)),
            )
            .await
            .context("PackageKit Resolve timeout")??;
        }
        "install_packages" => {
            let input: InstallPackagesInput = serde_json::from_value(args.clone())?;
            tokio::time::timeout(
                deadline,
                tx.call::<_, _, ()>(
                    "InstallPackages",
                    &(input.transaction_flags, input.package_ids),
                ),
            )
            .await
            .context("PackageKit InstallPackages timeout")??;
        }
        "remove_packages" => {
            let input: RemovePackagesInput = serde_json::from_value(args.clone())?;
            tokio::time::timeout(
                deadline,
                tx.call::<_, _, ()>(
                    "RemovePackages",
                    &(
                        input.transaction_flags,
                        input.package_ids,
                        input.allow_deps,
                        input.autoremove,
                    ),
                ),
            )
            .await
            .context("PackageKit RemovePackages timeout")??;
        }
        "update_packages" => {
            let input: UpdatePackagesInput = serde_json::from_value(args.clone())?;
            tokio::time::timeout(
                deadline,
                tx.call::<_, _, ()>(
                    "UpdatePackages",
                    &(input.transaction_flags, input.package_ids),
                ),
            )
            .await
            .context("PackageKit UpdatePackages timeout")??;
        }
        "get_updates" => {
            let input: GetUpdatesInput = serde_json::from_value(args.clone())?;
            tokio::time::timeout(
                deadline,
                tx.call::<_, _, ()>("GetUpdates", &(input.filter,)),
            )
            .await
            .context("PackageKit GetUpdates timeout")??;
        }
        "search_names" => {
            let input: SearchNamesInput = serde_json::from_value(args.clone())?;
            tokio::time::timeout(
                deadline,
                tx.call::<_, _, ()>("SearchNames", &(input.filter, input.values)),
            )
            .await
            .context("PackageKit SearchNames timeout")??;
        }
        _ => anyhow::bail!("unknown PackageKit method: {method}"),
    }
    let result = tokio::time::timeout(deadline, async {
        loop {
            tokio::select! {
                Some(signal) = signals.next() => {
                    let header = signal.header();
                    let member = header.member().map(|m| m.as_str()).unwrap_or_default();
                    match member {
                        "Package" => {
                            let (info, package_id, summary) =
                                signal.body().deserialize::<(u32, String, String)>()?;
                            package_ids.push(package_id.clone());
                            package_details.push(PackageKitPackage {
                                info,
                                package_id,
                                summary,
                            });
                        }
                        "ErrorCode" => {
                            let (code, description) = signal.body().deserialize::<(u32, String)>()?;
                            anyhow::bail!("PackageKit error {code}: {description}");
                        }
                        "Finished" => {
                            let (code, runtime) = signal.body().deserialize::<(u32, u32)>()?;
                            break Ok((code, runtime));
                        }
                        _ => {}
                    }
                }
                else => anyhow::bail!("PackageKit transaction ended without Finished"),
            }
        }
    })
    .await
    .context("PackageKit transaction timeout")??;
    if result.0 != 1 {
        anyhow::bail!("PackageKit transaction failed with exit code {}", result.0);
    }
    package_ids.sort();
    package_ids.dedup();
    package_details.sort_by(|left, right| left.package_id.cmp(&right.package_id));
    package_details.dedup_by(|left, right| {
        left.info == right.info
            && left.package_id == right.package_id
            && left.summary == right.summary
    });
    Ok(PackageKitResult {
        transaction: path.to_string(),
        packages: package_ids,
        package_details,
        exit_code: result.0,
        runtime_ms: result.1,
    })
}

pub async fn dispatch_packagekit_method(
    method: &str,
    args: &serde_json::Value,
) -> Result<serde_json::Value> {
    let connection = zbus::Connection::system()
        .await
        .context("connect to PackageKit system bus")?;
    Ok(serde_json::to_value(
        dispatch_packagekit_on_connection(&connection, method, args).await?,
    )?)
}

/// Full installed-package readback through the same native transaction owner.
/// This is an observation helper, not an additional sealed callable method.
pub async fn installed_package_inventory() -> Result<PackageKitResult> {
    let connection = zbus::Connection::system()
        .await
        .context("connect to PackageKit system bus")?;
    dispatch_packagekit_on_connection(
        &connection,
        "get_packages",
        &serde_json::json!({"filter": 1u64 << 2}),
    )
    .await
}

pub(crate) fn packagekit_schema() -> PluginSchema {
    let mut schema = PluginSchema::builder("packagekit")
        .category("service")
        .version("1.1.0")
        .description("PackageKit package declarations")
        .field(
            "version",
            FieldSchema {
                field_type: FieldType::Integer,
                required: false,
                description: "Schema version".to_string(),
                default: Some(simd_json::json!(1)),
                example: None,
                constraints: vec![Constraint::Min { value: 1.0 }],
                read_only: false,
                read_only_when: None,
            },
        )
        .field(
            "packages",
            FieldSchema {
                field_type: FieldType::Any,
                required: true,
                description: "Package declaration map".to_string(),
                default: Some(simd_json::json!({})),
                example: None,
                constraints: Vec::new(),
                read_only: false,
                read_only_when: None,
            },
        )
        .build();

    // org.freedesktop.PackageKit methods
    // Spec: https://www.freedesktop.org/software/PackageKit/gtk-doc/api-reference.html
    schema.methods.insert(
        "resolve".to_string(),
        super::plugin_scaffold_helpers::method_decl_from_schemars_with_output::<
            ResolvePackagesInput,
            PackageKitResult,
        >(
            "Resolve",
            op_state_store::SideEffect::Read,
            true,
            "packagekit.read",
            "obs.software.packagekit.package.resolve@v1",
        ),
    );
    schema.methods.insert(
        "install_packages".to_string(),
        super::plugin_scaffold_helpers::method_decl_from_schemars_with_output::<
            InstallPackagesInput,
            PackageKitResult,
        >(
            "InstallPackages",
            op_state_store::SideEffect::Mutation,
            false,
            "packagekit.admin",
            "mut.software.packagekit.package.install@v1",
        ),
    );
    schema.methods.insert(
        "remove_packages".to_string(),
        super::plugin_scaffold_helpers::method_decl_from_schemars_with_output::<
            RemovePackagesInput,
            PackageKitResult,
        >(
            "RemovePackages",
            op_state_store::SideEffect::Mutation,
            false,
            "packagekit.admin",
            "mut.software.packagekit.package.remove@v1",
        ),
    );
    schema.methods.insert(
        "update_packages".to_string(),
        super::plugin_scaffold_helpers::method_decl_from_schemars_with_output::<
            UpdatePackagesInput,
            PackageKitResult,
        >(
            "UpdatePackages",
            op_state_store::SideEffect::Mutation,
            false,
            "packagekit.admin",
            "mut.software.packagekit.package.update@v1",
        ),
    );
    schema.methods.insert(
        "get_updates".to_string(),
        super::plugin_scaffold_helpers::method_decl_from_schemars_with_output::<
            GetUpdatesInput,
            PackageKitResult,
        >(
            "GetUpdates",
            op_state_store::SideEffect::Read,
            true,
            "packagekit.read",
            "obs.software.packagekit.updates.get@v1",
        ),
    );
    schema.methods.insert(
        "search_names".to_string(),
        super::plugin_scaffold_helpers::method_decl_from_schemars_with_output::<
            SearchNamesInput,
            PackageKitResult,
        >(
            "SearchNames",
            op_state_store::SideEffect::Read,
            true,
            "packagekit.read",
            "obs.software.packagekit.names.search@v1",
        ),
    );

    schema.capabilities.insert(
        "packagekit.read".to_string(),
        op_state_store::CapabilityDecl {
            id: "packagekit.read".to_string(),
            description: "Grants: resolve, get_updates, search_names.".to_string(),
        },
    );
    schema.capabilities.insert(
        "packagekit.admin".to_string(),
        op_state_store::CapabilityDecl {
            id: "packagekit.admin".to_string(),
            description: "Grants: install_packages, remove_packages, update_packages.".to_string(),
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
    use zbus::{Guid, connection::Builder, object_server::SignalContext};

    const TX_PATH: &str = "/org/freedesktop/PackageKit/transactions/test1";
    type Calls = Arc<Mutex<Vec<(String, u64, Vec<String>)>>>;

    #[derive(Clone, Copy)]
    enum Mode {
        Success,
        Error,
        Failed,
        Malformed,
        NoFinished,
    }

    #[derive(Clone)]
    struct FixtureState {
        mode: Arc<Mutex<Mode>>,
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
        async fn run(
            &self,
            ctxt: SignalContext<'_>,
            method: &str,
            flags: u64,
            ids: Vec<String>,
        ) -> zbus::fdo::Result<()> {
            self.state
                .calls
                .lock()
                .unwrap()
                .push((method.to_string(), flags, ids));
            let mode = *self.state.mode.lock().unwrap();
            match mode {
                Mode::Malformed => {
                    ctxt.connection()
                        .emit_signal(
                            None::<&str>,
                            ctxt.path(),
                            "org.freedesktop.PackageKit.Transaction",
                            "Package",
                            &(1u32,),
                        )
                        .await?;
                }
                Mode::Error => {
                    Self::error_code(&ctxt, 42, "fixture failure").await?;
                    Self::finished(&ctxt, 1, 2).await?;
                    return Ok(());
                }
                Mode::Success | Mode::Failed => {
                    Self::package(&ctxt, 1, "fixture;1;x86_64;repo", "fixture package").await?;
                }
                Mode::NoFinished => return Ok(()),
            }
            if !matches!(mode, Mode::Malformed) {
                let exit = if matches!(mode, Mode::Failed) { 2 } else { 1 };
                Self::finished(&ctxt, exit, 7).await?;
            }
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
            filters: u64,
            packages: Vec<String>,
        ) -> zbus::fdo::Result<()> {
            self.run(ctxt, "Resolve", filters, packages).await
        }
        async fn install_packages(
            &self,
            #[zbus(signal_context)] ctxt: SignalContext<'_>,
            flags: u64,
            packages: Vec<String>,
        ) -> zbus::fdo::Result<()> {
            self.run(ctxt, "InstallPackages", flags, packages).await
        }
        async fn remove_packages(
            &self,
            #[zbus(signal_context)] ctxt: SignalContext<'_>,
            flags: u64,
            packages: Vec<String>,
            _allow: bool,
            _autoremove: bool,
        ) -> zbus::fdo::Result<()> {
            self.run(ctxt, "RemovePackages", flags, packages).await
        }
        async fn update_packages(
            &self,
            #[zbus(signal_context)] ctxt: SignalContext<'_>,
            flags: u64,
            packages: Vec<String>,
        ) -> zbus::fdo::Result<()> {
            self.run(ctxt, "UpdatePackages", flags, packages).await
        }
        async fn get_updates(
            &self,
            #[zbus(signal_context)] ctxt: SignalContext<'_>,
            filters: u64,
        ) -> zbus::fdo::Result<()> {
            self.run(ctxt, "GetUpdates", filters, Vec::new()).await
        }
        async fn search_names(
            &self,
            #[zbus(signal_context)] ctxt: SignalContext<'_>,
            filters: u64,
            names: Vec<String>,
        ) -> zbus::fdo::Result<()> {
            self.run(ctxt, "SearchNames", filters, names).await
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

    async fn fixture(mode: Mode) -> (zbus::Connection, zbus::Connection, Calls) {
        let (a, b) = tokio::net::UnixStream::pair().unwrap();
        let calls = Arc::new(Mutex::new(Vec::new()));
        let state = FixtureState {
            mode: Arc::new(Mutex::new(mode)),
            calls: calls.clone(),
        };
        let server = Builder::unix_stream(a)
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
        let client = Builder::unix_stream(b).p2p().build();
        let (_server, client) = timeout(Duration::from_secs(5), async {
            tokio::try_join!(server, client)
        })
        .await
        .unwrap()
        .unwrap();
        (_server, client, calls)
    }

    fn args(method: &str) -> serde_json::Value {
        match method {
            "resolve" => json!({"filter": 9u64, "packages":["a"]}),
            "install_packages" | "update_packages" => {
                json!({"transaction_flags": 11u64, "package_ids":["a"]})
            }
            "remove_packages" => {
                json!({"transaction_flags": 12u64, "package_ids":["a"],"allow_deps":false,"autoremove":false})
            }
            "get_updates" => json!({"filter": 13u64}),
            "search_names" => json!({"filter": 14u64, "values":["a"]}),
            _ => unreachable!(),
        }
    }

    #[tokio::test]
    async fn all_six_methods_use_u64_and_ordered_package_finished() {
        for method in [
            "resolve",
            "install_packages",
            "remove_packages",
            "update_packages",
            "get_updates",
            "search_names",
        ] {
            let (_server, conn, calls) = fixture(Mode::Success).await;
            let result = dispatch_packagekit_on_connection_with_deadline(
                &conn,
                method,
                &args(method),
                Duration::from_secs(5),
            )
            .await
            .unwrap();
            assert_eq!(result.exit_code, 1);
            assert_eq!(result.packages, vec!["fixture;1;x86_64;repo"]);
            assert_eq!(result.package_details.len(), 1);
            assert_eq!(result.package_details[0].info, 1);
            assert_eq!(result.package_details[0].package_id, result.packages[0]);
            let calls = calls.lock().unwrap();
            assert_eq!(calls.len(), 1);
            let expected: u64 = match method {
                "resolve" => 9,
                "install_packages" => 11,
                "remove_packages" => 12,
                "update_packages" => 11,
                "get_updates" => 13,
                "search_names" => 14,
                _ => unreachable!(),
            };
            assert_eq!(calls[0].1, expected);
        }
    }

    #[tokio::test]
    async fn errors_failed_exit_malformed_and_missing_finished_fail() {
        for mode in [Mode::Error, Mode::Failed, Mode::Malformed, Mode::NoFinished] {
            let (_server, conn, _) = fixture(mode).await;
            assert!(
                dispatch_packagekit_on_connection_with_deadline(
                    &conn,
                    "resolve",
                    &args("resolve"),
                    Duration::from_millis(100)
                )
                .await
                .is_err()
            );
        }
    }
}

// Source-owned Jev field context. Candidate classifications require review.
inventory::submit! {
    op_blob::field_context::PluginFieldContexts {
        plugin_id: "packagekit",
        contract_sha256: "6fe9ef3eb13d62b256334984806dbcccb26d1b62dcdaba8512de5d585467fa21",
        annotations_json: r####"{
"group#89a17c00d065b9f25db753eeadd15dd630ff9e2970fa783c8b417b8f96bf7665":{"direct_pii":"unresolved","domain":"software","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":370,"context":"infrastructure","ip":[0,1000],"pii":[10,990]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"89a17c00d065b9f25db753eeadd15dd630ff9e2970fa783c8b417b8f96bf7665","st":[19,590,3],"unstructured":"no","targets":["method_result:get_updates#/methods/get_updates/returns/$defs/PackageKitPackage/properties/info","method_result:install_packages#/methods/install_packages/returns/$defs/PackageKitPackage/properties/info","method_result:remove_packages#/methods/remove_packages/returns/$defs/PackageKitPackage/properties/info","method_result:resolve#/methods/resolve/returns/$defs/PackageKitPackage/properties/info","method_result:search_names#/methods/search_names/returns/$defs/PackageKitPackage/properties/info","method_result:update_packages#/methods/update_packages/returns/$defs/PackageKitPackage/properties/info"]},
"group#5dece8e1950498b79849194fb78fc4d91cac066f80784171ff3a1dfd427c102d":{"direct_pii":"unresolved","domain":"software","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":540,"context":"infrastructure","ip":[10,990],"pii":[20,990]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"5dece8e1950498b79849194fb78fc4d91cac066f80784171ff3a1dfd427c102d","st":[57,850,3],"unstructured":"yes","targets":["method_result:get_updates#/methods/get_updates/returns/$defs/PackageKitPackage/properties/package_id","method_result:install_packages#/methods/install_packages/returns/$defs/PackageKitPackage/properties/package_id","method_result:remove_packages#/methods/remove_packages/returns/$defs/PackageKitPackage/properties/package_id","method_result:resolve#/methods/resolve/returns/$defs/PackageKitPackage/properties/package_id","method_result:search_names#/methods/search_names/returns/$defs/PackageKitPackage/properties/package_id","method_result:update_packages#/methods/update_packages/returns/$defs/PackageKitPackage/properties/package_id"]},
"group#1e385540a0ccfe592f43a26d033dfa2ea7a633b7dd1e3707db413b1cb8545f30":{"direct_pii":"unresolved","domain":"software","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":580,"context":"infrastructure","ip":[10,990],"pii":[60,940]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"content","source_fingerprint":"1e385540a0ccfe592f43a26d033dfa2ea7a633b7dd1e3707db413b1cb8545f30","st":[14,630,3],"unstructured":"yes","targets":["method_result:get_updates#/methods/get_updates/returns/$defs/PackageKitPackage/properties/summary","method_result:install_packages#/methods/install_packages/returns/$defs/PackageKitPackage/properties/summary","method_result:remove_packages#/methods/remove_packages/returns/$defs/PackageKitPackage/properties/summary","method_result:resolve#/methods/resolve/returns/$defs/PackageKitPackage/properties/summary","method_result:search_names#/methods/search_names/returns/$defs/PackageKitPackage/properties/summary","method_result:update_packages#/methods/update_packages/returns/$defs/PackageKitPackage/properties/summary"]},
"group#207ddc7777bf63529571e6bf6e6fc8f72781f4f66dfd68886c78683cae397fd8":{"direct_pii":"unresolved","domain":"software","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":440,"context":"code_schema","ip":[0,1000],"pii":[20,990]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"configuration","source_fingerprint":"207ddc7777bf63529571e6bf6e6fc8f72781f4f66dfd68886c78683cae397fd8","st":[76,960,1],"unstructured":"no","targets":["state#/fields/version"]},
"group#52eff88ccbb1248380237264b9e407bf0670c53ac6d8c7b3b913c34d7af72103":{"direct_pii":"unresolved","domain":"software","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":390,"context":"code_schema","ip":[20,990],"pii":[20,980]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"52eff88ccbb1248380237264b9e407bf0670c53ac6d8c7b3b913c34d7af72103","st":[35,950,3],"unstructured":"yes","targets":["state#/fields/packages"]},
"group#cd9f1276ad851346364103e08adf23792083bac6510be5a6aca806106b045c22":{"direct_pii":"unresolved","domain":"software","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":380,"context":"code_schema","ip":[10,990],"pii":[30,980]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"container","source_fingerprint":"cd9f1276ad851346364103e08adf23792083bac6510be5a6aca806106b045c22","st":[65,1000,2],"unstructured":"yes","targets":["method_input:get_updates#/methods/get_updates/args"]},
"group#aba8973796ca4394a2d75f1695fdab38372d74fe5cc314a20ac755cf5788eef6":{"direct_pii":"unresolved","domain":"software","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":420,"context":"code_schema","ip":[0,1000],"pii":[20,980]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"aba8973796ca4394a2d75f1695fdab38372d74fe5cc314a20ac755cf5788eef6","st":[30,970,3],"unstructured":"no","targets":["method_input:get_updates#/methods/get_updates/args/properties/filter"]},
"group#01c1ead716fe65e62e3e82d7f11528e94545dd9a96d1cc5ca9a5227208dbb9e4":{"direct_pii":"unresolved","domain":"software","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":440,"context":"code_schema","ip":[10,990],"pii":[50,950]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"container","source_fingerprint":"01c1ead716fe65e62e3e82d7f11528e94545dd9a96d1cc5ca9a5227208dbb9e4","st":[65,1000,2],"unstructured":"yes","targets":["method_result:get_updates#/methods/get_updates/returns"]},
"group#61c3cdc7be9cebea5250bddc948db98137f4b431369337e0a36e8f13d148ccca":{"direct_pii":"unresolved","domain":"software","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":800,"context":"code_schema","ip":[10,990],"pii":[40,960]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"container","source_fingerprint":"61c3cdc7be9cebea5250bddc948db98137f4b431369337e0a36e8f13d148ccca","st":[65,850,3],"unstructured":"yes","targets":["method_result:get_updates#/methods/get_updates/returns/$defs/PackageKitPackage","method_result:install_packages#/methods/install_packages/returns/$defs/PackageKitPackage","method_result:remove_packages#/methods/remove_packages/returns/$defs/PackageKitPackage","method_result:resolve#/methods/resolve/returns/$defs/PackageKitPackage","method_result:search_names#/methods/search_names/returns/$defs/PackageKitPackage","method_result:update_packages#/methods/update_packages/returns/$defs/PackageKitPackage"]},
"group#7d549591528338b3a20630469cccfc0cd0fceff8d87d13042fff6ebce498026b":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":230,"context":"workflow_operation","ip":[0,1000],"pii":[10,990]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"outcome","source_fingerprint":"7d549591528338b3a20630469cccfc0cd0fceff8d87d13042fff6ebce498026b","st":[30,760,3],"unstructured":"no","targets":["method_result:get_updates#/methods/get_updates/returns/properties/exit_code"]},
"group#889a618583ca08dbdeab60df8d5cffeddf30d62f802567a46ebede42454c4040":{"direct_pii":"unresolved","domain":"software","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":370,"context":"infrastructure","ip":[10,990],"pii":[30,970]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"container","source_fingerprint":"889a618583ca08dbdeab60df8d5cffeddf30d62f802567a46ebede42454c4040","st":[3,980,3],"unstructured":"yes","targets":["method_result:get_updates#/methods/get_updates/returns/properties/package_details"]},
"group#52839e4fb376f918ee41672153caef361c2151014c8481512b4040ccf5907f70":{"direct_pii":"unresolved","domain":"software","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":430,"context":"code_schema","ip":[20,980],"pii":[40,970]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"container","source_fingerprint":"52839e4fb376f918ee41672153caef361c2151014c8481512b4040ccf5907f70","st":[59,1000,2],"unstructured":"yes","targets":["method_result:get_updates#/methods/get_updates/returns/properties/package_details/items"]},
"group#b518dc83a9b6b1600a2e85e3f4f1f3b96a3813a63ba4b5eb4bca0025a8c75f08":{"direct_pii":"no","domain":"software","evidence":[{"chunk_id":"chk_ver_c851124f849a522916a7f201_structured-v2_3883","chunk_sha256":"f25aaadef63428eed15302e29875ec464117615dfff0cbc9b58f990f2d5c2469","source_sha256":"776a001751702915972260dfd9fdf47681e1aba7d6f40658386c338a4158f909","source_uri":"https://raw.githubusercontent.com/usnistgov/oscal-content/refs/tags/v1.6.0/nist.gov/SP800-53/rev4/json/NIST_SP-800-53_rev4_MODERATE-baseline-resolved-profile_catalog.json","version_id":"ver_c851124f849a522916a7f201"}],"evidence_sufficient":"yes","linkable_pii":"no","model":"jev-1.16.0","proprietary_ip":"no","restricted":"no","review_required":true,"routing":{"confidence":310,"context":"code_schema"},"rubric":"field-context-grounded-v3-shared","secret":"no","semantic_role":"unresolved","source_fingerprint":"b518dc83a9b6b1600a2e85e3f4f1f3b96a3813a63ba4b5eb4bca0025a8c75f08","st":[3,990,3],"unstructured":"yes","targets":["method_result:get_updates#/methods/get_updates/returns/properties/packages"]},
"group#942830d0b9b50e5295e6e6a98d49e4a4871328111ec25d3412972662cab5721e":{"direct_pii":"unresolved","domain":"software","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":420,"context":"infrastructure","ip":[10,990],"pii":[20,990]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"942830d0b9b50e5295e6e6a98d49e4a4871328111ec25d3412972662cab5721e","st":[66,430,3],"unstructured":"yes","targets":["method_result:get_updates#/methods/get_updates/returns/properties/packages/items"]},
"group#0f04929a53bd5f141e2b56b0815f8fa1f10de220f3d5af15a5ace04d2e2c3ecb":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":200,"context":"code_schema","ip":[0,1000],"pii":[20,990]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"0f04929a53bd5f141e2b56b0815f8fa1f10de220f3d5af15a5ace04d2e2c3ecb","st":[17,940,3],"unstructured":"no","targets":["method_result:get_updates#/methods/get_updates/returns/properties/runtime_ms"]},
"group#08d08ca7554c25794ae665e7b1ce06f9c35e93d53bd0fe772c129ba2e6b0301c":{"direct_pii":"unresolved","domain":"software","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":330,"context":"code_schema","ip":[10,1000],"pii":[40,960]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"08d08ca7554c25794ae665e7b1ce06f9c35e93d53bd0fe772c129ba2e6b0301c","st":[24,390,3],"unstructured":"yes","targets":["method_result:get_updates#/methods/get_updates/returns/properties/transaction"]},
"group#5eddd631db3c466254c58fb0bc1cb13ba1c87a2af9f85bf7f12dfe1295815079":{"direct_pii":"unresolved","domain":"software","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":460,"context":"code_schema","ip":[10,990],"pii":[30,970]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"container","source_fingerprint":"5eddd631db3c466254c58fb0bc1cb13ba1c87a2af9f85bf7f12dfe1295815079","st":[65,1000,2],"unstructured":"yes","targets":["method_input:install_packages#/methods/install_packages/args"]},
"group#0f7d770077fad8ea0ab428ead063ba5855e251f1ead0ec3d030752d5f5b453ea":{"direct_pii":"no","domain":"software","evidence":[{"chunk_id":"chk_ver_fe7910351279eba25ff49be3_structured-v2_938","chunk_sha256":"d64dbd1d1c9fc38297cfa18071d0ce0dcf5ac8cdb924b54fb425ce48b6c758b8","source_sha256":"1399db7af250941149d22c3d7070d7e5cc0d52c49a6d71ca17e2ea2f8539b3c3","source_uri":"https://raw.githubusercontent.com/usnistgov/oscal-content/refs/tags/v1.6.0/nist.gov/SP800-53/rev5/json/NIST_SP-800-53_rev5_LOW-baseline-resolved-profile_catalog.json","version_id":"ver_fe7910351279eba25ff49be3"}],"evidence_sufficient":"yes","linkable_pii":"no","model":"jev-1.16.0","proprietary_ip":"no","restricted":"no","review_required":true,"routing":{"confidence":310,"context":"infrastructure"},"rubric":"field-context-grounded-v3-shared","secret":"no","semantic_role":"unresolved","source_fingerprint":"0f7d770077fad8ea0ab428ead063ba5855e251f1ead0ec3d030752d5f5b453ea","st":[3,950,3],"unstructured":"yes","targets":["method_input:install_packages#/methods/install_packages/args/properties/package_ids"]},
"group#eb6cd23418b98fca1384aa51947e7a4ac7a9122edc8518087e521a36c51ced5c":{"direct_pii":"unresolved","domain":"software","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":230,"context":"code_schema","ip":[10,990],"pii":[20,990]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"eb6cd23418b98fca1384aa51947e7a4ac7a9122edc8518087e521a36c51ced5c","st":[57,790,3],"unstructured":"yes","targets":["method_input:install_packages#/methods/install_packages/args/properties/package_ids/items"]},
"group#2f301ce4cce4039b68d4f0987206f5604b975209b41b9d6d0b376f48205ab6fb":{"direct_pii":"unresolved","domain":"software","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":390,"context":"code_schema","ip":[10,1000],"pii":[10,990]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"configuration","source_fingerprint":"2f301ce4cce4039b68d4f0987206f5604b975209b41b9d6d0b376f48205ab6fb","st":[30,960,3],"unstructured":"no","targets":["method_input:install_packages#/methods/install_packages/args/properties/transaction_flags"]},
"group#e0aac2f3cb82689209a7bd7711cca381d1b8663c1c54f411cc2d325e8bdd8d0b":{"direct_pii":"unresolved","domain":"software","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":440,"context":"code_schema","ip":[20,990],"pii":[60,950]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"container","source_fingerprint":"e0aac2f3cb82689209a7bd7711cca381d1b8663c1c54f411cc2d325e8bdd8d0b","st":[65,1000,2],"unstructured":"yes","targets":["method_result:install_packages#/methods/install_packages/returns"]},
"group#1c36029d7f3560b1b2d1bab278f323b4f707e7267546c9d44de9826841d69c49":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":270,"context":"code_schema","ip":[0,1000],"pii":[20,990]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"outcome","source_fingerprint":"1c36029d7f3560b1b2d1bab278f323b4f707e7267546c9d44de9826841d69c49","st":[30,780,3],"unstructured":"no","targets":["method_result:install_packages#/methods/install_packages/returns/properties/exit_code"]},
"group#c798ae43b5c3a63f9b2931a010ecb775278fe3ed643243353b6272d13164de4a":{"direct_pii":"unresolved","domain":"software","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":400,"context":"code_schema","ip":[20,990],"pii":[50,950]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"c798ae43b5c3a63f9b2931a010ecb775278fe3ed643243353b6272d13164de4a","st":[3,980,3],"unstructured":"yes","targets":["method_result:install_packages#/methods/install_packages/returns/properties/package_details"]},
"group#0654414b8cb950eae3e9b9046b8feed0008cfdc60259026c58fcb020b72c3631":{"direct_pii":"unresolved","domain":"software","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":440,"context":"infrastructure","ip":[20,990],"pii":[80,930]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"0654414b8cb950eae3e9b9046b8feed0008cfdc60259026c58fcb020b72c3631","st":[59,1000,2],"unstructured":"yes","targets":["method_result:install_packages#/methods/install_packages/returns/properties/package_details/items"]},
"group#7dd049bd6b566ccb4998e61c6360fc0a1933eb337b39c12e714bc0f267a96839":{"direct_pii":"unresolved","domain":"software","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":380,"context":"code_schema","ip":[10,990],"pii":[20,980]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"container","source_fingerprint":"7dd049bd6b566ccb4998e61c6360fc0a1933eb337b39c12e714bc0f267a96839","st":[3,980,3],"unstructured":"yes","targets":["method_result:install_packages#/methods/install_packages/returns/properties/packages"]},
"group#c41dd35ed3847407c1e98ca3ddf9c0da14bbf7c2b204a43db41c5190abbc3990":{"direct_pii":"unresolved","domain":"software","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":330,"context":"infrastructure","ip":[10,990],"pii":[20,990]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"c41dd35ed3847407c1e98ca3ddf9c0da14bbf7c2b204a43db41c5190abbc3990","st":[66,460,3],"unstructured":"yes","targets":["method_result:install_packages#/methods/install_packages/returns/properties/packages/items"]},
"group#0bc7a7450b9a75486dc95078264e8068dd0b71dc6558e4f960c0e80b8107828a":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":190,"context":"structural_metadata","ip":[0,1000],"pii":[10,990]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"0bc7a7450b9a75486dc95078264e8068dd0b71dc6558e4f960c0e80b8107828a","st":[17,940,3],"unstructured":"no","targets":["method_result:install_packages#/methods/install_packages/returns/properties/runtime_ms"]},
"group#e1040104c772e200b5ef3cdc06effdf3c6d2d2b6492e4f8bc3fe064ad83f1ef5":{"direct_pii":"unresolved","domain":"software","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":210,"context":"code_schema","ip":[10,990],"pii":[40,960]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"e1040104c772e200b5ef3cdc06effdf3c6d2d2b6492e4f8bc3fe064ad83f1ef5","st":[24,460,3],"unstructured":"yes","targets":["method_result:install_packages#/methods/install_packages/returns/properties/transaction"]},
"group#27c5e8d6a89692e58a075c401fcb59fe5db9da811dcf3744e0ebfddd423f229d":{"direct_pii":"unresolved","domain":"software","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":420,"context":"code_schema","ip":[10,990],"pii":[20,990]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"container","source_fingerprint":"27c5e8d6a89692e58a075c401fcb59fe5db9da811dcf3744e0ebfddd423f229d","st":[65,1000,2],"unstructured":"yes","targets":["method_input:remove_packages#/methods/remove_packages/args"]},
"group#271a04da66d40e8a3fbdbdd776bfa4c88cd8c1144bc26867fbf533ce2a9797eb":{"direct_pii":"unresolved","domain":"software","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":380,"context":"code_schema","ip":[0,1000],"pii":[10,1000]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"271a04da66d40e8a3fbdbdd776bfa4c88cd8c1144bc26867fbf533ce2a9797eb","st":[1,1000,3],"unstructured":"no","targets":["method_input:remove_packages#/methods/remove_packages/args/properties/allow_deps"]},
"group#4106892649c684687ac9a19338153d02a60594ed5556d5a802ad88933d8f2cab":{"direct_pii":"unresolved","domain":"software","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":440,"context":"code_schema","ip":[0,1000],"pii":[10,990]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"4106892649c684687ac9a19338153d02a60594ed5556d5a802ad88933d8f2cab","st":[1,1000,3],"unstructured":"no","targets":["method_input:remove_packages#/methods/remove_packages/args/properties/autoremove"]},
"group#f9c5a9f74b9596a9d0281a629a51b50d0cf475b716f6836b5a039ad305cf6a30":{"direct_pii":"no","domain":"software","evidence":[{"chunk_id":"chk_ver_253e1c534eadebef74e71a75_structured-v2_8824","chunk_sha256":"5d069edef7768bd80e7789a7401ac0cea6b9f96f8acadd91ea92898e941a350c","source_sha256":"d387f35fdfd8e7dae996ca345fbc2e21807ec131df29502279a95ec2c66bac24","source_uri":"https://raw.githubusercontent.com/usnistgov/oscal-content/v1.0.0/nist.gov/SP800-53/rev4/json/NIST_SP-800-53_rev4_catalog.json","version_id":"ver_253e1c534eadebef74e71a75"}],"evidence_sufficient":"yes","linkable_pii":"no","model":"jev-1.16.0","proprietary_ip":"no","restricted":"no","review_required":true,"routing":{"confidence":430,"context":"code_schema"},"rubric":"field-context-grounded-v3-shared","secret":"no","semantic_role":"unresolved","source_fingerprint":"f9c5a9f74b9596a9d0281a629a51b50d0cf475b716f6836b5a039ad305cf6a30","st":[3,850,3],"unstructured":"yes","targets":["method_input:remove_packages#/methods/remove_packages/args/properties/package_ids"]},
"group#3c0709113831a2be48895f82d982a3880ab9c4d450f0cc8e20fcc55032d4137c":{"direct_pii":"no","domain":"software","evidence":[{"chunk_id":"chk_ver_253e1c534eadebef74e71a75_structured-v2_8824","chunk_sha256":"5d069edef7768bd80e7789a7401ac0cea6b9f96f8acadd91ea92898e941a350c","source_sha256":"d387f35fdfd8e7dae996ca345fbc2e21807ec131df29502279a95ec2c66bac24","source_uri":"https://raw.githubusercontent.com/usnistgov/oscal-content/v1.0.0/nist.gov/SP800-53/rev4/json/NIST_SP-800-53_rev4_catalog.json","version_id":"ver_253e1c534eadebef74e71a75"}],"evidence_sufficient":"yes","linkable_pii":"no","model":"jev-1.16.0","proprietary_ip":"no","restricted":"no","review_required":true,"routing":{"confidence":380,"context":"infrastructure"},"rubric":"field-context-grounded-v3-shared","secret":"no","semantic_role":"unresolved","source_fingerprint":"3c0709113831a2be48895f82d982a3880ab9c4d450f0cc8e20fcc55032d4137c","st":[57,780,3],"unstructured":"yes","targets":["method_input:remove_packages#/methods/remove_packages/args/properties/package_ids/items"]},
"group#247ba12d91dc5fa5cabe32dcaa373443a6f159ecf0f3c48740fe850454e0980e":{"direct_pii":"unresolved","domain":"software","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":460,"context":"code_schema","ip":[0,1000],"pii":[10,990]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"247ba12d91dc5fa5cabe32dcaa373443a6f159ecf0f3c48740fe850454e0980e","st":[30,980,3],"unstructured":"no","targets":["method_input:remove_packages#/methods/remove_packages/args/properties/transaction_flags"]},
"group#ccd8aec621b760d9991b65517e6812d30e29e744128c0099c6d828b9d4f070f5":{"direct_pii":"unresolved","domain":"software","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":520,"context":"code_schema","ip":[10,990],"pii":[50,950]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"container","source_fingerprint":"ccd8aec621b760d9991b65517e6812d30e29e744128c0099c6d828b9d4f070f5","st":[65,1000,2],"unstructured":"yes","targets":["method_result:remove_packages#/methods/remove_packages/returns"]},
"group#e79169848795270920e2b0c2941a8cc23bf96dbd489ce2ba3c7eecd965f4709c":{"direct_pii":"unresolved","domain":"software","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":300,"context":"code_schema","ip":[0,1000],"pii":[10,990]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"outcome","source_fingerprint":"e79169848795270920e2b0c2941a8cc23bf96dbd489ce2ba3c7eecd965f4709c","st":[30,710,3],"unstructured":"no","targets":["method_result:remove_packages#/methods/remove_packages/returns/properties/exit_code"]},
"group#b4a90afed8a5d37328240125d9f9b87248cc823e71d26c6b79270a14584a2a4d":{"direct_pii":"unresolved","domain":"software","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":410,"context":"code_schema","ip":[10,990],"pii":[40,960]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"b4a90afed8a5d37328240125d9f9b87248cc823e71d26c6b79270a14584a2a4d","st":[3,980,3],"unstructured":"yes","targets":["method_result:remove_packages#/methods/remove_packages/returns/properties/package_details"]},
"group#1582d6ae984cf55e9a15dc9855c7cf3bbc60e182143c994e8f2b85369701352a":{"direct_pii":"unresolved","domain":"software","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":390,"context":"infrastructure","ip":[20,990],"pii":[40,970]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"1582d6ae984cf55e9a15dc9855c7cf3bbc60e182143c994e8f2b85369701352a","st":[59,1000,2],"unstructured":"yes","targets":["method_result:remove_packages#/methods/remove_packages/returns/properties/package_details/items"]},
"group#5b8cd97ddd9b7baed51e60b8bec7d126a190b5a56bee027ef23fbf307e25cd40":{"direct_pii":"no","domain":"software","evidence":[{"chunk_id":"chk_ver_1b13b976f8a7fa5a91d8ad04_structured-v2_12365","chunk_sha256":"46fda2d931ef6c005aefb6df715761abe6e51ab6f49b5e95c141e8f86f929c16","source_sha256":"64ca6b4161de51ab6af098a7d101d326f14c95e1abf721396cd8a049e8115eeb","source_uri":"https://raw.githubusercontent.com/usnistgov/oscal-content/refs/tags/v1.6.0/nist.gov/SP800-53/rev5/json/NIST_SP-800-53_rev5_catalog.json","version_id":"ver_1b13b976f8a7fa5a91d8ad04"}],"evidence_sufficient":"yes","linkable_pii":"no","model":"jev-1.16.0","proprietary_ip":"no","restricted":"no","review_required":true,"routing":{"confidence":380,"context":"infrastructure"},"rubric":"field-context-grounded-v3-shared","secret":"no","semantic_role":"unresolved","source_fingerprint":"5b8cd97ddd9b7baed51e60b8bec7d126a190b5a56bee027ef23fbf307e25cd40","st":[3,990,3],"unstructured":"yes","targets":["method_result:remove_packages#/methods/remove_packages/returns/properties/packages"]},
"group#0165e696648c16aca46f02fdf04699312257a220fa644355d433cca49a0018d4":{"direct_pii":"no","domain":"software","evidence":[{"chunk_id":"chk_ver_1b13b976f8a7fa5a91d8ad04_structured-v2_12365","chunk_sha256":"46fda2d931ef6c005aefb6df715761abe6e51ab6f49b5e95c141e8f86f929c16","source_sha256":"64ca6b4161de51ab6af098a7d101d326f14c95e1abf721396cd8a049e8115eeb","source_uri":"https://raw.githubusercontent.com/usnistgov/oscal-content/refs/tags/v1.6.0/nist.gov/SP800-53/rev5/json/NIST_SP-800-53_rev5_catalog.json","version_id":"ver_1b13b976f8a7fa5a91d8ad04"}],"evidence_sufficient":"yes","linkable_pii":"no","model":"jev-1.16.0","proprietary_ip":"no","restricted":"no","review_required":true,"routing":{"confidence":360,"context":"infrastructure"},"rubric":"field-context-grounded-v3-shared","secret":"no","semantic_role":"unresolved","source_fingerprint":"0165e696648c16aca46f02fdf04699312257a220fa644355d433cca49a0018d4","st":[57,500,3],"unstructured":"yes","targets":["method_result:remove_packages#/methods/remove_packages/returns/properties/packages/items"]},
"group#bdcbef686a12427ff4b50b689b1dea50c91c2d42ca500ab5bdc8503e310a6caa":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":290,"context":"code_schema","ip":[0,1000],"pii":[10,990]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"bdcbef686a12427ff4b50b689b1dea50c91c2d42ca500ab5bdc8503e310a6caa","st":[17,870,3],"unstructured":"no","targets":["method_result:remove_packages#/methods/remove_packages/returns/properties/runtime_ms"]},
"group#4cefc448d634124080fa8ac887d9ba90fad6b9587fdca12c40c015ff8a4511f3":{"direct_pii":"unresolved","domain":"software","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":270,"context":"workflow_operation","ip":[10,990],"pii":[40,960]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"4cefc448d634124080fa8ac887d9ba90fad6b9587fdca12c40c015ff8a4511f3","st":[24,590,3],"unstructured":"yes","targets":["method_result:remove_packages#/methods/remove_packages/returns/properties/transaction"]},
"group#8d9319855158648510a7880700767cde0b632bbcde928ccc0a95a9805507ea5b":{"direct_pii":"unresolved","domain":"software","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":470,"context":"code_schema","ip":[10,990],"pii":[30,970]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"container","source_fingerprint":"8d9319855158648510a7880700767cde0b632bbcde928ccc0a95a9805507ea5b","st":[65,1000,2],"unstructured":"yes","targets":["method_input:resolve#/methods/resolve/args"]},
"group#71d9b7f1b02c7574d309db898da2597940dded1c922b19cf5bb84718f6912439":{"direct_pii":"unresolved","domain":"software","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":410,"context":"code_schema","ip":[0,1000],"pii":[20,980]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"71d9b7f1b02c7574d309db898da2597940dded1c922b19cf5bb84718f6912439","st":[30,900,3],"unstructured":"no","targets":["method_input:resolve#/methods/resolve/args/properties/filter"]},
"group#2748594a64b9c47474ab23475ea665aa2d939c3e43116b2d492918b7bdaa7cb8":{"direct_pii":"unresolved","domain":"software","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":430,"context":"code_schema","ip":[10,990],"pii":[40,980]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"container","source_fingerprint":"2748594a64b9c47474ab23475ea665aa2d939c3e43116b2d492918b7bdaa7cb8","st":[3,990,3],"unstructured":"yes","targets":["method_input:resolve#/methods/resolve/args/properties/packages"]},
"group#fa88a42e0910bc04e10215ac18f182b3c0b9d202711162786d8ae9a2de6a8420":{"direct_pii":"unresolved","domain":"software","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":370,"context":"code_schema","ip":[10,990],"pii":[20,980]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"fa88a42e0910bc04e10215ac18f182b3c0b9d202711162786d8ae9a2de6a8420","st":[57,620,3],"unstructured":"yes","targets":["method_input:resolve#/methods/resolve/args/properties/packages/items"]},
"group#4952b714d276e20bcadcdf1525906b882190e935bb6aea1fd981c09201066eb9":{"direct_pii":"unresolved","domain":"software","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":570,"context":"code_schema","ip":[10,990],"pii":[30,970]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"container","source_fingerprint":"4952b714d276e20bcadcdf1525906b882190e935bb6aea1fd981c09201066eb9","st":[65,1000,2],"unstructured":"unresolved","targets":["method_result:resolve#/methods/resolve/returns"]},
"group#78aa9ac1ef9a21f385a159c0b9a89a0a32fd677becf8d12b49b368b89c1db688":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":420,"context":"code_schema","ip":[0,1000],"pii":[10,990]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"outcome","source_fingerprint":"78aa9ac1ef9a21f385a159c0b9a89a0a32fd677becf8d12b49b368b89c1db688","st":[30,620,3],"unstructured":"no","targets":["method_result:resolve#/methods/resolve/returns/properties/exit_code"]},
"group#968d3e2fe82ca97e2d930a8ea0ecec57d9a4543e454f303fddc882d1be44b871":{"direct_pii":"unresolved","domain":"software","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":600,"context":"code_schema","ip":[10,990],"pii":[40,960]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"container","source_fingerprint":"968d3e2fe82ca97e2d930a8ea0ecec57d9a4543e454f303fddc882d1be44b871","st":[3,990,3],"unstructured":"unresolved","targets":["method_result:resolve#/methods/resolve/returns/properties/package_details"]},
"group#f39f17bb2014a8c4a636d2e162b1ea8fb2eb01fd464e6189ded711a190762b43":{"direct_pii":"unresolved","domain":"software","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":470,"context":"code_schema","ip":[10,990],"pii":[30,970]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"f39f17bb2014a8c4a636d2e162b1ea8fb2eb01fd464e6189ded711a190762b43","st":[59,1000,2],"unstructured":"yes","targets":["method_result:resolve#/methods/resolve/returns/properties/package_details/items"]},
"group#6de4264bf9849d5bab837e6e8206404445174d68091878e2b356bbf742021ded":{"direct_pii":"unresolved","domain":"software","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":520,"context":"code_schema","ip":[10,990],"pii":[30,980]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"container","source_fingerprint":"6de4264bf9849d5bab837e6e8206404445174d68091878e2b356bbf742021ded","st":[3,990,3],"unstructured":"yes","targets":["method_result:resolve#/methods/resolve/returns/properties/packages"]},
"group#c306fff8104db4f23c8e04c0a490b9f1ed1983e9343aad5f4b42132d1c35e289":{"direct_pii":"unresolved","domain":"software","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":330,"context":"code_schema","ip":[10,990],"pii":[20,980]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"c306fff8104db4f23c8e04c0a490b9f1ed1983e9343aad5f4b42132d1c35e289","st":[57,490,3],"unstructured":"yes","targets":["method_result:resolve#/methods/resolve/returns/properties/packages/items"]},
"group#d8ab27d57a3f0ac992d4615c3df81e266074de32906c16ca15ff3115a8ecb8e3":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":290,"context":"code_schema","ip":[0,1000],"pii":[20,1000]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"d8ab27d57a3f0ac992d4615c3df81e266074de32906c16ca15ff3115a8ecb8e3","st":[17,880,3],"unstructured":"no","targets":["method_result:resolve#/methods/resolve/returns/properties/runtime_ms"]},
"group#cd560e4e8a190c2b52ee31f42aa801eacd3b034fbb229b5fdb6c2b1a45d98e4b":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":270,"context":"workflow_operation","ip":[10,990],"pii":[50,950]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"cd560e4e8a190c2b52ee31f42aa801eacd3b034fbb229b5fdb6c2b1a45d98e4b","st":[24,700,3],"unstructured":"yes","targets":["method_result:resolve#/methods/resolve/returns/properties/transaction"]},
"group#2573d986bc03cf88bec86e3bb17604003927000b370d93c657778a6d24c105e1":{"direct_pii":"unresolved","domain":"software","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":210,"context":"infrastructure","ip":[20,990],"pii":[90,910]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"container","source_fingerprint":"2573d986bc03cf88bec86e3bb17604003927000b370d93c657778a6d24c105e1","st":[65,1000,2],"unstructured":"yes","targets":["method_input:search_names#/methods/search_names/args"]},
"group#d4a2e9cb020d2710d60a169a271c246ea4b434f6292d326f65501888aaae6e8e":{"direct_pii":"unresolved","domain":"software","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":240,"context":"code_schema","ip":[10,990],"pii":[30,980]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"d4a2e9cb020d2710d60a169a271c246ea4b434f6292d326f65501888aaae6e8e","st":[30,900,3],"unstructured":"no","targets":["method_input:search_names#/methods/search_names/args/properties/filter"]},
"group#5d2d9b9f17fc44b2cd56bfff1ce0248231a6f8cb1f5b17504d9ebf7cb78374f0":{"direct_pii":"unresolved","domain":"software","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":310,"context":"infrastructure","ip":[20,980],"pii":[80,930]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"5d2d9b9f17fc44b2cd56bfff1ce0248231a6f8cb1f5b17504d9ebf7cb78374f0","st":[3,900,3],"unstructured":"yes","targets":["method_input:search_names#/methods/search_names/args/properties/values"]},
"group#17b26a8a73568f2e98437bc6e81f92e5b2007197a79816254d9354ac45e00ab0":{"direct_pii":"unresolved","domain":"software","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":340,"context":"infrastructure","ip":[20,980],"pii":[60,940]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"17b26a8a73568f2e98437bc6e81f92e5b2007197a79816254d9354ac45e00ab0","st":[66,600,3],"unstructured":"yes","targets":["method_input:search_names#/methods/search_names/args/properties/values/items"]},
"group#e12da0b0afa7d9e9a3ebb286bd40557712d7ab4a52218f167ddaef076c2f5f00":{"direct_pii":"unresolved","domain":"software","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":360,"context":"code_schema","ip":[20,990],"pii":[40,960]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"container","source_fingerprint":"e12da0b0afa7d9e9a3ebb286bd40557712d7ab4a52218f167ddaef076c2f5f00","st":[65,1000,2],"unstructured":"yes","targets":["method_result:search_names#/methods/search_names/returns"]},
"group#a14a1348e701e077c7bb11fbfb15dd9c4660779e5abb303bc5b37cd297b90fb1":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":310,"context":"workflow_operation","ip":[0,1000],"pii":[20,990]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"outcome","source_fingerprint":"a14a1348e701e077c7bb11fbfb15dd9c4660779e5abb303bc5b37cd297b90fb1","st":[30,650,3],"unstructured":"no","targets":["method_result:search_names#/methods/search_names/returns/properties/exit_code"]},
"group#4d86391162942c650816e89895d2fa9f806bafa221b656cee77f3d145e75cc1b":{"direct_pii":"unresolved","domain":"software","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":510,"context":"infrastructure","ip":[20,980],"pii":[40,970]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"container","source_fingerprint":"4d86391162942c650816e89895d2fa9f806bafa221b656cee77f3d145e75cc1b","st":[3,990,3],"unstructured":"yes","targets":["method_result:search_names#/methods/search_names/returns/properties/package_details"]},
"group#08aa60033a00fc60d1cba2d62b54f87191abeec58e294da4bf004fc5a2a75aeb":{"direct_pii":"unresolved","domain":"software","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":380,"context":"infrastructure","ip":[20,990],"pii":[40,960]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"08aa60033a00fc60d1cba2d62b54f87191abeec58e294da4bf004fc5a2a75aeb","st":[59,1000,2],"unstructured":"yes","targets":["method_result:search_names#/methods/search_names/returns/properties/package_details/items"]},
"group#f4649a365cbdbdd6903f877a97d9701bfacf9406123f943e47523fa0448e10ff":{"direct_pii":"unresolved","domain":"software","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":480,"context":"infrastructure","ip":[10,990],"pii":[30,980]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"container","source_fingerprint":"f4649a365cbdbdd6903f877a97d9701bfacf9406123f943e47523fa0448e10ff","st":[3,1000,3],"unstructured":"yes","targets":["method_result:search_names#/methods/search_names/returns/properties/packages"]},
"group#d18596d069a5c774bc08b42355f241a52d35420b0e3fa77d35aae2b5a4411f86":{"direct_pii":"unresolved","domain":"software","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":430,"context":"infrastructure","ip":[10,990],"pii":[40,970]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"d18596d069a5c774bc08b42355f241a52d35420b0e3fa77d35aae2b5a4411f86","st":[57,530,3],"unstructured":"yes","targets":["method_result:search_names#/methods/search_names/returns/properties/packages/items"]},
"group#037d9792243f574c75b2a16570cd07c56d23aa79a5c4c3f880aa4e6d4ab4d949":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":310,"context":"structural_metadata","ip":[0,1000],"pii":[10,990]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"measurement","source_fingerprint":"037d9792243f574c75b2a16570cd07c56d23aa79a5c4c3f880aa4e6d4ab4d949","st":[17,750,3],"unstructured":"no","targets":["method_result:search_names#/methods/search_names/returns/properties/runtime_ms"]},
"group#47d87130b856353cc1ee8cbb24f61ae0f680b26dc66481012475d563dbef64b7":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":210,"context":"workflow_operation","ip":[10,1000],"pii":[60,940]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"47d87130b856353cc1ee8cbb24f61ae0f680b26dc66481012475d563dbef64b7","st":[24,640,3],"unstructured":"yes","targets":["method_result:search_names#/methods/search_names/returns/properties/transaction"]},
"group#461d944dbd0b9ac8506c2f0d7034f477bf283bc17bcac2a3ddef92a79e405b76":{"direct_pii":"unresolved","domain":"software","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":280,"context":"code_schema","ip":[10,990],"pii":[30,970]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"container","source_fingerprint":"461d944dbd0b9ac8506c2f0d7034f477bf283bc17bcac2a3ddef92a79e405b76","st":[65,1000,2],"unstructured":"yes","targets":["method_input:update_packages#/methods/update_packages/args"]},
"group#7ace5451005e567c56570b8a17fcc07f92da8b74f0032919397bc8a95d853326":{"direct_pii":"unresolved","domain":"software","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":470,"context":"infrastructure","ip":[10,990],"pii":[20,980]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"7ace5451005e567c56570b8a17fcc07f92da8b74f0032919397bc8a95d853326","st":[3,760,3],"unstructured":"yes","targets":["method_input:update_packages#/methods/update_packages/args/properties/package_ids"]},
"group#c0e8a67b332feaf52728d9696f79a65fe68a2d6425530ce628a6fbd18480fd69":{"direct_pii":"unresolved","domain":"software","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":370,"context":"infrastructure","ip":[10,990],"pii":[30,980]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"c0e8a67b332feaf52728d9696f79a65fe68a2d6425530ce628a6fbd18480fd69","st":[57,790,3],"unstructured":"yes","targets":["method_input:update_packages#/methods/update_packages/args/properties/package_ids/items"]},
"group#c73a96403bd875b25df497e3e9a8c4ea1dfcb611efd33ee72ca9bceff7a0acf8":{"direct_pii":"unresolved","domain":"software","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":290,"context":"infrastructure","ip":[0,1000],"pii":[10,990]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"configuration","source_fingerprint":"c73a96403bd875b25df497e3e9a8c4ea1dfcb611efd33ee72ca9bceff7a0acf8","st":[30,980,3],"unstructured":"no","targets":["method_input:update_packages#/methods/update_packages/args/properties/transaction_flags"]},
"group#cdad55f6adb1073910783341b5944305752c9bf6e0be5c2ebcea9f449118c396":{"direct_pii":"unresolved","domain":"software","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":460,"context":"code_schema","ip":[20,990],"pii":[50,960]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"container","source_fingerprint":"cdad55f6adb1073910783341b5944305752c9bf6e0be5c2ebcea9f449118c396","st":[65,1000,2],"unstructured":"yes","targets":["method_result:update_packages#/methods/update_packages/returns"]},
"group#497209c935ca85930b8c1576cb676d4e9db729ad94f89d72da33ba280d0f58b5":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":320,"context":"workflow_operation","ip":[0,1000],"pii":[20,990]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"outcome","source_fingerprint":"497209c935ca85930b8c1576cb676d4e9db729ad94f89d72da33ba280d0f58b5","st":[30,760,3],"unstructured":"no","targets":["method_result:update_packages#/methods/update_packages/returns/properties/exit_code"]},
"group#b6e7f82a1ba7a57b643740a03ffdf648868d7729ca3e431b5b9038710c613a18":{"direct_pii":"unresolved","domain":"software","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":520,"context":"infrastructure","ip":[10,990],"pii":[30,970]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"b6e7f82a1ba7a57b643740a03ffdf648868d7729ca3e431b5b9038710c613a18","st":[3,990,3],"unstructured":"yes","targets":["method_result:update_packages#/methods/update_packages/returns/properties/package_details"]},
"group#f9b775108a7011e11bc25b6aa564b35166a39e72077e68a0c47452ff5d90b173":{"direct_pii":"unresolved","domain":"software","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":480,"context":"infrastructure","ip":[20,990],"pii":[30,980]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"f9b775108a7011e11bc25b6aa564b35166a39e72077e68a0c47452ff5d90b173","st":[59,1000,2],"unstructured":"yes","targets":["method_result:update_packages#/methods/update_packages/returns/properties/package_details/items"]},
"group#7f9cf8deb36bde9c19e46d96e27cececb596ec567de4d581e0173fe610a69537":{"direct_pii":"no","domain":"software","evidence":[{"chunk_id":"chk_ver_1b13b976f8a7fa5a91d8ad04_structured-v2_12363","chunk_sha256":"b914f0509ad016a78772c6302329441379773be370e64e7305855bc4579db461","source_sha256":"64ca6b4161de51ab6af098a7d101d326f14c95e1abf721396cd8a049e8115eeb","source_uri":"https://raw.githubusercontent.com/usnistgov/oscal-content/refs/tags/v1.6.0/nist.gov/SP800-53/rev5/json/NIST_SP-800-53_rev5_catalog.json","version_id":"ver_1b13b976f8a7fa5a91d8ad04"}],"evidence_sufficient":"yes","linkable_pii":"no","model":"jev-1.16.0","proprietary_ip":"no","restricted":"no","review_required":true,"routing":{"confidence":420,"context":"infrastructure"},"rubric":"field-context-grounded-v3-shared","secret":"no","semantic_role":"unresolved","source_fingerprint":"7f9cf8deb36bde9c19e46d96e27cececb596ec567de4d581e0173fe610a69537","st":[3,1000,3],"unstructured":"yes","targets":["method_result:update_packages#/methods/update_packages/returns/properties/packages"]},
"group#b699048f327be3c5310c0b581cd3fd434a41c9ed3b8454ccb70d32b1d9d9b91b":{"direct_pii":"unresolved","domain":"software","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":500,"context":"infrastructure","ip":[10,990],"pii":[30,980]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"b699048f327be3c5310c0b581cd3fd434a41c9ed3b8454ccb70d32b1d9d9b91b","st":[66,470,3],"unstructured":"yes","targets":["method_result:update_packages#/methods/update_packages/returns/properties/packages/items"]},
"group#42d47055c77d11a1eec8ec18abdca6dca01af7d9822c4ef2a5badd1d3d72c391":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":270,"context":"structural_metadata","ip":[0,1000],"pii":[20,990]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"42d47055c77d11a1eec8ec18abdca6dca01af7d9822c4ef2a5badd1d3d72c391","st":[17,940,3],"unstructured":"no","targets":["method_result:update_packages#/methods/update_packages/returns/properties/runtime_ms"]},
"group#2a8669ba6c897ef4f7bc4cb24e28182fec4fb981cd0c666657a6fe301b7a3b55":{"direct_pii":"unresolved","domain":"software","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":310,"context":"workflow_operation","ip":[10,990],"pii":[80,920]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"2a8669ba6c897ef4f7bc4cb24e28182fec4fb981cd0c666657a6fe301b7a3b55","st":[24,590,3],"unstructured":"yes","targets":["method_result:update_packages#/methods/update_packages/returns/properties/transaction"]}
}"####,
    }
}
// End source-owned Jev field context.
