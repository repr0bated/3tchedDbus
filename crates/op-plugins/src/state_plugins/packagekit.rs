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
    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"software","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":370,"context":"infrastructure","ip":[0,1000],"pii":[10,990]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"ddb4a6429798dade6956d222ba487bb5ddc9ea3e725580f29ee4e3fa0d4f2fc1","unstructured":"no"} */ /// PkInfoEnum value supplied by the Package signal.
    pub info: u32,
    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"software","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":540,"context":"infrastructure","ip":[10,990],"pii":[20,990]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"f637e3338365c9dbd3774350fa79666a85d034c45bf0e661d36ab45cb903213f","unstructured":"yes"} */ pub package_id: String,
    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"software","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":580,"context":"infrastructure","ip":[10,990],"pii":[60,940]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"content","source_fingerprint":"48870afee3d56c81456e4c35d7002ef327334f6e71f0ea454d93ef783f6cb25f","unstructured":"yes"} */ pub summary: String,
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
"group#ddb4a6429798dade6956d222ba487bb5ddc9ea3e725580f29ee4e3fa0d4f2fc1":{"direct_pii":"unresolved","domain":"software","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":370,"context":"infrastructure","ip":[0,1000],"pii":[10,990]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"ddb4a6429798dade6956d222ba487bb5ddc9ea3e725580f29ee4e3fa0d4f2fc1","unstructured":"no","targets":["method_result:get_updates#/methods/get_updates/returns/$defs/PackageKitPackage/properties/info","method_result:install_packages#/methods/install_packages/returns/$defs/PackageKitPackage/properties/info","method_result:remove_packages#/methods/remove_packages/returns/$defs/PackageKitPackage/properties/info","method_result:resolve#/methods/resolve/returns/$defs/PackageKitPackage/properties/info","method_result:search_names#/methods/search_names/returns/$defs/PackageKitPackage/properties/info","method_result:update_packages#/methods/update_packages/returns/$defs/PackageKitPackage/properties/info"]},
"group#f637e3338365c9dbd3774350fa79666a85d034c45bf0e661d36ab45cb903213f":{"direct_pii":"unresolved","domain":"software","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":540,"context":"infrastructure","ip":[10,990],"pii":[20,990]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"f637e3338365c9dbd3774350fa79666a85d034c45bf0e661d36ab45cb903213f","unstructured":"yes","targets":["method_result:get_updates#/methods/get_updates/returns/$defs/PackageKitPackage/properties/package_id","method_result:install_packages#/methods/install_packages/returns/$defs/PackageKitPackage/properties/package_id","method_result:remove_packages#/methods/remove_packages/returns/$defs/PackageKitPackage/properties/package_id","method_result:resolve#/methods/resolve/returns/$defs/PackageKitPackage/properties/package_id","method_result:search_names#/methods/search_names/returns/$defs/PackageKitPackage/properties/package_id","method_result:update_packages#/methods/update_packages/returns/$defs/PackageKitPackage/properties/package_id"]},
"group#48870afee3d56c81456e4c35d7002ef327334f6e71f0ea454d93ef783f6cb25f":{"direct_pii":"unresolved","domain":"software","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":580,"context":"infrastructure","ip":[10,990],"pii":[60,940]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"content","source_fingerprint":"48870afee3d56c81456e4c35d7002ef327334f6e71f0ea454d93ef783f6cb25f","unstructured":"yes","targets":["method_result:get_updates#/methods/get_updates/returns/$defs/PackageKitPackage/properties/summary","method_result:install_packages#/methods/install_packages/returns/$defs/PackageKitPackage/properties/summary","method_result:remove_packages#/methods/remove_packages/returns/$defs/PackageKitPackage/properties/summary","method_result:resolve#/methods/resolve/returns/$defs/PackageKitPackage/properties/summary","method_result:search_names#/methods/search_names/returns/$defs/PackageKitPackage/properties/summary","method_result:update_packages#/methods/update_packages/returns/$defs/PackageKitPackage/properties/summary"]},
"group#6dc4f54fa7451407cc86362d8d066630638a619e0871d268c615851472a6499b":{"direct_pii":"unresolved","domain":"software","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":440,"context":"code_schema","ip":[0,1000],"pii":[20,990]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"configuration","source_fingerprint":"6dc4f54fa7451407cc86362d8d066630638a619e0871d268c615851472a6499b","unstructured":"no","targets":["state#/fields/version"]},
"group#3542a73f18c22d4d9dd162e685e2e0cdbab3f56e8066d881f6167f8a2f287dbf":{"direct_pii":"unresolved","domain":"software","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":390,"context":"code_schema","ip":[20,990],"pii":[20,980]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"3542a73f18c22d4d9dd162e685e2e0cdbab3f56e8066d881f6167f8a2f287dbf","unstructured":"yes","targets":["state#/fields/packages"]},
"group#c98dcdc5484b0d9f20551f019f358ffebd2c9785296fb94efcc1504336d8b233":{"direct_pii":"unresolved","domain":"software","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":380,"context":"code_schema","ip":[10,990],"pii":[30,980]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"container","source_fingerprint":"c98dcdc5484b0d9f20551f019f358ffebd2c9785296fb94efcc1504336d8b233","unstructured":"yes","targets":["method_input:get_updates#/methods/get_updates/args"]},
"group#8fe00ae2455d2461577a43e17c49836b35627f20a0bf279bf119629724f48cfc":{"direct_pii":"unresolved","domain":"software","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":420,"context":"code_schema","ip":[0,1000],"pii":[20,980]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"8fe00ae2455d2461577a43e17c49836b35627f20a0bf279bf119629724f48cfc","unstructured":"no","targets":["method_input:get_updates#/methods/get_updates/args/properties/filter"]},
"group#9175bbbd40a821b275082700cb9a9abaaef8b3abe9e279e05cd5d38bbfb6ee58":{"direct_pii":"unresolved","domain":"software","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":440,"context":"code_schema","ip":[10,990],"pii":[50,950]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"container","source_fingerprint":"9175bbbd40a821b275082700cb9a9abaaef8b3abe9e279e05cd5d38bbfb6ee58","unstructured":"yes","targets":["method_result:get_updates#/methods/get_updates/returns"]},
"group#8fe2a4cb4ee53e2aa42992c826fa54590279cefc1f8d794cdf657603f2b6b156":{"direct_pii":"unresolved","domain":"software","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":800,"context":"code_schema","ip":[10,990],"pii":[40,960]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"container","source_fingerprint":"8fe2a4cb4ee53e2aa42992c826fa54590279cefc1f8d794cdf657603f2b6b156","unstructured":"yes","targets":["method_result:get_updates#/methods/get_updates/returns/$defs/PackageKitPackage","method_result:install_packages#/methods/install_packages/returns/$defs/PackageKitPackage","method_result:remove_packages#/methods/remove_packages/returns/$defs/PackageKitPackage","method_result:resolve#/methods/resolve/returns/$defs/PackageKitPackage","method_result:search_names#/methods/search_names/returns/$defs/PackageKitPackage","method_result:update_packages#/methods/update_packages/returns/$defs/PackageKitPackage"]},
"group#9e8c35e961de7a97f3fa8f82f38c1e3c246dae9d8c9ae956fdc5de306e5ef316":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":230,"context":"workflow_operation","ip":[0,1000],"pii":[10,990]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"outcome","source_fingerprint":"9e8c35e961de7a97f3fa8f82f38c1e3c246dae9d8c9ae956fdc5de306e5ef316","unstructured":"no","targets":["method_result:get_updates#/methods/get_updates/returns/properties/exit_code"]},
"group#69b2d1cb61414f0942851dd8b5135446d763123e19c7dc63b9a7657b99dd4764":{"direct_pii":"unresolved","domain":"software","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":370,"context":"infrastructure","ip":[10,990],"pii":[30,970]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"container","source_fingerprint":"69b2d1cb61414f0942851dd8b5135446d763123e19c7dc63b9a7657b99dd4764","unstructured":"yes","targets":["method_result:get_updates#/methods/get_updates/returns/properties/package_details"]},
"group#5307e444f71b8737b2ff4632fa5cb70c47aef566de84683572b29f438f2fe6f4":{"direct_pii":"unresolved","domain":"software","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":430,"context":"code_schema","ip":[20,980],"pii":[40,970]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"container","source_fingerprint":"5307e444f71b8737b2ff4632fa5cb70c47aef566de84683572b29f438f2fe6f4","unstructured":"yes","targets":["method_result:get_updates#/methods/get_updates/returns/properties/package_details/items"]},
"group#ee3b307702d741aaa1bc52114a6e1cc513fcf701d06401c8231072d67c77865e":{"direct_pii":"no","domain":"software","evidence":[{"chunk_id":"chk_ver_c851124f849a522916a7f201_structured-v2_3883","chunk_sha256":"f25aaadef63428eed15302e29875ec464117615dfff0cbc9b58f990f2d5c2469","source_sha256":"776a001751702915972260dfd9fdf47681e1aba7d6f40658386c338a4158f909","source_uri":"https://raw.githubusercontent.com/usnistgov/oscal-content/refs/tags/v1.6.0/nist.gov/SP800-53/rev4/json/NIST_SP-800-53_rev4_MODERATE-baseline-resolved-profile_catalog.json","version_id":"ver_c851124f849a522916a7f201"}],"evidence_sufficient":"yes","linkable_pii":"no","model":"jev-1.16.0","proprietary_ip":"no","restricted":"no","review_required":true,"routing":{"confidence":310,"context":"code_schema"},"rubric":"field-context-grounded-v3-shared","secret":"no","semantic_role":"unresolved","source_fingerprint":"ee3b307702d741aaa1bc52114a6e1cc513fcf701d06401c8231072d67c77865e","unstructured":"yes","targets":["method_result:get_updates#/methods/get_updates/returns/properties/packages"]},
"group#7095eed308a7bbc79fa2ccc86926431692236d2f14816ed9a49543861b11cb8d":{"direct_pii":"unresolved","domain":"software","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":420,"context":"infrastructure","ip":[10,990],"pii":[20,990]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"7095eed308a7bbc79fa2ccc86926431692236d2f14816ed9a49543861b11cb8d","unstructured":"yes","targets":["method_result:get_updates#/methods/get_updates/returns/properties/packages/items"]},
"group#0ada3f90637723b842ad3dc7acab649de71a2dca7eb7b5f9ad493bc7882b2d6e":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":200,"context":"code_schema","ip":[0,1000],"pii":[20,990]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"0ada3f90637723b842ad3dc7acab649de71a2dca7eb7b5f9ad493bc7882b2d6e","unstructured":"no","targets":["method_result:get_updates#/methods/get_updates/returns/properties/runtime_ms"]},
"group#61bde858a91889f97809975178e161918ca6953aa8b726e9481e09bece725463":{"direct_pii":"unresolved","domain":"software","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":330,"context":"code_schema","ip":[10,1000],"pii":[40,960]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"61bde858a91889f97809975178e161918ca6953aa8b726e9481e09bece725463","unstructured":"yes","targets":["method_result:get_updates#/methods/get_updates/returns/properties/transaction"]},
"group#1c648282bcbe9e47578fb94fe3c58325ebb4773ffefde4fbb22aa476dc890f45":{"direct_pii":"unresolved","domain":"software","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":460,"context":"code_schema","ip":[10,990],"pii":[30,970]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"container","source_fingerprint":"1c648282bcbe9e47578fb94fe3c58325ebb4773ffefde4fbb22aa476dc890f45","unstructured":"yes","targets":["method_input:install_packages#/methods/install_packages/args"]},
"group#de0cc275354db683f3093775dabaf02c8b3a69b938024bdd7da1fd80a8a9071f":{"direct_pii":"no","domain":"software","evidence":[{"chunk_id":"chk_ver_fe7910351279eba25ff49be3_structured-v2_938","chunk_sha256":"d64dbd1d1c9fc38297cfa18071d0ce0dcf5ac8cdb924b54fb425ce48b6c758b8","source_sha256":"1399db7af250941149d22c3d7070d7e5cc0d52c49a6d71ca17e2ea2f8539b3c3","source_uri":"https://raw.githubusercontent.com/usnistgov/oscal-content/refs/tags/v1.6.0/nist.gov/SP800-53/rev5/json/NIST_SP-800-53_rev5_LOW-baseline-resolved-profile_catalog.json","version_id":"ver_fe7910351279eba25ff49be3"}],"evidence_sufficient":"yes","linkable_pii":"no","model":"jev-1.16.0","proprietary_ip":"no","restricted":"no","review_required":true,"routing":{"confidence":310,"context":"infrastructure"},"rubric":"field-context-grounded-v3-shared","secret":"no","semantic_role":"unresolved","source_fingerprint":"de0cc275354db683f3093775dabaf02c8b3a69b938024bdd7da1fd80a8a9071f","unstructured":"yes","targets":["method_input:install_packages#/methods/install_packages/args/properties/package_ids"]},
"group#57a8f789a8a4812bf0d1f029713292b4e68d02bb1390714c40057f2cbe77a6d4":{"direct_pii":"unresolved","domain":"software","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":230,"context":"code_schema","ip":[10,990],"pii":[20,990]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"57a8f789a8a4812bf0d1f029713292b4e68d02bb1390714c40057f2cbe77a6d4","unstructured":"yes","targets":["method_input:install_packages#/methods/install_packages/args/properties/package_ids/items"]},
"group#9ab83f1065b68884e759454a05e982b7e95c11a90aba29b67a5d7dae917fa025":{"direct_pii":"unresolved","domain":"software","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":390,"context":"code_schema","ip":[10,1000],"pii":[10,990]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"configuration","source_fingerprint":"9ab83f1065b68884e759454a05e982b7e95c11a90aba29b67a5d7dae917fa025","unstructured":"no","targets":["method_input:install_packages#/methods/install_packages/args/properties/transaction_flags"]},
"group#c7abe555d36f69e7357ce2a3634b7541a550240f55da9675ac1f73f92987b1f9":{"direct_pii":"unresolved","domain":"software","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":440,"context":"code_schema","ip":[20,990],"pii":[60,950]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"container","source_fingerprint":"c7abe555d36f69e7357ce2a3634b7541a550240f55da9675ac1f73f92987b1f9","unstructured":"yes","targets":["method_result:install_packages#/methods/install_packages/returns"]},
"group#0ef0aa859812fe3743c256699701fd6f505cdb32569603911027e0e780177dd9":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":270,"context":"code_schema","ip":[0,1000],"pii":[20,990]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"outcome","source_fingerprint":"0ef0aa859812fe3743c256699701fd6f505cdb32569603911027e0e780177dd9","unstructured":"no","targets":["method_result:install_packages#/methods/install_packages/returns/properties/exit_code"]},
"group#e9c62f72d2fb4b2488673051eee16388ad67e800cfb2d0b309b7213b43170b4b":{"direct_pii":"unresolved","domain":"software","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":400,"context":"code_schema","ip":[20,990],"pii":[50,950]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"e9c62f72d2fb4b2488673051eee16388ad67e800cfb2d0b309b7213b43170b4b","unstructured":"yes","targets":["method_result:install_packages#/methods/install_packages/returns/properties/package_details"]},
"group#8c681acbf4b3cdd1663666d92bd430d14effff589e128267df748df98402a8f4":{"direct_pii":"unresolved","domain":"software","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":440,"context":"infrastructure","ip":[20,990],"pii":[80,930]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"8c681acbf4b3cdd1663666d92bd430d14effff589e128267df748df98402a8f4","unstructured":"yes","targets":["method_result:install_packages#/methods/install_packages/returns/properties/package_details/items"]},
"group#b217fef8519ff6dafd633cf9ba23985372b8fefa9abc3280fded252f47642769":{"direct_pii":"unresolved","domain":"software","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":380,"context":"code_schema","ip":[10,990],"pii":[20,980]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"container","source_fingerprint":"b217fef8519ff6dafd633cf9ba23985372b8fefa9abc3280fded252f47642769","unstructured":"yes","targets":["method_result:install_packages#/methods/install_packages/returns/properties/packages"]},
"group#f0132caf50048052e350b20d097bb8c31d97ba3be7ef170ae5a14e1aab3b3cba":{"direct_pii":"unresolved","domain":"software","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":330,"context":"infrastructure","ip":[10,990],"pii":[20,990]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"f0132caf50048052e350b20d097bb8c31d97ba3be7ef170ae5a14e1aab3b3cba","unstructured":"yes","targets":["method_result:install_packages#/methods/install_packages/returns/properties/packages/items"]},
"group#57826405a2c501ce237bc3e4d229a094d0eb612b7e952c0eabf934d5850e0646":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":190,"context":"structural_metadata","ip":[0,1000],"pii":[10,990]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"57826405a2c501ce237bc3e4d229a094d0eb612b7e952c0eabf934d5850e0646","unstructured":"no","targets":["method_result:install_packages#/methods/install_packages/returns/properties/runtime_ms"]},
"group#eb173cc098b6f518105f948c7d3d95590d4604fb367aff9e5be41291c51dc0a9":{"direct_pii":"unresolved","domain":"software","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":210,"context":"code_schema","ip":[10,990],"pii":[40,960]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"eb173cc098b6f518105f948c7d3d95590d4604fb367aff9e5be41291c51dc0a9","unstructured":"yes","targets":["method_result:install_packages#/methods/install_packages/returns/properties/transaction"]},
"group#429f1ce58bef2ce241e3cd300f8949975c70c3090fdc9fde7e29d514845e3541":{"direct_pii":"unresolved","domain":"software","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":420,"context":"code_schema","ip":[10,990],"pii":[20,990]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"container","source_fingerprint":"429f1ce58bef2ce241e3cd300f8949975c70c3090fdc9fde7e29d514845e3541","unstructured":"yes","targets":["method_input:remove_packages#/methods/remove_packages/args"]},
"group#2a4e6f1b0145d1b7c02f50a9b4059537df057dc9a4aab2aa4fb2386c845eeb47":{"direct_pii":"unresolved","domain":"software","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":380,"context":"code_schema","ip":[0,1000],"pii":[10,1000]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"2a4e6f1b0145d1b7c02f50a9b4059537df057dc9a4aab2aa4fb2386c845eeb47","unstructured":"no","targets":["method_input:remove_packages#/methods/remove_packages/args/properties/allow_deps"]},
"group#2f1f3abd52346b4bc19851d3a358c382e138ee7f5707e3dbf223a31d1243b813":{"direct_pii":"unresolved","domain":"software","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":440,"context":"code_schema","ip":[0,1000],"pii":[10,990]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"2f1f3abd52346b4bc19851d3a358c382e138ee7f5707e3dbf223a31d1243b813","unstructured":"no","targets":["method_input:remove_packages#/methods/remove_packages/args/properties/autoremove"]},
"group#f64e07a7c9ab3cde4ee391b55be2ffa051c7e2a47c35d3f23c59f8e7874cbc69":{"direct_pii":"no","domain":"software","evidence":[{"chunk_id":"chk_ver_253e1c534eadebef74e71a75_structured-v2_8824","chunk_sha256":"5d069edef7768bd80e7789a7401ac0cea6b9f96f8acadd91ea92898e941a350c","source_sha256":"d387f35fdfd8e7dae996ca345fbc2e21807ec131df29502279a95ec2c66bac24","source_uri":"https://raw.githubusercontent.com/usnistgov/oscal-content/v1.0.0/nist.gov/SP800-53/rev4/json/NIST_SP-800-53_rev4_catalog.json","version_id":"ver_253e1c534eadebef74e71a75"}],"evidence_sufficient":"yes","linkable_pii":"no","model":"jev-1.16.0","proprietary_ip":"no","restricted":"no","review_required":true,"routing":{"confidence":430,"context":"code_schema"},"rubric":"field-context-grounded-v3-shared","secret":"no","semantic_role":"unresolved","source_fingerprint":"f64e07a7c9ab3cde4ee391b55be2ffa051c7e2a47c35d3f23c59f8e7874cbc69","unstructured":"yes","targets":["method_input:remove_packages#/methods/remove_packages/args/properties/package_ids"]},
"group#7894ff4af8b2d19dc7a3ad83e8f9963630a2eafe73abf0d253f0fba22e3fa395":{"direct_pii":"no","domain":"software","evidence":[{"chunk_id":"chk_ver_253e1c534eadebef74e71a75_structured-v2_8824","chunk_sha256":"5d069edef7768bd80e7789a7401ac0cea6b9f96f8acadd91ea92898e941a350c","source_sha256":"d387f35fdfd8e7dae996ca345fbc2e21807ec131df29502279a95ec2c66bac24","source_uri":"https://raw.githubusercontent.com/usnistgov/oscal-content/v1.0.0/nist.gov/SP800-53/rev4/json/NIST_SP-800-53_rev4_catalog.json","version_id":"ver_253e1c534eadebef74e71a75"}],"evidence_sufficient":"yes","linkable_pii":"no","model":"jev-1.16.0","proprietary_ip":"no","restricted":"no","review_required":true,"routing":{"confidence":380,"context":"infrastructure"},"rubric":"field-context-grounded-v3-shared","secret":"no","semantic_role":"unresolved","source_fingerprint":"7894ff4af8b2d19dc7a3ad83e8f9963630a2eafe73abf0d253f0fba22e3fa395","unstructured":"yes","targets":["method_input:remove_packages#/methods/remove_packages/args/properties/package_ids/items"]},
"group#0fa021d426aab539e3e4e37f272a126792a8a795f07a699ece420d659b9f1c70":{"direct_pii":"unresolved","domain":"software","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":460,"context":"code_schema","ip":[0,1000],"pii":[10,990]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"0fa021d426aab539e3e4e37f272a126792a8a795f07a699ece420d659b9f1c70","unstructured":"no","targets":["method_input:remove_packages#/methods/remove_packages/args/properties/transaction_flags"]},
"group#f115aa4ead25920dcb42dc0d13e0be7d23f601dbb96d76bbc5a058817def11f0":{"direct_pii":"unresolved","domain":"software","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":520,"context":"code_schema","ip":[10,990],"pii":[50,950]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"container","source_fingerprint":"f115aa4ead25920dcb42dc0d13e0be7d23f601dbb96d76bbc5a058817def11f0","unstructured":"yes","targets":["method_result:remove_packages#/methods/remove_packages/returns"]},
"group#7d6c5860ddc3edcacab661ba5b7be8b84ca60777426b16a9c878f218fe731a9d":{"direct_pii":"unresolved","domain":"software","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":300,"context":"code_schema","ip":[0,1000],"pii":[10,990]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"outcome","source_fingerprint":"7d6c5860ddc3edcacab661ba5b7be8b84ca60777426b16a9c878f218fe731a9d","unstructured":"no","targets":["method_result:remove_packages#/methods/remove_packages/returns/properties/exit_code"]},
"group#e9cf7b640e3ff61cf80d8a4e808f6fc3e4177e5ee02559c6532aac316062039f":{"direct_pii":"unresolved","domain":"software","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":410,"context":"code_schema","ip":[10,990],"pii":[40,960]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"e9cf7b640e3ff61cf80d8a4e808f6fc3e4177e5ee02559c6532aac316062039f","unstructured":"yes","targets":["method_result:remove_packages#/methods/remove_packages/returns/properties/package_details"]},
"group#d6d41fde765bf529ce5525d82e588ce11309daed9b1b9b84975b91be57620d16":{"direct_pii":"unresolved","domain":"software","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":390,"context":"infrastructure","ip":[20,990],"pii":[40,970]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"d6d41fde765bf529ce5525d82e588ce11309daed9b1b9b84975b91be57620d16","unstructured":"yes","targets":["method_result:remove_packages#/methods/remove_packages/returns/properties/package_details/items"]},
"group#9e7e08150fe8d0b32d6283633baf164c4ec70e0ea7b06902b36b1acec7de9b06":{"direct_pii":"no","domain":"software","evidence":[{"chunk_id":"chk_ver_1b13b976f8a7fa5a91d8ad04_structured-v2_12365","chunk_sha256":"46fda2d931ef6c005aefb6df715761abe6e51ab6f49b5e95c141e8f86f929c16","source_sha256":"64ca6b4161de51ab6af098a7d101d326f14c95e1abf721396cd8a049e8115eeb","source_uri":"https://raw.githubusercontent.com/usnistgov/oscal-content/refs/tags/v1.6.0/nist.gov/SP800-53/rev5/json/NIST_SP-800-53_rev5_catalog.json","version_id":"ver_1b13b976f8a7fa5a91d8ad04"}],"evidence_sufficient":"yes","linkable_pii":"no","model":"jev-1.16.0","proprietary_ip":"no","restricted":"no","review_required":true,"routing":{"confidence":380,"context":"infrastructure"},"rubric":"field-context-grounded-v3-shared","secret":"no","semantic_role":"unresolved","source_fingerprint":"9e7e08150fe8d0b32d6283633baf164c4ec70e0ea7b06902b36b1acec7de9b06","unstructured":"yes","targets":["method_result:remove_packages#/methods/remove_packages/returns/properties/packages"]},
"group#81b65f6c5726ae40013addea4d12a59b2b13433cc4a56ea93fef07f0d05891b6":{"direct_pii":"no","domain":"software","evidence":[{"chunk_id":"chk_ver_1b13b976f8a7fa5a91d8ad04_structured-v2_12365","chunk_sha256":"46fda2d931ef6c005aefb6df715761abe6e51ab6f49b5e95c141e8f86f929c16","source_sha256":"64ca6b4161de51ab6af098a7d101d326f14c95e1abf721396cd8a049e8115eeb","source_uri":"https://raw.githubusercontent.com/usnistgov/oscal-content/refs/tags/v1.6.0/nist.gov/SP800-53/rev5/json/NIST_SP-800-53_rev5_catalog.json","version_id":"ver_1b13b976f8a7fa5a91d8ad04"}],"evidence_sufficient":"yes","linkable_pii":"no","model":"jev-1.16.0","proprietary_ip":"no","restricted":"no","review_required":true,"routing":{"confidence":360,"context":"infrastructure"},"rubric":"field-context-grounded-v3-shared","secret":"no","semantic_role":"unresolved","source_fingerprint":"81b65f6c5726ae40013addea4d12a59b2b13433cc4a56ea93fef07f0d05891b6","unstructured":"yes","targets":["method_result:remove_packages#/methods/remove_packages/returns/properties/packages/items"]},
"group#f14c6f2d31f3cecd0568db531dd4a82ae5dcc4ab9403ea45fa2d62dc36a87c76":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":290,"context":"code_schema","ip":[0,1000],"pii":[10,990]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"f14c6f2d31f3cecd0568db531dd4a82ae5dcc4ab9403ea45fa2d62dc36a87c76","unstructured":"no","targets":["method_result:remove_packages#/methods/remove_packages/returns/properties/runtime_ms"]},
"group#492d318463a8417291f2917f938d47b22c420211fcfd45b81d6f1e50d855e123":{"direct_pii":"unresolved","domain":"software","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":270,"context":"workflow_operation","ip":[10,990],"pii":[40,960]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"492d318463a8417291f2917f938d47b22c420211fcfd45b81d6f1e50d855e123","unstructured":"yes","targets":["method_result:remove_packages#/methods/remove_packages/returns/properties/transaction"]},
"group#a6cfd25ab841553bc2b884d0ff2460805b9905317db9d44db2c67f0b6a80ed6d":{"direct_pii":"unresolved","domain":"software","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":470,"context":"code_schema","ip":[10,990],"pii":[30,970]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"container","source_fingerprint":"a6cfd25ab841553bc2b884d0ff2460805b9905317db9d44db2c67f0b6a80ed6d","unstructured":"yes","targets":["method_input:resolve#/methods/resolve/args"]},
"group#4de19b5963069340a20bc0d67df911aae85c4384a939bfb66d7e3bf37f9f3aba":{"direct_pii":"unresolved","domain":"software","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":410,"context":"code_schema","ip":[0,1000],"pii":[20,980]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"4de19b5963069340a20bc0d67df911aae85c4384a939bfb66d7e3bf37f9f3aba","unstructured":"no","targets":["method_input:resolve#/methods/resolve/args/properties/filter"]},
"group#a1235f036690a20de44f6ae72532dd9877c554a81aa58e6a8595fa4182b13fde":{"direct_pii":"unresolved","domain":"software","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":430,"context":"code_schema","ip":[10,990],"pii":[40,980]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"container","source_fingerprint":"a1235f036690a20de44f6ae72532dd9877c554a81aa58e6a8595fa4182b13fde","unstructured":"yes","targets":["method_input:resolve#/methods/resolve/args/properties/packages"]},
"group#a26703f7806ae7f0d3672b99a7fc989fafc29a5788a8f5869bd6eca58c5c4a0b":{"direct_pii":"unresolved","domain":"software","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":370,"context":"code_schema","ip":[10,990],"pii":[20,980]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"a26703f7806ae7f0d3672b99a7fc989fafc29a5788a8f5869bd6eca58c5c4a0b","unstructured":"yes","targets":["method_input:resolve#/methods/resolve/args/properties/packages/items"]},
"group#a0d0669fe4ebecd9086dc1459d631b2095bb8eed3a54ba34a034f64e6b66b428":{"direct_pii":"unresolved","domain":"software","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":570,"context":"code_schema","ip":[10,990],"pii":[30,970]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"container","source_fingerprint":"a0d0669fe4ebecd9086dc1459d631b2095bb8eed3a54ba34a034f64e6b66b428","unstructured":"unresolved","targets":["method_result:resolve#/methods/resolve/returns"]},
"group#cb641ee2ad3d7a8097fd9637df707691c115339e68d750b3ba95667efad5667d":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":420,"context":"code_schema","ip":[0,1000],"pii":[10,990]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"outcome","source_fingerprint":"cb641ee2ad3d7a8097fd9637df707691c115339e68d750b3ba95667efad5667d","unstructured":"no","targets":["method_result:resolve#/methods/resolve/returns/properties/exit_code"]},
"group#7832e083568125669a3ecc2c918e8efc99afc99165c515ee855663435c724d16":{"direct_pii":"unresolved","domain":"software","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":600,"context":"code_schema","ip":[10,990],"pii":[40,960]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"container","source_fingerprint":"7832e083568125669a3ecc2c918e8efc99afc99165c515ee855663435c724d16","unstructured":"unresolved","targets":["method_result:resolve#/methods/resolve/returns/properties/package_details"]},
"group#ff53ca4330f63f804f0093cb2e05da730cd6e0a26518c8b82b16adab9dea8d88":{"direct_pii":"unresolved","domain":"software","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":470,"context":"code_schema","ip":[10,990],"pii":[30,970]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"ff53ca4330f63f804f0093cb2e05da730cd6e0a26518c8b82b16adab9dea8d88","unstructured":"yes","targets":["method_result:resolve#/methods/resolve/returns/properties/package_details/items"]},
"group#b3184879e8a6f2d8fa3bb9af0073847b63420a2034a1df2c277c6d1298d0a428":{"direct_pii":"unresolved","domain":"software","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":520,"context":"code_schema","ip":[10,990],"pii":[30,980]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"container","source_fingerprint":"b3184879e8a6f2d8fa3bb9af0073847b63420a2034a1df2c277c6d1298d0a428","unstructured":"yes","targets":["method_result:resolve#/methods/resolve/returns/properties/packages"]},
"group#c060473550c2562381de88200e241aa9a51ea47a7e6e6f9139b2b6373c0cb776":{"direct_pii":"unresolved","domain":"software","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":330,"context":"code_schema","ip":[10,990],"pii":[20,980]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"c060473550c2562381de88200e241aa9a51ea47a7e6e6f9139b2b6373c0cb776","unstructured":"yes","targets":["method_result:resolve#/methods/resolve/returns/properties/packages/items"]},
"group#f1b45b9d90f8c5081df3c8a3f24486f254fcf22d840d5703cbe2793aaa9685f5":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":290,"context":"code_schema","ip":[0,1000],"pii":[20,1000]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"f1b45b9d90f8c5081df3c8a3f24486f254fcf22d840d5703cbe2793aaa9685f5","unstructured":"no","targets":["method_result:resolve#/methods/resolve/returns/properties/runtime_ms"]},
"group#255e765375e86803c4209d3ff70a033601a038d700b7a66ef8118ff9706c465a":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":270,"context":"workflow_operation","ip":[10,990],"pii":[50,950]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"255e765375e86803c4209d3ff70a033601a038d700b7a66ef8118ff9706c465a","unstructured":"yes","targets":["method_result:resolve#/methods/resolve/returns/properties/transaction"]},
"group#bc14a38181fa8eeb300a19b196a6bda45b8d39d491c0073a2012a44e75cbc4d1":{"direct_pii":"unresolved","domain":"software","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":210,"context":"infrastructure","ip":[20,990],"pii":[90,910]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"container","source_fingerprint":"bc14a38181fa8eeb300a19b196a6bda45b8d39d491c0073a2012a44e75cbc4d1","unstructured":"yes","targets":["method_input:search_names#/methods/search_names/args"]},
"group#2a0e819aea17d6c67b9322aa25e5b5055cfbaa5018ccabd5ea7e84abfc341cad":{"direct_pii":"unresolved","domain":"software","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":240,"context":"code_schema","ip":[10,990],"pii":[30,980]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"2a0e819aea17d6c67b9322aa25e5b5055cfbaa5018ccabd5ea7e84abfc341cad","unstructured":"no","targets":["method_input:search_names#/methods/search_names/args/properties/filter"]},
"group#7f03f38e6a2a2ad456597acf6d5ac56983b0cf37984ade573b47ae75ca29a43e":{"direct_pii":"unresolved","domain":"software","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":310,"context":"infrastructure","ip":[20,980],"pii":[80,930]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"7f03f38e6a2a2ad456597acf6d5ac56983b0cf37984ade573b47ae75ca29a43e","unstructured":"yes","targets":["method_input:search_names#/methods/search_names/args/properties/values"]},
"group#4a2144d70a997be2af52a1ba3d4934ef641858182994daea3834d0306a9155d5":{"direct_pii":"unresolved","domain":"software","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":340,"context":"infrastructure","ip":[20,980],"pii":[60,940]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"4a2144d70a997be2af52a1ba3d4934ef641858182994daea3834d0306a9155d5","unstructured":"yes","targets":["method_input:search_names#/methods/search_names/args/properties/values/items"]},
"group#d90c23e09ae025bdd248081ce782cfc0c574ff25ba4eb40c6756f63957d09304":{"direct_pii":"unresolved","domain":"software","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":360,"context":"code_schema","ip":[20,990],"pii":[40,960]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"container","source_fingerprint":"d90c23e09ae025bdd248081ce782cfc0c574ff25ba4eb40c6756f63957d09304","unstructured":"yes","targets":["method_result:search_names#/methods/search_names/returns"]},
"group#8097b3d6326297e098e910b337e53d9a87d2ad1e87d1b8c4957fe0bc22cabdc7":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":310,"context":"workflow_operation","ip":[0,1000],"pii":[20,990]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"outcome","source_fingerprint":"8097b3d6326297e098e910b337e53d9a87d2ad1e87d1b8c4957fe0bc22cabdc7","unstructured":"no","targets":["method_result:search_names#/methods/search_names/returns/properties/exit_code"]},
"group#da280293884ff77c908cbbaf101358a225ff0d5fa4d3f810a822abc7252bc491":{"direct_pii":"unresolved","domain":"software","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":510,"context":"infrastructure","ip":[20,980],"pii":[40,970]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"container","source_fingerprint":"da280293884ff77c908cbbaf101358a225ff0d5fa4d3f810a822abc7252bc491","unstructured":"yes","targets":["method_result:search_names#/methods/search_names/returns/properties/package_details"]},
"group#c45b4b728bc01ea0be36cb93ccb9953e978f6b26fd30cb6233d6345ad17108cc":{"direct_pii":"unresolved","domain":"software","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":380,"context":"infrastructure","ip":[20,990],"pii":[40,960]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"c45b4b728bc01ea0be36cb93ccb9953e978f6b26fd30cb6233d6345ad17108cc","unstructured":"yes","targets":["method_result:search_names#/methods/search_names/returns/properties/package_details/items"]},
"group#ef7787c0cbcc9f8d6bf0d3a6bcf3f4216554e347c2ea44886425e7406751e1eb":{"direct_pii":"unresolved","domain":"software","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":480,"context":"infrastructure","ip":[10,990],"pii":[30,980]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"container","source_fingerprint":"ef7787c0cbcc9f8d6bf0d3a6bcf3f4216554e347c2ea44886425e7406751e1eb","unstructured":"yes","targets":["method_result:search_names#/methods/search_names/returns/properties/packages"]},
"group#f2582373e2df6c1c84368694120bb6cb77d80a1118211282c374024a54b8e3a9":{"direct_pii":"unresolved","domain":"software","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":430,"context":"infrastructure","ip":[10,990],"pii":[40,970]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"f2582373e2df6c1c84368694120bb6cb77d80a1118211282c374024a54b8e3a9","unstructured":"yes","targets":["method_result:search_names#/methods/search_names/returns/properties/packages/items"]},
"group#9a20bce2e6c06e8336578a8ced3bd9d6ea8ef82e6cb22d2cf83c14808466988f":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":310,"context":"structural_metadata","ip":[0,1000],"pii":[10,990]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"measurement","source_fingerprint":"9a20bce2e6c06e8336578a8ced3bd9d6ea8ef82e6cb22d2cf83c14808466988f","unstructured":"no","targets":["method_result:search_names#/methods/search_names/returns/properties/runtime_ms"]},
"group#7cdcbdef085be5c39cfb27a290c59c2fbf058a72f55ba82d17f3c0ba094421b9":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":210,"context":"workflow_operation","ip":[10,1000],"pii":[60,940]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"7cdcbdef085be5c39cfb27a290c59c2fbf058a72f55ba82d17f3c0ba094421b9","unstructured":"yes","targets":["method_result:search_names#/methods/search_names/returns/properties/transaction"]},
"group#74c892bf63260a103a3043c2fd26cd6924efec985bd9a645d61948dc6b00ce2a":{"direct_pii":"unresolved","domain":"software","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":280,"context":"code_schema","ip":[10,990],"pii":[30,970]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"container","source_fingerprint":"74c892bf63260a103a3043c2fd26cd6924efec985bd9a645d61948dc6b00ce2a","unstructured":"yes","targets":["method_input:update_packages#/methods/update_packages/args"]},
"group#d02ea4ebf5291b3a504d57481118bb59733c2dd139eab625a28df05f2ab886ad":{"direct_pii":"unresolved","domain":"software","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":470,"context":"infrastructure","ip":[10,990],"pii":[20,980]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"d02ea4ebf5291b3a504d57481118bb59733c2dd139eab625a28df05f2ab886ad","unstructured":"yes","targets":["method_input:update_packages#/methods/update_packages/args/properties/package_ids"]},
"group#21e65ed600be536c64722bf784b897f1b34d2161b0fa1f76be7f8cd9666b2214":{"direct_pii":"unresolved","domain":"software","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":370,"context":"infrastructure","ip":[10,990],"pii":[30,980]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"21e65ed600be536c64722bf784b897f1b34d2161b0fa1f76be7f8cd9666b2214","unstructured":"yes","targets":["method_input:update_packages#/methods/update_packages/args/properties/package_ids/items"]},
"group#1d4200624ab66623cbca3df020644461f707be299c3a03a474655c694de810da":{"direct_pii":"unresolved","domain":"software","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":290,"context":"infrastructure","ip":[0,1000],"pii":[10,990]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"configuration","source_fingerprint":"1d4200624ab66623cbca3df020644461f707be299c3a03a474655c694de810da","unstructured":"no","targets":["method_input:update_packages#/methods/update_packages/args/properties/transaction_flags"]},
"group#7aaf099fe8855539dd20a39a98ed72c3bc7b363408da8849ae467acbb995d4af":{"direct_pii":"unresolved","domain":"software","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":460,"context":"code_schema","ip":[20,990],"pii":[50,960]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"container","source_fingerprint":"7aaf099fe8855539dd20a39a98ed72c3bc7b363408da8849ae467acbb995d4af","unstructured":"yes","targets":["method_result:update_packages#/methods/update_packages/returns"]},
"group#74ddb049077988fb9424bde5ac909bc173c44fa1b0c91358180eac795651735a":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":320,"context":"workflow_operation","ip":[0,1000],"pii":[20,990]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"outcome","source_fingerprint":"74ddb049077988fb9424bde5ac909bc173c44fa1b0c91358180eac795651735a","unstructured":"no","targets":["method_result:update_packages#/methods/update_packages/returns/properties/exit_code"]},
"group#6a519e110e3f43dec3423f79babf83ad443f513c98af6a11220ce7f010edd699":{"direct_pii":"unresolved","domain":"software","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":520,"context":"infrastructure","ip":[10,990],"pii":[30,970]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"6a519e110e3f43dec3423f79babf83ad443f513c98af6a11220ce7f010edd699","unstructured":"yes","targets":["method_result:update_packages#/methods/update_packages/returns/properties/package_details"]},
"group#053c55e0f0ba6a743238059c6fd2625d252d05fd583276a14a3be38e02585f07":{"direct_pii":"unresolved","domain":"software","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":480,"context":"infrastructure","ip":[20,990],"pii":[30,980]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"053c55e0f0ba6a743238059c6fd2625d252d05fd583276a14a3be38e02585f07","unstructured":"yes","targets":["method_result:update_packages#/methods/update_packages/returns/properties/package_details/items"]},
"group#57db360964586889094107e349faf7e9daa30b36cac2d5cdef4aced4f08a9996":{"direct_pii":"no","domain":"software","evidence":[{"chunk_id":"chk_ver_1b13b976f8a7fa5a91d8ad04_structured-v2_12363","chunk_sha256":"b914f0509ad016a78772c6302329441379773be370e64e7305855bc4579db461","source_sha256":"64ca6b4161de51ab6af098a7d101d326f14c95e1abf721396cd8a049e8115eeb","source_uri":"https://raw.githubusercontent.com/usnistgov/oscal-content/refs/tags/v1.6.0/nist.gov/SP800-53/rev5/json/NIST_SP-800-53_rev5_catalog.json","version_id":"ver_1b13b976f8a7fa5a91d8ad04"}],"evidence_sufficient":"yes","linkable_pii":"no","model":"jev-1.16.0","proprietary_ip":"no","restricted":"no","review_required":true,"routing":{"confidence":420,"context":"infrastructure"},"rubric":"field-context-grounded-v3-shared","secret":"no","semantic_role":"unresolved","source_fingerprint":"57db360964586889094107e349faf7e9daa30b36cac2d5cdef4aced4f08a9996","unstructured":"yes","targets":["method_result:update_packages#/methods/update_packages/returns/properties/packages"]},
"group#7e835d4bd8e96cc1a09bb8e1c7e017c3d5d6b50aae24241fa7319d796bff042b":{"direct_pii":"unresolved","domain":"software","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":500,"context":"infrastructure","ip":[10,990],"pii":[30,980]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"7e835d4bd8e96cc1a09bb8e1c7e017c3d5d6b50aae24241fa7319d796bff042b","unstructured":"yes","targets":["method_result:update_packages#/methods/update_packages/returns/properties/packages/items"]},
"group#b75dce8df336b66b4a7cb32051cedf12162b3f6a89c9470974c89eda538d3cd9":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":270,"context":"structural_metadata","ip":[0,1000],"pii":[20,990]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"b75dce8df336b66b4a7cb32051cedf12162b3f6a89c9470974c89eda538d3cd9","unstructured":"no","targets":["method_result:update_packages#/methods/update_packages/returns/properties/runtime_ms"]},
"group#46f5a7de4ababb37ba843bb0d788cb460c916e099e8970f8f067ed098ff9e76c":{"direct_pii":"unresolved","domain":"software","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":310,"context":"workflow_operation","ip":[10,990],"pii":[80,920]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"46f5a7de4ababb37ba843bb0d788cb460c916e099e8970f8f067ed098ff9e76c","unstructured":"yes","targets":["method_result:update_packages#/methods/update_packages/returns/properties/transaction"]}
}"####,
    }
}
// End source-owned Jev field context.
