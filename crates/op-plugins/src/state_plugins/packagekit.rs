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
    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"software","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"ae87b51287c2d034bc19553e74365216838e9d63e9719b81e9e6bd0226e808ed","unstructured":"no"} */ /// PkInfoEnum value supplied by the Package signal.
    pub info: u32,
    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"software","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"fd683e8140de0f85b6a86c0a1fc1e8e98d05d31a9729fb835deae2f04fc50375","unstructured":"yes"} */ pub package_id: String,
    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"software","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"content","source_fingerprint":"0d4b45f755f223cfcaa1f62f12c44bb3e223182e7c86d1b06a805dba4627bd1a","unstructured":"yes"} */ pub summary: String,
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
"group#ae87b51287c2d034bc19553e74365216838e9d63e9719b81e9e6bd0226e808ed":{"direct_pii":"unresolved","domain":"software","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"ae87b51287c2d034bc19553e74365216838e9d63e9719b81e9e6bd0226e808ed","unstructured":"no","targets":["method_result:get_updates#/methods/get_updates/returns/$defs/PackageKitPackage/properties/info","method_result:install_packages#/methods/install_packages/returns/$defs/PackageKitPackage/properties/info","method_result:remove_packages#/methods/remove_packages/returns/$defs/PackageKitPackage/properties/info","method_result:resolve#/methods/resolve/returns/$defs/PackageKitPackage/properties/info","method_result:search_names#/methods/search_names/returns/$defs/PackageKitPackage/properties/info","method_result:update_packages#/methods/update_packages/returns/$defs/PackageKitPackage/properties/info"]},
"group#fd683e8140de0f85b6a86c0a1fc1e8e98d05d31a9729fb835deae2f04fc50375":{"direct_pii":"unresolved","domain":"software","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"fd683e8140de0f85b6a86c0a1fc1e8e98d05d31a9729fb835deae2f04fc50375","unstructured":"yes","targets":["method_result:get_updates#/methods/get_updates/returns/$defs/PackageKitPackage/properties/package_id","method_result:install_packages#/methods/install_packages/returns/$defs/PackageKitPackage/properties/package_id","method_result:remove_packages#/methods/remove_packages/returns/$defs/PackageKitPackage/properties/package_id","method_result:resolve#/methods/resolve/returns/$defs/PackageKitPackage/properties/package_id","method_result:search_names#/methods/search_names/returns/$defs/PackageKitPackage/properties/package_id","method_result:update_packages#/methods/update_packages/returns/$defs/PackageKitPackage/properties/package_id"]},
"group#0d4b45f755f223cfcaa1f62f12c44bb3e223182e7c86d1b06a805dba4627bd1a":{"direct_pii":"unresolved","domain":"software","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"content","source_fingerprint":"0d4b45f755f223cfcaa1f62f12c44bb3e223182e7c86d1b06a805dba4627bd1a","unstructured":"yes","targets":["method_result:get_updates#/methods/get_updates/returns/$defs/PackageKitPackage/properties/summary","method_result:install_packages#/methods/install_packages/returns/$defs/PackageKitPackage/properties/summary","method_result:remove_packages#/methods/remove_packages/returns/$defs/PackageKitPackage/properties/summary","method_result:resolve#/methods/resolve/returns/$defs/PackageKitPackage/properties/summary","method_result:search_names#/methods/search_names/returns/$defs/PackageKitPackage/properties/summary","method_result:update_packages#/methods/update_packages/returns/$defs/PackageKitPackage/properties/summary"]},
"group#45cba7bdcf797c48f9dfb37b4cb5b3beb468a9a55284407175314b302ee4f2de":{"direct_pii":"unresolved","domain":"software","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"configuration","source_fingerprint":"45cba7bdcf797c48f9dfb37b4cb5b3beb468a9a55284407175314b302ee4f2de","unstructured":"no","targets":["state#/fields/version"]},
"group#dc447862095472ed699ba1c1e7314c03c6b83bde5e7e636747d58b89582706d8":{"direct_pii":"unresolved","domain":"software","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"dc447862095472ed699ba1c1e7314c03c6b83bde5e7e636747d58b89582706d8","unstructured":"yes","targets":["state#/fields/packages"]},
"group#c4d8a249db602acde435fec196fb92ecd6e0ed9004fd89f6af3703201065bce8":{"direct_pii":"unresolved","domain":"software","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"container","source_fingerprint":"c4d8a249db602acde435fec196fb92ecd6e0ed9004fd89f6af3703201065bce8","unstructured":"yes","targets":["method_input:get_updates#/methods/get_updates/args"]},
"group#97e30b96ba49613ef94ab87c3d6494d071900041799f31fbb2b94e82f43e02b7":{"direct_pii":"unresolved","domain":"software","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"97e30b96ba49613ef94ab87c3d6494d071900041799f31fbb2b94e82f43e02b7","unstructured":"no","targets":["method_input:get_updates#/methods/get_updates/args/properties/filter"]},
"group#8b3386d9b2b02427efde1cffc5caeb7da9443cc75518c50a92e2500741c02139":{"direct_pii":"unresolved","domain":"software","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"container","source_fingerprint":"8b3386d9b2b02427efde1cffc5caeb7da9443cc75518c50a92e2500741c02139","unstructured":"yes","targets":["method_result:get_updates#/methods/get_updates/returns"]},
"group#64db62a0d5f2f79e9024b67ebb731044f8cba7df67d9230d2854dd9dda0f42ea":{"direct_pii":"unresolved","domain":"software","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"container","source_fingerprint":"64db62a0d5f2f79e9024b67ebb731044f8cba7df67d9230d2854dd9dda0f42ea","unstructured":"yes","targets":["method_result:get_updates#/methods/get_updates/returns/$defs/PackageKitPackage","method_result:install_packages#/methods/install_packages/returns/$defs/PackageKitPackage","method_result:remove_packages#/methods/remove_packages/returns/$defs/PackageKitPackage","method_result:resolve#/methods/resolve/returns/$defs/PackageKitPackage","method_result:search_names#/methods/search_names/returns/$defs/PackageKitPackage","method_result:update_packages#/methods/update_packages/returns/$defs/PackageKitPackage"]},
"group#7206afe1f7c8610fc6dca543d189852eb8aa0d0dd508ff64065d726b7a0ca8a5":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"outcome","source_fingerprint":"7206afe1f7c8610fc6dca543d189852eb8aa0d0dd508ff64065d726b7a0ca8a5","unstructured":"no","targets":["method_result:get_updates#/methods/get_updates/returns/properties/exit_code"]},
"group#c3b64d16193e68612ae7b31ce62d0fedc7602f02b2250e642f56626c1ece5174":{"direct_pii":"unresolved","domain":"software","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"container","source_fingerprint":"c3b64d16193e68612ae7b31ce62d0fedc7602f02b2250e642f56626c1ece5174","unstructured":"yes","targets":["method_result:get_updates#/methods/get_updates/returns/properties/package_details"]},
"group#7ff6d44a806b0ddb36bb3b5929ef54272ea8952e33b4499c27f72142d07d715e":{"direct_pii":"unresolved","domain":"software","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"container","source_fingerprint":"7ff6d44a806b0ddb36bb3b5929ef54272ea8952e33b4499c27f72142d07d715e","unstructured":"yes","targets":["method_result:get_updates#/methods/get_updates/returns/properties/package_details/items"]},
"group#6540f9279adc144ba525e7bd7ad4f11e1a1e29cee666acaf60724f822a286fdf":{"direct_pii":"no","domain":"software","evidence":[{"chunk_id":"chk_ver_c851124f849a522916a7f201_structured-v2_3883","chunk_sha256":"f25aaadef63428eed15302e29875ec464117615dfff0cbc9b58f990f2d5c2469","source_sha256":"776a001751702915972260dfd9fdf47681e1aba7d6f40658386c338a4158f909","source_uri":"https://raw.githubusercontent.com/usnistgov/oscal-content/refs/tags/v1.6.0/nist.gov/SP800-53/rev4/json/NIST_SP-800-53_rev4_MODERATE-baseline-resolved-profile_catalog.json","version_id":"ver_c851124f849a522916a7f201"}],"evidence_sufficient":"yes","linkable_pii":"no","model":"jev-1.16.0","proprietary_ip":"no","restricted":"no","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"no","semantic_role":"unresolved","source_fingerprint":"6540f9279adc144ba525e7bd7ad4f11e1a1e29cee666acaf60724f822a286fdf","unstructured":"yes","targets":["method_result:get_updates#/methods/get_updates/returns/properties/packages"]},
"group#66567c6c2ee5b4b23bd64f79f972243b589e31f58a0167e125d63bda434c26d2":{"direct_pii":"unresolved","domain":"software","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"66567c6c2ee5b4b23bd64f79f972243b589e31f58a0167e125d63bda434c26d2","unstructured":"yes","targets":["method_result:get_updates#/methods/get_updates/returns/properties/packages/items"]},
"group#819f02086ce16af34f2dbfe95255fadfa744ab16dcee50d08192f82c6af42eaa":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"819f02086ce16af34f2dbfe95255fadfa744ab16dcee50d08192f82c6af42eaa","unstructured":"no","targets":["method_result:get_updates#/methods/get_updates/returns/properties/runtime_ms"]},
"group#283c5782cd0a2d6acd8e482bc5d06f2dddcd37b589ecac7e29cda03b4b23d18a":{"direct_pii":"unresolved","domain":"software","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"283c5782cd0a2d6acd8e482bc5d06f2dddcd37b589ecac7e29cda03b4b23d18a","unstructured":"yes","targets":["method_result:get_updates#/methods/get_updates/returns/properties/transaction"]},
"group#5078aee5162d9d148a6292c9623af36d6cdb2837974cfc910288a55dbba6482c":{"direct_pii":"unresolved","domain":"software","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"container","source_fingerprint":"5078aee5162d9d148a6292c9623af36d6cdb2837974cfc910288a55dbba6482c","unstructured":"yes","targets":["method_input:install_packages#/methods/install_packages/args"]},
"group#68445e6906ee751d7ef3fbc81caa0fec488a82dfb6294568d9cb36634d27141d":{"direct_pii":"no","domain":"software","evidence":[{"chunk_id":"chk_ver_fe7910351279eba25ff49be3_structured-v2_938","chunk_sha256":"d64dbd1d1c9fc38297cfa18071d0ce0dcf5ac8cdb924b54fb425ce48b6c758b8","source_sha256":"1399db7af250941149d22c3d7070d7e5cc0d52c49a6d71ca17e2ea2f8539b3c3","source_uri":"https://raw.githubusercontent.com/usnistgov/oscal-content/refs/tags/v1.6.0/nist.gov/SP800-53/rev5/json/NIST_SP-800-53_rev5_LOW-baseline-resolved-profile_catalog.json","version_id":"ver_fe7910351279eba25ff49be3"}],"evidence_sufficient":"yes","linkable_pii":"no","model":"jev-1.16.0","proprietary_ip":"no","restricted":"no","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"no","semantic_role":"unresolved","source_fingerprint":"68445e6906ee751d7ef3fbc81caa0fec488a82dfb6294568d9cb36634d27141d","unstructured":"yes","targets":["method_input:install_packages#/methods/install_packages/args/properties/package_ids"]},
"group#64102f52d0b2ee9d16898d2d816e8fd234728ede535bfe09136c35f182abfd6a":{"direct_pii":"unresolved","domain":"software","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"64102f52d0b2ee9d16898d2d816e8fd234728ede535bfe09136c35f182abfd6a","unstructured":"yes","targets":["method_input:install_packages#/methods/install_packages/args/properties/package_ids/items"]},
"group#b677584116576b1ae3f35e4849d2ef8b6bb7779fb802236fe5f0b1ce98b3d1e4":{"direct_pii":"unresolved","domain":"software","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"configuration","source_fingerprint":"b677584116576b1ae3f35e4849d2ef8b6bb7779fb802236fe5f0b1ce98b3d1e4","unstructured":"no","targets":["method_input:install_packages#/methods/install_packages/args/properties/transaction_flags"]},
"group#972526f764bd0bd25c4e24d437dfe3bee8becb4a7289a8568146773f8e83993e":{"direct_pii":"unresolved","domain":"software","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"container","source_fingerprint":"972526f764bd0bd25c4e24d437dfe3bee8becb4a7289a8568146773f8e83993e","unstructured":"yes","targets":["method_result:install_packages#/methods/install_packages/returns"]},
"group#00e3fccfdf2f914cf968496c8a938d8d88477fd7293b58d7bf9560394c8fda30":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"outcome","source_fingerprint":"00e3fccfdf2f914cf968496c8a938d8d88477fd7293b58d7bf9560394c8fda30","unstructured":"no","targets":["method_result:install_packages#/methods/install_packages/returns/properties/exit_code"]},
"group#d0afb4cec189bc5654a2121169f7671c4a2fd1582091badd0ea8762bdf54d980":{"direct_pii":"unresolved","domain":"software","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"d0afb4cec189bc5654a2121169f7671c4a2fd1582091badd0ea8762bdf54d980","unstructured":"yes","targets":["method_result:install_packages#/methods/install_packages/returns/properties/package_details"]},
"group#b30bc7d928aff31dfbbfb28791520d9ca571717532b6c877b2d78475f700b92b":{"direct_pii":"unresolved","domain":"software","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"b30bc7d928aff31dfbbfb28791520d9ca571717532b6c877b2d78475f700b92b","unstructured":"yes","targets":["method_result:install_packages#/methods/install_packages/returns/properties/package_details/items"]},
"group#5b662a07f919f7e983d5a04d879d0800acaa5d646f49f70657ba6bc4cfeed967":{"direct_pii":"unresolved","domain":"software","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"container","source_fingerprint":"5b662a07f919f7e983d5a04d879d0800acaa5d646f49f70657ba6bc4cfeed967","unstructured":"yes","targets":["method_result:install_packages#/methods/install_packages/returns/properties/packages"]},
"group#729c862f802cd8aa6236d922a1a28d808eeb6186c6e059217dc127b77d9b866d":{"direct_pii":"unresolved","domain":"software","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"729c862f802cd8aa6236d922a1a28d808eeb6186c6e059217dc127b77d9b866d","unstructured":"yes","targets":["method_result:install_packages#/methods/install_packages/returns/properties/packages/items"]},
"group#6df0bf44015f898fc13a1ebffeabedf49bd8c430794b63dcdb1888eea48c0d4d":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"6df0bf44015f898fc13a1ebffeabedf49bd8c430794b63dcdb1888eea48c0d4d","unstructured":"no","targets":["method_result:install_packages#/methods/install_packages/returns/properties/runtime_ms"]},
"group#d516019c7353402a3149d2626e23a7807df2bcb0b926b6c6acf04c19228f533d":{"direct_pii":"unresolved","domain":"software","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"d516019c7353402a3149d2626e23a7807df2bcb0b926b6c6acf04c19228f533d","unstructured":"yes","targets":["method_result:install_packages#/methods/install_packages/returns/properties/transaction"]},
"group#1b2db9d900baadc75013ac8b10e186191da22af67ea6d0d693d72ff95585a747":{"direct_pii":"unresolved","domain":"software","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"container","source_fingerprint":"1b2db9d900baadc75013ac8b10e186191da22af67ea6d0d693d72ff95585a747","unstructured":"yes","targets":["method_input:remove_packages#/methods/remove_packages/args"]},
"group#42a9e13ac7eaff26b7298e191a0231ed54e0887abb2936647d37d855c53c34df":{"direct_pii":"unresolved","domain":"software","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"42a9e13ac7eaff26b7298e191a0231ed54e0887abb2936647d37d855c53c34df","unstructured":"no","targets":["method_input:remove_packages#/methods/remove_packages/args/properties/allow_deps"]},
"group#eb9fb4d4e7cb55494a0968d64c49ce48626076aefc13e837ddbeeab73aed5cc0":{"direct_pii":"unresolved","domain":"software","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"eb9fb4d4e7cb55494a0968d64c49ce48626076aefc13e837ddbeeab73aed5cc0","unstructured":"no","targets":["method_input:remove_packages#/methods/remove_packages/args/properties/autoremove"]},
"group#55dbc9906ba63775676edf4d3a08617d8ce2e411526d19571cca775adbcd61c7":{"direct_pii":"no","domain":"software","evidence":[{"chunk_id":"chk_ver_253e1c534eadebef74e71a75_structured-v2_8824","chunk_sha256":"5d069edef7768bd80e7789a7401ac0cea6b9f96f8acadd91ea92898e941a350c","source_sha256":"d387f35fdfd8e7dae996ca345fbc2e21807ec131df29502279a95ec2c66bac24","source_uri":"https://raw.githubusercontent.com/usnistgov/oscal-content/v1.0.0/nist.gov/SP800-53/rev4/json/NIST_SP-800-53_rev4_catalog.json","version_id":"ver_253e1c534eadebef74e71a75"}],"evidence_sufficient":"yes","linkable_pii":"no","model":"jev-1.16.0","proprietary_ip":"no","restricted":"no","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"no","semantic_role":"unresolved","source_fingerprint":"55dbc9906ba63775676edf4d3a08617d8ce2e411526d19571cca775adbcd61c7","unstructured":"yes","targets":["method_input:remove_packages#/methods/remove_packages/args/properties/package_ids"]},
"group#a1540dfd4cef4c5282dc95c098da970b1790f5fc225ac8badc5f2cb134fc7996":{"direct_pii":"no","domain":"software","evidence":[{"chunk_id":"chk_ver_253e1c534eadebef74e71a75_structured-v2_8824","chunk_sha256":"5d069edef7768bd80e7789a7401ac0cea6b9f96f8acadd91ea92898e941a350c","source_sha256":"d387f35fdfd8e7dae996ca345fbc2e21807ec131df29502279a95ec2c66bac24","source_uri":"https://raw.githubusercontent.com/usnistgov/oscal-content/v1.0.0/nist.gov/SP800-53/rev4/json/NIST_SP-800-53_rev4_catalog.json","version_id":"ver_253e1c534eadebef74e71a75"}],"evidence_sufficient":"yes","linkable_pii":"no","model":"jev-1.16.0","proprietary_ip":"no","restricted":"no","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"no","semantic_role":"unresolved","source_fingerprint":"a1540dfd4cef4c5282dc95c098da970b1790f5fc225ac8badc5f2cb134fc7996","unstructured":"yes","targets":["method_input:remove_packages#/methods/remove_packages/args/properties/package_ids/items"]},
"group#f14f909f01c5998d44372d18e2bb8b19044999c73bbe6449a82097ff6a02c4f3":{"direct_pii":"unresolved","domain":"software","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"f14f909f01c5998d44372d18e2bb8b19044999c73bbe6449a82097ff6a02c4f3","unstructured":"no","targets":["method_input:remove_packages#/methods/remove_packages/args/properties/transaction_flags"]},
"group#030bf31ab80181671aedee84754a14da65e682c7351ea7de28cdb84ae5ffb6da":{"direct_pii":"unresolved","domain":"software","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"container","source_fingerprint":"030bf31ab80181671aedee84754a14da65e682c7351ea7de28cdb84ae5ffb6da","unstructured":"yes","targets":["method_result:remove_packages#/methods/remove_packages/returns"]},
"group#40d3b325db876fee1935a497e63fabafb464444fd3f7fd30d43be0682aa4bdbe":{"direct_pii":"unresolved","domain":"software","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"outcome","source_fingerprint":"40d3b325db876fee1935a497e63fabafb464444fd3f7fd30d43be0682aa4bdbe","unstructured":"no","targets":["method_result:remove_packages#/methods/remove_packages/returns/properties/exit_code"]},
"group#fe6baf3fd3cca80491ae56bbeebee9d1bc4b5a262feb3cf6860e72ec510de4ea":{"direct_pii":"unresolved","domain":"software","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"fe6baf3fd3cca80491ae56bbeebee9d1bc4b5a262feb3cf6860e72ec510de4ea","unstructured":"yes","targets":["method_result:remove_packages#/methods/remove_packages/returns/properties/package_details"]},
"group#eafdcff6d893f4ecad8eea58cc5711667fadcea63bc3db964a6f8082e16c889e":{"direct_pii":"unresolved","domain":"software","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"eafdcff6d893f4ecad8eea58cc5711667fadcea63bc3db964a6f8082e16c889e","unstructured":"yes","targets":["method_result:remove_packages#/methods/remove_packages/returns/properties/package_details/items"]},
"group#ccef129b1fd1e3fcdc4c70518ae9914b132d64ec54c6f5cd17d2b23cf3204e0b":{"direct_pii":"no","domain":"software","evidence":[{"chunk_id":"chk_ver_1b13b976f8a7fa5a91d8ad04_structured-v2_12365","chunk_sha256":"46fda2d931ef6c005aefb6df715761abe6e51ab6f49b5e95c141e8f86f929c16","source_sha256":"64ca6b4161de51ab6af098a7d101d326f14c95e1abf721396cd8a049e8115eeb","source_uri":"https://raw.githubusercontent.com/usnistgov/oscal-content/refs/tags/v1.6.0/nist.gov/SP800-53/rev5/json/NIST_SP-800-53_rev5_catalog.json","version_id":"ver_1b13b976f8a7fa5a91d8ad04"}],"evidence_sufficient":"yes","linkable_pii":"no","model":"jev-1.16.0","proprietary_ip":"no","restricted":"no","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"no","semantic_role":"unresolved","source_fingerprint":"ccef129b1fd1e3fcdc4c70518ae9914b132d64ec54c6f5cd17d2b23cf3204e0b","unstructured":"yes","targets":["method_result:remove_packages#/methods/remove_packages/returns/properties/packages"]},
"group#40f6cba4724074cad6be7ec14f1baed9bc840cf393d67696678d95532e439a81":{"direct_pii":"no","domain":"software","evidence":[{"chunk_id":"chk_ver_1b13b976f8a7fa5a91d8ad04_structured-v2_12365","chunk_sha256":"46fda2d931ef6c005aefb6df715761abe6e51ab6f49b5e95c141e8f86f929c16","source_sha256":"64ca6b4161de51ab6af098a7d101d326f14c95e1abf721396cd8a049e8115eeb","source_uri":"https://raw.githubusercontent.com/usnistgov/oscal-content/refs/tags/v1.6.0/nist.gov/SP800-53/rev5/json/NIST_SP-800-53_rev5_catalog.json","version_id":"ver_1b13b976f8a7fa5a91d8ad04"}],"evidence_sufficient":"yes","linkable_pii":"no","model":"jev-1.16.0","proprietary_ip":"no","restricted":"no","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"no","semantic_role":"unresolved","source_fingerprint":"40f6cba4724074cad6be7ec14f1baed9bc840cf393d67696678d95532e439a81","unstructured":"yes","targets":["method_result:remove_packages#/methods/remove_packages/returns/properties/packages/items"]},
"group#708ce190958d5a92f91ec125d584438f8e80fbbd87201747f85bbf6972ce4ff8":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"708ce190958d5a92f91ec125d584438f8e80fbbd87201747f85bbf6972ce4ff8","unstructured":"no","targets":["method_result:remove_packages#/methods/remove_packages/returns/properties/runtime_ms"]},
"group#52414edec3e9ab779b285d80bf7cffd066d56da04a45e8760d20b2dcc57d2da4":{"direct_pii":"unresolved","domain":"software","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"52414edec3e9ab779b285d80bf7cffd066d56da04a45e8760d20b2dcc57d2da4","unstructured":"yes","targets":["method_result:remove_packages#/methods/remove_packages/returns/properties/transaction"]},
"group#74ed566593e55cdb15d4d8eb9df50e6da8d1a084949efb3868361c3af7ae58df":{"direct_pii":"unresolved","domain":"software","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"container","source_fingerprint":"74ed566593e55cdb15d4d8eb9df50e6da8d1a084949efb3868361c3af7ae58df","unstructured":"yes","targets":["method_input:resolve#/methods/resolve/args"]},
"group#dd1cfee2a13b10608e27a1e614e5cb612eb12b46d9a0656f274a1ba747b7116d":{"direct_pii":"unresolved","domain":"software","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"dd1cfee2a13b10608e27a1e614e5cb612eb12b46d9a0656f274a1ba747b7116d","unstructured":"no","targets":["method_input:resolve#/methods/resolve/args/properties/filter"]},
"group#8b52e58ce9dfc7d10c4b74ad1c0a20ffdc8fef4dd5ee2ed727ea02098f9063fb":{"direct_pii":"unresolved","domain":"software","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"container","source_fingerprint":"8b52e58ce9dfc7d10c4b74ad1c0a20ffdc8fef4dd5ee2ed727ea02098f9063fb","unstructured":"yes","targets":["method_input:resolve#/methods/resolve/args/properties/packages"]},
"group#f54a24c6ac73d126437442c980c3b35d2c0d377e0fdff24d0376829c6f3f5993":{"direct_pii":"unresolved","domain":"software","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"f54a24c6ac73d126437442c980c3b35d2c0d377e0fdff24d0376829c6f3f5993","unstructured":"yes","targets":["method_input:resolve#/methods/resolve/args/properties/packages/items"]},
"group#d2954db855253408420f2f4efb920d14b4f58640c8a958ae7a914ac6e6fb9536":{"direct_pii":"unresolved","domain":"software","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"container","source_fingerprint":"d2954db855253408420f2f4efb920d14b4f58640c8a958ae7a914ac6e6fb9536","unstructured":"unresolved","targets":["method_result:resolve#/methods/resolve/returns"]},
"group#5f440708d73ad3c04b6a1014e36b38186ed17715a18fc7a46fd3c097c9329d0b":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"outcome","source_fingerprint":"5f440708d73ad3c04b6a1014e36b38186ed17715a18fc7a46fd3c097c9329d0b","unstructured":"no","targets":["method_result:resolve#/methods/resolve/returns/properties/exit_code"]},
"group#a1b15167ea89e29fc6c5492c170271bd59fed4357a815e677796e98439548c89":{"direct_pii":"unresolved","domain":"software","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"container","source_fingerprint":"a1b15167ea89e29fc6c5492c170271bd59fed4357a815e677796e98439548c89","unstructured":"unresolved","targets":["method_result:resolve#/methods/resolve/returns/properties/package_details"]},
"group#02c03b3513aff4a445ad43dd640731229982572152c693a222c67d489529d835":{"direct_pii":"unresolved","domain":"software","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"02c03b3513aff4a445ad43dd640731229982572152c693a222c67d489529d835","unstructured":"yes","targets":["method_result:resolve#/methods/resolve/returns/properties/package_details/items"]},
"group#1803487cdd68de9840b1b47b2949c998a1d3a3752199bbd20b97f6178804333b":{"direct_pii":"unresolved","domain":"software","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"container","source_fingerprint":"1803487cdd68de9840b1b47b2949c998a1d3a3752199bbd20b97f6178804333b","unstructured":"yes","targets":["method_result:resolve#/methods/resolve/returns/properties/packages"]},
"group#972f57b6d12973541146d834f804606b4ed55370ee580c86aa7179be9c082cba":{"direct_pii":"unresolved","domain":"software","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"972f57b6d12973541146d834f804606b4ed55370ee580c86aa7179be9c082cba","unstructured":"yes","targets":["method_result:resolve#/methods/resolve/returns/properties/packages/items"]},
"group#47a852740c706792040e26ed7a4b749a156d5083d7ab5a8ffbea4f02a240dfdb":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"47a852740c706792040e26ed7a4b749a156d5083d7ab5a8ffbea4f02a240dfdb","unstructured":"no","targets":["method_result:resolve#/methods/resolve/returns/properties/runtime_ms"]},
"group#92667d948d88acc643a7f12f67618fe934bbad1c01135981f6fdab5c343ae2dc":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"92667d948d88acc643a7f12f67618fe934bbad1c01135981f6fdab5c343ae2dc","unstructured":"yes","targets":["method_result:resolve#/methods/resolve/returns/properties/transaction"]},
"group#81cfdc13c031d7ab6ea150d8c7a4e2298673b22b52c04ab9fac1adeb38f157c1":{"direct_pii":"unresolved","domain":"software","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"container","source_fingerprint":"81cfdc13c031d7ab6ea150d8c7a4e2298673b22b52c04ab9fac1adeb38f157c1","unstructured":"yes","targets":["method_input:search_names#/methods/search_names/args"]},
"group#5e34404328ee1cfe3830aa1dc4fdaea9794cf1d3e867980a68cc3d76008043b9":{"direct_pii":"unresolved","domain":"software","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"5e34404328ee1cfe3830aa1dc4fdaea9794cf1d3e867980a68cc3d76008043b9","unstructured":"no","targets":["method_input:search_names#/methods/search_names/args/properties/filter"]},
"group#69cfb8b61afe38b5fd41e0ebfd086aba4901fd7ecd79ef56b13a2a3b228b0956":{"direct_pii":"unresolved","domain":"software","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"69cfb8b61afe38b5fd41e0ebfd086aba4901fd7ecd79ef56b13a2a3b228b0956","unstructured":"yes","targets":["method_input:search_names#/methods/search_names/args/properties/values"]},
"group#f35da16dc2df40674404dfa8b3a2efc729c4b006b44e572d0ff495f20d177c0b":{"direct_pii":"unresolved","domain":"software","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"f35da16dc2df40674404dfa8b3a2efc729c4b006b44e572d0ff495f20d177c0b","unstructured":"yes","targets":["method_input:search_names#/methods/search_names/args/properties/values/items"]},
"group#05b8efa793705b044109b2e5f8b6af1ab534816609893bced5f02e801eaeac29":{"direct_pii":"unresolved","domain":"software","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"container","source_fingerprint":"05b8efa793705b044109b2e5f8b6af1ab534816609893bced5f02e801eaeac29","unstructured":"yes","targets":["method_result:search_names#/methods/search_names/returns"]},
"group#6100b24bebf056bc2ee257caecbb2389888de2270d1833537ed83189bc0b4cb5":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"outcome","source_fingerprint":"6100b24bebf056bc2ee257caecbb2389888de2270d1833537ed83189bc0b4cb5","unstructured":"no","targets":["method_result:search_names#/methods/search_names/returns/properties/exit_code"]},
"group#a54ee7ee1ab75a888ead92d974c44471ea3342fca6599657963b30702a470b20":{"direct_pii":"unresolved","domain":"software","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"container","source_fingerprint":"a54ee7ee1ab75a888ead92d974c44471ea3342fca6599657963b30702a470b20","unstructured":"yes","targets":["method_result:search_names#/methods/search_names/returns/properties/package_details"]},
"group#a68ec411499e785a87c194f25cd3c9b4ea25a8047567547072ea23e45aa7c7fb":{"direct_pii":"unresolved","domain":"software","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"a68ec411499e785a87c194f25cd3c9b4ea25a8047567547072ea23e45aa7c7fb","unstructured":"yes","targets":["method_result:search_names#/methods/search_names/returns/properties/package_details/items"]},
"group#1d37d9e46df30bf5d9c1a1baffe296ecf11ab848d87758cb85ea996328b759f2":{"direct_pii":"unresolved","domain":"software","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"container","source_fingerprint":"1d37d9e46df30bf5d9c1a1baffe296ecf11ab848d87758cb85ea996328b759f2","unstructured":"yes","targets":["method_result:search_names#/methods/search_names/returns/properties/packages"]},
"group#f8e741040b75c8c817202604c160cb14d3a7391949d1c6fff661f465eacc497d":{"direct_pii":"unresolved","domain":"software","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"f8e741040b75c8c817202604c160cb14d3a7391949d1c6fff661f465eacc497d","unstructured":"yes","targets":["method_result:search_names#/methods/search_names/returns/properties/packages/items"]},
"group#f03b271259a03f527cb27ced33a47c458c1220ef390faf6f43d0334d7e0dc800":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"measurement","source_fingerprint":"f03b271259a03f527cb27ced33a47c458c1220ef390faf6f43d0334d7e0dc800","unstructured":"no","targets":["method_result:search_names#/methods/search_names/returns/properties/runtime_ms"]},
"group#d847693afdd45fbef7a1d417b33b3f980e454d68e2beb404fee0257b086d199b":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"d847693afdd45fbef7a1d417b33b3f980e454d68e2beb404fee0257b086d199b","unstructured":"yes","targets":["method_result:search_names#/methods/search_names/returns/properties/transaction"]},
"group#439435b1a6838ebbeed513d537d4293d809a919ee6b64e01908ed111cfe1f16f":{"direct_pii":"unresolved","domain":"software","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"container","source_fingerprint":"439435b1a6838ebbeed513d537d4293d809a919ee6b64e01908ed111cfe1f16f","unstructured":"yes","targets":["method_input:update_packages#/methods/update_packages/args"]},
"group#df2eb6698a9d02cd3d5cb13c2fcf2196b6b7f87b323929e01d58d359f50e5734":{"direct_pii":"unresolved","domain":"software","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"df2eb6698a9d02cd3d5cb13c2fcf2196b6b7f87b323929e01d58d359f50e5734","unstructured":"yes","targets":["method_input:update_packages#/methods/update_packages/args/properties/package_ids"]},
"group#81d6f7a8fcec15067d486298e5038fd8b005670e762268b795f0fe31081a9fe7":{"direct_pii":"unresolved","domain":"software","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"81d6f7a8fcec15067d486298e5038fd8b005670e762268b795f0fe31081a9fe7","unstructured":"yes","targets":["method_input:update_packages#/methods/update_packages/args/properties/package_ids/items"]},
"group#253dc68fe86caaf75257e789a32dba910aaed6cc1874dc117b02ed33eb265f65":{"direct_pii":"unresolved","domain":"software","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"configuration","source_fingerprint":"253dc68fe86caaf75257e789a32dba910aaed6cc1874dc117b02ed33eb265f65","unstructured":"no","targets":["method_input:update_packages#/methods/update_packages/args/properties/transaction_flags"]},
"group#49e40647ac2783ec19c83af797728c59ad18a01c2fd7bd4e5d464715f9666d78":{"direct_pii":"unresolved","domain":"software","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"container","source_fingerprint":"49e40647ac2783ec19c83af797728c59ad18a01c2fd7bd4e5d464715f9666d78","unstructured":"yes","targets":["method_result:update_packages#/methods/update_packages/returns"]},
"group#d95f58fa7b830de11ab4053fe7edf5fa20cba7b4b142310bc5ed9b75fc32522d":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"outcome","source_fingerprint":"d95f58fa7b830de11ab4053fe7edf5fa20cba7b4b142310bc5ed9b75fc32522d","unstructured":"no","targets":["method_result:update_packages#/methods/update_packages/returns/properties/exit_code"]},
"group#6270db74124ef725aacd79de46b5ab57baed70a843a0bc38ec03777185cb2b6b":{"direct_pii":"unresolved","domain":"software","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"6270db74124ef725aacd79de46b5ab57baed70a843a0bc38ec03777185cb2b6b","unstructured":"yes","targets":["method_result:update_packages#/methods/update_packages/returns/properties/package_details"]},
"group#d2d075a2002904ab041452ec24fa7048ee1a629526cddb3f2c8d7709ef2f40be":{"direct_pii":"unresolved","domain":"software","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"d2d075a2002904ab041452ec24fa7048ee1a629526cddb3f2c8d7709ef2f40be","unstructured":"yes","targets":["method_result:update_packages#/methods/update_packages/returns/properties/package_details/items"]},
"group#a3c01c4778a7646f7397fc426bea91235318e7475c4cbde233e3f98957aa466f":{"direct_pii":"no","domain":"software","evidence":[{"chunk_id":"chk_ver_1b13b976f8a7fa5a91d8ad04_structured-v2_12363","chunk_sha256":"b914f0509ad016a78772c6302329441379773be370e64e7305855bc4579db461","source_sha256":"64ca6b4161de51ab6af098a7d101d326f14c95e1abf721396cd8a049e8115eeb","source_uri":"https://raw.githubusercontent.com/usnistgov/oscal-content/refs/tags/v1.6.0/nist.gov/SP800-53/rev5/json/NIST_SP-800-53_rev5_catalog.json","version_id":"ver_1b13b976f8a7fa5a91d8ad04"}],"evidence_sufficient":"yes","linkable_pii":"no","model":"jev-1.16.0","proprietary_ip":"no","restricted":"no","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"no","semantic_role":"unresolved","source_fingerprint":"a3c01c4778a7646f7397fc426bea91235318e7475c4cbde233e3f98957aa466f","unstructured":"yes","targets":["method_result:update_packages#/methods/update_packages/returns/properties/packages"]},
"group#983d68ae3b3e997e3504a799f735084b7a72ac6d35dc63604cfbe82f2c857f6b":{"direct_pii":"unresolved","domain":"software","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"983d68ae3b3e997e3504a799f735084b7a72ac6d35dc63604cfbe82f2c857f6b","unstructured":"yes","targets":["method_result:update_packages#/methods/update_packages/returns/properties/packages/items"]},
"group#1f22939faa6327c884a569aa428a2b1d01c9602830bcb1eba24aec7a1c35804a":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"1f22939faa6327c884a569aa428a2b1d01c9602830bcb1eba24aec7a1c35804a","unstructured":"no","targets":["method_result:update_packages#/methods/update_packages/returns/properties/runtime_ms"]},
"group#1e561cdbfc562c4e63fa80244caa1e3b4c2cd22e7eba9b4f68bd91e141b3501d":{"direct_pii":"unresolved","domain":"software","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"1e561cdbfc562c4e63fa80244caa1e3b4c2cd22e7eba9b4f68bd91e141b3501d","unstructured":"yes","targets":["method_result:update_packages#/methods/update_packages/returns/properties/transaction"]}
}"####,
    }
}
// End source-owned Jev field context.
