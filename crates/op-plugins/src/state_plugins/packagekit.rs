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
    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"software","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":370,"context":"infrastructure","ip":[0,1000],"pii":[10,990]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"e6964198082918a6d2d39d9bc77ac887a25368585e3d91be18f548a2a6ac4a42","st":[19,590,3],"unstructured":"no","semantic_type_hint":"unknown"} */ /// PkInfoEnum value supplied by the Package signal.
    pub info: u32,
    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"software","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":540,"context":"infrastructure","ip":[10,990],"pii":[20,990]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"f85b9046e7011e18384b599300148dd458b62e801c059c0978be132353bde3ef","st":[57,850,3],"unstructured":"yes","semantic_type_hint":"resource_identifier"} */ pub package_id: String,
    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"software","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":580,"context":"infrastructure","ip":[10,990],"pii":[60,940]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"content","source_fingerprint":"0c1e2f5066fbc6219ac68ae930d13dce26e9ca0f2eaeac92b333ca0338c9ffed","st":[14,630,3],"unstructured":"yes","semantic_type_hint":"unknown"} */ pub summary: String,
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
"group#e6964198082918a6d2d39d9bc77ac887a25368585e3d91be18f548a2a6ac4a42":{"direct_pii":"unresolved","domain":"software","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":370,"context":"infrastructure","ip":[0,1000],"pii":[10,990]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"e6964198082918a6d2d39d9bc77ac887a25368585e3d91be18f548a2a6ac4a42","st":[19,590,3],"unstructured":"no","targets":["method_result:get_updates#/methods/get_updates/returns/$defs/PackageKitPackage/properties/info","method_result:install_packages#/methods/install_packages/returns/$defs/PackageKitPackage/properties/info","method_result:remove_packages#/methods/remove_packages/returns/$defs/PackageKitPackage/properties/info","method_result:resolve#/methods/resolve/returns/$defs/PackageKitPackage/properties/info","method_result:search_names#/methods/search_names/returns/$defs/PackageKitPackage/properties/info","method_result:update_packages#/methods/update_packages/returns/$defs/PackageKitPackage/properties/info"]},
"group#f85b9046e7011e18384b599300148dd458b62e801c059c0978be132353bde3ef":{"direct_pii":"unresolved","domain":"software","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":540,"context":"infrastructure","ip":[10,990],"pii":[20,990]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"f85b9046e7011e18384b599300148dd458b62e801c059c0978be132353bde3ef","st":[57,850,3],"unstructured":"yes","targets":["method_result:get_updates#/methods/get_updates/returns/$defs/PackageKitPackage/properties/package_id","method_result:install_packages#/methods/install_packages/returns/$defs/PackageKitPackage/properties/package_id","method_result:remove_packages#/methods/remove_packages/returns/$defs/PackageKitPackage/properties/package_id","method_result:resolve#/methods/resolve/returns/$defs/PackageKitPackage/properties/package_id","method_result:search_names#/methods/search_names/returns/$defs/PackageKitPackage/properties/package_id","method_result:update_packages#/methods/update_packages/returns/$defs/PackageKitPackage/properties/package_id"]},
"group#0c1e2f5066fbc6219ac68ae930d13dce26e9ca0f2eaeac92b333ca0338c9ffed":{"direct_pii":"unresolved","domain":"software","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":580,"context":"infrastructure","ip":[10,990],"pii":[60,940]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"content","source_fingerprint":"0c1e2f5066fbc6219ac68ae930d13dce26e9ca0f2eaeac92b333ca0338c9ffed","st":[14,630,3],"unstructured":"yes","targets":["method_result:get_updates#/methods/get_updates/returns/$defs/PackageKitPackage/properties/summary","method_result:install_packages#/methods/install_packages/returns/$defs/PackageKitPackage/properties/summary","method_result:remove_packages#/methods/remove_packages/returns/$defs/PackageKitPackage/properties/summary","method_result:resolve#/methods/resolve/returns/$defs/PackageKitPackage/properties/summary","method_result:search_names#/methods/search_names/returns/$defs/PackageKitPackage/properties/summary","method_result:update_packages#/methods/update_packages/returns/$defs/PackageKitPackage/properties/summary"]},
"group#da646e158389d0429fefd230f0b7f3c40b91f489ccbd449d80dc535bc51b6fff":{"direct_pii":"unresolved","domain":"software","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":440,"context":"code_schema","ip":[0,1000],"pii":[20,990]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"configuration","source_fingerprint":"da646e158389d0429fefd230f0b7f3c40b91f489ccbd449d80dc535bc51b6fff","st":[76,960,1],"unstructured":"no","targets":["state#/fields/version"]},
"group#5e25c1b0b025ca97618389d45affdc61c77b5c251180b1b947301eea0d59dc20":{"direct_pii":"unresolved","domain":"software","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":390,"context":"code_schema","ip":[20,990],"pii":[20,980]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"5e25c1b0b025ca97618389d45affdc61c77b5c251180b1b947301eea0d59dc20","st":[35,950,3],"unstructured":"yes","targets":["state#/fields/packages"]},
"group#7810fef0ad6866f179d3d57c6ac1637f90de862c37fca8a5d426cd5dc2fd8bf0":{"direct_pii":"unresolved","domain":"software","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":380,"context":"code_schema","ip":[10,990],"pii":[30,980]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"container","source_fingerprint":"7810fef0ad6866f179d3d57c6ac1637f90de862c37fca8a5d426cd5dc2fd8bf0","st":[65,1000,2],"unstructured":"yes","targets":["method_input:get_updates#/methods/get_updates/args"]},
"group#8d80ede701c9d2fd406c90e2b00339aaff9929a72800a0f4c24be304cca24e88":{"direct_pii":"unresolved","domain":"software","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":420,"context":"code_schema","ip":[0,1000],"pii":[20,980]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"8d80ede701c9d2fd406c90e2b00339aaff9929a72800a0f4c24be304cca24e88","st":[30,970,3],"unstructured":"no","targets":["method_input:get_updates#/methods/get_updates/args/properties/filter"]},
"group#6ef49c42aa769d10095b18fccbd2e6a77882d9d63e0523f784f8d081841e9ecc":{"direct_pii":"unresolved","domain":"software","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":440,"context":"code_schema","ip":[10,990],"pii":[50,950]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"container","source_fingerprint":"6ef49c42aa769d10095b18fccbd2e6a77882d9d63e0523f784f8d081841e9ecc","st":[65,1000,2],"unstructured":"yes","targets":["method_result:get_updates#/methods/get_updates/returns"]},
"group#14cbb7e6619e49067f97c23bb370e74c3363f8577100e1c25d58b9ba04fcce94":{"direct_pii":"unresolved","domain":"software","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":800,"context":"code_schema","ip":[10,990],"pii":[40,960]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"container","source_fingerprint":"14cbb7e6619e49067f97c23bb370e74c3363f8577100e1c25d58b9ba04fcce94","st":[65,850,3],"unstructured":"yes","targets":["method_result:get_updates#/methods/get_updates/returns/$defs/PackageKitPackage","method_result:install_packages#/methods/install_packages/returns/$defs/PackageKitPackage","method_result:remove_packages#/methods/remove_packages/returns/$defs/PackageKitPackage","method_result:resolve#/methods/resolve/returns/$defs/PackageKitPackage","method_result:search_names#/methods/search_names/returns/$defs/PackageKitPackage","method_result:update_packages#/methods/update_packages/returns/$defs/PackageKitPackage"]},
"group#aa1890d844dd61965977d2510fce58d996f9fedbaf024f6480ca0c0080fbee6a":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":230,"context":"workflow_operation","ip":[0,1000],"pii":[10,990]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"outcome","source_fingerprint":"aa1890d844dd61965977d2510fce58d996f9fedbaf024f6480ca0c0080fbee6a","st":[30,760,3],"unstructured":"no","targets":["method_result:get_updates#/methods/get_updates/returns/properties/exit_code"]},
"group#4b8a0d5e1520da274062ea3620e65148fb135d5bdfbdfefef6a3b0667d1e5b0d":{"direct_pii":"unresolved","domain":"software","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":370,"context":"infrastructure","ip":[10,990],"pii":[30,970]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"container","source_fingerprint":"4b8a0d5e1520da274062ea3620e65148fb135d5bdfbdfefef6a3b0667d1e5b0d","st":[3,980,3],"unstructured":"yes","targets":["method_result:get_updates#/methods/get_updates/returns/properties/package_details"]},
"group#a55ad117f05bfed81652800d8f8afb1b53441f6d8bc335ed5ee7e6d7cc7058f4":{"direct_pii":"unresolved","domain":"software","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":430,"context":"code_schema","ip":[20,980],"pii":[40,970]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"container","source_fingerprint":"a55ad117f05bfed81652800d8f8afb1b53441f6d8bc335ed5ee7e6d7cc7058f4","st":[59,1000,2],"unstructured":"yes","targets":["method_result:get_updates#/methods/get_updates/returns/properties/package_details/items"]},
"group#d26b48a117f015440237a4eb8192284f905a0b92b35011d19abc3f98b04f6d77":{"direct_pii":"no","domain":"software","evidence":[{"chunk_id":"chk_ver_c851124f849a522916a7f201_structured-v2_3883","chunk_sha256":"f25aaadef63428eed15302e29875ec464117615dfff0cbc9b58f990f2d5c2469","source_sha256":"776a001751702915972260dfd9fdf47681e1aba7d6f40658386c338a4158f909","source_uri":"https://raw.githubusercontent.com/usnistgov/oscal-content/refs/tags/v1.6.0/nist.gov/SP800-53/rev4/json/NIST_SP-800-53_rev4_MODERATE-baseline-resolved-profile_catalog.json","version_id":"ver_c851124f849a522916a7f201"}],"evidence_sufficient":"yes","linkable_pii":"no","model":"jev-1.16.0","proprietary_ip":"no","restricted":"no","review_required":true,"routing":{"confidence":310,"context":"code_schema"},"rubric":"field-context-grounded-v3-shared","secret":"no","semantic_role":"unresolved","source_fingerprint":"d26b48a117f015440237a4eb8192284f905a0b92b35011d19abc3f98b04f6d77","st":[3,990,3],"unstructured":"yes","targets":["method_result:get_updates#/methods/get_updates/returns/properties/packages"]},
"group#6b848f0a93ff515a200fa585c51951bb2ed6a9ba436d59829480fbf34138ea5e":{"direct_pii":"unresolved","domain":"software","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":420,"context":"infrastructure","ip":[10,990],"pii":[20,990]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"6b848f0a93ff515a200fa585c51951bb2ed6a9ba436d59829480fbf34138ea5e","st":[66,430,3],"unstructured":"yes","targets":["method_result:get_updates#/methods/get_updates/returns/properties/packages/items"]},
"group#2a1b896c0931877ef82aab27ac17238649d67100494235aa4a0f9975dfbe7e62":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":200,"context":"code_schema","ip":[0,1000],"pii":[20,990]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"2a1b896c0931877ef82aab27ac17238649d67100494235aa4a0f9975dfbe7e62","st":[17,940,3],"unstructured":"no","targets":["method_result:get_updates#/methods/get_updates/returns/properties/runtime_ms"]},
"group#964edbeed809da7c852b5ea80f0496055868549738fabc2dbd968ce2c98ce3f7":{"direct_pii":"unresolved","domain":"software","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":330,"context":"code_schema","ip":[10,1000],"pii":[40,960]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"964edbeed809da7c852b5ea80f0496055868549738fabc2dbd968ce2c98ce3f7","st":[24,390,3],"unstructured":"yes","targets":["method_result:get_updates#/methods/get_updates/returns/properties/transaction"]},
"group#4fe358acedbb49560ae1ba74d0242d735f7afd56f2111fd8e7628c0a4959c230":{"direct_pii":"unresolved","domain":"software","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":460,"context":"code_schema","ip":[10,990],"pii":[30,970]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"container","source_fingerprint":"4fe358acedbb49560ae1ba74d0242d735f7afd56f2111fd8e7628c0a4959c230","st":[65,1000,2],"unstructured":"yes","targets":["method_input:install_packages#/methods/install_packages/args"]},
"group#9c75d33f53c520e0c0248e2abd33bce707174ee8a99379dab514e6e2e7b3fb65":{"direct_pii":"no","domain":"software","evidence":[{"chunk_id":"chk_ver_fe7910351279eba25ff49be3_structured-v2_938","chunk_sha256":"d64dbd1d1c9fc38297cfa18071d0ce0dcf5ac8cdb924b54fb425ce48b6c758b8","source_sha256":"1399db7af250941149d22c3d7070d7e5cc0d52c49a6d71ca17e2ea2f8539b3c3","source_uri":"https://raw.githubusercontent.com/usnistgov/oscal-content/refs/tags/v1.6.0/nist.gov/SP800-53/rev5/json/NIST_SP-800-53_rev5_LOW-baseline-resolved-profile_catalog.json","version_id":"ver_fe7910351279eba25ff49be3"}],"evidence_sufficient":"yes","linkable_pii":"no","model":"jev-1.16.0","proprietary_ip":"no","restricted":"no","review_required":true,"routing":{"confidence":310,"context":"infrastructure"},"rubric":"field-context-grounded-v3-shared","secret":"no","semantic_role":"unresolved","source_fingerprint":"9c75d33f53c520e0c0248e2abd33bce707174ee8a99379dab514e6e2e7b3fb65","st":[3,950,3],"unstructured":"yes","targets":["method_input:install_packages#/methods/install_packages/args/properties/package_ids"]},
"group#8854e3c027088db77096b5834c1b70c1de33ab25902202d528be1765c6abc3fa":{"direct_pii":"unresolved","domain":"software","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":230,"context":"code_schema","ip":[10,990],"pii":[20,990]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"8854e3c027088db77096b5834c1b70c1de33ab25902202d528be1765c6abc3fa","st":[57,790,3],"unstructured":"yes","targets":["method_input:install_packages#/methods/install_packages/args/properties/package_ids/items"]},
"group#43f7ebec1135ada1c983b332826b0f75367be19709c2fa777c790ffc3cbb3f3e":{"direct_pii":"unresolved","domain":"software","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":390,"context":"code_schema","ip":[10,1000],"pii":[10,990]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"configuration","source_fingerprint":"43f7ebec1135ada1c983b332826b0f75367be19709c2fa777c790ffc3cbb3f3e","st":[30,960,3],"unstructured":"no","targets":["method_input:install_packages#/methods/install_packages/args/properties/transaction_flags"]},
"group#79535f33743af67fb8c462c27405b77293b1b81a9db56ca6a7a0f591b90ce8d0":{"direct_pii":"unresolved","domain":"software","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":440,"context":"code_schema","ip":[20,990],"pii":[60,950]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"container","source_fingerprint":"79535f33743af67fb8c462c27405b77293b1b81a9db56ca6a7a0f591b90ce8d0","st":[65,1000,2],"unstructured":"yes","targets":["method_result:install_packages#/methods/install_packages/returns"]},
"group#30000abf30481f88dd0bf4a3ee707a27b4e93718666387ada282a6a4f5221716":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":270,"context":"code_schema","ip":[0,1000],"pii":[20,990]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"outcome","source_fingerprint":"30000abf30481f88dd0bf4a3ee707a27b4e93718666387ada282a6a4f5221716","st":[30,780,3],"unstructured":"no","targets":["method_result:install_packages#/methods/install_packages/returns/properties/exit_code"]},
"group#1fbc01e797aed10a490cd3701b6ca22e56036d34a8756aaec2829103a54b3f20":{"direct_pii":"unresolved","domain":"software","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":400,"context":"code_schema","ip":[20,990],"pii":[50,950]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"1fbc01e797aed10a490cd3701b6ca22e56036d34a8756aaec2829103a54b3f20","st":[3,980,3],"unstructured":"yes","targets":["method_result:install_packages#/methods/install_packages/returns/properties/package_details"]},
"group#5891e3bec001aef5f2885dcde0070f4132e2cb1c7063c787f01dea794d9769c7":{"direct_pii":"unresolved","domain":"software","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":440,"context":"infrastructure","ip":[20,990],"pii":[80,930]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"5891e3bec001aef5f2885dcde0070f4132e2cb1c7063c787f01dea794d9769c7","st":[59,1000,2],"unstructured":"yes","targets":["method_result:install_packages#/methods/install_packages/returns/properties/package_details/items"]},
"group#a4373bf1bdf5d7f0768df23bed5e13a62bb69535996e3c692a13429a6445a2a2":{"direct_pii":"unresolved","domain":"software","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":380,"context":"code_schema","ip":[10,990],"pii":[20,980]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"container","source_fingerprint":"a4373bf1bdf5d7f0768df23bed5e13a62bb69535996e3c692a13429a6445a2a2","st":[3,980,3],"unstructured":"yes","targets":["method_result:install_packages#/methods/install_packages/returns/properties/packages"]},
"group#819d5bc7b672dc35579ebffb55dc0e061784055989e3dc77e02b309e9faa518f":{"direct_pii":"unresolved","domain":"software","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":330,"context":"infrastructure","ip":[10,990],"pii":[20,990]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"819d5bc7b672dc35579ebffb55dc0e061784055989e3dc77e02b309e9faa518f","st":[66,460,3],"unstructured":"yes","targets":["method_result:install_packages#/methods/install_packages/returns/properties/packages/items"]},
"group#bdfc2ea3ade3f4a2f0c3b2061effd658d2d5e774cbf054cccbd9924ad12bf967":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":190,"context":"structural_metadata","ip":[0,1000],"pii":[10,990]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"bdfc2ea3ade3f4a2f0c3b2061effd658d2d5e774cbf054cccbd9924ad12bf967","st":[17,940,3],"unstructured":"no","targets":["method_result:install_packages#/methods/install_packages/returns/properties/runtime_ms"]},
"group#54ba4f76e4a249fa409211ecab3f1a82babb21e5d066bfea5b4546501f4e0c2e":{"direct_pii":"unresolved","domain":"software","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":210,"context":"code_schema","ip":[10,990],"pii":[40,960]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"54ba4f76e4a249fa409211ecab3f1a82babb21e5d066bfea5b4546501f4e0c2e","st":[24,460,3],"unstructured":"yes","targets":["method_result:install_packages#/methods/install_packages/returns/properties/transaction"]},
"group#7797284da715ef5b575bab54f08356a6031051d5e3ea5d44e3095b5410f329ae":{"direct_pii":"unresolved","domain":"software","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":420,"context":"code_schema","ip":[10,990],"pii":[20,990]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"container","source_fingerprint":"7797284da715ef5b575bab54f08356a6031051d5e3ea5d44e3095b5410f329ae","st":[65,1000,2],"unstructured":"yes","targets":["method_input:remove_packages#/methods/remove_packages/args"]},
"group#05d74255825688e82924e8b7d47efa5d3a874d1547e3887c187f2636c604fdcd":{"direct_pii":"unresolved","domain":"software","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":380,"context":"code_schema","ip":[0,1000],"pii":[10,1000]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"05d74255825688e82924e8b7d47efa5d3a874d1547e3887c187f2636c604fdcd","st":[1,1000,3],"unstructured":"no","targets":["method_input:remove_packages#/methods/remove_packages/args/properties/allow_deps"]},
"group#17c0e6a09a57a609c633cbd16857ec34ea8b1db6043ef32c8ae2f66c9d364a8f":{"direct_pii":"unresolved","domain":"software","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":440,"context":"code_schema","ip":[0,1000],"pii":[10,990]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"17c0e6a09a57a609c633cbd16857ec34ea8b1db6043ef32c8ae2f66c9d364a8f","st":[1,1000,3],"unstructured":"no","targets":["method_input:remove_packages#/methods/remove_packages/args/properties/autoremove"]},
"group#58f036936c95d5f26f63f045e1f099f832e2f819244e31cc1d66ab3275e3e280":{"direct_pii":"no","domain":"software","evidence":[{"chunk_id":"chk_ver_253e1c534eadebef74e71a75_structured-v2_8824","chunk_sha256":"5d069edef7768bd80e7789a7401ac0cea6b9f96f8acadd91ea92898e941a350c","source_sha256":"d387f35fdfd8e7dae996ca345fbc2e21807ec131df29502279a95ec2c66bac24","source_uri":"https://raw.githubusercontent.com/usnistgov/oscal-content/v1.0.0/nist.gov/SP800-53/rev4/json/NIST_SP-800-53_rev4_catalog.json","version_id":"ver_253e1c534eadebef74e71a75"}],"evidence_sufficient":"yes","linkable_pii":"no","model":"jev-1.16.0","proprietary_ip":"no","restricted":"no","review_required":true,"routing":{"confidence":430,"context":"code_schema"},"rubric":"field-context-grounded-v3-shared","secret":"no","semantic_role":"unresolved","source_fingerprint":"58f036936c95d5f26f63f045e1f099f832e2f819244e31cc1d66ab3275e3e280","st":[3,850,3],"unstructured":"yes","targets":["method_input:remove_packages#/methods/remove_packages/args/properties/package_ids"]},
"group#c5b9b9782b365aded4c0ee84c3a3e7afdadf7dd05b6d8fc58a60e1ee119fec03":{"direct_pii":"no","domain":"software","evidence":[{"chunk_id":"chk_ver_253e1c534eadebef74e71a75_structured-v2_8824","chunk_sha256":"5d069edef7768bd80e7789a7401ac0cea6b9f96f8acadd91ea92898e941a350c","source_sha256":"d387f35fdfd8e7dae996ca345fbc2e21807ec131df29502279a95ec2c66bac24","source_uri":"https://raw.githubusercontent.com/usnistgov/oscal-content/v1.0.0/nist.gov/SP800-53/rev4/json/NIST_SP-800-53_rev4_catalog.json","version_id":"ver_253e1c534eadebef74e71a75"}],"evidence_sufficient":"yes","linkable_pii":"no","model":"jev-1.16.0","proprietary_ip":"no","restricted":"no","review_required":true,"routing":{"confidence":380,"context":"infrastructure"},"rubric":"field-context-grounded-v3-shared","secret":"no","semantic_role":"unresolved","source_fingerprint":"c5b9b9782b365aded4c0ee84c3a3e7afdadf7dd05b6d8fc58a60e1ee119fec03","st":[57,780,3],"unstructured":"yes","targets":["method_input:remove_packages#/methods/remove_packages/args/properties/package_ids/items"]},
"group#8b4b506ae031973e97f4a9c5d235ecee68b231b56c991ba7e7d5f98be3f6bace":{"direct_pii":"unresolved","domain":"software","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":460,"context":"code_schema","ip":[0,1000],"pii":[10,990]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"8b4b506ae031973e97f4a9c5d235ecee68b231b56c991ba7e7d5f98be3f6bace","st":[30,980,3],"unstructured":"no","targets":["method_input:remove_packages#/methods/remove_packages/args/properties/transaction_flags"]},
"group#dc99e4cfc682a23981ad4f0dea88103718587bb5a94e9161812078523f79029d":{"direct_pii":"unresolved","domain":"software","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":520,"context":"code_schema","ip":[10,990],"pii":[50,950]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"container","source_fingerprint":"dc99e4cfc682a23981ad4f0dea88103718587bb5a94e9161812078523f79029d","st":[65,1000,2],"unstructured":"yes","targets":["method_result:remove_packages#/methods/remove_packages/returns"]},
"group#7f970385babd1658ae08b55992d003dff65bbbd755f10469fe57a37895d739dc":{"direct_pii":"unresolved","domain":"software","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":300,"context":"code_schema","ip":[0,1000],"pii":[10,990]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"outcome","source_fingerprint":"7f970385babd1658ae08b55992d003dff65bbbd755f10469fe57a37895d739dc","st":[30,710,3],"unstructured":"no","targets":["method_result:remove_packages#/methods/remove_packages/returns/properties/exit_code"]},
"group#976627cb67cd299a4a1565e604dda95f53019e9b6bc7de3d582822c80e365d9b":{"direct_pii":"unresolved","domain":"software","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":410,"context":"code_schema","ip":[10,990],"pii":[40,960]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"976627cb67cd299a4a1565e604dda95f53019e9b6bc7de3d582822c80e365d9b","st":[3,980,3],"unstructured":"yes","targets":["method_result:remove_packages#/methods/remove_packages/returns/properties/package_details"]},
"group#4a3abfd66f7e0a8c67a1d12e7d04f0a32744343f664e3fc05083973afcc0b30b":{"direct_pii":"unresolved","domain":"software","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":390,"context":"infrastructure","ip":[20,990],"pii":[40,970]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"4a3abfd66f7e0a8c67a1d12e7d04f0a32744343f664e3fc05083973afcc0b30b","st":[59,1000,2],"unstructured":"yes","targets":["method_result:remove_packages#/methods/remove_packages/returns/properties/package_details/items"]},
"group#a0017c6d88f8c7aa5c34a2abecdf379718c3b740c56cf70aa33ba64519f601df":{"direct_pii":"no","domain":"software","evidence":[{"chunk_id":"chk_ver_1b13b976f8a7fa5a91d8ad04_structured-v2_12365","chunk_sha256":"46fda2d931ef6c005aefb6df715761abe6e51ab6f49b5e95c141e8f86f929c16","source_sha256":"64ca6b4161de51ab6af098a7d101d326f14c95e1abf721396cd8a049e8115eeb","source_uri":"https://raw.githubusercontent.com/usnistgov/oscal-content/refs/tags/v1.6.0/nist.gov/SP800-53/rev5/json/NIST_SP-800-53_rev5_catalog.json","version_id":"ver_1b13b976f8a7fa5a91d8ad04"}],"evidence_sufficient":"yes","linkable_pii":"no","model":"jev-1.16.0","proprietary_ip":"no","restricted":"no","review_required":true,"routing":{"confidence":380,"context":"infrastructure"},"rubric":"field-context-grounded-v3-shared","secret":"no","semantic_role":"unresolved","source_fingerprint":"a0017c6d88f8c7aa5c34a2abecdf379718c3b740c56cf70aa33ba64519f601df","st":[3,990,3],"unstructured":"yes","targets":["method_result:remove_packages#/methods/remove_packages/returns/properties/packages"]},
"group#2340d8f1755b99f29dd58404ba4b14af937f99822a157878ab3abdd30043bd4a":{"direct_pii":"no","domain":"software","evidence":[{"chunk_id":"chk_ver_1b13b976f8a7fa5a91d8ad04_structured-v2_12365","chunk_sha256":"46fda2d931ef6c005aefb6df715761abe6e51ab6f49b5e95c141e8f86f929c16","source_sha256":"64ca6b4161de51ab6af098a7d101d326f14c95e1abf721396cd8a049e8115eeb","source_uri":"https://raw.githubusercontent.com/usnistgov/oscal-content/refs/tags/v1.6.0/nist.gov/SP800-53/rev5/json/NIST_SP-800-53_rev5_catalog.json","version_id":"ver_1b13b976f8a7fa5a91d8ad04"}],"evidence_sufficient":"yes","linkable_pii":"no","model":"jev-1.16.0","proprietary_ip":"no","restricted":"no","review_required":true,"routing":{"confidence":360,"context":"infrastructure"},"rubric":"field-context-grounded-v3-shared","secret":"no","semantic_role":"unresolved","source_fingerprint":"2340d8f1755b99f29dd58404ba4b14af937f99822a157878ab3abdd30043bd4a","st":[57,500,3],"unstructured":"yes","targets":["method_result:remove_packages#/methods/remove_packages/returns/properties/packages/items"]},
"group#c91c298a7adc5664e021cd6c7530d57ca3813975f596dcb125554fbe9065960b":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":290,"context":"code_schema","ip":[0,1000],"pii":[10,990]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"c91c298a7adc5664e021cd6c7530d57ca3813975f596dcb125554fbe9065960b","st":[17,870,3],"unstructured":"no","targets":["method_result:remove_packages#/methods/remove_packages/returns/properties/runtime_ms"]},
"group#ecf98ce71ece6990a04307aa40876a64a714248e9d52a294d0173ade6fa6cbcb":{"direct_pii":"unresolved","domain":"software","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":270,"context":"workflow_operation","ip":[10,990],"pii":[40,960]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"ecf98ce71ece6990a04307aa40876a64a714248e9d52a294d0173ade6fa6cbcb","st":[24,590,3],"unstructured":"yes","targets":["method_result:remove_packages#/methods/remove_packages/returns/properties/transaction"]},
"group#7825c2e381ef94e8a6011eb413bfeadbc0ea2312a454d0f3ae29b3ab0dd561ca":{"direct_pii":"unresolved","domain":"software","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":470,"context":"code_schema","ip":[10,990],"pii":[30,970]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"container","source_fingerprint":"7825c2e381ef94e8a6011eb413bfeadbc0ea2312a454d0f3ae29b3ab0dd561ca","st":[65,1000,2],"unstructured":"yes","targets":["method_input:resolve#/methods/resolve/args"]},
"group#90316b6d3123041ee230bd9fcd95d33c03f683897aff31fdbc3db96a19a99522":{"direct_pii":"unresolved","domain":"software","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":410,"context":"code_schema","ip":[0,1000],"pii":[20,980]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"90316b6d3123041ee230bd9fcd95d33c03f683897aff31fdbc3db96a19a99522","st":[30,900,3],"unstructured":"no","targets":["method_input:resolve#/methods/resolve/args/properties/filter"]},
"group#4f81bd20bc41249777530d6c117f0417b7c5445472dba7bf6107c07b40fc106c":{"direct_pii":"unresolved","domain":"software","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":430,"context":"code_schema","ip":[10,990],"pii":[40,980]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"container","source_fingerprint":"4f81bd20bc41249777530d6c117f0417b7c5445472dba7bf6107c07b40fc106c","st":[3,990,3],"unstructured":"yes","targets":["method_input:resolve#/methods/resolve/args/properties/packages"]},
"group#f9fd915ca401b3c348530ba96a78f168054bb41452cde95a107c45753fd3d41d":{"direct_pii":"unresolved","domain":"software","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":370,"context":"code_schema","ip":[10,990],"pii":[20,980]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"f9fd915ca401b3c348530ba96a78f168054bb41452cde95a107c45753fd3d41d","st":[57,620,3],"unstructured":"yes","targets":["method_input:resolve#/methods/resolve/args/properties/packages/items"]},
"group#df60cf373f4d765ece64062645f59e4c433c4c03584fbaba99fa05c0376058ce":{"direct_pii":"unresolved","domain":"software","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":570,"context":"code_schema","ip":[10,990],"pii":[30,970]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"container","source_fingerprint":"df60cf373f4d765ece64062645f59e4c433c4c03584fbaba99fa05c0376058ce","st":[65,1000,2],"unstructured":"unresolved","targets":["method_result:resolve#/methods/resolve/returns"]},
"group#bd311668f0a5d15a98c9455c4e2dcfb3ef4266dc854c373a5a7061064b478a1d":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":420,"context":"code_schema","ip":[0,1000],"pii":[10,990]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"outcome","source_fingerprint":"bd311668f0a5d15a98c9455c4e2dcfb3ef4266dc854c373a5a7061064b478a1d","st":[30,620,3],"unstructured":"no","targets":["method_result:resolve#/methods/resolve/returns/properties/exit_code"]},
"group#6e883be6b6882e5919d681ccc84973fd0e7833a5b1dca05e4ad5c189c87e8064":{"direct_pii":"unresolved","domain":"software","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":600,"context":"code_schema","ip":[10,990],"pii":[40,960]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"container","source_fingerprint":"6e883be6b6882e5919d681ccc84973fd0e7833a5b1dca05e4ad5c189c87e8064","st":[3,990,3],"unstructured":"unresolved","targets":["method_result:resolve#/methods/resolve/returns/properties/package_details"]},
"group#4e94ad2d239809520db9c5020aaa5c604830a916c01de36048f28c3b2f522f7c":{"direct_pii":"unresolved","domain":"software","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":470,"context":"code_schema","ip":[10,990],"pii":[30,970]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"4e94ad2d239809520db9c5020aaa5c604830a916c01de36048f28c3b2f522f7c","st":[59,1000,2],"unstructured":"yes","targets":["method_result:resolve#/methods/resolve/returns/properties/package_details/items"]},
"group#e1c72df7d98ad9b7988e982fe480f63bad725c0a38c7c25b328fc85fb60d7e98":{"direct_pii":"unresolved","domain":"software","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":520,"context":"code_schema","ip":[10,990],"pii":[30,980]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"container","source_fingerprint":"e1c72df7d98ad9b7988e982fe480f63bad725c0a38c7c25b328fc85fb60d7e98","st":[3,990,3],"unstructured":"yes","targets":["method_result:resolve#/methods/resolve/returns/properties/packages"]},
"group#a06a6f04aeccd8119d7c5233c361543552ce558c745cb70aec6281fd4043c9e1":{"direct_pii":"unresolved","domain":"software","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":330,"context":"code_schema","ip":[10,990],"pii":[20,980]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"a06a6f04aeccd8119d7c5233c361543552ce558c745cb70aec6281fd4043c9e1","st":[57,490,3],"unstructured":"yes","targets":["method_result:resolve#/methods/resolve/returns/properties/packages/items"]},
"group#018ab44e3f0365df4636e256ce285f956607579aa77758f520b6face21869d46":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":290,"context":"code_schema","ip":[0,1000],"pii":[20,1000]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"018ab44e3f0365df4636e256ce285f956607579aa77758f520b6face21869d46","st":[17,880,3],"unstructured":"no","targets":["method_result:resolve#/methods/resolve/returns/properties/runtime_ms"]},
"group#2308b1137a7ee5307494e6644cea4257172a57cb7c8187f343e1263642f4dd98":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":270,"context":"workflow_operation","ip":[10,990],"pii":[50,950]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"2308b1137a7ee5307494e6644cea4257172a57cb7c8187f343e1263642f4dd98","st":[24,700,3],"unstructured":"yes","targets":["method_result:resolve#/methods/resolve/returns/properties/transaction"]},
"group#42926926e27174c46cc2c1567e2fa1893bdec104a5cbb36d09c73ab1245801e9":{"direct_pii":"unresolved","domain":"software","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":210,"context":"infrastructure","ip":[20,990],"pii":[90,910]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"container","source_fingerprint":"42926926e27174c46cc2c1567e2fa1893bdec104a5cbb36d09c73ab1245801e9","st":[65,1000,2],"unstructured":"yes","targets":["method_input:search_names#/methods/search_names/args"]},
"group#04f347c3d3de9d3d7295c6ef934584f42f5c2908509520cf9ac1fab196ca8c88":{"direct_pii":"unresolved","domain":"software","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":240,"context":"code_schema","ip":[10,990],"pii":[30,980]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"04f347c3d3de9d3d7295c6ef934584f42f5c2908509520cf9ac1fab196ca8c88","st":[30,900,3],"unstructured":"no","targets":["method_input:search_names#/methods/search_names/args/properties/filter"]},
"group#719623f144be60ac78b4b238cdc618fb988d5ec93a94574dbcd6c04499d8e0f0":{"direct_pii":"unresolved","domain":"software","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":310,"context":"infrastructure","ip":[20,980],"pii":[80,930]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"719623f144be60ac78b4b238cdc618fb988d5ec93a94574dbcd6c04499d8e0f0","st":[3,900,3],"unstructured":"yes","targets":["method_input:search_names#/methods/search_names/args/properties/values"]},
"group#4212fd28837bfc7f0da1454d27b1489278044eada7f22ea42b8c3f48074a66d8":{"direct_pii":"unresolved","domain":"software","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":340,"context":"infrastructure","ip":[20,980],"pii":[60,940]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"4212fd28837bfc7f0da1454d27b1489278044eada7f22ea42b8c3f48074a66d8","st":[66,600,3],"unstructured":"yes","targets":["method_input:search_names#/methods/search_names/args/properties/values/items"]},
"group#995e26c44ac09ae3672816ad3aadb4c900d842b4babbfbd044f397816618d7f1":{"direct_pii":"unresolved","domain":"software","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":360,"context":"code_schema","ip":[20,990],"pii":[40,960]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"container","source_fingerprint":"995e26c44ac09ae3672816ad3aadb4c900d842b4babbfbd044f397816618d7f1","st":[65,1000,2],"unstructured":"yes","targets":["method_result:search_names#/methods/search_names/returns"]},
"group#e4ebed31f23ebd09a6b02baca1a9c654f25b30bd0b3de88806b906a9dc69025b":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":310,"context":"workflow_operation","ip":[0,1000],"pii":[20,990]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"outcome","source_fingerprint":"e4ebed31f23ebd09a6b02baca1a9c654f25b30bd0b3de88806b906a9dc69025b","st":[30,650,3],"unstructured":"no","targets":["method_result:search_names#/methods/search_names/returns/properties/exit_code"]},
"group#76ad0d304c049bfd77feb9e48b2ebbbebbf426a64ba647bd68a5bd379d7ddc06":{"direct_pii":"unresolved","domain":"software","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":510,"context":"infrastructure","ip":[20,980],"pii":[40,970]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"container","source_fingerprint":"76ad0d304c049bfd77feb9e48b2ebbbebbf426a64ba647bd68a5bd379d7ddc06","st":[3,990,3],"unstructured":"yes","targets":["method_result:search_names#/methods/search_names/returns/properties/package_details"]},
"group#fbd15140ddb921700ca1cd691e917c60e5e2057670f8d3cea0c2e1bb229f8d69":{"direct_pii":"unresolved","domain":"software","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":380,"context":"infrastructure","ip":[20,990],"pii":[40,960]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"fbd15140ddb921700ca1cd691e917c60e5e2057670f8d3cea0c2e1bb229f8d69","st":[59,1000,2],"unstructured":"yes","targets":["method_result:search_names#/methods/search_names/returns/properties/package_details/items"]},
"group#9cd858ecf91536ab913252251ecd3b5ca6d583f32972f012788669e398747406":{"direct_pii":"unresolved","domain":"software","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":480,"context":"infrastructure","ip":[10,990],"pii":[30,980]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"container","source_fingerprint":"9cd858ecf91536ab913252251ecd3b5ca6d583f32972f012788669e398747406","st":[3,1000,3],"unstructured":"yes","targets":["method_result:search_names#/methods/search_names/returns/properties/packages"]},
"group#2d2de3920c2c46a35b4497faa7515edb02bf8b178f8de6fda04cea3849fb4e80":{"direct_pii":"unresolved","domain":"software","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":430,"context":"infrastructure","ip":[10,990],"pii":[40,970]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"2d2de3920c2c46a35b4497faa7515edb02bf8b178f8de6fda04cea3849fb4e80","st":[57,530,3],"unstructured":"yes","targets":["method_result:search_names#/methods/search_names/returns/properties/packages/items"]},
"group#7a9ea62098f6dd3f99cbdad704c60ea87b5d6f86a972aff59ef675fd43c48273":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":310,"context":"structural_metadata","ip":[0,1000],"pii":[10,990]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"measurement","source_fingerprint":"7a9ea62098f6dd3f99cbdad704c60ea87b5d6f86a972aff59ef675fd43c48273","st":[17,750,3],"unstructured":"no","targets":["method_result:search_names#/methods/search_names/returns/properties/runtime_ms"]},
"group#87b557bfe9f68e7d411804b974f33717d818ee51d45ce33ea9790065b2676cf2":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":210,"context":"workflow_operation","ip":[10,1000],"pii":[60,940]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"87b557bfe9f68e7d411804b974f33717d818ee51d45ce33ea9790065b2676cf2","st":[24,640,3],"unstructured":"yes","targets":["method_result:search_names#/methods/search_names/returns/properties/transaction"]},
"group#2d8703d151a6c85b501b2453040b3f40fd18662ae451390db2a1f0cd8acb6765":{"direct_pii":"unresolved","domain":"software","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":280,"context":"code_schema","ip":[10,990],"pii":[30,970]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"container","source_fingerprint":"2d8703d151a6c85b501b2453040b3f40fd18662ae451390db2a1f0cd8acb6765","st":[65,1000,2],"unstructured":"yes","targets":["method_input:update_packages#/methods/update_packages/args"]},
"group#79552965bf27f7a70eddd10082ad1ffb334b71b714b1a96082538560b8a879b7":{"direct_pii":"unresolved","domain":"software","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":470,"context":"infrastructure","ip":[10,990],"pii":[20,980]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"79552965bf27f7a70eddd10082ad1ffb334b71b714b1a96082538560b8a879b7","st":[3,760,3],"unstructured":"yes","targets":["method_input:update_packages#/methods/update_packages/args/properties/package_ids"]},
"group#399e5df817a530042a997550b4ae3e85644daaddd69ca1bb901d47bd6dad3824":{"direct_pii":"unresolved","domain":"software","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":370,"context":"infrastructure","ip":[10,990],"pii":[30,980]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"399e5df817a530042a997550b4ae3e85644daaddd69ca1bb901d47bd6dad3824","st":[57,790,3],"unstructured":"yes","targets":["method_input:update_packages#/methods/update_packages/args/properties/package_ids/items"]},
"group#8c4ce01ba69a7422a296493c435df40ab39371a223999e435eba7b77ca900927":{"direct_pii":"unresolved","domain":"software","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":290,"context":"infrastructure","ip":[0,1000],"pii":[10,990]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"configuration","source_fingerprint":"8c4ce01ba69a7422a296493c435df40ab39371a223999e435eba7b77ca900927","st":[30,980,3],"unstructured":"no","targets":["method_input:update_packages#/methods/update_packages/args/properties/transaction_flags"]},
"group#d8ec254662f2e4e954e62a20487f3a74730afb723aa3ecdfbe2a13e071532b9d":{"direct_pii":"unresolved","domain":"software","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":460,"context":"code_schema","ip":[20,990],"pii":[50,960]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"container","source_fingerprint":"d8ec254662f2e4e954e62a20487f3a74730afb723aa3ecdfbe2a13e071532b9d","st":[65,1000,2],"unstructured":"yes","targets":["method_result:update_packages#/methods/update_packages/returns"]},
"group#e5f9466c496abf0e12d682fa8d1290f37e874ffca4d2a66ca6ed4f8d03515a24":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":320,"context":"workflow_operation","ip":[0,1000],"pii":[20,990]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"outcome","source_fingerprint":"e5f9466c496abf0e12d682fa8d1290f37e874ffca4d2a66ca6ed4f8d03515a24","st":[30,760,3],"unstructured":"no","targets":["method_result:update_packages#/methods/update_packages/returns/properties/exit_code"]},
"group#f00eba97cbd486f03ea76e40b3a6caf4e197563ccbb0b71071b812957d444350":{"direct_pii":"unresolved","domain":"software","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":520,"context":"infrastructure","ip":[10,990],"pii":[30,970]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"f00eba97cbd486f03ea76e40b3a6caf4e197563ccbb0b71071b812957d444350","st":[3,990,3],"unstructured":"yes","targets":["method_result:update_packages#/methods/update_packages/returns/properties/package_details"]},
"group#29b9602489a883f769efe81f8297b832ca0eff79a1a6bceef86036395c4a1e90":{"direct_pii":"unresolved","domain":"software","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":480,"context":"infrastructure","ip":[20,990],"pii":[30,980]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"29b9602489a883f769efe81f8297b832ca0eff79a1a6bceef86036395c4a1e90","st":[59,1000,2],"unstructured":"yes","targets":["method_result:update_packages#/methods/update_packages/returns/properties/package_details/items"]},
"group#4183ef0bd2647a28b0fc16228ad7983bc2c881481168d586ea7677dd874d5e20":{"direct_pii":"no","domain":"software","evidence":[{"chunk_id":"chk_ver_1b13b976f8a7fa5a91d8ad04_structured-v2_12363","chunk_sha256":"b914f0509ad016a78772c6302329441379773be370e64e7305855bc4579db461","source_sha256":"64ca6b4161de51ab6af098a7d101d326f14c95e1abf721396cd8a049e8115eeb","source_uri":"https://raw.githubusercontent.com/usnistgov/oscal-content/refs/tags/v1.6.0/nist.gov/SP800-53/rev5/json/NIST_SP-800-53_rev5_catalog.json","version_id":"ver_1b13b976f8a7fa5a91d8ad04"}],"evidence_sufficient":"yes","linkable_pii":"no","model":"jev-1.16.0","proprietary_ip":"no","restricted":"no","review_required":true,"routing":{"confidence":420,"context":"infrastructure"},"rubric":"field-context-grounded-v3-shared","secret":"no","semantic_role":"unresolved","source_fingerprint":"4183ef0bd2647a28b0fc16228ad7983bc2c881481168d586ea7677dd874d5e20","st":[3,1000,3],"unstructured":"yes","targets":["method_result:update_packages#/methods/update_packages/returns/properties/packages"]},
"group#e07014c1a72a4542105fd1c12a9d4c8eca05edc9aa85a5cc55f1a07442708a96":{"direct_pii":"unresolved","domain":"software","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":500,"context":"infrastructure","ip":[10,990],"pii":[30,980]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"e07014c1a72a4542105fd1c12a9d4c8eca05edc9aa85a5cc55f1a07442708a96","st":[66,470,3],"unstructured":"yes","targets":["method_result:update_packages#/methods/update_packages/returns/properties/packages/items"]},
"group#6a8df2cab086d46ac5cce33a8467b02436a4606557552ea64e0844b57c09f7b1":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":270,"context":"structural_metadata","ip":[0,1000],"pii":[20,990]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"6a8df2cab086d46ac5cce33a8467b02436a4606557552ea64e0844b57c09f7b1","st":[17,940,3],"unstructured":"no","targets":["method_result:update_packages#/methods/update_packages/returns/properties/runtime_ms"]},
"group#cb56e074b47d74982165f824a9a20e2e0c7187bb6461037bba3cf1cc02091e71":{"direct_pii":"unresolved","domain":"software","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":310,"context":"workflow_operation","ip":[10,990],"pii":[80,920]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"cb56e074b47d74982165f824a9a20e2e0c7187bb6461037bba3cf1cc02091e71","st":[24,590,3],"unstructured":"yes","targets":["method_result:update_packages#/methods/update_packages/returns/properties/transaction"]}
}"####,
    }
}
// End source-owned Jev field context.
