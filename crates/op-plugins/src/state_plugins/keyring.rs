//! GNOME Keyring plugin - freedesktop.org Secret Service integration
#![allow(dead_code)]
//!
//! Implements the org.freedesktop.secrets D-Bus service for secure credential storage.
//! This allows applications like Cursor to store and retrieve passwords, API keys, etc.
//!
//! The Secret Service API provides:
//! - Collections (like "default", "login")
//! - Items (individual secrets with attributes)
//! - Secure storage with optional encryption

use anyhow::Result;
use async_trait::async_trait;
use op_state::{
    ApplyResult, Checkpoint, DiffMetadata, PluginCapabilities, StateAction, StateDiff, StatePlugin,
};
use op_state_store::PluginSchema;
use serde::{Deserialize, Serialize};
use simd_json::prelude::*;
use simd_json::{OwnedValue as Value, json};
use zbus::{
    Connection, Proxy,
    zvariant::{ObjectPath, OwnedObjectPath},
};

/// Keyring state representation
#[derive(Debug, Clone, Serialize, Deserialize, Default, schemars::JsonSchema)]
#[schemars(extend("x-oscal-category" = "security"))]
pub struct KeyringState {
    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"storage","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"container","source_fingerprint":"32a1ef54f14d3ff0df67a25f76df2bee2b56e7906cd956b311b4bb8da6bce643","unstructured":"yes"} */ /// Available collections
    pub collections: Vec<CollectionInfo>,
    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"storage","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"4c9ac7517126dc91bd04332b1320685ef36efb0698a21b867bc7eb6be0b57466","unstructured":"yes"} */ /// Default collection path
    pub default_collection: Option<String>,
}

/// Information about a secret collection
#[derive(Debug, Clone, Serialize, Deserialize, Default, schemars::JsonSchema)]
pub struct CollectionInfo {
    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"storage","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"de928b24d10187d02c5587af8dd17f8cadbdcbfeb32f4959134dce213e9cca18","unstructured":"yes"} */ pub path: String,
    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"317c4aa72d5897d751099f3f1718734342c318dee81cd23e9cb50d8510156d37","unstructured":"yes"} */ pub label: String,
    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"observed_state","source_fingerprint":"e1febf43cdd7bc54efe2ebc2dacb9e7b7a48579e769859d13ff1b4886f047acb","unstructured":"no"} */ pub locked: bool,
    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"time","source_fingerprint":"21d0435681160869b9355b48c74d743653babece854c6c3271d97e8ae87a6a85","unstructured":"no"} */ pub created: u64,
    /* x-3tched-field-context: {"direct_pii":"no","domain":"unresolved","evidence":[{"chunk_id":"chk_ver_f6780474c73e60d4cb3c9aa6_structured-v3_6","chunk_sha256":"39a0cd4b910416254a3d567fe6784e93b055e86225a0c326cc51b144ff590145","source_sha256":"6bc872788f9237e3687e3434353a233b71ed54d7092ab4502f2dab56d1855ad6","source_uri":"https://pages.nist.gov/OSCAL-Reference/models/v1.2.3/mapping/json-reference/","version_id":"ver_f6780474c73e60d4cb3c9aa6"}],"evidence_sufficient":"yes","linkable_pii":"no","model":"jev-1.16.0","proprietary_ip":"no","restricted":"no","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"no","semantic_role":"time","source_fingerprint":"f3c6e41f6e93143a890b81754c55c0cd04f2118a29f5ef857cc1549d990bb67a","unstructured":"no"} */ pub modified: u64,
}

/// GNOME Keyring plugin implementing freedesktop.org Secret Service
pub struct KeyringPlugin {
    connection: Option<Connection>,
}

impl KeyringPlugin {
    pub fn new() -> Self {
        Self { connection: None }
    }

    #[cfg(test)]
    fn with_connection(connection: Connection) -> Self {
        Self {
            connection: Some(connection),
        }
    }

    /// Connect to the upstream Secret Service owner on the session bus.
    async fn connect_service(&self) -> Result<Proxy<'static>> {
        let conn = match &self.connection {
            Some(connection) => connection.clone(),
            None => Connection::session().await?,
        };
        let proxy = Proxy::new(
            &conn,
            "org.freedesktop.secrets",
            "/org/freedesktop/secrets",
            "org.freedesktop.Secret.Service",
        )
        .await?;
        Ok(proxy)
    }

    /// Get available collections from the upstream Secret Service.
    async fn get_collections(&self) -> Result<Vec<CollectionInfo>> {
        let service = self.connect_service().await?;
        let paths: Vec<OwnedObjectPath> = service.get_property("Collections").await?;
        let mut result = Vec::with_capacity(paths.len());
        for path in paths {
            result.push(self.collection_info(&path).await?);
        }
        Ok(result)
    }

    /// Get typed metadata for one upstream Secret Service collection.
    async fn get_collection_info(&self, path: &ObjectPath<'_>) -> Result<CollectionInfo> {
        self.collection_info(path).await
    }

    /// Resolve the upstream Secret Service default alias.
    async fn get_default_collection(&self) -> Result<Option<String>> {
        let service = self.connect_service().await?;
        let path: OwnedObjectPath = service.call("ReadAlias", &"default").await?;
        Ok((path.as_str() != "/").then(|| path.to_string()))
    }

    async fn collection_info(&self, path: &ObjectPath<'_>) -> Result<CollectionInfo> {
        let conn = match &self.connection {
            Some(connection) => connection.clone(),
            None => Connection::session().await?,
        };
        let proxy = Proxy::new(
            &conn,
            "org.freedesktop.secrets",
            path,
            "org.freedesktop.Secret.Collection",
        )
        .await?;
        Ok(CollectionInfo {
            path: path.to_string(),
            label: proxy.get_property("Label").await?,
            locked: proxy.get_property("Locked").await?,
            created: proxy.get_property("Created").await?,
            modified: proxy.get_property("Modified").await?,
        })
    }
}

impl Default for KeyringPlugin {
    fn default() -> Self {
        Self::new()
    }
}

impl KeyringPlugin {
    /// Check whether the session bus is available for Secret Service access.
    /// NOTE: is_available() must NOT spawn subprocesses or do blocking I/O
    /// because it runs during daemon initialization before the D-Bus name is claimed.
    fn check_service_available(&self) -> bool {
        // Check if the op-dbus session bus socket exists, which means the
        // The actual Secret Service call remains authoritative and propagates
        // errors; this is only a cheap availability hint for registration.
        std::path::Path::new(op_core::config::SESSION_BUS_SOCKET_PATH).exists()
    }
}

#[async_trait]
impl StatePlugin for KeyringPlugin {
    fn name(&self) -> &str {
        "keyring"
    }

    fn version(&self) -> &str {
        "0.1.0"
    }

    fn schema(&self) -> Option<PluginSchema> {
        Some(keyring_schema().subsidiary(|capability| matches!(capability, "keyring.read")))
    }

    fn capabilities(&self) -> PluginCapabilities {
        PluginCapabilities {
            supports_rollback: false, // Security reasons
            supports_checkpoints: true,
            supports_verification: true,
            atomic_operations: false, // Keyring operations are not atomic
        }
    }

    fn is_available(&self) -> bool {
        self.check_service_available()
    }

    fn unavailable_reason(&self) -> String {
        "org.freedesktop Secret Service is not available on the session bus".to_string()
    }

    async fn apply_state(&self, _diff: &StateDiff) -> Result<ApplyResult> {
        // Keyring operations are typically interactive and should not be automated
        Err(anyhow::anyhow!(
            "Keyring apply operations are not supported for security reasons"
        ))
    }

    async fn calculate_diff(&self, current: &Value, desired: &Value) -> Result<StateDiff> {
        let mut actions = Vec::new();

        if current != desired {
            actions.push(StateAction::Modify {
                resource: "keyring-collections".to_string(),
                changes: json!({
                    "current": current,
                    "desired": desired
                }),
            });
        }

        let metadata = DiffMetadata {
            timestamp: chrono::Utc::now().timestamp(),
            current_hash: format!("{:x}", md5::compute(simd_json::to_string(current)?)),
            desired_hash: format!("{:x}", md5::compute(simd_json::to_string(desired)?)),
        };

        Ok(StateDiff {
            plugin: self.name().to_string(),
            actions,
            metadata,
        })
    }

    async fn verify_state(&self, desired: &Value) -> Result<bool> {
        // For keyring, we can only verify that the structure is valid
        // We can't verify actual secrets without user interaction
        Ok(desired.is_object())
    }

    async fn create_checkpoint(&self) -> Result<Checkpoint> {
        let state = simd_json::json!(null);
        Ok(Checkpoint {
            id: format!("keyring-{}", chrono::Utc::now().timestamp()),
            plugin: self.name().to_string(),
            timestamp: chrono::Utc::now().timestamp(),
            state_snapshot: state,
            backend_checkpoint: None,
        })
    }

    async fn rollback(&self, _checkpoint: &Checkpoint) -> Result<()> {
        // Keyring rollback is not supported for security reasons
        Err(anyhow::anyhow!(
            "Keyring rollback is not supported for security reasons"
        ))
    }
}

pub(crate) fn keyring_schema() -> PluginSchema {
    let mut schema = super::schemars_adapter::plugin_schema_from_json(
        "keyring",
        "0.1.0",
        "Secret service collections state",
        &serde_json::to_value(schemars::schema_for!(KeyringState)).unwrap(),
    );
    super::schemars_adapter::apply_state_defaults(
        &mut schema,
        &simd_json::serde::to_owned_value(&KeyringState::default()).unwrap(),
    );

    use super::plugin_scaffold_helpers::{EmptyInput, method_decl_from_schemars_with_output};
    use op_state_store::SideEffect;

    #[derive(Debug, Clone, Serialize, Deserialize, schemars::JsonSchema)]
    pub struct ListCollectionsOutput {
        pub collections: Vec<CollectionInfo>,
    }
    #[derive(Debug, Clone, Serialize, Deserialize, schemars::JsonSchema)]
    pub struct GetDefaultCollectionOutput {
        pub default_collection: Option<String>,
    }

    // These methods query the upstream Secret Service. Unavailable providers
    // return an error; a successful empty list means the provider has none.
    schema.methods.insert(
        "list_collections".to_string(),
        method_decl_from_schemars_with_output::<EmptyInput, ListCollectionsOutput>(
            "list_collections",
            SideEffect::Read,
            true,
            "keyring.read",
            "obs.security.plugin.keyring.collections.list@v1",
        ),
    );
    schema.methods.insert(
        "get_default_collection".to_string(),
        method_decl_from_schemars_with_output::<EmptyInput, GetDefaultCollectionOutput>(
            "get_default_collection",
            SideEffect::Read,
            true,
            "keyring.read",
            "obs.security.plugin.keyring.default-collection.get@v1",
        ),
    );

    schema.capabilities.insert(
        "keyring.read".to_string(),
        op_state_store::CapabilityDecl {
            id: "keyring.read".to_string(),
            description: "Grants: list_collections, get_default_collection.".to_string(),
        },
    );

    schema
}

/// Dispatch a `keyring` schema method. Called from `op-grpc-bridge`'s
/// `MutationEngine::dispatch_method_call`.
pub async fn dispatch_keyring_method(
    method: &str,
    _args: &serde_json::Value,
) -> Result<serde_json::Value> {
    let plugin = KeyringPlugin::new();
    match method {
        "list_collections" => {
            let collections = plugin.get_collections().await?;
            Ok(serde_json::json!({ "collections": collections }))
        }
        "get_default_collection" => {
            let default_collection = plugin.get_default_collection().await?;
            Ok(serde_json::json!({ "default_collection": default_collection }))
        }
        other => Err(anyhow::anyhow!("unknown keyring method: {}", other)),
    }
}

/// Observe a complete Secret Service metadata state on one native connection.
pub async fn dispatch_keyring_method_observed(
    method: &str,
    _args: &serde_json::Value,
) -> Result<(serde_json::Value, KeyringState)> {
    anyhow::ensure!(
        matches!(method, "list_collections" | "get_default_collection"),
        "unknown keyring method: {method}"
    );
    let plugin = KeyringPlugin {
        connection: Some(Connection::session().await?),
    };
    let state = KeyringState {
        collections: plugin.get_collections().await?,
        default_collection: plugin.get_default_collection().await?,
    };
    let result = match method {
        "list_collections" => serde_json::json!({"collections": state.collections}),
        _ => serde_json::json!({"default_collection": state.default_collection}),
    };
    Ok((result, state))
}

#[cfg(test)]
mod tests {
    use super::*;
    use zbus::connection;

    struct SecretFixture {
        default_available: bool,
    }
    #[zbus::interface(name = "org.freedesktop.Secret.Service")]
    impl SecretFixture {
        #[zbus(property)]
        async fn collections(&self) -> Vec<OwnedObjectPath> {
            vec![OwnedObjectPath::try_from("/org/freedesktop/secrets/collection/login").unwrap()]
        }
        async fn read_alias(&self, alias: &str) -> OwnedObjectPath {
            if alias == "default" && self.default_available {
                OwnedObjectPath::try_from("/org/freedesktop/secrets/collection/login").unwrap()
            } else {
                OwnedObjectPath::try_from("/").unwrap()
            }
        }
    }

    struct CollectionFixture;
    #[zbus::interface(name = "org.freedesktop.Secret.Collection")]
    impl CollectionFixture {
        #[zbus(property)]
        async fn label(&self) -> String {
            "Login".to_string()
        }
        #[zbus(property)]
        async fn locked(&self) -> bool {
            false
        }
        #[zbus(property)]
        async fn created(&self) -> u64 {
            11
        }
        #[zbus(property)]
        async fn modified(&self) -> u64 {
            22
        }
    }

    async fn fixture_connection(default_available: bool) -> (Connection, Connection) {
        let (server_stream, client_stream) = tokio::net::UnixStream::pair().unwrap();
        let guid = zbus::Guid::generate();
        let server = connection::Builder::unix_stream(server_stream)
            .server(guid)
            .unwrap()
            .p2p()
            .serve_at(
                "/org/freedesktop/secrets",
                SecretFixture { default_available },
            )
            .unwrap();
        let server = server
            .serve_at(
                "/org/freedesktop/secrets/collection/login",
                CollectionFixture,
            )
            .unwrap();
        let client = connection::Builder::unix_stream(client_stream)
            .p2p()
            .build();
        let (server, client) = tokio::time::timeout(std::time::Duration::from_secs(5), async {
            tokio::try_join!(server.build(), client)
        })
        .await
        .expect("p2p fixture handshake timed out")
        .unwrap();
        (server, client)
    }

    #[tokio::test]
    async fn test_keyring_plugin_creation() {
        let plugin = KeyringPlugin::new();
        assert_eq!(plugin.name(), "keyring");
    }

    #[tokio::test]
    async fn test_capabilities() {
        let plugin = KeyringPlugin::new();
        let caps = plugin.capabilities();
        // KeyringPlugin capabilities from op_state::PluginCapabilities
        assert!(!caps.supports_rollback); // Security reasons - no rollback
        assert!(caps.supports_checkpoints);
        assert!(caps.supports_verification);
        assert!(!caps.atomic_operations);
    }

    #[tokio::test]
    async fn secret_service_fixture_returns_collection_and_default() {
        let (_server, client) = fixture_connection(true).await;
        let plugin = KeyringPlugin::with_connection(client);
        let collections = plugin.get_collections().await.unwrap();
        assert_eq!(collections[0].label, "Login");
        assert!(!collections[0].locked);
        assert_eq!(
            plugin.get_default_collection().await.unwrap().as_deref(),
            Some("/org/freedesktop/secrets/collection/login")
        );
    }

    #[tokio::test]
    async fn secret_service_failure_is_propagated() {
        let (server, client) = fixture_connection(true).await;
        drop(server);
        let plugin = KeyringPlugin::with_connection(client);
        assert!(plugin.get_collections().await.is_err());
        assert!(plugin.get_default_collection().await.is_err());
    }

    #[tokio::test]
    async fn secret_service_missing_default_alias_is_none() {
        let (_server, client) = fixture_connection(false).await;
        let plugin = KeyringPlugin::with_connection(client);
        assert_eq!(plugin.get_default_collection().await.unwrap(), None);
    }
}

// Self-registration: the plugin registry discovers this via inventory
// (single source of the catalog; no central dispatch list).
inventory::submit! {
    crate::default_registry::PluginReg::new("keyring", |_ctx| std::sync::Arc::new(KeyringPlugin::new()))
}

// Source-owned Jev field context. Candidate classifications require review.
inventory::submit! {
    op_blob::field_context::PluginFieldContexts {
        plugin_id: "keyring",
        contract_sha256: "b00b4a979cdb9b3dc6b87ccffb9fcd851f47179ff169421589e318d416dd8528",
        annotations_json: r####"{
"group#32a1ef54f14d3ff0df67a25f76df2bee2b56e7906cd956b311b4bb8da6bce643":{"direct_pii":"unresolved","domain":"storage","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"container","source_fingerprint":"32a1ef54f14d3ff0df67a25f76df2bee2b56e7906cd956b311b4bb8da6bce643","unstructured":"yes","targets":["state#/fields/collections"]},
"group#4c9ac7517126dc91bd04332b1320685ef36efb0698a21b867bc7eb6be0b57466":{"direct_pii":"unresolved","domain":"storage","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"4c9ac7517126dc91bd04332b1320685ef36efb0698a21b867bc7eb6be0b57466","unstructured":"yes","targets":["state#/fields/default_collection"]},
"group#de928b24d10187d02c5587af8dd17f8cadbdcbfeb32f4959134dce213e9cca18":{"direct_pii":"unresolved","domain":"storage","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"de928b24d10187d02c5587af8dd17f8cadbdcbfeb32f4959134dce213e9cca18","unstructured":"yes","targets":["method_result:list_collections#/methods/list_collections/returns/$defs/CollectionInfo/properties/path"]},
"group#317c4aa72d5897d751099f3f1718734342c318dee81cd23e9cb50d8510156d37":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"317c4aa72d5897d751099f3f1718734342c318dee81cd23e9cb50d8510156d37","unstructured":"yes","targets":["method_result:list_collections#/methods/list_collections/returns/$defs/CollectionInfo/properties/label"]},
"group#e1febf43cdd7bc54efe2ebc2dacb9e7b7a48579e769859d13ff1b4886f047acb":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"observed_state","source_fingerprint":"e1febf43cdd7bc54efe2ebc2dacb9e7b7a48579e769859d13ff1b4886f047acb","unstructured":"no","targets":["method_result:list_collections#/methods/list_collections/returns/$defs/CollectionInfo/properties/locked"]},
"group#21d0435681160869b9355b48c74d743653babece854c6c3271d97e8ae87a6a85":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"time","source_fingerprint":"21d0435681160869b9355b48c74d743653babece854c6c3271d97e8ae87a6a85","unstructured":"no","targets":["method_result:list_collections#/methods/list_collections/returns/$defs/CollectionInfo/properties/created"]},
"group#f3c6e41f6e93143a890b81754c55c0cd04f2118a29f5ef857cc1549d990bb67a":{"direct_pii":"no","domain":"unresolved","evidence":[{"chunk_id":"chk_ver_f6780474c73e60d4cb3c9aa6_structured-v3_6","chunk_sha256":"39a0cd4b910416254a3d567fe6784e93b055e86225a0c326cc51b144ff590145","source_sha256":"6bc872788f9237e3687e3434353a233b71ed54d7092ab4502f2dab56d1855ad6","source_uri":"https://pages.nist.gov/OSCAL-Reference/models/v1.2.3/mapping/json-reference/","version_id":"ver_f6780474c73e60d4cb3c9aa6"}],"evidence_sufficient":"yes","linkable_pii":"no","model":"jev-1.16.0","proprietary_ip":"no","restricted":"no","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"no","semantic_role":"time","source_fingerprint":"f3c6e41f6e93143a890b81754c55c0cd04f2118a29f5ef857cc1549d990bb67a","unstructured":"no","targets":["method_result:list_collections#/methods/list_collections/returns/$defs/CollectionInfo/properties/modified"]},
"group#f055f593ca6c81a8ad04a21018ca423c40d7729b3e74abf823e97082b0482fc4":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"container","source_fingerprint":"f055f593ca6c81a8ad04a21018ca423c40d7729b3e74abf823e97082b0482fc4","unstructured":"yes","targets":["state#/fields/collections/field_type/array"]},
"group#64d83f0196f9dbbd3a3f44494d09a92753ed77d57b2013afb417c399c4c668e9":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"time","source_fingerprint":"64d83f0196f9dbbd3a3f44494d09a92753ed77d57b2013afb417c399c4c668e9","unstructured":"no","targets":["state#/fields/collections/field_type/array/object/created"]},
"group#847f3428b38ee3fc63ea340248f55a8cb36617622ebc01eacf52a5e98e597c4a":{"direct_pii":"unresolved","domain":"software","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"847f3428b38ee3fc63ea340248f55a8cb36617622ebc01eacf52a5e98e597c4a","unstructured":"yes","targets":["state#/fields/collections/field_type/array/object/label"]},
"group#9e7dc663fc810962c5c2a46a39a33fb02de6511871d83f798dcec13542594909":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"9e7dc663fc810962c5c2a46a39a33fb02de6511871d83f798dcec13542594909","unstructured":"no","targets":["state#/fields/collections/field_type/array/object/locked"]},
"group#34fab1020f8db05572e8bc32c783481319ab3c5e222527efc7877d680ae90140":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"time","source_fingerprint":"34fab1020f8db05572e8bc32c783481319ab3c5e222527efc7877d680ae90140","unstructured":"no","targets":["state#/fields/collections/field_type/array/object/modified"]},
"group#ad51e7de49237f3d26a0dcc06f8a66673045c141121b7cb68f4519c024287f0d":{"direct_pii":"unresolved","domain":"storage","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"ad51e7de49237f3d26a0dcc06f8a66673045c141121b7cb68f4519c024287f0d","unstructured":"yes","targets":["state#/fields/collections/field_type/array/object/path"]},
"group#63a479b5efd514b4e86a8aec84c8f273b65de259014b6e386cea522f17512ddc":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"container","source_fingerprint":"63a479b5efd514b4e86a8aec84c8f273b65de259014b6e386cea522f17512ddc","unstructured":"yes","targets":["method_input:get_default_collection#/methods/get_default_collection/args"]},
"group#ad7415174ddebe5d4737e6a7bf4b6ed5b636d0563dc1f9c7724e5e115df667a1":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"container","source_fingerprint":"ad7415174ddebe5d4737e6a7bf4b6ed5b636d0563dc1f9c7724e5e115df667a1","unstructured":"yes","targets":["method_result:get_default_collection#/methods/get_default_collection/returns"]},
"group#dcf834d25aca22cac85cf075ea54ffd4176300416a954e83aff19c0ca40b64f4":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"dcf834d25aca22cac85cf075ea54ffd4176300416a954e83aff19c0ca40b64f4","unstructured":"yes","targets":["method_result:get_default_collection#/methods/get_default_collection/returns/properties/default_collection"]},
"group#787d7c384fb890d61e7421353eb356c7ccd600a7256c2d9a45ecab48bca4833a":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"container","source_fingerprint":"787d7c384fb890d61e7421353eb356c7ccd600a7256c2d9a45ecab48bca4833a","unstructured":"yes","targets":["method_input:list_collections#/methods/list_collections/args"]},
"group#6f53a9c9f02cb1df3ed69d4679ddd61c825e5725359662c8d03e6424d0d19e4e":{"direct_pii":"unresolved","domain":"software","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"container","source_fingerprint":"6f53a9c9f02cb1df3ed69d4679ddd61c825e5725359662c8d03e6424d0d19e4e","unstructured":"yes","targets":["method_result:list_collections#/methods/list_collections/returns"]},
"group#341dad7fbf6b3f32ca954b57f903f496307b80a7a91e36e84450ae0cced0a130":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"container","source_fingerprint":"341dad7fbf6b3f32ca954b57f903f496307b80a7a91e36e84450ae0cced0a130","unstructured":"yes","targets":["method_result:list_collections#/methods/list_collections/returns/$defs/CollectionInfo"]},
"group#91abd9b15ffa1c504fb226ad55f5aeffb60c8e5f3cc4292d669be99ec2a99ea8":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"container","source_fingerprint":"91abd9b15ffa1c504fb226ad55f5aeffb60c8e5f3cc4292d669be99ec2a99ea8","unstructured":"yes","targets":["method_result:list_collections#/methods/list_collections/returns/properties/collections"]},
"group#58c2ba97d964e0ce0df60eb456833eb4574ef66e782757a86597661a8e5b739a":{"direct_pii":"unresolved","domain":"software","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"58c2ba97d964e0ce0df60eb456833eb4574ef66e782757a86597661a8e5b739a","unstructured":"unresolved","targets":["method_result:list_collections#/methods/list_collections/returns/properties/collections/items"]}
}"####,
    }
}
// End source-owned Jev field context.
