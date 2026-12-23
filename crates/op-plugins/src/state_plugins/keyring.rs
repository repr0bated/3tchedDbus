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
    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"storage","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":830,"context":"identity_access","ip":[30,980],"pii":[420,590]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"container","source_fingerprint":"078983c99e0257acba3f88bbd133ea8ebd71f3a943d2facc60fedc23b2839026","unstructured":"yes"} */ /// Available collections
    pub collections: Vec<CollectionInfo>,
    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"storage","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":690,"context":"identity_access","ip":[30,970],"pii":[490,520]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"00c46a2b3b020bc119b330cdefe6254e9a8da11c65f26099860da6acc7a127c1","unstructured":"yes"} */ /// Default collection path
    pub default_collection: Option<String>,
}

/// Information about a secret collection
#[derive(Debug, Clone, Serialize, Deserialize, Default, schemars::JsonSchema)]
pub struct CollectionInfo {
    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"storage","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":690,"context":"identity_access","ip":[30,970],"pii":[470,540]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"4ba1f89a2b158bbfb59808f55edb6f5b8b2db5897a922ed7457822a55c632229","unstructured":"yes"} */ pub path: String,
    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":670,"context":"identity_access","ip":[50,950],"pii":[490,520]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"2bcd8bd5918671b3ef1452f4b40d6fb8de91b1d37d3b9461d4530db1e12bf5b7","unstructured":"yes"} */ pub label: String,
    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":740,"context":"identity_access","ip":[0,1000],"pii":[50,960]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"observed_state","source_fingerprint":"e4cb7a4d12fe7b8d99f1fe2e2e339a5a133a5d360612ae9ac5fd6a666907cec7","unstructured":"no"} */ pub locked: bool,
    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":410,"context":"identity_access","ip":[0,1000],"pii":[100,910]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"time","source_fingerprint":"eba2692f2f10a7db1ed1e3976149c31df2e12a5d9cddad2a5d2cfed8cf10e959","unstructured":"no"} */ pub created: u64,
    /* x-3tched-field-context: {"direct_pii":"no","domain":"unresolved","evidence":[{"chunk_id":"chk_ver_f6780474c73e60d4cb3c9aa6_structured-v3_6","chunk_sha256":"39a0cd4b910416254a3d567fe6784e93b055e86225a0c326cc51b144ff590145","source_sha256":"6bc872788f9237e3687e3434353a233b71ed54d7092ab4502f2dab56d1855ad6","source_uri":"https://pages.nist.gov/OSCAL-Reference/models/v1.2.3/mapping/json-reference/","version_id":"ver_f6780474c73e60d4cb3c9aa6"}],"evidence_sufficient":"yes","linkable_pii":"no","model":"jev-1.16.0","proprietary_ip":"no","restricted":"no","review_required":true,"routing":{"confidence":500,"context":"structural_metadata"},"rubric":"field-context-grounded-v3-shared","secret":"no","semantic_role":"time","source_fingerprint":"a6a24e34133689477ac8f4f8590bd602bffa03dbda7628cbb64b7bda250b0a53","unstructured":"no"} */ pub modified: u64,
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
"group#078983c99e0257acba3f88bbd133ea8ebd71f3a943d2facc60fedc23b2839026":{"direct_pii":"unresolved","domain":"storage","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":830,"context":"identity_access","ip":[30,980],"pii":[420,590]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"container","source_fingerprint":"078983c99e0257acba3f88bbd133ea8ebd71f3a943d2facc60fedc23b2839026","unstructured":"yes","targets":["state#/fields/collections"]},
"group#00c46a2b3b020bc119b330cdefe6254e9a8da11c65f26099860da6acc7a127c1":{"direct_pii":"unresolved","domain":"storage","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":690,"context":"identity_access","ip":[30,970],"pii":[490,520]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"00c46a2b3b020bc119b330cdefe6254e9a8da11c65f26099860da6acc7a127c1","unstructured":"yes","targets":["state#/fields/default_collection"]},
"group#4ba1f89a2b158bbfb59808f55edb6f5b8b2db5897a922ed7457822a55c632229":{"direct_pii":"unresolved","domain":"storage","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":690,"context":"identity_access","ip":[30,970],"pii":[470,540]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"4ba1f89a2b158bbfb59808f55edb6f5b8b2db5897a922ed7457822a55c632229","unstructured":"yes","targets":["method_result:list_collections#/methods/list_collections/returns/$defs/CollectionInfo/properties/path"]},
"group#2bcd8bd5918671b3ef1452f4b40d6fb8de91b1d37d3b9461d4530db1e12bf5b7":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":670,"context":"identity_access","ip":[50,950],"pii":[490,520]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"2bcd8bd5918671b3ef1452f4b40d6fb8de91b1d37d3b9461d4530db1e12bf5b7","unstructured":"yes","targets":["method_result:list_collections#/methods/list_collections/returns/$defs/CollectionInfo/properties/label"]},
"group#e4cb7a4d12fe7b8d99f1fe2e2e339a5a133a5d360612ae9ac5fd6a666907cec7":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":740,"context":"identity_access","ip":[0,1000],"pii":[50,960]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"observed_state","source_fingerprint":"e4cb7a4d12fe7b8d99f1fe2e2e339a5a133a5d360612ae9ac5fd6a666907cec7","unstructured":"no","targets":["method_result:list_collections#/methods/list_collections/returns/$defs/CollectionInfo/properties/locked"]},
"group#eba2692f2f10a7db1ed1e3976149c31df2e12a5d9cddad2a5d2cfed8cf10e959":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":410,"context":"identity_access","ip":[0,1000],"pii":[100,910]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"time","source_fingerprint":"eba2692f2f10a7db1ed1e3976149c31df2e12a5d9cddad2a5d2cfed8cf10e959","unstructured":"no","targets":["method_result:list_collections#/methods/list_collections/returns/$defs/CollectionInfo/properties/created"]},
"group#a6a24e34133689477ac8f4f8590bd602bffa03dbda7628cbb64b7bda250b0a53":{"direct_pii":"no","domain":"unresolved","evidence":[{"chunk_id":"chk_ver_f6780474c73e60d4cb3c9aa6_structured-v3_6","chunk_sha256":"39a0cd4b910416254a3d567fe6784e93b055e86225a0c326cc51b144ff590145","source_sha256":"6bc872788f9237e3687e3434353a233b71ed54d7092ab4502f2dab56d1855ad6","source_uri":"https://pages.nist.gov/OSCAL-Reference/models/v1.2.3/mapping/json-reference/","version_id":"ver_f6780474c73e60d4cb3c9aa6"}],"evidence_sufficient":"yes","linkable_pii":"no","model":"jev-1.16.0","proprietary_ip":"no","restricted":"no","review_required":true,"routing":{"confidence":500,"context":"structural_metadata"},"rubric":"field-context-grounded-v3-shared","secret":"no","semantic_role":"time","source_fingerprint":"a6a24e34133689477ac8f4f8590bd602bffa03dbda7628cbb64b7bda250b0a53","unstructured":"no","targets":["method_result:list_collections#/methods/list_collections/returns/$defs/CollectionInfo/properties/modified"]},
"group#44f6bc7a99d838ff4c12f81c41a63cf18c290d2e7d47004fab5a1743b43950d2":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":380,"context":"identity_access","ip":[10,990],"pii":[250,760]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"container","source_fingerprint":"44f6bc7a99d838ff4c12f81c41a63cf18c290d2e7d47004fab5a1743b43950d2","unstructured":"yes","targets":["state#/fields/collections/field_type/array"]},
"group#ffab1f284fd7fa87a6cfccfffd19d7c7a15039039f42bd8f83980599b02ce896":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":490,"context":"structural_metadata","ip":[0,1000],"pii":[90,920]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"time","source_fingerprint":"ffab1f284fd7fa87a6cfccfffd19d7c7a15039039f42bd8f83980599b02ce896","unstructured":"no","targets":["state#/fields/collections/field_type/array/object/created"]},
"group#be421dd26de40a289fc9e67e17b7bdc8e182a294aaac88fbc41da4ed4340a477":{"direct_pii":"unresolved","domain":"software","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":340,"context":"identity_access","ip":[20,980],"pii":[430,580]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"be421dd26de40a289fc9e67e17b7bdc8e182a294aaac88fbc41da4ed4340a477","unstructured":"yes","targets":["state#/fields/collections/field_type/array/object/label"]},
"group#fdded8ca0071956c1a8d5ce584cf6d5fa7571137efaafed2e7af59e32ca239b8":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":600,"context":"identity_access","ip":[10,1000],"pii":[80,930]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"fdded8ca0071956c1a8d5ce584cf6d5fa7571137efaafed2e7af59e32ca239b8","unstructured":"no","targets":["state#/fields/collections/field_type/array/object/locked"]},
"group#65f96335f52d2bf07a17dfcfe536ee92574ea3947f929fc39f46194ac42798cd":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":560,"context":"structural_metadata","ip":[0,1000],"pii":[20,990]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"time","source_fingerprint":"65f96335f52d2bf07a17dfcfe536ee92574ea3947f929fc39f46194ac42798cd","unstructured":"no","targets":["state#/fields/collections/field_type/array/object/modified"]},
"group#7349353c949b4f7f120ce5a4a58ab5495c90e0834f96e12f1960c1db18c98c93":{"direct_pii":"unresolved","domain":"storage","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":370,"context":"identity_access","ip":[50,960],"pii":[190,820]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"7349353c949b4f7f120ce5a4a58ab5495c90e0834f96e12f1960c1db18c98c93","unstructured":"yes","targets":["state#/fields/collections/field_type/array/object/path"]},
"group#2c302426fb36224519da0eeb774145aac9bf1669c8680a9f1563de8891e27e57":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":490,"context":"code_schema","ip":[50,960],"pii":[60,940]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"container","source_fingerprint":"2c302426fb36224519da0eeb774145aac9bf1669c8680a9f1563de8891e27e57","unstructured":"yes","targets":["method_input:get_default_collection#/methods/get_default_collection/args"]},
"group#14b61623fb1acbc677c1081ead4c555d9c1859a8e892c2f915173c0b867abc3d":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":360,"context":"code_schema","ip":[80,930],"pii":[90,910]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"container","source_fingerprint":"14b61623fb1acbc677c1081ead4c555d9c1859a8e892c2f915173c0b867abc3d","unstructured":"yes","targets":["method_result:get_default_collection#/methods/get_default_collection/returns"]},
"group#53b81f4db323190c825de60ec1cd64bf6b6f2dbdae6bbc6bccb440f33a9bd16c":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":340,"context":"application_component","ip":[50,960],"pii":[60,940]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"53b81f4db323190c825de60ec1cd64bf6b6f2dbdae6bbc6bccb440f33a9bd16c","unstructured":"yes","targets":["method_result:get_default_collection#/methods/get_default_collection/returns/properties/default_collection"]},
"group#e01cc76c669b93b8f88961778148cdaf36db3ffd23fcb731732f5667f23c4a89":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":400,"context":"code_schema","ip":[40,970],"pii":[40,960]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"container","source_fingerprint":"e01cc76c669b93b8f88961778148cdaf36db3ffd23fcb731732f5667f23c4a89","unstructured":"yes","targets":["method_input:list_collections#/methods/list_collections/args"]},
"group#5fefa9542949c3c9a16aa3b53b3ead7227f9899eec4568672288d4f3b4cdae17":{"direct_pii":"unresolved","domain":"software","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":460,"context":"code_schema","ip":[60,950],"pii":[130,880]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"container","source_fingerprint":"5fefa9542949c3c9a16aa3b53b3ead7227f9899eec4568672288d4f3b4cdae17","unstructured":"yes","targets":["method_result:list_collections#/methods/list_collections/returns"]},
"group#0e14e488b4f01cd926fc47e62ad0952c66e23caf4db0991489a7fda48d3c9609":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":400,"context":"code_schema","ip":[70,930],"pii":[60,940]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"container","source_fingerprint":"0e14e488b4f01cd926fc47e62ad0952c66e23caf4db0991489a7fda48d3c9609","unstructured":"yes","targets":["method_result:list_collections#/methods/list_collections/returns/$defs/CollectionInfo"]},
"group#7896580cc8b7008dcea68b803b2e6a70061e0cfc79dace70516844f5329b9a02":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":430,"context":"identity_access","ip":[70,930],"pii":[100,910]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"container","source_fingerprint":"7896580cc8b7008dcea68b803b2e6a70061e0cfc79dace70516844f5329b9a02","unstructured":"yes","targets":["method_result:list_collections#/methods/list_collections/returns/properties/collections"]},
"group#ba886820937da34f75fe61589c1292f93ba29f22700f773d8e3b906eb233c68d":{"direct_pii":"unresolved","domain":"software","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":380,"context":"identity_access","ip":[80,930],"pii":[100,900]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"ba886820937da34f75fe61589c1292f93ba29f22700f773d8e3b906eb233c68d","unstructured":"unresolved","targets":["method_result:list_collections#/methods/list_collections/returns/properties/collections/items"]}
}"####,
    }
}
// End source-owned Jev field context.
