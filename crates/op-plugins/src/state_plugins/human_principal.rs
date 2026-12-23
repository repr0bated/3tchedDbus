//! human_principal — the registry of human principals (humans ≠ containers).
//!
//! A human principal is a WireGuard pubkey registered as belonging to a human
//! operator (the Oracle decoy flow authenticates humans; this registry is what
//! the bridge resolves those pubkeys against). The `principal_id` is DERIVED
//! from the pubkey via `op_identity::session::derive_principal_id` (blake3
//! derive_key, context "op-identity human-principal v1") — never
//! caller-supplied — so a principal id can never collide with a container
//! session id (distinct derivation context) and cannot be forged by a caller.
//! `display_alias` is display-only: no method resolves by alias, so alias
//! substitution cannot impersonate a key.
//!
//! Records persist to the Cozo `human_principals` / `human_principal_pubkeys`
//! relations (op-cozo-store); every call is notarized in the immutable event
//! chain by MutationEngine. Method dispatch lives in op-grpc-bridge's
//! `human_principal_dispatch` module — this plugin is the schema of record.

use anyhow::Result;
use async_trait::async_trait;
use op_state::{ApplyResult, Checkpoint, DiffMetadata, PluginCapabilities, StateDiff, StatePlugin};
use op_state_store::PluginSchema;
use serde::{Deserialize, Serialize};
use simd_json::OwnedValue as Value;

/// One registered human principal.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq, schemars::JsonSchema)]
#[schemars(extend("x-oscal-subid" = "sch.service.human-principal.record.schema@v1"))]
pub struct HumanPrincipal {
    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"identity_access","evidence":[{"chunk_id":"chk_ver_a4bf287e6c75ef47a792e631_structured-v2_3880","chunk_sha256":"5f8879bdf66285832074f1a721b296079b04b4708b92cd0fce43604164245f12","source_sha256":"9324021d5d88aeb4ba8f52dd225321bbc64ccc52af0270f9c1b26f1be18ed8ea","source_uri":"https://raw.githubusercontent.com/usnistgov/oscal-content/refs/tags/v1.6.0/nist.gov/SP800-53/rev4/json/NIST_SP-800-53_rev4_catalog.json","version_id":"ver_a4bf287e6c75ef47a792e631"}],"evidence_sufficient":"yes","linkable_pii":"yes","model":"jev-1.16.0","proprietary_ip":"no","restricted":"no","review_required":true,"routing":{"confidence":1000,"context":"identity_access","pii":[2160,420]},"rubric":"field-context-grounded-v3-shared","secret":"no","semantic_role":"unresolved","source_fingerprint":"5048255571f3a474d3ad5bcf355c9acab6fcd291fff792711f4c7646103a3886","st":[72,910,3],"unstructured":"unresolved","semantic_type_hint":"user_identifier"} */ /// Derived principal id (blake3 derive over the pubkey under the
    /// "op-identity human-principal v1" context). Never caller-supplied.
    #[schemars(extend("x-oscal-subid" = "obs.service.human-principal.principal-id@v1"))]
    pub principal_id: String,
    /* x-3tched-field-context: {"direct_pii":"yes","domain":"identity_access","evidence":[{"chunk_id":"chk_ver_c851124f849a522916a7f201_structured-v2_1806","chunk_sha256":"c74321198608776e7551c5412113e3ce79fdab5247f2b79da3ea4203af63ff95","source_sha256":"776a001751702915972260dfd9fdf47681e1aba7d6f40658386c338a4158f909","source_uri":"https://raw.githubusercontent.com/usnistgov/oscal-content/refs/tags/v1.6.0/nist.gov/SP800-53/rev4/json/NIST_SP-800-53_rev4_MODERATE-baseline-resolved-profile_catalog.json","version_id":"ver_c851124f849a522916a7f201"}],"evidence_sufficient":"yes","linkable_pii":"yes","model":"jev-1.16.0","proprietary_ip":"no","restricted":"no","review_required":true,"routing":{"confidence":1000,"context":"identity_access"},"rubric":"field-context-grounded-v3-shared","secret":"no","semantic_role":"unresolved","source_fingerprint":"785a2b91d1645ea00bb3268dc577e29659a92171dd9cfe11308c1955b0206d18","st":[54,1000,3],"unstructured":"unresolved","semantic_type_hint":"public_key"} */ /// WireGuard public key (base64, decodes to 32 bytes) — unique across all
    /// principals, active or revoked; the cryptographic root of the identity.
    #[schemars(extend("x-oscal-subid" = "src.service.human-principal.wireguard-pubkey@v1"))]
    pub human_pubkey: String,
    /* x-3tched-field-context: {"direct_pii":"yes","domain":"identity_access","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":1000,"context":"identity_access","ip":[10,990],"pii":[2000,400]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"c0d591f4cbbbd6f446eeb68b05b2642c724327c67dc70e2e1774913bef9debf7","st":[73,420,3],"unstructured":"yes","semantic_type_hint":"unknown"} */ /// Display-only alias. NEVER authoritative: nothing resolves by alias.
    #[serde(default)]
    pub display_alias: String,
    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"identity_access","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":990,"context":"identity_access","decisions":{"secret":[820,2420]},"ip":[0,1000],"pii":[1390,340]},"rubric":"field-context-v5-semantic-choice","secret":"no","semantic_role":"time","source_fingerprint":"5bca05b50aef72c1e365bdc4fd9abe976d4d1349f727359bbc70830325a3d1d3","st":[68,1000,3],"unstructured":"no","semantic_type_hint":"timestamp"} */ /// Unix seconds when the key was registered.
    pub registered_at: i64,
    /* x-3tched-field-context: {"direct_pii":"no","domain":"identity_access","evidence":[{"chunk_id":"chk_ver_253e1c534eadebef74e71a75_structured-v2_3889","chunk_sha256":"ffd7a897451968e4148de0ae5de5ce91ae47d4705423b4ff9ef07682af33c2f8","source_sha256":"d387f35fdfd8e7dae996ca345fbc2e21807ec131df29502279a95ec2c66bac24","source_uri":"https://raw.githubusercontent.com/usnistgov/oscal-content/v1.0.0/nist.gov/SP800-53/rev4/json/NIST_SP-800-53_rev4_catalog.json","version_id":"ver_253e1c534eadebef74e71a75"}],"evidence_sufficient":"yes","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"no","restricted":"no","review_required":true,"routing":{"confidence":1000,"context":"identity_access","pii":[1480,330]},"rubric":"field-context-grounded-v3-shared","secret":"no","semantic_role":"time","source_fingerprint":"10d52d40cadc117e88a44a6d983288204523560cadb037f0f61df7de95e495da","st":[68,1000,3],"unstructured":"no","semantic_type_hint":"timestamp"} */ /// Unix seconds when the key was revoked; `None` while active. Revocation
    /// is a permanent tombstone — a revoked key can never be re-registered.
    #[serde(default)]
    pub revoked_at: Option<i64>,
}

/// Runtime state: every registered human principal, active and revoked.
#[derive(Debug, Clone, Serialize, Deserialize, Default, schemars::JsonSchema)]
#[schemars(extend("x-oscal-subid" = "sch.service.plugin.human-principal.schema@v1"))]
#[schemars(extend("x-oscal-category" = "service"))]
pub struct HumanPrincipalState {
    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"identity_access","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"yes","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":1000,"context":"identity_access","ip":[10,1000],"pii":[2540,550]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"9af5f30f89e3865617c250fbc06611e35e82aace6a7e0980943fc05a4ebc1f0c","st":[3,960,3],"unstructured":"yes","semantic_type_hint":"collection"} */ /// All known human principals (active and revoked tombstones), sorted by
    /// principal_id.
    #[schemars(extend("x-oscal-subid" = "obs.service.human-principal.principals@v1"))]
    pub principals: Vec<HumanPrincipal>,
}

pub struct HumanPrincipalPlugin;

impl HumanPrincipalPlugin {
    pub fn new() -> Self {
        Self
    }

    /// This plugin's present state, read from its own sealed blob in the SHM
    /// catalog (the blob IS the plugin).
    fn read_state() -> HumanPrincipalState {
        let Some(schema) = op_blob::catalog::read_plugin_schema_shm("human_principal") else {
            return HumanPrincipalState::default();
        };
        let Some(state) = schema.example else {
            return HumanPrincipalState::default();
        };
        simd_json::serde::from_owned_value::<HumanPrincipalState>(state).unwrap_or_default()
    }
}

impl Default for HumanPrincipalPlugin {
    fn default() -> Self {
        Self::new()
    }
}

#[async_trait]
impl StatePlugin for HumanPrincipalPlugin {
    fn name(&self) -> &str {
        "human_principal"
    }

    fn version(&self) -> &str {
        "1.0.0"
    }

    fn schema(&self) -> Option<PluginSchema> {
        let mut schema = super::plugin_scaffold_helpers::human_principal_plugin_schema();
        super::common::oscal::ensure_category_metadata_fields(&mut schema);
        Some(schema.subsidiary(|capability| matches!(capability, "human_principal.read")))
    }

    async fn calculate_diff(&self, _current: &Value, _desired: &Value) -> Result<StateDiff> {
        Ok(StateDiff {
            plugin: self.name().to_string(),
            actions: vec![],
            metadata: DiffMetadata {
                timestamp: chrono::Utc::now().timestamp(),
                current_hash: "schema".to_string(),
                desired_hash: "schema".to_string(),
            },
        })
    }

    async fn apply_state(&self, _diff: &StateDiff) -> Result<ApplyResult> {
        // Mutations go through the human_principal dispatcher (MutationEngine);
        // reconciliation has nothing to converge here.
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
            state_snapshot: simd_json::serde::to_owned_value(Self::read_state())?,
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

/// Canonical `human_principal` schema derived from [`HumanPrincipalState`] via
/// schemars, plus the callable method surface: exactly the six contract
/// methods (register_key / revoke_key / set_alias as Mutations,
/// resolve_key / get_principal / list_principals as Queries).
pub(crate) fn human_principal_schema() -> PluginSchema {
    let root = serde_json::to_value(schemars::schema_for!(HumanPrincipalState))
        .expect("schemars schema serializes to JSON");
    let mut schema = super::schemars_adapter::plugin_schema_from_json(
        "human_principal",
        "1.0.0",
        "Registry of human principals (humans ≠ containers): principal_id derived from the WireGuard pubkey, alias display-only, revocation a permanent tombstone",
        &root,
    );

    // Typed method inputs / outputs.
    #[derive(Debug, Clone, Serialize, Deserialize, schemars::JsonSchema)]
    pub struct RegisterKeyInput {
        /// WireGuard public key (base64, must decode to 32 bytes). The
        /// principal_id is DERIVED from this — never supplied — so a forged
        /// id in extra arguments is never honored.
        pub human_pubkey: String,
        /// Display-only alias (optional; must be unique among ACTIVE
        /// principals when non-empty).
        #[serde(default)]
        pub display_alias: String,
    }
    #[derive(Debug, Clone, Serialize, Deserialize, schemars::JsonSchema)]
    pub struct RegisterKeyOutput {
        pub principal: HumanPrincipal,
    }
    #[derive(Debug, Clone, Serialize, Deserialize, schemars::JsonSchema)]
    pub struct RevokeKeyInput {
        /// WireGuard public key (base64) to revoke. Idempotent on an
        /// already-revoked key (the original `revoked_at` is preserved);
        /// an unknown key is an error.
        pub human_pubkey: String,
    }
    #[derive(Debug, Clone, Serialize, Deserialize, schemars::JsonSchema)]
    pub struct RevokeKeyOutput {
        pub principal: HumanPrincipal,
    }
    #[derive(Debug, Clone, Serialize, Deserialize, schemars::JsonSchema)]
    pub struct SetAliasInput {
        /// Principal to retitle (by derived id, never by alias).
        pub principal_id: String,
        /// New display-only alias; empty clears it.
        #[serde(default)]
        pub display_alias: String,
    }
    #[derive(Debug, Clone, Serialize, Deserialize, schemars::JsonSchema)]
    pub struct SetAliasOutput {
        pub principal: HumanPrincipal,
    }
    #[derive(Debug, Clone, Serialize, Deserialize, schemars::JsonSchema)]
    pub struct ResolveKeyInput {
        /// WireGuard public key (base64) to resolve. Aliases are never
        /// accepted here — alias is display-only data.
        pub human_pubkey: String,
    }
    #[derive(Debug, Clone, Serialize, Deserialize, schemars::JsonSchema)]
    pub struct ResolveKeyOutput {
        /// The principal record, or null when the key is unknown. Revoked
        /// principals resolve with `revoked_at` set (visibility — never as
        /// active).
        pub principal: Option<HumanPrincipal>,
    }
    #[derive(Debug, Clone, Serialize, Deserialize, schemars::JsonSchema)]
    pub struct GetPrincipalInput {
        /// Derived principal id to fetch.
        pub principal_id: String,
    }
    #[derive(Debug, Clone, Serialize, Deserialize, schemars::JsonSchema)]
    pub struct GetPrincipalOutput {
        /// The principal record, or null when the id is unknown.
        pub principal: Option<HumanPrincipal>,
    }
    #[derive(Debug, Clone, Serialize, Deserialize, schemars::JsonSchema)]
    pub struct ListPrincipalsOutput {
        /// All principals, revoked tombstones included.
        pub principals: Vec<HumanPrincipal>,
    }

    use super::plugin_scaffold_helpers::EmptyInput;
    use super::plugin_scaffold_helpers::method_decl_from_schemars_with_output;
    use op_state_store::SideEffect;

    schema.methods.insert(
        "register_key".to_string(),
        method_decl_from_schemars_with_output::<RegisterKeyInput, RegisterKeyOutput>(
            "register_key",
            SideEffect::Mutation,
            false,
            "human_principal.write",
            "mut.service.human-principal.key.register@v1",
        ),
    );
    schema.methods.insert(
        "revoke_key".to_string(),
        method_decl_from_schemars_with_output::<RevokeKeyInput, RevokeKeyOutput>(
            "revoke_key",
            SideEffect::Mutation,
            true,
            "human_principal.write",
            "mut.service.human-principal.key.revoke@v1",
        ),
    );
    schema.methods.insert(
        "set_alias".to_string(),
        method_decl_from_schemars_with_output::<SetAliasInput, SetAliasOutput>(
            "set_alias",
            SideEffect::Mutation,
            true,
            "human_principal.write",
            "mut.service.human-principal.alias.set@v1",
        ),
    );
    schema.methods.insert(
        "resolve_key".to_string(),
        method_decl_from_schemars_with_output::<ResolveKeyInput, ResolveKeyOutput>(
            "resolve_key",
            SideEffect::Read,
            true,
            "human_principal.read",
            "obs.service.human-principal.key.resolve@v1",
        ),
    );
    schema.methods.insert(
        "get_principal".to_string(),
        method_decl_from_schemars_with_output::<GetPrincipalInput, GetPrincipalOutput>(
            "get_principal",
            SideEffect::Read,
            true,
            "human_principal.read",
            "obs.service.human-principal.get@v1",
        ),
    );
    schema.methods.insert(
        "list_principals".to_string(),
        method_decl_from_schemars_with_output::<EmptyInput, ListPrincipalsOutput>(
            "list_principals",
            SideEffect::Read,
            true,
            "human_principal.read",
            "obs.service.human-principal.list@v1",
        ),
    );

    // Method subids are ALSO collected into schema.subids keyed by method
    // name (the unix_socket pattern) so the registry-wide
    // all_plugin_subids_are_valid_and_unique gate collects them. The
    // MethodDecl stays the single source of truth; this is the derived copy.
    for (method, decl) in &schema.methods {
        schema.subids.insert(method.clone(), decl.subid.clone());
    }

    // The mut.* method subids oblige actor_id/capability_id metadata fields;
    // declaring the subids is enough — the fields cannot be forgotten.
    super::common::oscal::ensure_category_metadata_fields(&mut schema);

    schema
}

#[cfg(test)]
mod tests {
    use super::human_principal_schema;
    use op_state_store::SideEffect;

    /// The exact six contract methods — no more, no less (VAL-REGISTRY-001).
    const CONTRACT_METHODS: [&str; 6] = [
        "register_key",
        "revoke_key",
        "set_alias",
        "resolve_key",
        "get_principal",
        "list_principals",
    ];

    #[test]
    fn schema_has_method_surface() {
        let schema = human_principal_schema();
        assert_eq!(
            schema.methods.len(),
            6,
            "exactly the six contract methods, got {:?}",
            schema.methods.keys().collect::<Vec<_>>()
        );
        for method in CONTRACT_METHODS {
            assert!(schema.methods.contains_key(method), "missing {method}");
        }
        // No alias-based lookup method anywhere in the surface: alias is
        // display-only data, never a resolution key.
        for banned in [
            "resolve_alias",
            "get_by_alias",
            "lookup_alias",
            "resolve_by_alias",
            "get_principal_by_alias",
        ] {
            assert!(
                !schema.methods.contains_key(banned),
                "alias-lookup method {banned} must not exist"
            );
        }
    }

    #[test]
    fn method_side_effects_and_capabilities() {
        let schema = human_principal_schema();
        for method in ["register_key", "revoke_key", "set_alias"] {
            let decl = &schema.methods[method];
            assert_eq!(decl.side_effect, SideEffect::Mutation, "{method}");
            assert_eq!(
                decl.required_capability.as_deref(),
                Some("human_principal.write"),
                "{method}"
            );
        }
        for method in ["resolve_key", "get_principal", "list_principals"] {
            let decl = &schema.methods[method];
            assert_eq!(decl.side_effect, SideEffect::Read, "{method}");
            assert_eq!(
                decl.required_capability.as_deref(),
                Some("human_principal.read"),
                "{method}"
            );
        }
    }

    #[test]
    fn human_principal_subids() {
        let schema = human_principal_schema();
        let expected = [
            (
                "register_key",
                "mut.service.human-principal.key.register@v1",
            ),
            ("revoke_key", "mut.service.human-principal.key.revoke@v1"),
            ("set_alias", "mut.service.human-principal.alias.set@v1"),
            ("resolve_key", "obs.service.human-principal.key.resolve@v1"),
            ("get_principal", "obs.service.human-principal.get@v1"),
            ("list_principals", "obs.service.human-principal.list@v1"),
        ];
        for (method, subid) in expected {
            // Declared on the method itself...
            assert_eq!(schema.methods[method].subid, subid, "method {method}");
            // ...and present in the collected registry set under the method
            // key (what all_plugin_subids_are_valid_and_unique collects).
            assert_eq!(
                schema.subids.get(method).map(String::as_str),
                Some(subid),
                "collected subid for {method}"
            );
            crate::state_plugins::common::oscal::validate_subid(subid)
                .unwrap_or_else(|e| panic!("invalid subid {subid}: {e}"));
        }
    }

    #[test]
    fn all_subids_are_valid() {
        let raw = serde_json::to_value(schemars::schema_for!(super::HumanPrincipalState)).unwrap();
        let mut subids = Vec::new();
        collect_subids(&raw, &mut subids);
        assert!(!subids.is_empty());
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

    #[tokio::test]
    async fn human_principal_discoverable_through_inventory() {
        let store = std::sync::Arc::new(op_state_store::MemoryStore::new());
        let registry = crate::default_registry::DefaultPluginRegistry::new(store);

        let available = crate::default_registry::DefaultPluginRegistry::available_plugins();
        assert!(
            available.iter().any(|p| p == "human_principal"),
            "inventory must list human_principal, got {available:?}"
        );

        let plugin = registry.load_plugin("human_principal").await.unwrap();
        assert_eq!(plugin.name(), "human_principal");
        // The real six-method schema — NOT the auto-create review-draft
        // fallback an unknown plugin name would produce.
        let schema = plugin.schema().expect("human_principal schema");
        assert_eq!(schema.methods.len(), 6);
        for method in CONTRACT_METHODS {
            assert!(schema.methods.contains_key(method), "missing {method}");
        }
    }
}

// Self-registration: the plugin registry discovers this via inventory
// (single source of the catalog; no central dispatch list).
inventory::submit! {
    crate::default_registry::PluginReg::new("human_principal", |_ctx| std::sync::Arc::new(HumanPrincipalPlugin::new()))
}

// Source-owned Jev field context. Candidate classifications require review.
inventory::submit! {
    op_blob::field_context::PluginFieldContexts {
        plugin_id: "human_principal",
        contract_sha256: "f57405b3b058047a4c98aade6e58a3dd39252736f1a6269ebcfe99b8c5132ab2",
        annotations_json: r####"{
"group#5048255571f3a474d3ad5bcf355c9acab6fcd291fff792711f4c7646103a3886":{"direct_pii":"unresolved","domain":"identity_access","evidence":[{"chunk_id":"chk_ver_a4bf287e6c75ef47a792e631_structured-v2_3880","chunk_sha256":"5f8879bdf66285832074f1a721b296079b04b4708b92cd0fce43604164245f12","source_sha256":"9324021d5d88aeb4ba8f52dd225321bbc64ccc52af0270f9c1b26f1be18ed8ea","source_uri":"https://raw.githubusercontent.com/usnistgov/oscal-content/refs/tags/v1.6.0/nist.gov/SP800-53/rev4/json/NIST_SP-800-53_rev4_catalog.json","version_id":"ver_a4bf287e6c75ef47a792e631"}],"evidence_sufficient":"yes","linkable_pii":"yes","model":"jev-1.16.0","proprietary_ip":"no","restricted":"no","review_required":true,"routing":{"confidence":1000,"context":"identity_access","pii":[2160,420]},"rubric":"field-context-grounded-v3-shared","secret":"no","semantic_role":"unresolved","source_fingerprint":"5048255571f3a474d3ad5bcf355c9acab6fcd291fff792711f4c7646103a3886","st":[72,910,3],"unstructured":"unresolved","targets":["method_result:get_principal#/methods/get_principal/returns/$defs/HumanPrincipal/properties/principal_id","method_result:list_principals#/methods/list_principals/returns/$defs/HumanPrincipal/properties/principal_id","method_result:register_key#/methods/register_key/returns/$defs/HumanPrincipal/properties/principal_id","method_result:resolve_key#/methods/resolve_key/returns/$defs/HumanPrincipal/properties/principal_id","method_result:revoke_key#/methods/revoke_key/returns/$defs/HumanPrincipal/properties/principal_id","method_result:set_alias#/methods/set_alias/returns/$defs/HumanPrincipal/properties/principal_id","state#/fields/principals/field_type/array/object/principal_id"]},
"group#785a2b91d1645ea00bb3268dc577e29659a92171dd9cfe11308c1955b0206d18":{"direct_pii":"yes","domain":"identity_access","evidence":[{"chunk_id":"chk_ver_c851124f849a522916a7f201_structured-v2_1806","chunk_sha256":"c74321198608776e7551c5412113e3ce79fdab5247f2b79da3ea4203af63ff95","source_sha256":"776a001751702915972260dfd9fdf47681e1aba7d6f40658386c338a4158f909","source_uri":"https://raw.githubusercontent.com/usnistgov/oscal-content/refs/tags/v1.6.0/nist.gov/SP800-53/rev4/json/NIST_SP-800-53_rev4_MODERATE-baseline-resolved-profile_catalog.json","version_id":"ver_c851124f849a522916a7f201"}],"evidence_sufficient":"yes","linkable_pii":"yes","model":"jev-1.16.0","proprietary_ip":"no","restricted":"no","review_required":true,"routing":{"confidence":1000,"context":"identity_access"},"rubric":"field-context-grounded-v3-shared","secret":"no","semantic_role":"unresolved","source_fingerprint":"785a2b91d1645ea00bb3268dc577e29659a92171dd9cfe11308c1955b0206d18","st":[54,1000,3],"unstructured":"unresolved","targets":["method_result:get_principal#/methods/get_principal/returns/$defs/HumanPrincipal/properties/human_pubkey","method_result:list_principals#/methods/list_principals/returns/$defs/HumanPrincipal/properties/human_pubkey","method_result:register_key#/methods/register_key/returns/$defs/HumanPrincipal/properties/human_pubkey","method_result:resolve_key#/methods/resolve_key/returns/$defs/HumanPrincipal/properties/human_pubkey","method_result:revoke_key#/methods/revoke_key/returns/$defs/HumanPrincipal/properties/human_pubkey","method_result:set_alias#/methods/set_alias/returns/$defs/HumanPrincipal/properties/human_pubkey","state#/fields/principals/field_type/array/object/human_pubkey"]},
"group#c0d591f4cbbbd6f446eeb68b05b2642c724327c67dc70e2e1774913bef9debf7":{"direct_pii":"yes","domain":"identity_access","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":1000,"context":"identity_access","ip":[10,990],"pii":[2000,400]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"c0d591f4cbbbd6f446eeb68b05b2642c724327c67dc70e2e1774913bef9debf7","st":[73,420,3],"unstructured":"yes","targets":["method_result:get_principal#/methods/get_principal/returns/$defs/HumanPrincipal/properties/display_alias","method_result:list_principals#/methods/list_principals/returns/$defs/HumanPrincipal/properties/display_alias","method_result:register_key#/methods/register_key/returns/$defs/HumanPrincipal/properties/display_alias","method_result:resolve_key#/methods/resolve_key/returns/$defs/HumanPrincipal/properties/display_alias","method_result:revoke_key#/methods/revoke_key/returns/$defs/HumanPrincipal/properties/display_alias","method_result:set_alias#/methods/set_alias/returns/$defs/HumanPrincipal/properties/display_alias","state#/fields/principals/field_type/array/object/display_alias"]},
"group#5bca05b50aef72c1e365bdc4fd9abe976d4d1349f727359bbc70830325a3d1d3":{"direct_pii":"unresolved","domain":"identity_access","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":990,"context":"identity_access","decisions":{"secret":[820,2420]},"ip":[0,1000],"pii":[1390,340]},"rubric":"field-context-v5-semantic-choice","secret":"no","semantic_role":"time","source_fingerprint":"5bca05b50aef72c1e365bdc4fd9abe976d4d1349f727359bbc70830325a3d1d3","st":[68,1000,3],"unstructured":"no","targets":["method_result:get_principal#/methods/get_principal/returns/$defs/HumanPrincipal/properties/registered_at","method_result:list_principals#/methods/list_principals/returns/$defs/HumanPrincipal/properties/registered_at","method_result:register_key#/methods/register_key/returns/$defs/HumanPrincipal/properties/registered_at","method_result:resolve_key#/methods/resolve_key/returns/$defs/HumanPrincipal/properties/registered_at","method_result:revoke_key#/methods/revoke_key/returns/$defs/HumanPrincipal/properties/registered_at","method_result:set_alias#/methods/set_alias/returns/$defs/HumanPrincipal/properties/registered_at","state#/fields/principals/field_type/array/object/registered_at"]},
"group#10d52d40cadc117e88a44a6d983288204523560cadb037f0f61df7de95e495da":{"direct_pii":"no","domain":"identity_access","evidence":[{"chunk_id":"chk_ver_253e1c534eadebef74e71a75_structured-v2_3889","chunk_sha256":"ffd7a897451968e4148de0ae5de5ce91ae47d4705423b4ff9ef07682af33c2f8","source_sha256":"d387f35fdfd8e7dae996ca345fbc2e21807ec131df29502279a95ec2c66bac24","source_uri":"https://raw.githubusercontent.com/usnistgov/oscal-content/v1.0.0/nist.gov/SP800-53/rev4/json/NIST_SP-800-53_rev4_catalog.json","version_id":"ver_253e1c534eadebef74e71a75"}],"evidence_sufficient":"yes","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"no","restricted":"no","review_required":true,"routing":{"confidence":1000,"context":"identity_access","pii":[1480,330]},"rubric":"field-context-grounded-v3-shared","secret":"no","semantic_role":"time","source_fingerprint":"10d52d40cadc117e88a44a6d983288204523560cadb037f0f61df7de95e495da","st":[68,1000,3],"unstructured":"no","targets":["method_result:get_principal#/methods/get_principal/returns/$defs/HumanPrincipal/properties/revoked_at","method_result:list_principals#/methods/list_principals/returns/$defs/HumanPrincipal/properties/revoked_at","method_result:register_key#/methods/register_key/returns/$defs/HumanPrincipal/properties/revoked_at","method_result:resolve_key#/methods/resolve_key/returns/$defs/HumanPrincipal/properties/revoked_at","method_result:revoke_key#/methods/revoke_key/returns/$defs/HumanPrincipal/properties/revoked_at","method_result:set_alias#/methods/set_alias/returns/$defs/HumanPrincipal/properties/revoked_at","state#/fields/principals/field_type/array/object/revoked_at"]},
"group#9af5f30f89e3865617c250fbc06611e35e82aace6a7e0980943fc05a4ebc1f0c":{"direct_pii":"unresolved","domain":"identity_access","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"yes","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":1000,"context":"identity_access","ip":[10,1000],"pii":[2540,550]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"9af5f30f89e3865617c250fbc06611e35e82aace6a7e0980943fc05a4ebc1f0c","st":[3,960,3],"unstructured":"yes","targets":["state#/fields/principals"]},
"group#8c25ba8cfdf98f8448f13482f955e3a685a4904b271d09ee61da7f7241f27e2d":{"direct_pii":"yes","domain":"unresolved","evidence":[{"chunk_id":"chk_ver_1b13b976f8a7fa5a91d8ad04_structured-v2_4745","chunk_sha256":"3628c2ffc33f46ecf832c05a973c950f0a18c6729bd6e978fdc40eef73647caf","source_sha256":"64ca6b4161de51ab6af098a7d101d326f14c95e1abf721396cd8a049e8115eeb","source_uri":"https://raw.githubusercontent.com/usnistgov/oscal-content/refs/tags/v1.6.0/nist.gov/SP800-53/rev5/json/NIST_SP-800-53_rev5_catalog.json","version_id":"ver_1b13b976f8a7fa5a91d8ad04"}],"evidence_sufficient":"yes","linkable_pii":"yes","model":"jev-1.16.0","proprietary_ip":"no","restricted":"unresolved","review_required":true,"routing":{"confidence":790,"context":"identity_access"},"rubric":"field-context-grounded-v3-shared","secret":"no","semantic_role":"identity","source_fingerprint":"8c25ba8cfdf98f8448f13482f955e3a685a4904b271d09ee61da7f7241f27e2d","st":[72,970,3],"unstructured":"yes","targets":["state#/fields/actor_id"]},
"group#c9b2c3c414fadd4809601bf54bf95c6274ee345c956db5a9489fb828a397468a":{"direct_pii":"unresolved","domain":"identity_access","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":980,"context":"identity_access","ip":[20,990],"pii":[170,840]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"policy","source_fingerprint":"c9b2c3c414fadd4809601bf54bf95c6274ee345c956db5a9489fb828a397468a","st":[47,630,3],"unstructured":"yes","targets":["state#/fields/capability_id"]},
"group#abbd219af7847275fe36d342bac7cf22905fe35d5a90f648cee5d9794aab7b06":{"direct_pii":"unresolved","domain":"identity_access","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"yes","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":770,"context":"identity_access","ip":[10,1000],"pii":[1670,200]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"abbd219af7847275fe36d342bac7cf22905fe35d5a90f648cee5d9794aab7b06","st":[65,580,3],"unstructured":"yes","targets":["state#/fields/principals/field_type/array"]},
"group#0dedf0bbfbcad5c27876810ebade00f4fae17dcc47593eb8504eadeda4190d73":{"direct_pii":"unresolved","domain":"identity_access","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":710,"context":"identity_access","ip":[10,990],"pii":[1380,350]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"container","source_fingerprint":"0dedf0bbfbcad5c27876810ebade00f4fae17dcc47593eb8504eadeda4190d73","st":[65,1000,2],"unstructured":"yes","targets":["method_input:get_principal#/methods/get_principal/args"]},
"group#6eb66b5ed8f2f5836da32d0ea46a9dc7fd84664f57d251addb282390b0447be6":{"direct_pii":"unresolved","domain":"identity_access","evidence":[{"chunk_id":"chk_ver_884d4468e577f76c8de25261_structured-v3_2","chunk_sha256":"ab1f39396b4c603d4e84a12acb933b62e1c9837e0432a26ee6fafc112ab65ffa","source_sha256":"f09465ab7d6625fb743401f62ce78f82c73bc8a3d26b698aefbcd6e26e543a91","source_uri":"https://raw.githubusercontent.com/oscal-compass/compliance-trestle-demos/55275d2e5b29d672c74d78eefecfd53d2d46d6d5/ssp_author_demo/test_system/ia/ia-8.md","version_id":"ver_884d4468e577f76c8de25261"}],"evidence_sufficient":"yes","linkable_pii":"yes","model":"jev-1.16.0","proprietary_ip":"no","restricted":"unresolved","review_required":true,"routing":{"confidence":980,"context":"identity_access","pii":[1850,290]},"rubric":"field-context-grounded-v3-shared","secret":"no","semantic_role":"identity","source_fingerprint":"6eb66b5ed8f2f5836da32d0ea46a9dc7fd84664f57d251addb282390b0447be6","st":[72,990,3],"unstructured":"yes","targets":["method_input:get_principal#/methods/get_principal/args/properties/principal_id"]},
"group#cde73e61c9a02e1f7373b20e0ad107f064f696e0621b9dea8c573aded5d68f1f":{"direct_pii":"unresolved","domain":"identity_access","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":740,"context":"identity_access","ip":[0,1000],"pii":[1920,310]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"container","source_fingerprint":"cde73e61c9a02e1f7373b20e0ad107f064f696e0621b9dea8c573aded5d68f1f","st":[65,1000,2],"unstructured":"yes","targets":["method_result:get_principal#/methods/get_principal/returns"]},
"group#2b55039fbf714e5d8d968faa9d79d86db83d997665b4973af46166367ed62cdc":{"direct_pii":"unresolved","domain":"identity_access","evidence":[{"chunk_id":"chk_ver_b31837cfa6a88670867edd5f_structured-v2_2639","chunk_sha256":"6356291f749e0cf5d5a9761e9661bb74a0506622293725590bbd702112d7ac65","source_sha256":"2669049c8022811243fab135cc9e807212655386d040219b6d24c501d1573da9","source_uri":"https://raw.githubusercontent.com/oscal-compass-lab/fedramp-automation/76d0473eafe60676d4acbd6cd76362092c389c46/dist/content/rev4/baselines/json/FedRAMP_rev4_HIGH-baseline-resolved-profile_catalog.json","version_id":"ver_b31837cfa6a88670867edd5f"}],"evidence_sufficient":"yes","linkable_pii":"yes","model":"jev-1.16.0","proprietary_ip":"no","restricted":"unresolved","review_required":true,"routing":{"confidence":960,"context":"identity_access","pii":[2040,40]},"rubric":"field-context-grounded-v3-shared","secret":"no","semantic_role":"identity","source_fingerprint":"2b55039fbf714e5d8d968faa9d79d86db83d997665b4973af46166367ed62cdc","st":[65,980,3],"unstructured":"yes","targets":["method_result:get_principal#/methods/get_principal/returns/$defs/HumanPrincipal","method_result:list_principals#/methods/list_principals/returns/$defs/HumanPrincipal","method_result:register_key#/methods/register_key/returns/$defs/HumanPrincipal","method_result:resolve_key#/methods/resolve_key/returns/$defs/HumanPrincipal","method_result:revoke_key#/methods/revoke_key/returns/$defs/HumanPrincipal","method_result:set_alias#/methods/set_alias/returns/$defs/HumanPrincipal"]},
"group#7ed7981b0a52ed4cf2497625680782914f151662a6d80be24684d69b179ae283":{"direct_pii":"unresolved","domain":"identity_access","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"yes","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":980,"context":"identity_access","ip":[10,1000],"pii":[2060,60]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"7ed7981b0a52ed4cf2497625680782914f151662a6d80be24684d69b179ae283","st":[65,950,3],"unstructured":"unresolved","targets":["method_result:get_principal#/methods/get_principal/returns/properties/principal"]},
"group#56026101036f8e4b2793cfee7f091d8268066b408de7150362583db3c17d4e90":{"direct_pii":"unresolved","domain":"identity_access","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"yes","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":930,"context":"identity_access","ip":[0,1000],"pii":[1940,300]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"56026101036f8e4b2793cfee7f091d8268066b408de7150362583db3c17d4e90","st":[59,1000,2],"unstructured":"yes","targets":["method_result:get_principal#/methods/get_principal/returns/properties/principal/anyOf/0"]},
"group#8ab8158050e53a0c873942448c58b6e04ec19599ddcf348da463f14741c2ceb7":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":660,"context":"identity_access","ip":[0,1000],"pii":[460,520]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"8ab8158050e53a0c873942448c58b6e04ec19599ddcf348da463f14741c2ceb7","st":[40,1000,2],"unstructured":"no","targets":["method_result:get_principal#/methods/get_principal/returns/properties/principal/anyOf/1"]},
"group#546f214afc930f12cebb497fde7c9513621afcab1091cbdc11073b79b5d1355d":{"direct_pii":"unresolved","domain":"identity_access","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":690,"context":"identity_access","ip":[10,1000],"pii":[670,320]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"container","source_fingerprint":"546f214afc930f12cebb497fde7c9513621afcab1091cbdc11073b79b5d1355d","st":[65,1000,2],"unstructured":"yes","targets":["method_input:list_principals#/methods/list_principals/args"]},
"group#a9498e5e31f98cb3f44185a03ec58f18e602d6c946a5a662bef484fc7df4ed67":{"direct_pii":"unresolved","domain":"identity_access","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":710,"context":"identity_access","ip":[10,990],"pii":[1740,160]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"container","source_fingerprint":"a9498e5e31f98cb3f44185a03ec58f18e602d6c946a5a662bef484fc7df4ed67","st":[65,1000,2],"unstructured":"yes","targets":["method_result:list_principals#/methods/list_principals/returns"]},
"group#605bead14082a5088ed5d935fb06491699385f2d8e326889efc762317f57e919":{"direct_pii":"unresolved","domain":"identity_access","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"yes","review_required":true,"routing":{"confidence":970,"context":"identity_access","ip":[10,1000],"pii":[2120,100]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"605bead14082a5088ed5d935fb06491699385f2d8e326889efc762317f57e919","st":[3,960,3],"unstructured":"yes","targets":["method_result:list_principals#/methods/list_principals/returns/properties/principals"]},
"group#e3ff5513f195ffd0a718b022facad85a77ccc093c5c2f013bc8c00cc37ce4d3b":{"direct_pii":"unresolved","domain":"identity_access","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"yes","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":940,"context":"identity_access","ip":[10,990],"pii":[1900,50]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"e3ff5513f195ffd0a718b022facad85a77ccc093c5c2f013bc8c00cc37ce4d3b","st":[59,1000,2],"unstructured":"unresolved","targets":["method_result:list_principals#/methods/list_principals/returns/properties/principals/items"]},
"group#9f516d252a618f49b64e114f0b8af53d0fc4a6c9c4fe452a0d0614de71e1cfb3":{"direct_pii":"unresolved","domain":"identity_access","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":820,"context":"identity_access","ip":[10,990],"pii":[2000,0]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"container","source_fingerprint":"9f516d252a618f49b64e114f0b8af53d0fc4a6c9c4fe452a0d0614de71e1cfb3","st":[65,1000,2],"unstructured":"yes","targets":["method_input:register_key#/methods/register_key/args"]},
"group#2019b60eb049853a665ba1c5aee40c06e0403f7ed08caeec96df446836c601c9":{"direct_pii":"unresolved","domain":"identity_access","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":980,"context":"identity_access","ip":[10,990],"pii":[1570,380]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"identity","source_fingerprint":"2019b60eb049853a665ba1c5aee40c06e0403f7ed08caeec96df446836c601c9","st":[73,780,3],"unstructured":"yes","targets":["method_input:register_key#/methods/register_key/args/properties/display_alias"]},
"group#a3ccad1b118602acff748f5134387fce51aa3056d4678b1888d4b64f497d4e22":{"direct_pii":"unresolved","domain":"identity_access","evidence":[{"chunk_id":"chk_ver_253e1c534eadebef74e71a75_structured-v2_3953","chunk_sha256":"1f738be11d7459ddc44cfa84579b12dedac80f7b2041f277a2775b220c84adce","source_sha256":"d387f35fdfd8e7dae996ca345fbc2e21807ec131df29502279a95ec2c66bac24","source_uri":"https://raw.githubusercontent.com/usnistgov/oscal-content/v1.0.0/nist.gov/SP800-53/rev4/json/NIST_SP-800-53_rev4_catalog.json","version_id":"ver_253e1c534eadebef74e71a75"}],"evidence_sufficient":"yes","linkable_pii":"yes","model":"jev-1.16.0","proprietary_ip":"no","restricted":"no","review_required":true,"routing":{"confidence":980,"context":"identity_access","pii":[1670,110]},"rubric":"field-context-grounded-v3-shared","secret":"no","semantic_role":"unresolved","source_fingerprint":"a3ccad1b118602acff748f5134387fce51aa3056d4678b1888d4b64f497d4e22","st":[54,1000,3],"unstructured":"yes","targets":["method_input:register_key#/methods/register_key/args/properties/human_pubkey"]},
"group#c75c57e0288a74f865bdf7b6007a152b7e0639121e9628120c36f61f06e1e2e9":{"direct_pii":"unresolved","domain":"identity_access","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":800,"context":"identity_access","ip":[20,990],"pii":[2010,30]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"container","source_fingerprint":"c75c57e0288a74f865bdf7b6007a152b7e0639121e9628120c36f61f06e1e2e9","st":[65,1000,2],"unstructured":"unresolved","targets":["method_result:register_key#/methods/register_key/returns"]},
"group#bb7342db4a3917e05cb580ab4460032a4b7d26c257c58f81c93f7e0668f81043":{"direct_pii":"unresolved","domain":"identity_access","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"yes","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":960,"context":"identity_access","ip":[10,990],"pii":[2090,110]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"identity","source_fingerprint":"bb7342db4a3917e05cb580ab4460032a4b7d26c257c58f81c93f7e0668f81043","st":[65,910,3],"unstructured":"unresolved","targets":["method_result:register_key#/methods/register_key/returns/properties/principal"]},
"group#9a86795eb9413ddbf47f824eccf2675490fac8473a4182d33271007173260550":{"direct_pii":"unresolved","domain":"identity_access","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":810,"context":"identity_access","ip":[10,990],"pii":[1300,370]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"container","source_fingerprint":"9a86795eb9413ddbf47f824eccf2675490fac8473a4182d33271007173260550","st":[65,1000,2],"unstructured":"unresolved","targets":["method_input:resolve_key#/methods/resolve_key/args"]},
"group#38fa52c07d0b96902fd6cd5c3b926cd34e9e096dcd4fc627a91cde9e31636ec4":{"direct_pii":"unresolved","domain":"identity_access","evidence":[{"chunk_id":"chk_ver_884d4468e577f76c8de25261_structured-v3_2","chunk_sha256":"ab1f39396b4c603d4e84a12acb933b62e1c9837e0432a26ee6fafc112ab65ffa","source_sha256":"f09465ab7d6625fb743401f62ce78f82c73bc8a3d26b698aefbcd6e26e543a91","source_uri":"https://raw.githubusercontent.com/oscal-compass/compliance-trestle-demos/55275d2e5b29d672c74d78eefecfd53d2d46d6d5/ssp_author_demo/test_system/ia/ia-8.md","version_id":"ver_884d4468e577f76c8de25261"}],"evidence_sufficient":"yes","linkable_pii":"yes","model":"jev-1.16.0","proprietary_ip":"no","restricted":"no","review_required":true,"routing":{"confidence":980,"context":"identity_access","pii":[1480,280]},"rubric":"field-context-grounded-v3-shared","secret":"no","semantic_role":"unresolved","source_fingerprint":"38fa52c07d0b96902fd6cd5c3b926cd34e9e096dcd4fc627a91cde9e31636ec4","st":[54,1000,3],"unstructured":"yes","targets":["method_input:resolve_key#/methods/resolve_key/args/properties/human_pubkey"]},
"group#3d2ba5fa23866b16c16a88c9e26b9c06c6ade4c764e2378404c2c92296a9ea79":{"direct_pii":"unresolved","domain":"identity_access","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":690,"context":"identity_access","ip":[10,990],"pii":[1760,170]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"container","source_fingerprint":"3d2ba5fa23866b16c16a88c9e26b9c06c6ade4c764e2378404c2c92296a9ea79","st":[65,1000,2],"unstructured":"yes","targets":["method_result:resolve_key#/methods/resolve_key/returns"]},
"group#56ecaa5004d5e508c3a6453f3dd861935a9820e80fcbcfac458106a17c6436e0":{"direct_pii":"unresolved","domain":"identity_access","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"yes","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":970,"context":"identity_access","ip":[10,990],"pii":[2070,70]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"identity","source_fingerprint":"56ecaa5004d5e508c3a6453f3dd861935a9820e80fcbcfac458106a17c6436e0","st":[65,980,3],"unstructured":"unresolved","targets":["method_result:resolve_key#/methods/resolve_key/returns/properties/principal"]},
"group#afd1c95bbf1a0f9accd158c219b03d002c4178baf8cafb7d85c5e8e8c0eb0aa8":{"direct_pii":"unresolved","domain":"identity_access","evidence":[{"chunk_id":"chk_ver_253e1c534eadebef74e71a75_structured-v2_3939","chunk_sha256":"4b97b6d99713261c876d055799d9621392bf7c52fc68922ba2390284cb6ae52d","source_sha256":"d387f35fdfd8e7dae996ca345fbc2e21807ec131df29502279a95ec2c66bac24","source_uri":"https://raw.githubusercontent.com/usnistgov/oscal-content/v1.0.0/nist.gov/SP800-53/rev4/json/NIST_SP-800-53_rev4_catalog.json","version_id":"ver_253e1c534eadebef74e71a75"}],"evidence_sufficient":"yes","linkable_pii":"yes","model":"jev-1.16.0","proprietary_ip":"no","restricted":"unresolved","review_required":true,"routing":{"confidence":900,"context":"identity_access","pii":[1920,310]},"rubric":"field-context-grounded-v3-shared","secret":"no","semantic_role":"identity","source_fingerprint":"afd1c95bbf1a0f9accd158c219b03d002c4178baf8cafb7d85c5e8e8c0eb0aa8","st":[59,1000,2],"unstructured":"unresolved","targets":["method_result:resolve_key#/methods/resolve_key/returns/properties/principal/anyOf/0"]},
"group#42d3a34646bd3d7384767a375b38ef44a9105b78045862cce9b488955c384d42":{"direct_pii":"no","domain":"identity_access","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"no","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":600,"context":"identity_access","decisions":{"direct_pii":[910,2380],"linkable_pii":[910,2380]},"ip":[0,1000],"pii":[390,610]},"rubric":"field-context-v5-semantic-choice","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"42d3a34646bd3d7384767a375b38ef44a9105b78045862cce9b488955c384d42","st":[40,1000,2],"unstructured":"no","targets":["method_result:resolve_key#/methods/resolve_key/returns/properties/principal/anyOf/1"]},
"group#8074be958df9621be20285deab35bf820fff274616542e05af1c12884a6ab287":{"direct_pii":"unresolved","domain":"identity_access","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":800,"context":"identity_access","ip":[10,990],"pii":[1450,330]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"container","source_fingerprint":"8074be958df9621be20285deab35bf820fff274616542e05af1c12884a6ab287","st":[65,1000,2],"unstructured":"yes","targets":["method_input:revoke_key#/methods/revoke_key/args"]},
"group#6a14d3f94731be61faed10f53eb8ce96730efc2fd3a576773eb4cf3034cd4603":{"direct_pii":"no","domain":"identity_access","evidence":[{"chunk_id":"chk_ver_f22e7af6a63b7e63846c6dd2_structured-v2_8652","chunk_sha256":"b0321935a8ea9ffe0119c387d3b2c3df3f8de174d4ef7481d1c9605857c83ca7","source_sha256":"81cf2de45ede9aef3de7ce09d65ea9d32f662c483bbf916f6e346292b22f7763","source_uri":"https://raw.githubusercontent.com/usnistgov/oscal-content/refs/tags/v1.3.0/nist.gov/SP800-53/rev5/json/NIST_SP-800-53_rev5_catalog.json","version_id":"ver_f22e7af6a63b7e63846c6dd2"}],"evidence_sufficient":"yes","linkable_pii":"yes","model":"jev-1.16.0","proprietary_ip":"no","restricted":"no","review_required":true,"routing":{"confidence":990,"context":"identity_access"},"rubric":"field-context-grounded-v3-shared","secret":"no","semantic_role":"unresolved","source_fingerprint":"6a14d3f94731be61faed10f53eb8ce96730efc2fd3a576773eb4cf3034cd4603","st":[54,1000,3],"unstructured":"yes","targets":["method_input:revoke_key#/methods/revoke_key/args/properties/human_pubkey"]},
"group#bc8308ea8bde70531f7251f8e7ee3f1dd0f301120c8163be292180099b534f2c":{"direct_pii":"unresolved","domain":"identity_access","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":700,"context":"identity_access","ip":[10,990],"pii":[1740,180]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"bc8308ea8bde70531f7251f8e7ee3f1dd0f301120c8163be292180099b534f2c","st":[65,1000,2],"unstructured":"yes","targets":["method_result:revoke_key#/methods/revoke_key/returns"]},
"group#12c0ce6a8503e00aae5e57cfe882282d2de731e489a487ef164a70225a397d0f":{"direct_pii":"unresolved","domain":"identity_access","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":940,"context":"identity_access","ip":[10,1000],"pii":[2200,190]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"identity","source_fingerprint":"12c0ce6a8503e00aae5e57cfe882282d2de731e489a487ef164a70225a397d0f","st":[65,760,3],"unstructured":"yes","targets":["method_result:revoke_key#/methods/revoke_key/returns/properties/principal"]},
"group#7b79044308deb620f6c6d9a4b6a7aa4c71328a3fbc2205657ae79a74fdb46797":{"direct_pii":"unresolved","domain":"identity_access","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":760,"context":"identity_access","ip":[20,980],"pii":[1570,290]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"container","source_fingerprint":"7b79044308deb620f6c6d9a4b6a7aa4c71328a3fbc2205657ae79a74fdb46797","st":[65,1000,2],"unstructured":"yes","targets":["method_input:set_alias#/methods/set_alias/args"]},
"group#170ced414e9589fe4deaf7ccf225f91ee69fff624097869e7f2e63bca103fa26":{"direct_pii":"unresolved","domain":"identity_access","evidence":[{"chunk_id":"chk_ver_1b13b976f8a7fa5a91d8ad04_structured-v2_1218","chunk_sha256":"79c7fa6ed0736801598c809692e84a73db1e9cb3c09b8471eac07f3abe05b240","source_sha256":"64ca6b4161de51ab6af098a7d101d326f14c95e1abf721396cd8a049e8115eeb","source_uri":"https://raw.githubusercontent.com/usnistgov/oscal-content/refs/tags/v1.6.0/nist.gov/SP800-53/rev5/json/NIST_SP-800-53_rev5_catalog.json","version_id":"ver_1b13b976f8a7fa5a91d8ad04"}],"evidence_sufficient":"yes","linkable_pii":"yes","model":"jev-1.16.0","proprietary_ip":"no","restricted":"no","review_required":true,"routing":{"confidence":990,"context":"identity_access","pii":[1950,0]},"rubric":"field-context-grounded-v3-shared","secret":"no","semantic_role":"unresolved","source_fingerprint":"170ced414e9589fe4deaf7ccf225f91ee69fff624097869e7f2e63bca103fa26","st":[73,520,3],"unstructured":"yes","targets":["method_input:set_alias#/methods/set_alias/args/properties/display_alias"]},
"group#1531d352e3652bc7df648668e2e42a20fb04990d11230f9ebf9a2153aa739f5f":{"direct_pii":"unresolved","domain":"identity_access","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"yes","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":990,"context":"identity_access","ip":[0,1000],"pii":[1800,250]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"1531d352e3652bc7df648668e2e42a20fb04990d11230f9ebf9a2153aa739f5f","st":[72,990,3],"unstructured":"yes","targets":["method_input:set_alias#/methods/set_alias/args/properties/principal_id"]},
"group#16e0e7f782f44cef81239185b7e7555abcb97765974a29458cb6fac3bdecc0c3":{"direct_pii":"unresolved","domain":"identity_access","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":630,"context":"identity_access","ip":[20,980],"pii":[1910,0]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"container","source_fingerprint":"16e0e7f782f44cef81239185b7e7555abcb97765974a29458cb6fac3bdecc0c3","st":[65,1000,2],"unstructured":"yes","targets":["method_result:set_alias#/methods/set_alias/returns"]},
"group#c2537ea4f7c87c874ca8e2a1c1688f50ad963103778b0376d2eb74be5cfd5fc6":{"direct_pii":"unresolved","domain":"identity_access","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"yes","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":960,"context":"identity_access","ip":[10,990],"pii":[2290,300]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"identity","source_fingerprint":"c2537ea4f7c87c874ca8e2a1c1688f50ad963103778b0376d2eb74be5cfd5fc6","st":[65,750,3],"unstructured":"yes","targets":["method_result:set_alias#/methods/set_alias/returns/properties/principal"]}
}"####,
    }
}
// End source-owned Jev field context.
