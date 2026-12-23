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
    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"identity_access","evidence":[{"chunk_id":"chk_ver_a4bf287e6c75ef47a792e631_structured-v2_3880","chunk_sha256":"5f8879bdf66285832074f1a721b296079b04b4708b92cd0fce43604164245f12","source_sha256":"9324021d5d88aeb4ba8f52dd225321bbc64ccc52af0270f9c1b26f1be18ed8ea","source_uri":"https://raw.githubusercontent.com/usnistgov/oscal-content/refs/tags/v1.6.0/nist.gov/SP800-53/rev4/json/NIST_SP-800-53_rev4_catalog.json","version_id":"ver_a4bf287e6c75ef47a792e631"}],"evidence_sufficient":"yes","linkable_pii":"yes","model":"jev-1.16.0","proprietary_ip":"no","restricted":"no","review_required":true,"routing":{"confidence":1000,"context":"identity_access","pii":[2160,420]},"rubric":"field-context-grounded-v3-shared","secret":"no","semantic_role":"unresolved","source_fingerprint":"9c3e86d58d454194db4d9dec6e79f31d091ff6fc20937d073e014c758c8f0b1b","unstructured":"unresolved"} */ /// Derived principal id (blake3 derive over the pubkey under the
    /// "op-identity human-principal v1" context). Never caller-supplied.
    #[schemars(extend("x-oscal-subid" = "obs.service.human-principal.principal-id@v1"))]
    pub principal_id: String,
    /* x-3tched-field-context: {"direct_pii":"yes","domain":"identity_access","evidence":[{"chunk_id":"chk_ver_c851124f849a522916a7f201_structured-v2_1806","chunk_sha256":"c74321198608776e7551c5412113e3ce79fdab5247f2b79da3ea4203af63ff95","source_sha256":"776a001751702915972260dfd9fdf47681e1aba7d6f40658386c338a4158f909","source_uri":"https://raw.githubusercontent.com/usnistgov/oscal-content/refs/tags/v1.6.0/nist.gov/SP800-53/rev4/json/NIST_SP-800-53_rev4_MODERATE-baseline-resolved-profile_catalog.json","version_id":"ver_c851124f849a522916a7f201"}],"evidence_sufficient":"yes","linkable_pii":"yes","model":"jev-1.16.0","proprietary_ip":"no","restricted":"no","review_required":true,"routing":{"confidence":1000,"context":"identity_access"},"rubric":"field-context-grounded-v3-shared","secret":"no","semantic_role":"unresolved","source_fingerprint":"951a8a2ab2a320d21c6b0eb7f45d5998a2c5e11592b5b1126c4c2202d3204c01","unstructured":"unresolved"} */ /// WireGuard public key (base64, decodes to 32 bytes) — unique across all
    /// principals, active or revoked; the cryptographic root of the identity.
    #[schemars(extend("x-oscal-subid" = "src.service.human-principal.wireguard-pubkey@v1"))]
    pub human_pubkey: String,
    /* x-3tched-field-context: {"direct_pii":"yes","domain":"identity_access","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":1000,"context":"identity_access","ip":[10,990],"pii":[2000,400]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"c3b40f8f900dfff8fb716fedc52ca3a1f560076464f2de4170ba49fe064fbf5e","unstructured":"yes"} */ /// Display-only alias. NEVER authoritative: nothing resolves by alias.
    #[serde(default)]
    pub display_alias: String,
    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"identity_access","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":990,"context":"identity_access","decisions":{"secret":[820,2420]},"ip":[0,1000],"pii":[1390,340]},"rubric":"field-context-v5-semantic-choice","secret":"no","semantic_role":"time","source_fingerprint":"cac93859833c28a9631147d50908f12e334aa52e03bddcc6077d1565287ed51d","unstructured":"no"} */ /// Unix seconds when the key was registered.
    pub registered_at: i64,
    /* x-3tched-field-context: {"direct_pii":"no","domain":"identity_access","evidence":[{"chunk_id":"chk_ver_253e1c534eadebef74e71a75_structured-v2_3889","chunk_sha256":"ffd7a897451968e4148de0ae5de5ce91ae47d4705423b4ff9ef07682af33c2f8","source_sha256":"d387f35fdfd8e7dae996ca345fbc2e21807ec131df29502279a95ec2c66bac24","source_uri":"https://raw.githubusercontent.com/usnistgov/oscal-content/v1.0.0/nist.gov/SP800-53/rev4/json/NIST_SP-800-53_rev4_catalog.json","version_id":"ver_253e1c534eadebef74e71a75"}],"evidence_sufficient":"yes","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"no","restricted":"no","review_required":true,"routing":{"confidence":1000,"context":"identity_access","pii":[1480,330]},"rubric":"field-context-grounded-v3-shared","secret":"no","semantic_role":"time","source_fingerprint":"3033f9502f82c4f1d2cd94eb9ac24216948c56c53278d31adf2ab5ed24c791b6","unstructured":"no"} */ /// Unix seconds when the key was revoked; `None` while active. Revocation
    /// is a permanent tombstone — a revoked key can never be re-registered.
    #[serde(default)]
    pub revoked_at: Option<i64>,
}

/// Runtime state: every registered human principal, active and revoked.
#[derive(Debug, Clone, Serialize, Deserialize, Default, schemars::JsonSchema)]
#[schemars(extend("x-oscal-subid" = "sch.service.plugin.human-principal.schema@v1"))]
#[schemars(extend("x-oscal-category" = "service"))]
pub struct HumanPrincipalState {
    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"identity_access","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"yes","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":1000,"context":"identity_access","ip":[10,1000],"pii":[2540,550]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"87520684495f0fb75c94b04ef6656ac2bc726a6893c7ede91b438c70fa4ac86f","unstructured":"yes"} */ /// All known human principals (active and revoked tombstones), sorted by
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
"group#9c3e86d58d454194db4d9dec6e79f31d091ff6fc20937d073e014c758c8f0b1b":{"direct_pii":"unresolved","domain":"identity_access","evidence":[{"chunk_id":"chk_ver_a4bf287e6c75ef47a792e631_structured-v2_3880","chunk_sha256":"5f8879bdf66285832074f1a721b296079b04b4708b92cd0fce43604164245f12","source_sha256":"9324021d5d88aeb4ba8f52dd225321bbc64ccc52af0270f9c1b26f1be18ed8ea","source_uri":"https://raw.githubusercontent.com/usnistgov/oscal-content/refs/tags/v1.6.0/nist.gov/SP800-53/rev4/json/NIST_SP-800-53_rev4_catalog.json","version_id":"ver_a4bf287e6c75ef47a792e631"}],"evidence_sufficient":"yes","linkable_pii":"yes","model":"jev-1.16.0","proprietary_ip":"no","restricted":"no","review_required":true,"routing":{"confidence":1000,"context":"identity_access","pii":[2160,420]},"rubric":"field-context-grounded-v3-shared","secret":"no","semantic_role":"unresolved","source_fingerprint":"9c3e86d58d454194db4d9dec6e79f31d091ff6fc20937d073e014c758c8f0b1b","unstructured":"unresolved","targets":["method_result:get_principal#/methods/get_principal/returns/$defs/HumanPrincipal/properties/principal_id","method_result:list_principals#/methods/list_principals/returns/$defs/HumanPrincipal/properties/principal_id","method_result:register_key#/methods/register_key/returns/$defs/HumanPrincipal/properties/principal_id","method_result:resolve_key#/methods/resolve_key/returns/$defs/HumanPrincipal/properties/principal_id","method_result:revoke_key#/methods/revoke_key/returns/$defs/HumanPrincipal/properties/principal_id","method_result:set_alias#/methods/set_alias/returns/$defs/HumanPrincipal/properties/principal_id","state#/fields/principals/field_type/array/object/principal_id"]},
"group#951a8a2ab2a320d21c6b0eb7f45d5998a2c5e11592b5b1126c4c2202d3204c01":{"direct_pii":"yes","domain":"identity_access","evidence":[{"chunk_id":"chk_ver_c851124f849a522916a7f201_structured-v2_1806","chunk_sha256":"c74321198608776e7551c5412113e3ce79fdab5247f2b79da3ea4203af63ff95","source_sha256":"776a001751702915972260dfd9fdf47681e1aba7d6f40658386c338a4158f909","source_uri":"https://raw.githubusercontent.com/usnistgov/oscal-content/refs/tags/v1.6.0/nist.gov/SP800-53/rev4/json/NIST_SP-800-53_rev4_MODERATE-baseline-resolved-profile_catalog.json","version_id":"ver_c851124f849a522916a7f201"}],"evidence_sufficient":"yes","linkable_pii":"yes","model":"jev-1.16.0","proprietary_ip":"no","restricted":"no","review_required":true,"routing":{"confidence":1000,"context":"identity_access"},"rubric":"field-context-grounded-v3-shared","secret":"no","semantic_role":"unresolved","source_fingerprint":"951a8a2ab2a320d21c6b0eb7f45d5998a2c5e11592b5b1126c4c2202d3204c01","unstructured":"unresolved","targets":["method_result:get_principal#/methods/get_principal/returns/$defs/HumanPrincipal/properties/human_pubkey","method_result:list_principals#/methods/list_principals/returns/$defs/HumanPrincipal/properties/human_pubkey","method_result:register_key#/methods/register_key/returns/$defs/HumanPrincipal/properties/human_pubkey","method_result:resolve_key#/methods/resolve_key/returns/$defs/HumanPrincipal/properties/human_pubkey","method_result:revoke_key#/methods/revoke_key/returns/$defs/HumanPrincipal/properties/human_pubkey","method_result:set_alias#/methods/set_alias/returns/$defs/HumanPrincipal/properties/human_pubkey","state#/fields/principals/field_type/array/object/human_pubkey"]},
"group#c3b40f8f900dfff8fb716fedc52ca3a1f560076464f2de4170ba49fe064fbf5e":{"direct_pii":"yes","domain":"identity_access","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":1000,"context":"identity_access","ip":[10,990],"pii":[2000,400]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"c3b40f8f900dfff8fb716fedc52ca3a1f560076464f2de4170ba49fe064fbf5e","unstructured":"yes","targets":["method_result:get_principal#/methods/get_principal/returns/$defs/HumanPrincipal/properties/display_alias","method_result:list_principals#/methods/list_principals/returns/$defs/HumanPrincipal/properties/display_alias","method_result:register_key#/methods/register_key/returns/$defs/HumanPrincipal/properties/display_alias","method_result:resolve_key#/methods/resolve_key/returns/$defs/HumanPrincipal/properties/display_alias","method_result:revoke_key#/methods/revoke_key/returns/$defs/HumanPrincipal/properties/display_alias","method_result:set_alias#/methods/set_alias/returns/$defs/HumanPrincipal/properties/display_alias","state#/fields/principals/field_type/array/object/display_alias"]},
"group#cac93859833c28a9631147d50908f12e334aa52e03bddcc6077d1565287ed51d":{"direct_pii":"unresolved","domain":"identity_access","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":990,"context":"identity_access","decisions":{"secret":[820,2420]},"ip":[0,1000],"pii":[1390,340]},"rubric":"field-context-v5-semantic-choice","secret":"no","semantic_role":"time","source_fingerprint":"cac93859833c28a9631147d50908f12e334aa52e03bddcc6077d1565287ed51d","unstructured":"no","targets":["method_result:get_principal#/methods/get_principal/returns/$defs/HumanPrincipal/properties/registered_at","method_result:list_principals#/methods/list_principals/returns/$defs/HumanPrincipal/properties/registered_at","method_result:register_key#/methods/register_key/returns/$defs/HumanPrincipal/properties/registered_at","method_result:resolve_key#/methods/resolve_key/returns/$defs/HumanPrincipal/properties/registered_at","method_result:revoke_key#/methods/revoke_key/returns/$defs/HumanPrincipal/properties/registered_at","method_result:set_alias#/methods/set_alias/returns/$defs/HumanPrincipal/properties/registered_at","state#/fields/principals/field_type/array/object/registered_at"]},
"group#3033f9502f82c4f1d2cd94eb9ac24216948c56c53278d31adf2ab5ed24c791b6":{"direct_pii":"no","domain":"identity_access","evidence":[{"chunk_id":"chk_ver_253e1c534eadebef74e71a75_structured-v2_3889","chunk_sha256":"ffd7a897451968e4148de0ae5de5ce91ae47d4705423b4ff9ef07682af33c2f8","source_sha256":"d387f35fdfd8e7dae996ca345fbc2e21807ec131df29502279a95ec2c66bac24","source_uri":"https://raw.githubusercontent.com/usnistgov/oscal-content/v1.0.0/nist.gov/SP800-53/rev4/json/NIST_SP-800-53_rev4_catalog.json","version_id":"ver_253e1c534eadebef74e71a75"}],"evidence_sufficient":"yes","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"no","restricted":"no","review_required":true,"routing":{"confidence":1000,"context":"identity_access","pii":[1480,330]},"rubric":"field-context-grounded-v3-shared","secret":"no","semantic_role":"time","source_fingerprint":"3033f9502f82c4f1d2cd94eb9ac24216948c56c53278d31adf2ab5ed24c791b6","unstructured":"no","targets":["method_result:get_principal#/methods/get_principal/returns/$defs/HumanPrincipal/properties/revoked_at","method_result:list_principals#/methods/list_principals/returns/$defs/HumanPrincipal/properties/revoked_at","method_result:register_key#/methods/register_key/returns/$defs/HumanPrincipal/properties/revoked_at","method_result:resolve_key#/methods/resolve_key/returns/$defs/HumanPrincipal/properties/revoked_at","method_result:revoke_key#/methods/revoke_key/returns/$defs/HumanPrincipal/properties/revoked_at","method_result:set_alias#/methods/set_alias/returns/$defs/HumanPrincipal/properties/revoked_at","state#/fields/principals/field_type/array/object/revoked_at"]},
"group#87520684495f0fb75c94b04ef6656ac2bc726a6893c7ede91b438c70fa4ac86f":{"direct_pii":"unresolved","domain":"identity_access","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"yes","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":1000,"context":"identity_access","ip":[10,1000],"pii":[2540,550]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"87520684495f0fb75c94b04ef6656ac2bc726a6893c7ede91b438c70fa4ac86f","unstructured":"yes","targets":["state#/fields/principals"]},
"group#fff7f8ccd64597ad87e87b327404ea6a31c6144135b3a3c66ea5e9c9d5fc03b2":{"direct_pii":"yes","domain":"unresolved","evidence":[{"chunk_id":"chk_ver_1b13b976f8a7fa5a91d8ad04_structured-v2_4745","chunk_sha256":"3628c2ffc33f46ecf832c05a973c950f0a18c6729bd6e978fdc40eef73647caf","source_sha256":"64ca6b4161de51ab6af098a7d101d326f14c95e1abf721396cd8a049e8115eeb","source_uri":"https://raw.githubusercontent.com/usnistgov/oscal-content/refs/tags/v1.6.0/nist.gov/SP800-53/rev5/json/NIST_SP-800-53_rev5_catalog.json","version_id":"ver_1b13b976f8a7fa5a91d8ad04"}],"evidence_sufficient":"yes","linkable_pii":"yes","model":"jev-1.16.0","proprietary_ip":"no","restricted":"unresolved","review_required":true,"routing":{"confidence":790,"context":"identity_access"},"rubric":"field-context-grounded-v3-shared","secret":"no","semantic_role":"identity","source_fingerprint":"fff7f8ccd64597ad87e87b327404ea6a31c6144135b3a3c66ea5e9c9d5fc03b2","unstructured":"yes","targets":["state#/fields/actor_id"]},
"group#73311adf7de74725ceab210c472614ed1c66b1c0ecf6d86bce3967a0cdcf80a2":{"direct_pii":"unresolved","domain":"identity_access","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":980,"context":"identity_access","ip":[20,990],"pii":[170,840]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"policy","source_fingerprint":"73311adf7de74725ceab210c472614ed1c66b1c0ecf6d86bce3967a0cdcf80a2","unstructured":"yes","targets":["state#/fields/capability_id"]},
"group#6aa3267e5b4e586385e8b0c2960a0a5574ef9c8f78c454886583e54608923c27":{"direct_pii":"unresolved","domain":"identity_access","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"yes","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":770,"context":"identity_access","ip":[10,1000],"pii":[1670,200]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"6aa3267e5b4e586385e8b0c2960a0a5574ef9c8f78c454886583e54608923c27","unstructured":"yes","targets":["state#/fields/principals/field_type/array"]},
"group#e821886891aee2a6725c40126d96dc2bede07dae5f9d1231b24426938e575687":{"direct_pii":"unresolved","domain":"identity_access","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":710,"context":"identity_access","ip":[10,990],"pii":[1380,350]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"container","source_fingerprint":"e821886891aee2a6725c40126d96dc2bede07dae5f9d1231b24426938e575687","unstructured":"yes","targets":["method_input:get_principal#/methods/get_principal/args"]},
"group#944cd9348f389a67a21a74b11d2e2a615c74e9728c18dda034c561e7e7c56ee3":{"direct_pii":"unresolved","domain":"identity_access","evidence":[{"chunk_id":"chk_ver_884d4468e577f76c8de25261_structured-v3_2","chunk_sha256":"ab1f39396b4c603d4e84a12acb933b62e1c9837e0432a26ee6fafc112ab65ffa","source_sha256":"f09465ab7d6625fb743401f62ce78f82c73bc8a3d26b698aefbcd6e26e543a91","source_uri":"https://raw.githubusercontent.com/oscal-compass/compliance-trestle-demos/55275d2e5b29d672c74d78eefecfd53d2d46d6d5/ssp_author_demo/test_system/ia/ia-8.md","version_id":"ver_884d4468e577f76c8de25261"}],"evidence_sufficient":"yes","linkable_pii":"yes","model":"jev-1.16.0","proprietary_ip":"no","restricted":"unresolved","review_required":true,"routing":{"confidence":980,"context":"identity_access","pii":[1850,290]},"rubric":"field-context-grounded-v3-shared","secret":"no","semantic_role":"identity","source_fingerprint":"944cd9348f389a67a21a74b11d2e2a615c74e9728c18dda034c561e7e7c56ee3","unstructured":"yes","targets":["method_input:get_principal#/methods/get_principal/args/properties/principal_id"]},
"group#9b4c2c5a92252405c4b6631ee7937b2e6593bd820a4be250d078586597f55cdb":{"direct_pii":"unresolved","domain":"identity_access","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":740,"context":"identity_access","ip":[0,1000],"pii":[1920,310]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"container","source_fingerprint":"9b4c2c5a92252405c4b6631ee7937b2e6593bd820a4be250d078586597f55cdb","unstructured":"yes","targets":["method_result:get_principal#/methods/get_principal/returns"]},
"group#967adb6e31caf3bc23b1bbe1f78cc954f8699b5994cce0e1a96803a024aac0ed":{"direct_pii":"unresolved","domain":"identity_access","evidence":[{"chunk_id":"chk_ver_b31837cfa6a88670867edd5f_structured-v2_2639","chunk_sha256":"6356291f749e0cf5d5a9761e9661bb74a0506622293725590bbd702112d7ac65","source_sha256":"2669049c8022811243fab135cc9e807212655386d040219b6d24c501d1573da9","source_uri":"https://raw.githubusercontent.com/oscal-compass-lab/fedramp-automation/76d0473eafe60676d4acbd6cd76362092c389c46/dist/content/rev4/baselines/json/FedRAMP_rev4_HIGH-baseline-resolved-profile_catalog.json","version_id":"ver_b31837cfa6a88670867edd5f"}],"evidence_sufficient":"yes","linkable_pii":"yes","model":"jev-1.16.0","proprietary_ip":"no","restricted":"unresolved","review_required":true,"routing":{"confidence":960,"context":"identity_access","pii":[2040,40]},"rubric":"field-context-grounded-v3-shared","secret":"no","semantic_role":"identity","source_fingerprint":"967adb6e31caf3bc23b1bbe1f78cc954f8699b5994cce0e1a96803a024aac0ed","unstructured":"yes","targets":["method_result:get_principal#/methods/get_principal/returns/$defs/HumanPrincipal","method_result:list_principals#/methods/list_principals/returns/$defs/HumanPrincipal","method_result:register_key#/methods/register_key/returns/$defs/HumanPrincipal","method_result:resolve_key#/methods/resolve_key/returns/$defs/HumanPrincipal","method_result:revoke_key#/methods/revoke_key/returns/$defs/HumanPrincipal","method_result:set_alias#/methods/set_alias/returns/$defs/HumanPrincipal"]},
"group#bd8cfe4d6ed6d90fbbfc5ddd9aa7c076dd298ff5ca809af6520c7181b012496d":{"direct_pii":"unresolved","domain":"identity_access","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"yes","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":980,"context":"identity_access","ip":[10,1000],"pii":[2060,60]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"bd8cfe4d6ed6d90fbbfc5ddd9aa7c076dd298ff5ca809af6520c7181b012496d","unstructured":"unresolved","targets":["method_result:get_principal#/methods/get_principal/returns/properties/principal"]},
"group#0e47e976ebfe9fd7f5cec0ebabd922fefbe14d35ca7c5c2232e10fc24b0d71ea":{"direct_pii":"unresolved","domain":"identity_access","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"yes","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":930,"context":"identity_access","ip":[0,1000],"pii":[1940,300]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"0e47e976ebfe9fd7f5cec0ebabd922fefbe14d35ca7c5c2232e10fc24b0d71ea","unstructured":"yes","targets":["method_result:get_principal#/methods/get_principal/returns/properties/principal/anyOf/0"]},
"group#2c018d26e6d5ef5216095e594f4d2de9e15a1f99cd217e33f58f9df62c31653a":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":660,"context":"identity_access","ip":[0,1000],"pii":[460,520]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"2c018d26e6d5ef5216095e594f4d2de9e15a1f99cd217e33f58f9df62c31653a","unstructured":"no","targets":["method_result:get_principal#/methods/get_principal/returns/properties/principal/anyOf/1"]},
"group#587218e4c7cfb27d1569e6219934c35ec9400265fd62a9c19a850a8fbe0b3204":{"direct_pii":"unresolved","domain":"identity_access","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":690,"context":"identity_access","ip":[10,1000],"pii":[670,320]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"container","source_fingerprint":"587218e4c7cfb27d1569e6219934c35ec9400265fd62a9c19a850a8fbe0b3204","unstructured":"yes","targets":["method_input:list_principals#/methods/list_principals/args"]},
"group#728d5b4537884d493cb6dc8f8e9459916bf36948cb9b6f6c4bc373e3f85ed2ed":{"direct_pii":"unresolved","domain":"identity_access","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":710,"context":"identity_access","ip":[10,990],"pii":[1740,160]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"container","source_fingerprint":"728d5b4537884d493cb6dc8f8e9459916bf36948cb9b6f6c4bc373e3f85ed2ed","unstructured":"yes","targets":["method_result:list_principals#/methods/list_principals/returns"]},
"group#aeace700374c3af95ad779e7e22bd28186c5ca3a017b25ec16bfdbc6b478d186":{"direct_pii":"unresolved","domain":"identity_access","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"yes","review_required":true,"routing":{"confidence":970,"context":"identity_access","ip":[10,1000],"pii":[2120,100]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"aeace700374c3af95ad779e7e22bd28186c5ca3a017b25ec16bfdbc6b478d186","unstructured":"yes","targets":["method_result:list_principals#/methods/list_principals/returns/properties/principals"]},
"group#be2308e8a439bdcad82c42a617f3966c6b18fbd0f06e241767b36c503db35671":{"direct_pii":"unresolved","domain":"identity_access","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"yes","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":940,"context":"identity_access","ip":[10,990],"pii":[1900,50]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"be2308e8a439bdcad82c42a617f3966c6b18fbd0f06e241767b36c503db35671","unstructured":"unresolved","targets":["method_result:list_principals#/methods/list_principals/returns/properties/principals/items"]},
"group#d3985258d5efbdb5fb5b025912b72c0d74971d936f11d57a61d88272ad6301cd":{"direct_pii":"unresolved","domain":"identity_access","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":820,"context":"identity_access","ip":[10,990],"pii":[2000,0]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"container","source_fingerprint":"d3985258d5efbdb5fb5b025912b72c0d74971d936f11d57a61d88272ad6301cd","unstructured":"yes","targets":["method_input:register_key#/methods/register_key/args"]},
"group#00eca7d243958fce96ec66e96dff04e9e8f4ae9bc81de74af1799d043d6d2c29":{"direct_pii":"unresolved","domain":"identity_access","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":980,"context":"identity_access","ip":[10,990],"pii":[1570,380]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"identity","source_fingerprint":"00eca7d243958fce96ec66e96dff04e9e8f4ae9bc81de74af1799d043d6d2c29","unstructured":"yes","targets":["method_input:register_key#/methods/register_key/args/properties/display_alias"]},
"group#decb838f9471a7a3c18f9ca93355df53b37fc681d20f73f1b8b0bc4c7eae684c":{"direct_pii":"unresolved","domain":"identity_access","evidence":[{"chunk_id":"chk_ver_253e1c534eadebef74e71a75_structured-v2_3953","chunk_sha256":"1f738be11d7459ddc44cfa84579b12dedac80f7b2041f277a2775b220c84adce","source_sha256":"d387f35fdfd8e7dae996ca345fbc2e21807ec131df29502279a95ec2c66bac24","source_uri":"https://raw.githubusercontent.com/usnistgov/oscal-content/v1.0.0/nist.gov/SP800-53/rev4/json/NIST_SP-800-53_rev4_catalog.json","version_id":"ver_253e1c534eadebef74e71a75"}],"evidence_sufficient":"yes","linkable_pii":"yes","model":"jev-1.16.0","proprietary_ip":"no","restricted":"no","review_required":true,"routing":{"confidence":980,"context":"identity_access","pii":[1670,110]},"rubric":"field-context-grounded-v3-shared","secret":"no","semantic_role":"unresolved","source_fingerprint":"decb838f9471a7a3c18f9ca93355df53b37fc681d20f73f1b8b0bc4c7eae684c","unstructured":"yes","targets":["method_input:register_key#/methods/register_key/args/properties/human_pubkey"]},
"group#56e45193329671250c5d7702a6934341e67e0779a79ff03b64fe87ddf4e98d82":{"direct_pii":"unresolved","domain":"identity_access","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":800,"context":"identity_access","ip":[20,990],"pii":[2010,30]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"container","source_fingerprint":"56e45193329671250c5d7702a6934341e67e0779a79ff03b64fe87ddf4e98d82","unstructured":"unresolved","targets":["method_result:register_key#/methods/register_key/returns"]},
"group#51b9ed97fee8a378a183c983ca92fa96043ed65f9171199eb5345ffcabf7cf3b":{"direct_pii":"unresolved","domain":"identity_access","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"yes","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":960,"context":"identity_access","ip":[10,990],"pii":[2090,110]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"identity","source_fingerprint":"51b9ed97fee8a378a183c983ca92fa96043ed65f9171199eb5345ffcabf7cf3b","unstructured":"unresolved","targets":["method_result:register_key#/methods/register_key/returns/properties/principal"]},
"group#eafc622669863dc07ef85d98feb58a186729d62d5e2bc24b7b1b5d7f07b393f8":{"direct_pii":"unresolved","domain":"identity_access","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":810,"context":"identity_access","ip":[10,990],"pii":[1300,370]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"container","source_fingerprint":"eafc622669863dc07ef85d98feb58a186729d62d5e2bc24b7b1b5d7f07b393f8","unstructured":"unresolved","targets":["method_input:resolve_key#/methods/resolve_key/args"]},
"group#510bfd16ac250d8141e50491af3b220a85515105221da8b6a1cb6721ee75e5cb":{"direct_pii":"unresolved","domain":"identity_access","evidence":[{"chunk_id":"chk_ver_884d4468e577f76c8de25261_structured-v3_2","chunk_sha256":"ab1f39396b4c603d4e84a12acb933b62e1c9837e0432a26ee6fafc112ab65ffa","source_sha256":"f09465ab7d6625fb743401f62ce78f82c73bc8a3d26b698aefbcd6e26e543a91","source_uri":"https://raw.githubusercontent.com/oscal-compass/compliance-trestle-demos/55275d2e5b29d672c74d78eefecfd53d2d46d6d5/ssp_author_demo/test_system/ia/ia-8.md","version_id":"ver_884d4468e577f76c8de25261"}],"evidence_sufficient":"yes","linkable_pii":"yes","model":"jev-1.16.0","proprietary_ip":"no","restricted":"no","review_required":true,"routing":{"confidence":980,"context":"identity_access","pii":[1480,280]},"rubric":"field-context-grounded-v3-shared","secret":"no","semantic_role":"unresolved","source_fingerprint":"510bfd16ac250d8141e50491af3b220a85515105221da8b6a1cb6721ee75e5cb","unstructured":"yes","targets":["method_input:resolve_key#/methods/resolve_key/args/properties/human_pubkey"]},
"group#2fffa0581b6dd0f5c067421f8286332265a11e7f0327d7b957a4cd00a1b5b1cc":{"direct_pii":"unresolved","domain":"identity_access","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":690,"context":"identity_access","ip":[10,990],"pii":[1760,170]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"container","source_fingerprint":"2fffa0581b6dd0f5c067421f8286332265a11e7f0327d7b957a4cd00a1b5b1cc","unstructured":"yes","targets":["method_result:resolve_key#/methods/resolve_key/returns"]},
"group#e0b2b303f76abb9e7990d00c1ed90bb964721c86c280916dab2d0946da3a42b2":{"direct_pii":"unresolved","domain":"identity_access","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"yes","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":970,"context":"identity_access","ip":[10,990],"pii":[2070,70]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"identity","source_fingerprint":"e0b2b303f76abb9e7990d00c1ed90bb964721c86c280916dab2d0946da3a42b2","unstructured":"unresolved","targets":["method_result:resolve_key#/methods/resolve_key/returns/properties/principal"]},
"group#eef94ccad315aaddb1017f0459e4f2e803f67167ef85ae69b6480195e264eeec":{"direct_pii":"unresolved","domain":"identity_access","evidence":[{"chunk_id":"chk_ver_253e1c534eadebef74e71a75_structured-v2_3939","chunk_sha256":"4b97b6d99713261c876d055799d9621392bf7c52fc68922ba2390284cb6ae52d","source_sha256":"d387f35fdfd8e7dae996ca345fbc2e21807ec131df29502279a95ec2c66bac24","source_uri":"https://raw.githubusercontent.com/usnistgov/oscal-content/v1.0.0/nist.gov/SP800-53/rev4/json/NIST_SP-800-53_rev4_catalog.json","version_id":"ver_253e1c534eadebef74e71a75"}],"evidence_sufficient":"yes","linkable_pii":"yes","model":"jev-1.16.0","proprietary_ip":"no","restricted":"unresolved","review_required":true,"routing":{"confidence":900,"context":"identity_access","pii":[1920,310]},"rubric":"field-context-grounded-v3-shared","secret":"no","semantic_role":"identity","source_fingerprint":"eef94ccad315aaddb1017f0459e4f2e803f67167ef85ae69b6480195e264eeec","unstructured":"unresolved","targets":["method_result:resolve_key#/methods/resolve_key/returns/properties/principal/anyOf/0"]},
"group#222624894842ce0198a19c29c769214251afcd63bc8568392aeb3211fe7cb400":{"direct_pii":"no","domain":"identity_access","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"no","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":600,"context":"identity_access","decisions":{"direct_pii":[910,2380],"linkable_pii":[910,2380]},"ip":[0,1000],"pii":[390,610]},"rubric":"field-context-v5-semantic-choice","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"222624894842ce0198a19c29c769214251afcd63bc8568392aeb3211fe7cb400","unstructured":"no","targets":["method_result:resolve_key#/methods/resolve_key/returns/properties/principal/anyOf/1"]},
"group#277b095dca1057d2cda704f4ac19bf919b6d58a82b2ca8c9df20cd2e7610e1f3":{"direct_pii":"unresolved","domain":"identity_access","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":800,"context":"identity_access","ip":[10,990],"pii":[1450,330]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"container","source_fingerprint":"277b095dca1057d2cda704f4ac19bf919b6d58a82b2ca8c9df20cd2e7610e1f3","unstructured":"yes","targets":["method_input:revoke_key#/methods/revoke_key/args"]},
"group#5e492bf6eaff8dc9dfd94381b929d9cdbc53a785eef9dd40d8476373640974fa":{"direct_pii":"no","domain":"identity_access","evidence":[{"chunk_id":"chk_ver_f22e7af6a63b7e63846c6dd2_structured-v2_8652","chunk_sha256":"b0321935a8ea9ffe0119c387d3b2c3df3f8de174d4ef7481d1c9605857c83ca7","source_sha256":"81cf2de45ede9aef3de7ce09d65ea9d32f662c483bbf916f6e346292b22f7763","source_uri":"https://raw.githubusercontent.com/usnistgov/oscal-content/refs/tags/v1.3.0/nist.gov/SP800-53/rev5/json/NIST_SP-800-53_rev5_catalog.json","version_id":"ver_f22e7af6a63b7e63846c6dd2"}],"evidence_sufficient":"yes","linkable_pii":"yes","model":"jev-1.16.0","proprietary_ip":"no","restricted":"no","review_required":true,"routing":{"confidence":990,"context":"identity_access"},"rubric":"field-context-grounded-v3-shared","secret":"no","semantic_role":"unresolved","source_fingerprint":"5e492bf6eaff8dc9dfd94381b929d9cdbc53a785eef9dd40d8476373640974fa","unstructured":"yes","targets":["method_input:revoke_key#/methods/revoke_key/args/properties/human_pubkey"]},
"group#6ecc5be6694b27e9be794ed49aef29be23a92ff46812a55eb269b767722ed121":{"direct_pii":"unresolved","domain":"identity_access","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":700,"context":"identity_access","ip":[10,990],"pii":[1740,180]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"6ecc5be6694b27e9be794ed49aef29be23a92ff46812a55eb269b767722ed121","unstructured":"yes","targets":["method_result:revoke_key#/methods/revoke_key/returns"]},
"group#cc37e16ee63d50aba6922155108e793f46f6dd06a83d6c362f380c083bacc6ba":{"direct_pii":"unresolved","domain":"identity_access","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":940,"context":"identity_access","ip":[10,1000],"pii":[2200,190]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"identity","source_fingerprint":"cc37e16ee63d50aba6922155108e793f46f6dd06a83d6c362f380c083bacc6ba","unstructured":"yes","targets":["method_result:revoke_key#/methods/revoke_key/returns/properties/principal"]},
"group#cbc66b051b82b10917a45a0e0e74d3e397ba6c3ec4e81d14a483e74eb1745cc3":{"direct_pii":"unresolved","domain":"identity_access","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":760,"context":"identity_access","ip":[20,980],"pii":[1570,290]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"container","source_fingerprint":"cbc66b051b82b10917a45a0e0e74d3e397ba6c3ec4e81d14a483e74eb1745cc3","unstructured":"yes","targets":["method_input:set_alias#/methods/set_alias/args"]},
"group#24f3c1cc23d307dcef56d4021c410744c3a0a3b2ab7de134ac1fb2d176e3b75a":{"direct_pii":"unresolved","domain":"identity_access","evidence":[{"chunk_id":"chk_ver_1b13b976f8a7fa5a91d8ad04_structured-v2_1218","chunk_sha256":"79c7fa6ed0736801598c809692e84a73db1e9cb3c09b8471eac07f3abe05b240","source_sha256":"64ca6b4161de51ab6af098a7d101d326f14c95e1abf721396cd8a049e8115eeb","source_uri":"https://raw.githubusercontent.com/usnistgov/oscal-content/refs/tags/v1.6.0/nist.gov/SP800-53/rev5/json/NIST_SP-800-53_rev5_catalog.json","version_id":"ver_1b13b976f8a7fa5a91d8ad04"}],"evidence_sufficient":"yes","linkable_pii":"yes","model":"jev-1.16.0","proprietary_ip":"no","restricted":"no","review_required":true,"routing":{"confidence":990,"context":"identity_access","pii":[1950,0]},"rubric":"field-context-grounded-v3-shared","secret":"no","semantic_role":"unresolved","source_fingerprint":"24f3c1cc23d307dcef56d4021c410744c3a0a3b2ab7de134ac1fb2d176e3b75a","unstructured":"yes","targets":["method_input:set_alias#/methods/set_alias/args/properties/display_alias"]},
"group#33d2da651b80b99f261d05812ee9859ae9138b5b0889b4ee665f66444b6051dd":{"direct_pii":"unresolved","domain":"identity_access","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"yes","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":990,"context":"identity_access","ip":[0,1000],"pii":[1800,250]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"33d2da651b80b99f261d05812ee9859ae9138b5b0889b4ee665f66444b6051dd","unstructured":"yes","targets":["method_input:set_alias#/methods/set_alias/args/properties/principal_id"]},
"group#82a6a89c9b3998993a97e6bfc9c230dffab6f234099ef15c0c1c2418d3f6432a":{"direct_pii":"unresolved","domain":"identity_access","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":630,"context":"identity_access","ip":[20,980],"pii":[1910,0]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"container","source_fingerprint":"82a6a89c9b3998993a97e6bfc9c230dffab6f234099ef15c0c1c2418d3f6432a","unstructured":"yes","targets":["method_result:set_alias#/methods/set_alias/returns"]},
"group#fd10f41fb218d8b72d03d2890b56634a523083d252e75e0a4d9efe787f0a201f":{"direct_pii":"unresolved","domain":"identity_access","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"yes","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":960,"context":"identity_access","ip":[10,990],"pii":[2290,300]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"identity","source_fingerprint":"fd10f41fb218d8b72d03d2890b56634a523083d252e75e0a4d9efe787f0a201f","unstructured":"yes","targets":["method_result:set_alias#/methods/set_alias/returns/properties/principal"]}
}"####,
    }
}
// End source-owned Jev field context.
