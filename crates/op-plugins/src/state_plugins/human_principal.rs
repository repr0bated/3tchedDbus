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
    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"identity_access","evidence":[{"chunk_id":"chk_ver_a4bf287e6c75ef47a792e631_structured-v2_3880","chunk_sha256":"5f8879bdf66285832074f1a721b296079b04b4708b92cd0fce43604164245f12","source_sha256":"9324021d5d88aeb4ba8f52dd225321bbc64ccc52af0270f9c1b26f1be18ed8ea","source_uri":"https://raw.githubusercontent.com/usnistgov/oscal-content/refs/tags/v1.6.0/nist.gov/SP800-53/rev4/json/NIST_SP-800-53_rev4_catalog.json","version_id":"ver_a4bf287e6c75ef47a792e631"}],"evidence_sufficient":"yes","linkable_pii":"yes","model":"jev-1.16.0","proprietary_ip":"no","restricted":"no","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"no","semantic_role":"unresolved","source_fingerprint":"b7f6017ff2d340babe01776e9ff935e83b66cdf102ad69e6d9beb242902eeb7a","unstructured":"unresolved"} */ /// Derived principal id (blake3 derive over the pubkey under the
    /// "op-identity human-principal v1" context). Never caller-supplied.
    #[schemars(extend("x-oscal-subid" = "obs.service.human-principal.principal-id@v1"))]
    pub principal_id: String,
    /* x-3tched-field-context: {"direct_pii":"yes","domain":"identity_access","evidence":[{"chunk_id":"chk_ver_c851124f849a522916a7f201_structured-v2_1806","chunk_sha256":"c74321198608776e7551c5412113e3ce79fdab5247f2b79da3ea4203af63ff95","source_sha256":"776a001751702915972260dfd9fdf47681e1aba7d6f40658386c338a4158f909","source_uri":"https://raw.githubusercontent.com/usnistgov/oscal-content/refs/tags/v1.6.0/nist.gov/SP800-53/rev4/json/NIST_SP-800-53_rev4_MODERATE-baseline-resolved-profile_catalog.json","version_id":"ver_c851124f849a522916a7f201"}],"evidence_sufficient":"yes","linkable_pii":"yes","model":"jev-1.16.0","proprietary_ip":"no","restricted":"no","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"no","semantic_role":"unresolved","source_fingerprint":"d15a53373d10f46e8b3acff42e8c80778d02b4b75175da1bf0634b3bedf0f8d4","unstructured":"unresolved"} */ /// WireGuard public key (base64, decodes to 32 bytes) — unique across all
    /// principals, active or revoked; the cryptographic root of the identity.
    #[schemars(extend("x-oscal-subid" = "src.service.human-principal.wireguard-pubkey@v1"))]
    pub human_pubkey: String,
    /* x-3tched-field-context: {"direct_pii":"yes","domain":"identity_access","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"9445894df44521b249123de421c8943e17fa3894ec43db822691e7cabc2b3eb4","unstructured":"yes"} */ /// Display-only alias. NEVER authoritative: nothing resolves by alias.
    #[serde(default)]
    pub display_alias: String,
    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"identity_access","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"time","source_fingerprint":"134ab9163ac2dcdb6cd3702b6ceb568b5a2b7d888d2741ccf86f07b2c52723e7","unstructured":"no"} */ /// Unix seconds when the key was registered.
    pub registered_at: i64,
    /* x-3tched-field-context: {"direct_pii":"no","domain":"identity_access","evidence":[{"chunk_id":"chk_ver_253e1c534eadebef74e71a75_structured-v2_3889","chunk_sha256":"ffd7a897451968e4148de0ae5de5ce91ae47d4705423b4ff9ef07682af33c2f8","source_sha256":"d387f35fdfd8e7dae996ca345fbc2e21807ec131df29502279a95ec2c66bac24","source_uri":"https://raw.githubusercontent.com/usnistgov/oscal-content/v1.0.0/nist.gov/SP800-53/rev4/json/NIST_SP-800-53_rev4_catalog.json","version_id":"ver_253e1c534eadebef74e71a75"}],"evidence_sufficient":"yes","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"no","restricted":"no","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"no","semantic_role":"time","source_fingerprint":"c8a83c1c964755bf693435535aaf216f44463350e8cf1f2dfaa0ec1ca6f6541e","unstructured":"no"} */ /// Unix seconds when the key was revoked; `None` while active. Revocation
    /// is a permanent tombstone — a revoked key can never be re-registered.
    #[serde(default)]
    pub revoked_at: Option<i64>,
}

/// Runtime state: every registered human principal, active and revoked.
#[derive(Debug, Clone, Serialize, Deserialize, Default, schemars::JsonSchema)]
#[schemars(extend("x-oscal-subid" = "sch.service.plugin.human-principal.schema@v1"))]
#[schemars(extend("x-oscal-category" = "service"))]
pub struct HumanPrincipalState {
    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"identity_access","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"yes","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"11a7954e876a4d2b1d454931104befbf6c30172469cf929b9104e1b3e4f68a3a","unstructured":"yes"} */ /// All known human principals (active and revoked tombstones), sorted by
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
"group#b7f6017ff2d340babe01776e9ff935e83b66cdf102ad69e6d9beb242902eeb7a":{"direct_pii":"unresolved","domain":"identity_access","evidence":[{"chunk_id":"chk_ver_a4bf287e6c75ef47a792e631_structured-v2_3880","chunk_sha256":"5f8879bdf66285832074f1a721b296079b04b4708b92cd0fce43604164245f12","source_sha256":"9324021d5d88aeb4ba8f52dd225321bbc64ccc52af0270f9c1b26f1be18ed8ea","source_uri":"https://raw.githubusercontent.com/usnistgov/oscal-content/refs/tags/v1.6.0/nist.gov/SP800-53/rev4/json/NIST_SP-800-53_rev4_catalog.json","version_id":"ver_a4bf287e6c75ef47a792e631"}],"evidence_sufficient":"yes","linkable_pii":"yes","model":"jev-1.16.0","proprietary_ip":"no","restricted":"no","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"no","semantic_role":"unresolved","source_fingerprint":"b7f6017ff2d340babe01776e9ff935e83b66cdf102ad69e6d9beb242902eeb7a","unstructured":"unresolved","targets":["method_result:get_principal#/methods/get_principal/returns/$defs/HumanPrincipal/properties/principal_id","method_result:list_principals#/methods/list_principals/returns/$defs/HumanPrincipal/properties/principal_id","method_result:register_key#/methods/register_key/returns/$defs/HumanPrincipal/properties/principal_id","method_result:resolve_key#/methods/resolve_key/returns/$defs/HumanPrincipal/properties/principal_id","method_result:revoke_key#/methods/revoke_key/returns/$defs/HumanPrincipal/properties/principal_id","method_result:set_alias#/methods/set_alias/returns/$defs/HumanPrincipal/properties/principal_id","state#/fields/principals/field_type/array/object/principal_id"]},
"group#d15a53373d10f46e8b3acff42e8c80778d02b4b75175da1bf0634b3bedf0f8d4":{"direct_pii":"yes","domain":"identity_access","evidence":[{"chunk_id":"chk_ver_c851124f849a522916a7f201_structured-v2_1806","chunk_sha256":"c74321198608776e7551c5412113e3ce79fdab5247f2b79da3ea4203af63ff95","source_sha256":"776a001751702915972260dfd9fdf47681e1aba7d6f40658386c338a4158f909","source_uri":"https://raw.githubusercontent.com/usnistgov/oscal-content/refs/tags/v1.6.0/nist.gov/SP800-53/rev4/json/NIST_SP-800-53_rev4_MODERATE-baseline-resolved-profile_catalog.json","version_id":"ver_c851124f849a522916a7f201"}],"evidence_sufficient":"yes","linkable_pii":"yes","model":"jev-1.16.0","proprietary_ip":"no","restricted":"no","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"no","semantic_role":"unresolved","source_fingerprint":"d15a53373d10f46e8b3acff42e8c80778d02b4b75175da1bf0634b3bedf0f8d4","unstructured":"unresolved","targets":["method_result:get_principal#/methods/get_principal/returns/$defs/HumanPrincipal/properties/human_pubkey","method_result:list_principals#/methods/list_principals/returns/$defs/HumanPrincipal/properties/human_pubkey","method_result:register_key#/methods/register_key/returns/$defs/HumanPrincipal/properties/human_pubkey","method_result:resolve_key#/methods/resolve_key/returns/$defs/HumanPrincipal/properties/human_pubkey","method_result:revoke_key#/methods/revoke_key/returns/$defs/HumanPrincipal/properties/human_pubkey","method_result:set_alias#/methods/set_alias/returns/$defs/HumanPrincipal/properties/human_pubkey","state#/fields/principals/field_type/array/object/human_pubkey"]},
"group#9445894df44521b249123de421c8943e17fa3894ec43db822691e7cabc2b3eb4":{"direct_pii":"yes","domain":"identity_access","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"9445894df44521b249123de421c8943e17fa3894ec43db822691e7cabc2b3eb4","unstructured":"yes","targets":["method_result:get_principal#/methods/get_principal/returns/$defs/HumanPrincipal/properties/display_alias","method_result:list_principals#/methods/list_principals/returns/$defs/HumanPrincipal/properties/display_alias","method_result:register_key#/methods/register_key/returns/$defs/HumanPrincipal/properties/display_alias","method_result:resolve_key#/methods/resolve_key/returns/$defs/HumanPrincipal/properties/display_alias","method_result:revoke_key#/methods/revoke_key/returns/$defs/HumanPrincipal/properties/display_alias","method_result:set_alias#/methods/set_alias/returns/$defs/HumanPrincipal/properties/display_alias","state#/fields/principals/field_type/array/object/display_alias"]},
"group#134ab9163ac2dcdb6cd3702b6ceb568b5a2b7d888d2741ccf86f07b2c52723e7":{"direct_pii":"unresolved","domain":"identity_access","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"time","source_fingerprint":"134ab9163ac2dcdb6cd3702b6ceb568b5a2b7d888d2741ccf86f07b2c52723e7","unstructured":"no","targets":["method_result:get_principal#/methods/get_principal/returns/$defs/HumanPrincipal/properties/registered_at","method_result:list_principals#/methods/list_principals/returns/$defs/HumanPrincipal/properties/registered_at","method_result:register_key#/methods/register_key/returns/$defs/HumanPrincipal/properties/registered_at","method_result:resolve_key#/methods/resolve_key/returns/$defs/HumanPrincipal/properties/registered_at","method_result:revoke_key#/methods/revoke_key/returns/$defs/HumanPrincipal/properties/registered_at","method_result:set_alias#/methods/set_alias/returns/$defs/HumanPrincipal/properties/registered_at","state#/fields/principals/field_type/array/object/registered_at"]},
"group#c8a83c1c964755bf693435535aaf216f44463350e8cf1f2dfaa0ec1ca6f6541e":{"direct_pii":"no","domain":"identity_access","evidence":[{"chunk_id":"chk_ver_253e1c534eadebef74e71a75_structured-v2_3889","chunk_sha256":"ffd7a897451968e4148de0ae5de5ce91ae47d4705423b4ff9ef07682af33c2f8","source_sha256":"d387f35fdfd8e7dae996ca345fbc2e21807ec131df29502279a95ec2c66bac24","source_uri":"https://raw.githubusercontent.com/usnistgov/oscal-content/v1.0.0/nist.gov/SP800-53/rev4/json/NIST_SP-800-53_rev4_catalog.json","version_id":"ver_253e1c534eadebef74e71a75"}],"evidence_sufficient":"yes","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"no","restricted":"no","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"no","semantic_role":"time","source_fingerprint":"c8a83c1c964755bf693435535aaf216f44463350e8cf1f2dfaa0ec1ca6f6541e","unstructured":"no","targets":["method_result:get_principal#/methods/get_principal/returns/$defs/HumanPrincipal/properties/revoked_at","method_result:list_principals#/methods/list_principals/returns/$defs/HumanPrincipal/properties/revoked_at","method_result:register_key#/methods/register_key/returns/$defs/HumanPrincipal/properties/revoked_at","method_result:resolve_key#/methods/resolve_key/returns/$defs/HumanPrincipal/properties/revoked_at","method_result:revoke_key#/methods/revoke_key/returns/$defs/HumanPrincipal/properties/revoked_at","method_result:set_alias#/methods/set_alias/returns/$defs/HumanPrincipal/properties/revoked_at","state#/fields/principals/field_type/array/object/revoked_at"]},
"group#11a7954e876a4d2b1d454931104befbf6c30172469cf929b9104e1b3e4f68a3a":{"direct_pii":"unresolved","domain":"identity_access","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"yes","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"11a7954e876a4d2b1d454931104befbf6c30172469cf929b9104e1b3e4f68a3a","unstructured":"yes","targets":["state#/fields/principals"]},
"group#458368534e3283aa13219ac887b0cb8404798cd9f99ea0e03afbf9b5bed37290":{"direct_pii":"yes","domain":"unresolved","evidence":[{"chunk_id":"chk_ver_1b13b976f8a7fa5a91d8ad04_structured-v2_4745","chunk_sha256":"3628c2ffc33f46ecf832c05a973c950f0a18c6729bd6e978fdc40eef73647caf","source_sha256":"64ca6b4161de51ab6af098a7d101d326f14c95e1abf721396cd8a049e8115eeb","source_uri":"https://raw.githubusercontent.com/usnistgov/oscal-content/refs/tags/v1.6.0/nist.gov/SP800-53/rev5/json/NIST_SP-800-53_rev5_catalog.json","version_id":"ver_1b13b976f8a7fa5a91d8ad04"}],"evidence_sufficient":"yes","linkable_pii":"yes","model":"jev-1.16.0","proprietary_ip":"no","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"no","semantic_role":"identity","source_fingerprint":"458368534e3283aa13219ac887b0cb8404798cd9f99ea0e03afbf9b5bed37290","unstructured":"yes","targets":["state#/fields/actor_id"]},
"group#f54ab1464650456a8935e5a2faffc913769f098c5507634b0cb822d4629efd21":{"direct_pii":"unresolved","domain":"identity_access","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"policy","source_fingerprint":"f54ab1464650456a8935e5a2faffc913769f098c5507634b0cb822d4629efd21","unstructured":"yes","targets":["state#/fields/capability_id"]},
"group#b9129ea8a920badd7eade158632d2d96cfe212c222e497b523c505e313e7941b":{"direct_pii":"unresolved","domain":"identity_access","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"yes","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"b9129ea8a920badd7eade158632d2d96cfe212c222e497b523c505e313e7941b","unstructured":"yes","targets":["state#/fields/principals/field_type/array"]},
"group#28e61bd952bf5e663ed6cdf05c6153f2d7ec733cbbc6aa7be995769337e22344":{"direct_pii":"unresolved","domain":"identity_access","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"container","source_fingerprint":"28e61bd952bf5e663ed6cdf05c6153f2d7ec733cbbc6aa7be995769337e22344","unstructured":"yes","targets":["method_input:get_principal#/methods/get_principal/args"]},
"group#cf7f48d67a0b7c758d9d6980e449b28510baf079b87db98fb4202144f6280493":{"direct_pii":"unresolved","domain":"identity_access","evidence":[{"chunk_id":"chk_ver_884d4468e577f76c8de25261_structured-v3_2","chunk_sha256":"ab1f39396b4c603d4e84a12acb933b62e1c9837e0432a26ee6fafc112ab65ffa","source_sha256":"f09465ab7d6625fb743401f62ce78f82c73bc8a3d26b698aefbcd6e26e543a91","source_uri":"https://raw.githubusercontent.com/oscal-compass/compliance-trestle-demos/55275d2e5b29d672c74d78eefecfd53d2d46d6d5/ssp_author_demo/test_system/ia/ia-8.md","version_id":"ver_884d4468e577f76c8de25261"}],"evidence_sufficient":"yes","linkable_pii":"yes","model":"jev-1.16.0","proprietary_ip":"no","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"no","semantic_role":"identity","source_fingerprint":"cf7f48d67a0b7c758d9d6980e449b28510baf079b87db98fb4202144f6280493","unstructured":"yes","targets":["method_input:get_principal#/methods/get_principal/args/properties/principal_id"]},
"group#7a9f019f32a90cc1930a43c2eefac45859b1b3287ed5e7b2fd0ffe5c62ce0b99":{"direct_pii":"unresolved","domain":"identity_access","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"container","source_fingerprint":"7a9f019f32a90cc1930a43c2eefac45859b1b3287ed5e7b2fd0ffe5c62ce0b99","unstructured":"yes","targets":["method_result:get_principal#/methods/get_principal/returns"]},
"group#af49eb4eb40952d35009857127907932fa641495a643c363c0276f915e19621f":{"direct_pii":"unresolved","domain":"identity_access","evidence":[{"chunk_id":"chk_ver_b31837cfa6a88670867edd5f_structured-v2_2639","chunk_sha256":"6356291f749e0cf5d5a9761e9661bb74a0506622293725590bbd702112d7ac65","source_sha256":"2669049c8022811243fab135cc9e807212655386d040219b6d24c501d1573da9","source_uri":"https://raw.githubusercontent.com/oscal-compass-lab/fedramp-automation/76d0473eafe60676d4acbd6cd76362092c389c46/dist/content/rev4/baselines/json/FedRAMP_rev4_HIGH-baseline-resolved-profile_catalog.json","version_id":"ver_b31837cfa6a88670867edd5f"}],"evidence_sufficient":"yes","linkable_pii":"yes","model":"jev-1.16.0","proprietary_ip":"no","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"no","semantic_role":"identity","source_fingerprint":"af49eb4eb40952d35009857127907932fa641495a643c363c0276f915e19621f","unstructured":"yes","targets":["method_result:get_principal#/methods/get_principal/returns/$defs/HumanPrincipal","method_result:list_principals#/methods/list_principals/returns/$defs/HumanPrincipal","method_result:register_key#/methods/register_key/returns/$defs/HumanPrincipal","method_result:resolve_key#/methods/resolve_key/returns/$defs/HumanPrincipal","method_result:revoke_key#/methods/revoke_key/returns/$defs/HumanPrincipal","method_result:set_alias#/methods/set_alias/returns/$defs/HumanPrincipal"]},
"group#e43780a35d5882ad077de99df306f9054a068964349b2554197a70155d4e7164":{"direct_pii":"unresolved","domain":"identity_access","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"yes","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"e43780a35d5882ad077de99df306f9054a068964349b2554197a70155d4e7164","unstructured":"unresolved","targets":["method_result:get_principal#/methods/get_principal/returns/properties/principal"]},
"group#7ccacbbf0d06ad969c423580b1646731f61c1b9d95d154d16fc981bbf9f37028":{"direct_pii":"unresolved","domain":"identity_access","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"yes","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"7ccacbbf0d06ad969c423580b1646731f61c1b9d95d154d16fc981bbf9f37028","unstructured":"yes","targets":["method_result:get_principal#/methods/get_principal/returns/properties/principal/anyOf/0"]},
"group#2be8eb442e92c9586118799f2e9e28ff8574f3306a957f08c173f4d23cbfebca":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"2be8eb442e92c9586118799f2e9e28ff8574f3306a957f08c173f4d23cbfebca","unstructured":"no","targets":["method_result:get_principal#/methods/get_principal/returns/properties/principal/anyOf/1"]},
"group#a15afc33b45903f47e0890349ad149a60eca5a4dec97185fede4d02b35744615":{"direct_pii":"unresolved","domain":"identity_access","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"container","source_fingerprint":"a15afc33b45903f47e0890349ad149a60eca5a4dec97185fede4d02b35744615","unstructured":"yes","targets":["method_input:list_principals#/methods/list_principals/args"]},
"group#f173f013a23ba46342a01db4c0c4c0604e8bdd76dd7a1c116f1db455c6945c50":{"direct_pii":"unresolved","domain":"identity_access","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"container","source_fingerprint":"f173f013a23ba46342a01db4c0c4c0604e8bdd76dd7a1c116f1db455c6945c50","unstructured":"yes","targets":["method_result:list_principals#/methods/list_principals/returns"]},
"group#932ea85f922a0f2c66af2ffcc2d604160f12bf7c9c393529a797559bb87826f5":{"direct_pii":"unresolved","domain":"identity_access","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"yes","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"932ea85f922a0f2c66af2ffcc2d604160f12bf7c9c393529a797559bb87826f5","unstructured":"yes","targets":["method_result:list_principals#/methods/list_principals/returns/properties/principals"]},
"group#d21d4bc60c55b0bcd9b7b1db92d8957b087b1a715d2ed61beeb7ec3621754a2e":{"direct_pii":"unresolved","domain":"identity_access","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"yes","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"d21d4bc60c55b0bcd9b7b1db92d8957b087b1a715d2ed61beeb7ec3621754a2e","unstructured":"unresolved","targets":["method_result:list_principals#/methods/list_principals/returns/properties/principals/items"]},
"group#d9b0842cddd1e4192d6df3701c63d9d4d9ee02ec6062d6589a82245bc5833674":{"direct_pii":"unresolved","domain":"identity_access","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"container","source_fingerprint":"d9b0842cddd1e4192d6df3701c63d9d4d9ee02ec6062d6589a82245bc5833674","unstructured":"yes","targets":["method_input:register_key#/methods/register_key/args"]},
"group#7103657cde40a14db46e9f350304aa8efda264eab675bce273aceff23897a28c":{"direct_pii":"unresolved","domain":"identity_access","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"identity","source_fingerprint":"7103657cde40a14db46e9f350304aa8efda264eab675bce273aceff23897a28c","unstructured":"yes","targets":["method_input:register_key#/methods/register_key/args/properties/display_alias"]},
"group#f1c1788d3c88b44554d50614e0e9d63ca0fc1289b6b4abca5bb7aa2ee666da6f":{"direct_pii":"unresolved","domain":"identity_access","evidence":[{"chunk_id":"chk_ver_253e1c534eadebef74e71a75_structured-v2_3953","chunk_sha256":"1f738be11d7459ddc44cfa84579b12dedac80f7b2041f277a2775b220c84adce","source_sha256":"d387f35fdfd8e7dae996ca345fbc2e21807ec131df29502279a95ec2c66bac24","source_uri":"https://raw.githubusercontent.com/usnistgov/oscal-content/v1.0.0/nist.gov/SP800-53/rev4/json/NIST_SP-800-53_rev4_catalog.json","version_id":"ver_253e1c534eadebef74e71a75"}],"evidence_sufficient":"yes","linkable_pii":"yes","model":"jev-1.16.0","proprietary_ip":"no","restricted":"no","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"no","semantic_role":"unresolved","source_fingerprint":"f1c1788d3c88b44554d50614e0e9d63ca0fc1289b6b4abca5bb7aa2ee666da6f","unstructured":"yes","targets":["method_input:register_key#/methods/register_key/args/properties/human_pubkey"]},
"group#9fd1cd0733923cb550e547de5e44d7adb2008750712674854c574400c64e233d":{"direct_pii":"unresolved","domain":"identity_access","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"container","source_fingerprint":"9fd1cd0733923cb550e547de5e44d7adb2008750712674854c574400c64e233d","unstructured":"unresolved","targets":["method_result:register_key#/methods/register_key/returns"]},
"group#8467411542c34a695c315a440d8c4fab4b5697ff9556792943957142f937c336":{"direct_pii":"unresolved","domain":"identity_access","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"yes","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"identity","source_fingerprint":"8467411542c34a695c315a440d8c4fab4b5697ff9556792943957142f937c336","unstructured":"unresolved","targets":["method_result:register_key#/methods/register_key/returns/properties/principal"]},
"group#033df1b4f9372be924d179900c9cd4ff09a427ed887c9a45508863780362e4bf":{"direct_pii":"unresolved","domain":"identity_access","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"container","source_fingerprint":"033df1b4f9372be924d179900c9cd4ff09a427ed887c9a45508863780362e4bf","unstructured":"unresolved","targets":["method_input:resolve_key#/methods/resolve_key/args"]},
"group#0d229cb9784ea4317fc184d91eb28188b494cb207572a5e9ab7de7d948adfb1e":{"direct_pii":"unresolved","domain":"identity_access","evidence":[{"chunk_id":"chk_ver_884d4468e577f76c8de25261_structured-v3_2","chunk_sha256":"ab1f39396b4c603d4e84a12acb933b62e1c9837e0432a26ee6fafc112ab65ffa","source_sha256":"f09465ab7d6625fb743401f62ce78f82c73bc8a3d26b698aefbcd6e26e543a91","source_uri":"https://raw.githubusercontent.com/oscal-compass/compliance-trestle-demos/55275d2e5b29d672c74d78eefecfd53d2d46d6d5/ssp_author_demo/test_system/ia/ia-8.md","version_id":"ver_884d4468e577f76c8de25261"}],"evidence_sufficient":"yes","linkable_pii":"yes","model":"jev-1.16.0","proprietary_ip":"no","restricted":"no","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"no","semantic_role":"unresolved","source_fingerprint":"0d229cb9784ea4317fc184d91eb28188b494cb207572a5e9ab7de7d948adfb1e","unstructured":"yes","targets":["method_input:resolve_key#/methods/resolve_key/args/properties/human_pubkey"]},
"group#e2e7d19ee637b65d3fe29f6e2982d28021cd7650c463596b400ad283421f1696":{"direct_pii":"unresolved","domain":"identity_access","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"container","source_fingerprint":"e2e7d19ee637b65d3fe29f6e2982d28021cd7650c463596b400ad283421f1696","unstructured":"yes","targets":["method_result:resolve_key#/methods/resolve_key/returns"]},
"group#92f378f5ab8ed9e104d8133f7ea27429bb1bada5486a3f5f3bc5bd59dcc9556d":{"direct_pii":"unresolved","domain":"identity_access","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"yes","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"identity","source_fingerprint":"92f378f5ab8ed9e104d8133f7ea27429bb1bada5486a3f5f3bc5bd59dcc9556d","unstructured":"unresolved","targets":["method_result:resolve_key#/methods/resolve_key/returns/properties/principal"]},
"group#6867cacda2600feac41f3c9cf91a7a583c2eabef091854672da3a1f2b97a774a":{"direct_pii":"unresolved","domain":"identity_access","evidence":[{"chunk_id":"chk_ver_253e1c534eadebef74e71a75_structured-v2_3939","chunk_sha256":"4b97b6d99713261c876d055799d9621392bf7c52fc68922ba2390284cb6ae52d","source_sha256":"d387f35fdfd8e7dae996ca345fbc2e21807ec131df29502279a95ec2c66bac24","source_uri":"https://raw.githubusercontent.com/usnistgov/oscal-content/v1.0.0/nist.gov/SP800-53/rev4/json/NIST_SP-800-53_rev4_catalog.json","version_id":"ver_253e1c534eadebef74e71a75"}],"evidence_sufficient":"yes","linkable_pii":"yes","model":"jev-1.16.0","proprietary_ip":"no","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"no","semantic_role":"identity","source_fingerprint":"6867cacda2600feac41f3c9cf91a7a583c2eabef091854672da3a1f2b97a774a","unstructured":"unresolved","targets":["method_result:resolve_key#/methods/resolve_key/returns/properties/principal/anyOf/0"]},
"group#42d2ee66fe739b1da51a2e01b490b1c85521f9e72ddb72f3ce78ed156d1f243c":{"direct_pii":"unresolved","domain":"identity_access","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"42d2ee66fe739b1da51a2e01b490b1c85521f9e72ddb72f3ce78ed156d1f243c","unstructured":"no","targets":["method_result:resolve_key#/methods/resolve_key/returns/properties/principal/anyOf/1"]},
"group#06ab553028ec596cafea9251e73cc095a244a3494ba27ffd944dff7cf098bfc5":{"direct_pii":"unresolved","domain":"identity_access","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"container","source_fingerprint":"06ab553028ec596cafea9251e73cc095a244a3494ba27ffd944dff7cf098bfc5","unstructured":"yes","targets":["method_input:revoke_key#/methods/revoke_key/args"]},
"group#0f332d9c0e31b424a50872324d4e1cd9a2d58ce8a3622bc1a508700f013ca391":{"direct_pii":"no","domain":"identity_access","evidence":[{"chunk_id":"chk_ver_f22e7af6a63b7e63846c6dd2_structured-v2_8652","chunk_sha256":"b0321935a8ea9ffe0119c387d3b2c3df3f8de174d4ef7481d1c9605857c83ca7","source_sha256":"81cf2de45ede9aef3de7ce09d65ea9d32f662c483bbf916f6e346292b22f7763","source_uri":"https://raw.githubusercontent.com/usnistgov/oscal-content/refs/tags/v1.3.0/nist.gov/SP800-53/rev5/json/NIST_SP-800-53_rev5_catalog.json","version_id":"ver_f22e7af6a63b7e63846c6dd2"}],"evidence_sufficient":"yes","linkable_pii":"yes","model":"jev-1.16.0","proprietary_ip":"no","restricted":"no","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"no","semantic_role":"unresolved","source_fingerprint":"0f332d9c0e31b424a50872324d4e1cd9a2d58ce8a3622bc1a508700f013ca391","unstructured":"yes","targets":["method_input:revoke_key#/methods/revoke_key/args/properties/human_pubkey"]},
"group#efc4ee965dd4d90444bfa9ff61e445353156c4de3df829755297628d017af270":{"direct_pii":"unresolved","domain":"identity_access","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"efc4ee965dd4d90444bfa9ff61e445353156c4de3df829755297628d017af270","unstructured":"yes","targets":["method_result:revoke_key#/methods/revoke_key/returns"]},
"group#4eab8e9c40cf5201478bfe1c6adb0eafe8244f9f16836e8c5ed00dd2d86e68fa":{"direct_pii":"unresolved","domain":"identity_access","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"identity","source_fingerprint":"4eab8e9c40cf5201478bfe1c6adb0eafe8244f9f16836e8c5ed00dd2d86e68fa","unstructured":"yes","targets":["method_result:revoke_key#/methods/revoke_key/returns/properties/principal"]},
"group#8ee90f252d4cf5bf220a33c6823efa63366582e79322656ff1ae750e8b9af649":{"direct_pii":"unresolved","domain":"identity_access","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"container","source_fingerprint":"8ee90f252d4cf5bf220a33c6823efa63366582e79322656ff1ae750e8b9af649","unstructured":"yes","targets":["method_input:set_alias#/methods/set_alias/args"]},
"group#4000f8e4d1ea43c3ca790bb77fc48e5d81db778d801565ee16294bcb3b1c7a57":{"direct_pii":"unresolved","domain":"identity_access","evidence":[{"chunk_id":"chk_ver_1b13b976f8a7fa5a91d8ad04_structured-v2_1218","chunk_sha256":"79c7fa6ed0736801598c809692e84a73db1e9cb3c09b8471eac07f3abe05b240","source_sha256":"64ca6b4161de51ab6af098a7d101d326f14c95e1abf721396cd8a049e8115eeb","source_uri":"https://raw.githubusercontent.com/usnistgov/oscal-content/refs/tags/v1.6.0/nist.gov/SP800-53/rev5/json/NIST_SP-800-53_rev5_catalog.json","version_id":"ver_1b13b976f8a7fa5a91d8ad04"}],"evidence_sufficient":"yes","linkable_pii":"yes","model":"jev-1.16.0","proprietary_ip":"no","restricted":"no","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"no","semantic_role":"unresolved","source_fingerprint":"4000f8e4d1ea43c3ca790bb77fc48e5d81db778d801565ee16294bcb3b1c7a57","unstructured":"yes","targets":["method_input:set_alias#/methods/set_alias/args/properties/display_alias"]},
"group#9481b3664c9629d493bf99de27fd460b5109beeeebfe2a6f547e08aa51a34d78":{"direct_pii":"unresolved","domain":"identity_access","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"yes","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"9481b3664c9629d493bf99de27fd460b5109beeeebfe2a6f547e08aa51a34d78","unstructured":"yes","targets":["method_input:set_alias#/methods/set_alias/args/properties/principal_id"]},
"group#9bac3cc694a7c88480a31f9041009f0735d3d27376bd7f65e915038e908fcb1a":{"direct_pii":"unresolved","domain":"identity_access","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"container","source_fingerprint":"9bac3cc694a7c88480a31f9041009f0735d3d27376bd7f65e915038e908fcb1a","unstructured":"yes","targets":["method_result:set_alias#/methods/set_alias/returns"]},
"group#4203b23063a4e148e4969c96768a215314cbda85074578284871e20787ba386e":{"direct_pii":"unresolved","domain":"identity_access","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"yes","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"identity","source_fingerprint":"4203b23063a4e148e4969c96768a215314cbda85074578284871e20787ba386e","unstructured":"yes","targets":["method_result:set_alias#/methods/set_alias/returns/properties/principal"]}
}"####,
    }
}
// End source-owned Jev field context.
