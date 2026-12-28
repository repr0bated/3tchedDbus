//! Reviewed schema-tag metadata and owner-scoped policy contracts.
//!
//! Persistence and verified-owner injection are provided by MutationEngine;
//! this module declares the sealed API and pure domain invariants only.

use anyhow::{Result, bail};
use async_trait::async_trait;
use op_state::{ApplyResult, Checkpoint, DiffMetadata, PluginCapabilities, StateDiff, StatePlugin};
use op_state_store::{CapabilityDecl, PluginSchema, SideEffect};
use simd_json::OwnedValue as Value;
use std::sync::Arc;

use super::plugin_scaffold_helpers::method_decl_from_schemars_with_output;
use super::schema_tag_registry_methods::*;

const NAME: &str = "schema_tag_registry";
const READ_CAP: &str = "cap.governance.schema-tag-registry.read@v1";
const REGISTER_TAG_CAP: &str = "cap.governance.schema-tag-registry.tag.register@v1";
const SET_MARKER_CAP: &str = "cap.governance.schema-tag-registry.marker.set@v1";
const AUTHOR_POLICY_CAP: &str = "cap.governance.schema-tag-registry.policy.author@v1";
const UPDATE_POLICY_CAP: &str = "cap.governance.schema-tag-registry.policy.update@v1";
const REVOKE_POLICY_CAP: &str = "cap.governance.schema-tag-registry.policy.revoke@v1";

pub struct SchemaTagRegistryPlugin;

#[async_trait]
impl StatePlugin for SchemaTagRegistryPlugin {
    fn name(&self) -> &str {
        NAME
    }
    fn version(&self) -> &str {
        "1.0.0"
    }
    fn schema(&self) -> Option<PluginSchema> {
        Some(schema_tag_registry_schema().subsidiary(|capability| {
            matches!(
                capability,
                "cap.governance.schema-tag-registry.marker.set@v1"
                    | "cap.governance.schema-tag-registry.policy.author@v1"
                    | "cap.governance.schema-tag-registry.policy.revoke@v1"
                    | "cap.governance.schema-tag-registry.policy.update@v1"
                    | "cap.governance.schema-tag-registry.read@v1"
                    | "cap.governance.schema-tag-registry.tag.register@v1"
            )
        }))
    }
    async fn calculate_diff(&self, _: &Value, _: &Value) -> Result<StateDiff> {
        bail!("schema_tag_registry state changes use admitted methods")
    }
    async fn apply_state(&self, _: &StateDiff) -> Result<ApplyResult> {
        bail!("schema_tag_registry state changes use admitted methods")
    }
    async fn verify_state(&self, _: &Value) -> Result<bool> {
        Ok(false)
    }
    async fn create_checkpoint(&self) -> Result<Checkpoint> {
        bail!("schema_tag_registry has no generic checkpoint surface")
    }
    async fn rollback(&self, _: &Checkpoint) -> Result<()> {
        bail!("schema_tag_registry has no generic rollback surface")
    }
    fn capabilities(&self) -> PluginCapabilities {
        PluginCapabilities {
            supports_rollback: false,
            supports_checkpoints: false,
            supports_verification: false,
            atomic_operations: false,
        }
    }
}

fn add_method<I: schemars::JsonSchema, O: schemars::JsonSchema>(
    schema: &mut PluginSchema,
    name: &str,
    effect: SideEffect,
    capability: &str,
    subid: &str,
) {
    let idempotent = effect == SideEffect::Read;
    schema.methods.insert(
        name.to_owned(),
        method_decl_from_schemars_with_output::<I, O>(name, effect, idempotent, capability, subid),
    );
}

pub fn schema_tag_registry_schema() -> PluginSchema {
    let state_contract = serde_json::to_value(schemars::schema_for!(RegistryState))
        .expect("schema tag registry state schema serializes");
    let mut schema = super::schemars_adapter::plugin_schema_from_json(
        NAME,
        "1.0.0",
        "Owner-scoped reviewed schema-tag semantics, canonical mapping references, and revisioned policy rules",
        &state_contract,
    );
    schema.category = "governance".into();
    schema.capabilities.insert(
        READ_CAP.into(),
        CapabilityDecl {
            id: READ_CAP.into(),
            description: "Read owner-scoped tag and policy records".into(),
        },
    );
    for (id, description) in [
        (
            REGISTER_TAG_CAP,
            "Register reviewed tag semantics and associations",
        ),
        (
            SET_MARKER_CAP,
            "Set a protected-method policy marker after sealed-catalog resolution",
        ),
        (AUTHOR_POLICY_CAP, "Author an owner-scoped policy"),
        (UPDATE_POLICY_CAP, "Revise an owner-scoped policy"),
        (REVOKE_POLICY_CAP, "Revoke an owner-scoped policy"),
    ] {
        schema.capabilities.insert(
            id.into(),
            CapabilityDecl {
                id: id.into(),
                description: description.into(),
            },
        );
    }
    add_method::<ListTagsInput, ListTagsOutput>(
        &mut schema,
        "list_tags",
        SideEffect::Read,
        READ_CAP,
        "obs.software.schema-tag-registry.list-tags@v1",
    );
    add_method::<TagIdInput, GetTagOutput>(
        &mut schema,
        "get_tag",
        SideEffect::Read,
        READ_CAP,
        "obs.software.schema-tag-registry.get-tag@v1",
    );
    add_method::<RegisterTagInput, RegisterTagOutput>(
        &mut schema,
        "register_tag_semantics",
        SideEffect::Mutation,
        REGISTER_TAG_CAP,
        "mut.software.schema-tag-registry.register-tag-semantics@v1",
    );
    add_method::<ProtectedMethodMarkerKeyInput, GetProtectedMethodMarkerOutput>(
        &mut schema,
        "get_protected_method_marker",
        SideEffect::Read,
        READ_CAP,
        "obs.software.schema-tag-registry.get-protected-marker@v1",
    );
    add_method::<SetProtectedMethodMarkerInput, ProtectedMethodMarkerMutationOutput>(
        &mut schema,
        "set_protected_method_marker",
        SideEffect::Mutation,
        SET_MARKER_CAP,
        "mut.software.schema-tag-registry.set-protected-marker@v1",
    );
    add_method::<ListPoliciesInput, ListPoliciesOutput>(
        &mut schema,
        "list_policies",
        SideEffect::Read,
        READ_CAP,
        "obs.software.schema-tag-registry.list-policies@v1",
    );
    add_method::<PolicyIdInput, GetPolicyOutput>(
        &mut schema,
        "get_policy",
        SideEffect::Read,
        READ_CAP,
        "obs.software.schema-tag-registry.get-policy@v1",
    );
    add_method::<AuthorPolicyInput, PolicyMutationOutput>(
        &mut schema,
        "author_policy",
        SideEffect::Mutation,
        AUTHOR_POLICY_CAP,
        "mut.software.schema-tag-registry.author-policy@v1",
    );
    add_method::<UpdatePolicyInput, PolicyMutationOutput>(
        &mut schema,
        "update_policy",
        SideEffect::Mutation,
        UPDATE_POLICY_CAP,
        "mut.software.schema-tag-registry.update-policy@v1",
    );
    add_method::<RevokePolicyInput, PolicyMutationOutput>(
        &mut schema,
        "revoke_policy",
        SideEffect::Mutation,
        REVOKE_POLICY_CAP,
        "mut.software.schema-tag-registry.revoke-policy@v1",
    );
    schema
}

inventory::submit! {
    crate::default_registry::PluginReg::new(NAME, |_ctx| Arc::new(SchemaTagRegistryPlugin))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::state_plugins::schema_tag_registry_methods::{
        CanonicalMappingRef, CanonicalMappingRequest, PolicyRule, TagDisposition,
    };

    fn mapping(resolved: bool) -> CanonicalMappingRef {
        CanonicalMappingRef {
            mapping_id: "mapping-1".into(),
            subid: "mut.network.openflow.flow.add@v2".into(),
            generation: "gen-a".into(),
            source: "OSCAL mapping dataset".into(),
            source_ref: "qdrant://compliance_general/item-1".into(),
            source_sha256: "a".repeat(64),
            direction: "maps_to".into(),
            resolved,
        }
    }

    fn mapping_request() -> CanonicalMappingRequest {
        CanonicalMappingRequest {
            mapping_id: "mapping-1".into(),
            subid: "mut.network.openflow.flow.add@v2".into(),
            direction: "maps_to".into(),
        }
    }

    #[test]
    fn tag_schema_is_closed_and_policy_methods_have_capability_closure() {
        let schema = schema_tag_registry_schema();
        assert!(!schema.methods.is_empty());
        assert!(schema.validate_capability_closure().ok());
        assert!(schema.fields.contains_key("revision"));
        assert!(schema.fields.contains_key("tags"));
        assert!(schema.fields.contains_key("policies"));
        assert!(schema.fields.contains_key("protected_methods"));
        assert!(
            schema.public_state.paths.is_empty(),
            "registry policy state must remain private"
        );
    }

    #[test]
    fn mapping_is_provenance_reference_not_copied_taxonomy() {
        let mut policy = PolicyRecord {
            owner_id: "owner-a".into(),
            policy_id: "deny-flow".into(),
            revision: 1,
            active: true,
            revocation_reason: None,
            rule: PolicyRule::TagConstraint {
                tag_id: 7,
                disposition: TagDisposition::LocalOnly,
            },
            canonical_mappings: vec![mapping(false)],
        };
        assert!(policy.validate().is_ok());
        assert_eq!(policy.canonical_mappings[0].generation, "gen-a");
        assert!(!policy.canonical_mappings[0].resolved);
        // Resolution failure is retained as evidence; the gate, not this DTO,
        // turns it into hold/unresolved.
        policy.canonical_mappings[0].resolved = true;
        assert!(policy.validate().is_ok());
    }

    #[test]
    fn policy_mutations_are_owner_scoped_revisioned_and_retain_revocation_reason() {
        let mut records = Vec::new();
        let created = author_policy(
            &mut records,
            "owner-a",
            AuthorPolicyInput {
                policy_id: "tag-policy".into(),
                expected_revision: 0,
                rule: PolicyRule::TagConstraint {
                    tag_id: 7,
                    disposition: TagDisposition::LocalOnly,
                },
                canonical_mappings: vec![mapping_request()],
            },
            vec![mapping(true)],
        )
        .unwrap();
        assert_eq!(created.revision, 1);
        let update = UpdatePolicyInput {
            policy_id: "tag-policy".into(),
            expected_revision: 1,
            rule: PolicyRule::TagConstraint {
                tag_id: 7,
                disposition: TagDisposition::RequiresResidualValidation,
            },
            canonical_mappings: vec![mapping_request()],
        };
        assert!(
            apply_policy_update(&mut records, "owner-b", update.clone(), vec![mapping(true)])
                .is_err()
        );
        let updated =
            apply_policy_update(&mut records, "owner-a", update, vec![mapping(true)]).unwrap();
        assert_eq!(updated.revision, 2);
        let revoked = revoke_policy(
            &mut records,
            "owner-a",
            "tag-policy",
            2,
            "superseded by review",
        )
        .unwrap();
        assert!(!revoked.active);
        assert_eq!(revoked.revision, 3);
        assert_eq!(
            revoked.revocation_reason.as_deref(),
            Some("superseded by review")
        );
        assert!(revoke_policy(&mut records, "owner-a", "tag-policy", 3, "again").is_err());
    }

    #[test]
    fn tag_registration_uses_expected_revision_and_server_authored_revision() {
        let mut tags = Vec::new();
        let proposed = RegisterTagInput {
            tag_id: 7,
            name: "local-only".into(),
            description: "must remain local".into(),
            default_disposition: Some(TagDisposition::LocalOnly),
            associations: vec![],
            expected_revision: 0,
            openflow_binding: None,
        };
        let created = apply_tag_registration(&mut tags, proposed.clone(), vec![], None).unwrap();
        assert_eq!(created.revision, 1);
        assert!(apply_tag_registration(&mut tags, proposed.clone(), vec![], None).is_err());
        let updated = apply_tag_registration(
            &mut tags,
            RegisterTagInput {
                expected_revision: 1,
                ..proposed
            },
            vec![],
            None,
        )
        .unwrap();
        assert_eq!(updated.revision, 2);
    }

    #[test]
    fn marker_mutation_pins_sealed_method_and_revisions() {
        let mut markers = Vec::new();
        let input = SetProtectedMethodMarkerInput {
            marker: ProtectedMethodMarkerRequest {
                plugin_id: "openflow".into(),
                method_key: "add_flow".into(),
                schema_hash: "schema-a".into(),
                requires_policy: true,
            },
            expected_revision: 0,
        };
        let marker = apply_protected_method_marker(
            &mut markers,
            input.clone(),
            "openflow",
            "add_flow",
            "schema-a",
        )
        .unwrap();
        assert_eq!(marker.revision, 1);
        assert!(
            apply_protected_method_marker(&mut markers, input, "openflow", "add_flow", "schema-b")
                .is_err()
        );
        let update = SetProtectedMethodMarkerInput {
            marker: ProtectedMethodMarkerRequest {
                plugin_id: "openflow".into(),
                method_key: "add_flow".into(),
                schema_hash: "schema-a".into(),
                requires_policy: false,
            },
            expected_revision: 1,
        };
        assert_eq!(
            apply_protected_method_marker(&mut markers, update, "openflow", "add_flow", "schema-a")
                .unwrap()
                .revision,
            2
        );
    }
}

// Source-owned Jev field context. Candidate classifications require review.
inventory::submit! {
    op_blob::field_context::PluginFieldContexts {
        plugin_id: "schema_tag_registry",
        contract_sha256: "286313e7d9f40605f8d6fbff5bafe87530dfb641c6bb0adab83e19f0c80e7b8a",
        annotations_json: r####"{"version":2,"runs":[{"model":"jev-1.16.0","questions_sha256":"ccbfe5b0f3852cf895b03e49d8f616019e7b471535a6ecde2ba77def254c27a3","date":"2026-12-28"}],"categories":["enumerations_sets_choice","identifiers_references","security_secrets_cryptography","coding_vcs_software_architecture","text_markup_structured_content","quantities","devops_cloud_sre","observability_audit_governance","networking_infrastructure_systems"],"types":["enum","record_ref","plugin_ref","method_ref","explanation","version","digest","cursor","name","actor_ref","tag_list"],"restricted_reasons":["personal"],"labels":[
{"run":0,"secret":["no",90,"contents"],"personal":["no",200,"contents"],"restricted":"no","targets":["method_input:author_policy#/methods/author_policy/args"]},
{"run":0,"secret":["no",20,"contents"],"personal":["no",20,"contents"],"restricted":"no","targets":["method_input:author_policy#/methods/author_policy/args/$defs/CanonicalMappingRequest","method_input:update_policy#/methods/update_policy/args/$defs/CanonicalMappingRequest"]},
{"run":0,"secret":["no",20,"schema"],"personal":["no",60,"schema"],"restricted":"no","targets":["method_input:author_policy#/methods/author_policy/args/$defs/CanonicalMappingRequest/additionalProperties","method_input:update_policy#/methods/update_policy/args/$defs/CanonicalMappingRequest/additionalProperties"]},
{"run":0,"category":0,"type":[0,990],"secret":["no",10,"model"],"personal":["no",10,"model"],"restricted":"no","targets":["method_input:author_policy#/methods/author_policy/args/$defs/CanonicalMappingRequest/properties/direction","method_input:update_policy#/methods/update_policy/args/$defs/CanonicalMappingRequest/properties/direction"]},
{"run":0,"category":1,"type":[1,840],"secret":["no",10,"model"],"personal":["no",40,"model"],"restricted":"no","targets":["method_input:author_policy#/methods/author_policy/args/$defs/CanonicalMappingRequest/properties/mapping_id","method_input:update_policy#/methods/update_policy/args/$defs/CanonicalMappingRequest/properties/mapping_id"]},
{"run":0,"category":1,"secret":["no",20,"model"],"personal":["no",200,"model"],"restricted":"no","targets":["method_input:author_policy#/methods/author_policy/args/$defs/CanonicalMappingRequest/properties/subid","method_input:update_policy#/methods/update_policy/args/$defs/CanonicalMappingRequest/properties/subid"]},
{"run":0,"category":2,"secret":["no",10,"model"],"personal":["no",10,"model"],"restricted":"no","targets":["method_input:author_policy#/methods/author_policy/args/$defs/FieldClassificationTag","method_input:update_policy#/methods/update_policy/args/$defs/FieldClassificationTag","method_result:author_policy#/methods/author_policy/returns/$defs/FieldClassificationTag","method_result:get_policy#/methods/get_policy/returns/$defs/FieldClassificationTag","method_result:list_policies#/methods/list_policies/returns/$defs/FieldClassificationTag","method_result:revoke_policy#/methods/revoke_policy/returns/$defs/FieldClassificationTag","method_result:update_policy#/methods/update_policy/returns/$defs/FieldClassificationTag"]},
{"run":0,"secret":["no",10,"contents"],"personal":["no",10,"contents"],"restricted":"no","targets":["method_input:author_policy#/methods/author_policy/args/$defs/FieldTagSelector","method_input:update_policy#/methods/update_policy/args/$defs/FieldTagSelector","method_result:author_policy#/methods/author_policy/returns/$defs/FieldTagSelector","method_result:get_policy#/methods/get_policy/returns/$defs/FieldTagSelector","method_result:list_policies#/methods/list_policies/returns/$defs/FieldTagSelector","method_result:revoke_policy#/methods/revoke_policy/returns/$defs/FieldTagSelector","method_result:update_policy#/methods/update_policy/returns/$defs/FieldTagSelector"]},
{"run":0,"secret":["no",30,"contents"],"personal":["no",100,"contents"],"restricted":"no","targets":["method_input:author_policy#/methods/author_policy/args/$defs/FieldTagSelector/oneOf/0","method_input:update_policy#/methods/update_policy/args/$defs/FieldTagSelector/oneOf/0","method_result:author_policy#/methods/author_policy/returns/$defs/FieldTagSelector/oneOf/0","method_result:get_policy#/methods/get_policy/returns/$defs/FieldTagSelector/oneOf/0","method_result:list_policies#/methods/list_policies/returns/$defs/FieldTagSelector/oneOf/0","method_result:revoke_policy#/methods/revoke_policy/returns/$defs/FieldTagSelector/oneOf/0","method_result:update_policy#/methods/update_policy/returns/$defs/FieldTagSelector/oneOf/0"]},
{"run":0,"secret":["no",20,"schema"],"personal":["no",30,"schema"],"restricted":"no","targets":["method_input:author_policy#/methods/author_policy/args/$defs/FieldTagSelector/oneOf/0/additionalProperties","method_input:update_policy#/methods/update_policy/args/$defs/FieldTagSelector/oneOf/0/additionalProperties","method_result:author_policy#/methods/author_policy/returns/$defs/FieldTagSelector/oneOf/0/additionalProperties","method_result:get_policy#/methods/get_policy/returns/$defs/FieldTagSelector/oneOf/0/additionalProperties","method_result:list_policies#/methods/list_policies/returns/$defs/FieldTagSelector/oneOf/0/additionalProperties","method_result:revoke_policy#/methods/revoke_policy/returns/$defs/FieldTagSelector/oneOf/0/additionalProperties","method_result:update_policy#/methods/update_policy/returns/$defs/FieldTagSelector/oneOf/0/additionalProperties"]},
{"run":0,"category":3,"secret":["no",10,"model"],"personal":["no",10,"model"],"restricted":"no","targets":["method_input:author_policy#/methods/author_policy/args/$defs/FieldTagSelector/oneOf/0/properties/field_path","method_input:update_policy#/methods/update_policy/args/$defs/FieldTagSelector/oneOf/0/properties/field_path","method_result:author_policy#/methods/author_policy/returns/$defs/FieldTagSelector/oneOf/0/properties/field_path","method_result:get_policy#/methods/get_policy/returns/$defs/FieldTagSelector/oneOf/0/properties/field_path","method_result:list_policies#/methods/list_policies/returns/$defs/FieldTagSelector/oneOf/0/properties/field_path","method_result:revoke_policy#/methods/revoke_policy/returns/$defs/FieldTagSelector/oneOf/0/properties/field_path","method_result:update_policy#/methods/update_policy/returns/$defs/FieldTagSelector/oneOf/0/properties/field_path"]},
{"run":0,"category":0,"type":[0,990],"secret":["no",0,"model"],"personal":["no",10,"model"],"restricted":"no","targets":["method_input:author_policy#/methods/author_policy/args/$defs/FieldTagSelector/oneOf/0/properties/kind","method_input:update_policy#/methods/update_policy/args/$defs/FieldTagSelector/oneOf/0/properties/kind","method_result:author_policy#/methods/author_policy/returns/$defs/FieldTagSelector/oneOf/0/properties/kind","method_result:get_policy#/methods/get_policy/returns/$defs/FieldTagSelector/oneOf/0/properties/kind","method_result:list_policies#/methods/list_policies/returns/$defs/FieldTagSelector/oneOf/0/properties/kind","method_result:revoke_policy#/methods/revoke_policy/returns/$defs/FieldTagSelector/oneOf/0/properties/kind","method_result:update_policy#/methods/update_policy/returns/$defs/FieldTagSelector/oneOf/0/properties/kind"]},
{"run":0,"category":1,"type":[2,1000],"secret":["no",10,"model"],"personal":["no",10,"model"],"restricted":"no","targets":["method_input:author_policy#/methods/author_policy/args/$defs/FieldTagSelector/oneOf/0/properties/plugin_id","method_input:update_policy#/methods/update_policy/args/$defs/FieldTagSelector/oneOf/0/properties/plugin_id","method_result:author_policy#/methods/author_policy/returns/$defs/FieldTagSelector/oneOf/0/properties/plugin_id","method_result:get_policy#/methods/get_policy/returns/$defs/FieldTagSelector/oneOf/0/properties/plugin_id","method_result:list_policies#/methods/list_policies/returns/$defs/FieldTagSelector/oneOf/0/properties/plugin_id","method_result:revoke_policy#/methods/revoke_policy/returns/$defs/FieldTagSelector/oneOf/0/properties/plugin_id","method_result:update_policy#/methods/update_policy/returns/$defs/FieldTagSelector/oneOf/0/properties/plugin_id"]},
{"run":0,"secret":["no",40,"contents"],"personal":["no",80,"contents"],"restricted":"no","targets":["method_input:author_policy#/methods/author_policy/args/$defs/FieldTagSelector/oneOf/1","method_input:update_policy#/methods/update_policy/args/$defs/FieldTagSelector/oneOf/1","method_result:author_policy#/methods/author_policy/returns/$defs/FieldTagSelector/oneOf/1","method_result:get_policy#/methods/get_policy/returns/$defs/FieldTagSelector/oneOf/1","method_result:list_policies#/methods/list_policies/returns/$defs/FieldTagSelector/oneOf/1","method_result:revoke_policy#/methods/revoke_policy/returns/$defs/FieldTagSelector/oneOf/1","method_result:update_policy#/methods/update_policy/returns/$defs/FieldTagSelector/oneOf/1"]},
{"run":0,"secret":["no",20,"schema"],"personal":["no",30,"schema"],"restricted":"no","targets":["method_input:author_policy#/methods/author_policy/args/$defs/FieldTagSelector/oneOf/1/additionalProperties","method_input:update_policy#/methods/update_policy/args/$defs/FieldTagSelector/oneOf/1/additionalProperties","method_result:author_policy#/methods/author_policy/returns/$defs/FieldTagSelector/oneOf/1/additionalProperties","method_result:get_policy#/methods/get_policy/returns/$defs/FieldTagSelector/oneOf/1/additionalProperties","method_result:list_policies#/methods/list_policies/returns/$defs/FieldTagSelector/oneOf/1/additionalProperties","method_result:revoke_policy#/methods/revoke_policy/returns/$defs/FieldTagSelector/oneOf/1/additionalProperties","method_result:update_policy#/methods/update_policy/returns/$defs/FieldTagSelector/oneOf/1/additionalProperties"]},
{"run":0,"category":2,"secret":["no",10,"contents"],"personal":["no",20,"contents"],"restricted":"no","targets":["method_input:author_policy#/methods/author_policy/args/$defs/FieldTagSelector/oneOf/1/properties/classification","method_input:update_policy#/methods/update_policy/args/$defs/FieldTagSelector/oneOf/1/properties/classification","method_result:author_policy#/methods/author_policy/returns/$defs/FieldTagSelector/oneOf/1/properties/classification","method_result:get_policy#/methods/get_policy/returns/$defs/FieldTagSelector/oneOf/1/properties/classification","method_result:list_policies#/methods/list_policies/returns/$defs/FieldTagSelector/oneOf/1/properties/classification","method_result:revoke_policy#/methods/revoke_policy/returns/$defs/FieldTagSelector/oneOf/1/properties/classification","method_result:update_policy#/methods/update_policy/returns/$defs/FieldTagSelector/oneOf/1/properties/classification"]},
{"run":0,"category":0,"type":[0,970],"secret":["no",10,"model"],"personal":["no",10,"model"],"restricted":"no","targets":["method_input:author_policy#/methods/author_policy/args/$defs/FieldTagSelector/oneOf/1/properties/kind","method_input:update_policy#/methods/update_policy/args/$defs/FieldTagSelector/oneOf/1/properties/kind","method_result:author_policy#/methods/author_policy/returns/$defs/FieldTagSelector/oneOf/1/properties/kind","method_result:get_policy#/methods/get_policy/returns/$defs/FieldTagSelector/oneOf/1/properties/kind","method_result:list_policies#/methods/list_policies/returns/$defs/FieldTagSelector/oneOf/1/properties/kind","method_result:revoke_policy#/methods/revoke_policy/returns/$defs/FieldTagSelector/oneOf/1/properties/kind","method_result:update_policy#/methods/update_policy/returns/$defs/FieldTagSelector/oneOf/1/properties/kind"]},
{"run":0,"secret":["no",20,"contents"],"personal":["no",30,"contents"],"restricted":"no","targets":["method_input:author_policy#/methods/author_policy/args/$defs/PolicyRule","method_input:update_policy#/methods/update_policy/args/$defs/PolicyRule","method_result:author_policy#/methods/author_policy/returns/$defs/PolicyRule","method_result:get_policy#/methods/get_policy/returns/$defs/PolicyRule","method_result:list_policies#/methods/list_policies/returns/$defs/PolicyRule","method_result:revoke_policy#/methods/revoke_policy/returns/$defs/PolicyRule","method_result:update_policy#/methods/update_policy/returns/$defs/PolicyRule"]},
{"run":0,"secret":["no",10,"contents"],"personal":["no",30,"contents"],"restricted":"no","targets":["method_input:author_policy#/methods/author_policy/args/$defs/PolicyRule/oneOf/0","method_input:update_policy#/methods/update_policy/args/$defs/PolicyRule/oneOf/0","method_result:author_policy#/methods/author_policy/returns/$defs/PolicyRule/oneOf/0","method_result:get_policy#/methods/get_policy/returns/$defs/PolicyRule/oneOf/0","method_result:list_policies#/methods/list_policies/returns/$defs/PolicyRule/oneOf/0","method_result:revoke_policy#/methods/revoke_policy/returns/$defs/PolicyRule/oneOf/0","method_result:update_policy#/methods/update_policy/returns/$defs/PolicyRule/oneOf/0"]},
{"run":0,"secret":["no",30,"schema"],"personal":["no",40,"schema"],"restricted":"no","targets":["method_input:author_policy#/methods/author_policy/args/$defs/PolicyRule/oneOf/0/additionalProperties","method_input:update_policy#/methods/update_policy/args/$defs/PolicyRule/oneOf/0/additionalProperties","method_result:author_policy#/methods/author_policy/returns/$defs/PolicyRule/oneOf/0/additionalProperties","method_result:get_policy#/methods/get_policy/returns/$defs/PolicyRule/oneOf/0/additionalProperties","method_result:list_policies#/methods/list_policies/returns/$defs/PolicyRule/oneOf/0/additionalProperties","method_result:revoke_policy#/methods/revoke_policy/returns/$defs/PolicyRule/oneOf/0/additionalProperties","method_result:update_policy#/methods/update_policy/returns/$defs/PolicyRule/oneOf/0/additionalProperties"]},
{"run":0,"category":0,"type":[0,960],"secret":["no",0,"contents"],"personal":["no",10,"contents"],"restricted":"no","targets":["method_input:author_policy#/methods/author_policy/args/$defs/PolicyRule/oneOf/0/properties/disposition","method_input:update_policy#/methods/update_policy/args/$defs/PolicyRule/oneOf/0/properties/disposition","method_result:author_policy#/methods/author_policy/returns/$defs/PolicyRule/oneOf/0/properties/disposition","method_result:get_policy#/methods/get_policy/returns/$defs/PolicyRule/oneOf/0/properties/disposition","method_result:list_policies#/methods/list_policies/returns/$defs/PolicyRule/oneOf/0/properties/disposition","method_result:revoke_policy#/methods/revoke_policy/returns/$defs/PolicyRule/oneOf/0/properties/disposition","method_result:update_policy#/methods/update_policy/returns/$defs/PolicyRule/oneOf/0/properties/disposition"]},
{"run":0,"category":0,"type":[0,990],"secret":["no",0,"model"],"personal":["no",10,"model"],"restricted":"no","targets":["method_input:author_policy#/methods/author_policy/args/$defs/PolicyRule/oneOf/0/properties/kind","method_input:update_policy#/methods/update_policy/args/$defs/PolicyRule/oneOf/0/properties/kind","method_result:author_policy#/methods/author_policy/returns/$defs/PolicyRule/oneOf/0/properties/kind","method_result:get_policy#/methods/get_policy/returns/$defs/PolicyRule/oneOf/0/properties/kind","method_result:list_policies#/methods/list_policies/returns/$defs/PolicyRule/oneOf/0/properties/kind","method_result:revoke_policy#/methods/revoke_policy/returns/$defs/PolicyRule/oneOf/0/properties/kind","method_result:update_policy#/methods/update_policy/returns/$defs/PolicyRule/oneOf/0/properties/kind"]},
{"run":0,"secret":["no",10,"contents"],"personal":["no",30,"contents"],"restricted":"no","targets":["method_input:author_policy#/methods/author_policy/args/$defs/PolicyRule/oneOf/0/properties/selector","method_input:update_policy#/methods/update_policy/args/$defs/PolicyRule/oneOf/0/properties/selector","method_result:author_policy#/methods/author_policy/returns/$defs/PolicyRule/oneOf/0/properties/selector","method_result:get_policy#/methods/get_policy/returns/$defs/PolicyRule/oneOf/0/properties/selector","method_result:list_policies#/methods/list_policies/returns/$defs/PolicyRule/oneOf/0/properties/selector","method_result:revoke_policy#/methods/revoke_policy/returns/$defs/PolicyRule/oneOf/0/properties/selector","method_result:update_policy#/methods/update_policy/returns/$defs/PolicyRule/oneOf/0/properties/selector"]},
{"run":0,"secret":["no",60,"contents"],"personal":["no",150,"contents"],"restricted":"no","targets":["method_input:author_policy#/methods/author_policy/args/$defs/PolicyRule/oneOf/1","method_input:update_policy#/methods/update_policy/args/$defs/PolicyRule/oneOf/1","method_result:author_policy#/methods/author_policy/returns/$defs/PolicyRule/oneOf/1","method_result:get_policy#/methods/get_policy/returns/$defs/PolicyRule/oneOf/1","method_result:list_policies#/methods/list_policies/returns/$defs/PolicyRule/oneOf/1","method_result:revoke_policy#/methods/revoke_policy/returns/$defs/PolicyRule/oneOf/1","method_result:update_policy#/methods/update_policy/returns/$defs/PolicyRule/oneOf/1"]},
{"run":0,"secret":["no",30,"schema"],"personal":["no",50,"schema"],"restricted":"no","targets":["method_input:author_policy#/methods/author_policy/args/$defs/PolicyRule/oneOf/1/additionalProperties","method_input:update_policy#/methods/update_policy/args/$defs/PolicyRule/oneOf/1/additionalProperties","method_result:author_policy#/methods/author_policy/returns/$defs/PolicyRule/oneOf/1/additionalProperties","method_result:get_policy#/methods/get_policy/returns/$defs/PolicyRule/oneOf/1/additionalProperties","method_result:list_policies#/methods/list_policies/returns/$defs/PolicyRule/oneOf/1/additionalProperties","method_result:revoke_policy#/methods/revoke_policy/returns/$defs/PolicyRule/oneOf/1/additionalProperties","method_result:update_policy#/methods/update_policy/returns/$defs/PolicyRule/oneOf/1/additionalProperties"]},
{"run":0,"category":0,"type":[0,1000],"secret":["no",10,"model"],"personal":["no",10,"model"],"restricted":"no","targets":["method_input:author_policy#/methods/author_policy/args/$defs/PolicyRule/oneOf/1/properties/kind","method_input:update_policy#/methods/update_policy/args/$defs/PolicyRule/oneOf/1/properties/kind","method_result:author_policy#/methods/author_policy/returns/$defs/PolicyRule/oneOf/1/properties/kind","method_result:get_policy#/methods/get_policy/returns/$defs/PolicyRule/oneOf/1/properties/kind","method_result:list_policies#/methods/list_policies/returns/$defs/PolicyRule/oneOf/1/properties/kind","method_result:revoke_policy#/methods/revoke_policy/returns/$defs/PolicyRule/oneOf/1/properties/kind","method_result:update_policy#/methods/update_policy/returns/$defs/PolicyRule/oneOf/1/properties/kind"]},
{"run":0,"category":3,"type":[3,1000],"secret":["no",10,"model"],"personal":["no",10,"model"],"restricted":"no","targets":["method_input:author_policy#/methods/author_policy/args/$defs/PolicyRule/oneOf/1/properties/method_key","method_input:update_policy#/methods/update_policy/args/$defs/PolicyRule/oneOf/1/properties/method_key","method_result:author_policy#/methods/author_policy/returns/$defs/PolicyRule/oneOf/1/properties/method_key","method_result:get_policy#/methods/get_policy/returns/$defs/PolicyRule/oneOf/1/properties/method_key","method_result:list_policies#/methods/list_policies/returns/$defs/PolicyRule/oneOf/1/properties/method_key","method_result:revoke_policy#/methods/revoke_policy/returns/$defs/PolicyRule/oneOf/1/properties/method_key","method_result:update_policy#/methods/update_policy/returns/$defs/PolicyRule/oneOf/1/properties/method_key"]},
{"run":0,"category":1,"type":[2,1000],"secret":["no",10,"model"],"personal":["no",0,"model"],"restricted":"no","targets":["method_input:author_policy#/methods/author_policy/args/$defs/PolicyRule/oneOf/1/properties/plugin_id","method_input:update_policy#/methods/update_policy/args/$defs/PolicyRule/oneOf/1/properties/plugin_id","method_result:author_policy#/methods/author_policy/returns/$defs/PolicyRule/oneOf/1/properties/plugin_id","method_result:get_policy#/methods/get_policy/returns/$defs/PolicyRule/oneOf/1/properties/plugin_id","method_result:list_policies#/methods/list_policies/returns/$defs/PolicyRule/oneOf/1/properties/plugin_id","method_result:revoke_policy#/methods/revoke_policy/returns/$defs/PolicyRule/oneOf/1/properties/plugin_id","method_result:update_policy#/methods/update_policy/returns/$defs/PolicyRule/oneOf/1/properties/plugin_id"]},
{"run":0,"category":4,"type":[4,1000],"secret":["no",10,"model"],"personal":["no",30,"model"],"restricted":"no","targets":["method_input:author_policy#/methods/author_policy/args/$defs/PolicyRule/oneOf/1/properties/reason","method_input:update_policy#/methods/update_policy/args/$defs/PolicyRule/oneOf/1/properties/reason","method_result:author_policy#/methods/author_policy/returns/$defs/PolicyRule/oneOf/1/properties/reason","method_result:get_policy#/methods/get_policy/returns/$defs/PolicyRule/oneOf/1/properties/reason","method_result:list_policies#/methods/list_policies/returns/$defs/PolicyRule/oneOf/1/properties/reason","method_result:revoke_policy#/methods/revoke_policy/returns/$defs/PolicyRule/oneOf/1/properties/reason","method_result:update_policy#/methods/update_policy/returns/$defs/PolicyRule/oneOf/1/properties/reason"]},
{"run":0,"secret":["no",60,"contents"],"personal":["no",150,"contents"],"restricted":"no","targets":["method_input:author_policy#/methods/author_policy/args/$defs/PolicyRule/oneOf/2","method_input:update_policy#/methods/update_policy/args/$defs/PolicyRule/oneOf/2","method_result:author_policy#/methods/author_policy/returns/$defs/PolicyRule/oneOf/2","method_result:get_policy#/methods/get_policy/returns/$defs/PolicyRule/oneOf/2","method_result:list_policies#/methods/list_policies/returns/$defs/PolicyRule/oneOf/2","method_result:revoke_policy#/methods/revoke_policy/returns/$defs/PolicyRule/oneOf/2","method_result:update_policy#/methods/update_policy/returns/$defs/PolicyRule/oneOf/2"]},
{"run":0,"secret":["no",40,"schema"],"personal":["no",50,"schema"],"restricted":"no","targets":["method_input:author_policy#/methods/author_policy/args/$defs/PolicyRule/oneOf/2/additionalProperties","method_input:update_policy#/methods/update_policy/args/$defs/PolicyRule/oneOf/2/additionalProperties","method_result:author_policy#/methods/author_policy/returns/$defs/PolicyRule/oneOf/2/additionalProperties","method_result:get_policy#/methods/get_policy/returns/$defs/PolicyRule/oneOf/2/additionalProperties","method_result:list_policies#/methods/list_policies/returns/$defs/PolicyRule/oneOf/2/additionalProperties","method_result:revoke_policy#/methods/revoke_policy/returns/$defs/PolicyRule/oneOf/2/additionalProperties","method_result:update_policy#/methods/update_policy/returns/$defs/PolicyRule/oneOf/2/additionalProperties"]},
{"run":0,"category":0,"type":[0,970],"secret":["no",0,"contents"],"personal":["no",10,"contents"],"restricted":"no","targets":["method_input:author_policy#/methods/author_policy/args/$defs/PolicyRule/oneOf/2/properties/disposition","method_input:update_policy#/methods/update_policy/args/$defs/PolicyRule/oneOf/2/properties/disposition","method_result:author_policy#/methods/author_policy/returns/$defs/PolicyRule/oneOf/2/properties/disposition","method_result:get_policy#/methods/get_policy/returns/$defs/PolicyRule/oneOf/2/properties/disposition","method_result:list_policies#/methods/list_policies/returns/$defs/PolicyRule/oneOf/2/properties/disposition","method_result:revoke_policy#/methods/revoke_policy/returns/$defs/PolicyRule/oneOf/2/properties/disposition","method_result:update_policy#/methods/update_policy/returns/$defs/PolicyRule/oneOf/2/properties/disposition"]},
{"run":0,"category":0,"type":[0,990],"secret":["no",0,"model"],"personal":["no",10,"model"],"restricted":"no","targets":["method_input:author_policy#/methods/author_policy/args/$defs/PolicyRule/oneOf/2/properties/kind","method_input:update_policy#/methods/update_policy/args/$defs/PolicyRule/oneOf/2/properties/kind","method_result:author_policy#/methods/author_policy/returns/$defs/PolicyRule/oneOf/2/properties/kind","method_result:get_policy#/methods/get_policy/returns/$defs/PolicyRule/oneOf/2/properties/kind","method_result:list_policies#/methods/list_policies/returns/$defs/PolicyRule/oneOf/2/properties/kind","method_result:revoke_policy#/methods/revoke_policy/returns/$defs/PolicyRule/oneOf/2/properties/kind","method_result:update_policy#/methods/update_policy/returns/$defs/PolicyRule/oneOf/2/properties/kind"]},
{"run":0,"category":1,"type":[1,950],"secret":["no",0,"model"],"personal":["no",10,"model"],"restricted":"no","targets":["method_input:author_policy#/methods/author_policy/args/$defs/PolicyRule/oneOf/2/properties/tag_id","method_input:update_policy#/methods/update_policy/args/$defs/PolicyRule/oneOf/2/properties/tag_id","method_result:author_policy#/methods/author_policy/returns/$defs/PolicyRule/oneOf/2/properties/tag_id","method_result:get_policy#/methods/get_policy/returns/$defs/PolicyRule/oneOf/2/properties/tag_id","method_result:list_policies#/methods/list_policies/returns/$defs/PolicyRule/oneOf/2/properties/tag_id","method_result:revoke_policy#/methods/revoke_policy/returns/$defs/PolicyRule/oneOf/2/properties/tag_id","method_result:update_policy#/methods/update_policy/returns/$defs/PolicyRule/oneOf/2/properties/tag_id"]},
{"run":0,"secret":["no",60,"contents"],"personal":["no",150,"contents"],"restricted":"no","targets":["method_input:author_policy#/methods/author_policy/args/$defs/PolicyRule/oneOf/3","method_input:update_policy#/methods/update_policy/args/$defs/PolicyRule/oneOf/3","method_result:author_policy#/methods/author_policy/returns/$defs/PolicyRule/oneOf/3","method_result:get_policy#/methods/get_policy/returns/$defs/PolicyRule/oneOf/3","method_result:list_policies#/methods/list_policies/returns/$defs/PolicyRule/oneOf/3","method_result:revoke_policy#/methods/revoke_policy/returns/$defs/PolicyRule/oneOf/3","method_result:update_policy#/methods/update_policy/returns/$defs/PolicyRule/oneOf/3"]},
{"run":0,"secret":["no",30,"schema"],"personal":["no",50,"schema"],"restricted":"no","targets":["method_input:author_policy#/methods/author_policy/args/$defs/PolicyRule/oneOf/3/additionalProperties","method_input:update_policy#/methods/update_policy/args/$defs/PolicyRule/oneOf/3/additionalProperties","method_result:author_policy#/methods/author_policy/returns/$defs/PolicyRule/oneOf/3/additionalProperties","method_result:get_policy#/methods/get_policy/returns/$defs/PolicyRule/oneOf/3/additionalProperties","method_result:list_policies#/methods/list_policies/returns/$defs/PolicyRule/oneOf/3/additionalProperties","method_result:revoke_policy#/methods/revoke_policy/returns/$defs/PolicyRule/oneOf/3/additionalProperties","method_result:update_policy#/methods/update_policy/returns/$defs/PolicyRule/oneOf/3/additionalProperties"]},
{"run":0,"secret":["no",10,"contents"],"personal":["no",10,"contents"],"restricted":"no","targets":["method_input:author_policy#/methods/author_policy/args/$defs/PolicyRule/oneOf/3/properties/allowed_provider_routes","method_input:update_policy#/methods/update_policy/args/$defs/PolicyRule/oneOf/3/properties/allowed_provider_routes","method_result:author_policy#/methods/author_policy/returns/$defs/PolicyRule/oneOf/3/properties/allowed_provider_routes","method_result:get_policy#/methods/get_policy/returns/$defs/PolicyRule/oneOf/3/properties/allowed_provider_routes","method_result:list_policies#/methods/list_policies/returns/$defs/PolicyRule/oneOf/3/properties/allowed_provider_routes","method_result:revoke_policy#/methods/revoke_policy/returns/$defs/PolicyRule/oneOf/3/properties/allowed_provider_routes","method_result:update_policy#/methods/update_policy/returns/$defs/PolicyRule/oneOf/3/properties/allowed_provider_routes"]},
{"run":0,"category":1,"secret":["no",10,"model"],"personal":["no",10,"model"],"restricted":"no","targets":["method_input:author_policy#/methods/author_policy/args/$defs/PolicyRule/oneOf/3/properties/allowed_provider_routes/items","method_input:update_policy#/methods/update_policy/args/$defs/PolicyRule/oneOf/3/properties/allowed_provider_routes/items","method_result:author_policy#/methods/author_policy/returns/$defs/PolicyRule/oneOf/3/properties/allowed_provider_routes/items","method_result:get_policy#/methods/get_policy/returns/$defs/PolicyRule/oneOf/3/properties/allowed_provider_routes/items","method_result:list_policies#/methods/list_policies/returns/$defs/PolicyRule/oneOf/3/properties/allowed_provider_routes/items","method_result:revoke_policy#/methods/revoke_policy/returns/$defs/PolicyRule/oneOf/3/properties/allowed_provider_routes/items","method_result:update_policy#/methods/update_policy/returns/$defs/PolicyRule/oneOf/3/properties/allowed_provider_routes/items"]},
{"run":0,"category":0,"type":[0,780],"secret":["no",10,"model"],"personal":["no",10,"model"],"restricted":"no","targets":["method_input:author_policy#/methods/author_policy/args/$defs/PolicyRule/oneOf/3/properties/destination_class","method_input:update_policy#/methods/update_policy/args/$defs/PolicyRule/oneOf/3/properties/destination_class","method_result:author_policy#/methods/author_policy/returns/$defs/PolicyRule/oneOf/3/properties/destination_class","method_result:get_policy#/methods/get_policy/returns/$defs/PolicyRule/oneOf/3/properties/destination_class","method_result:list_policies#/methods/list_policies/returns/$defs/PolicyRule/oneOf/3/properties/destination_class","method_result:revoke_policy#/methods/revoke_policy/returns/$defs/PolicyRule/oneOf/3/properties/destination_class","method_result:update_policy#/methods/update_policy/returns/$defs/PolicyRule/oneOf/3/properties/destination_class"]},
{"run":0,"category":0,"type":[0,1000],"secret":["no",10,"model"],"personal":["no",10,"model"],"restricted":"no","targets":["method_input:author_policy#/methods/author_policy/args/$defs/PolicyRule/oneOf/3/properties/kind","method_input:update_policy#/methods/update_policy/args/$defs/PolicyRule/oneOf/3/properties/kind","method_result:author_policy#/methods/author_policy/returns/$defs/PolicyRule/oneOf/3/properties/kind","method_result:get_policy#/methods/get_policy/returns/$defs/PolicyRule/oneOf/3/properties/kind","method_result:list_policies#/methods/list_policies/returns/$defs/PolicyRule/oneOf/3/properties/kind","method_result:revoke_policy#/methods/revoke_policy/returns/$defs/PolicyRule/oneOf/3/properties/kind","method_result:update_policy#/methods/update_policy/returns/$defs/PolicyRule/oneOf/3/properties/kind"]},
{"run":0,"category":1,"type":[5,1000],"secret":["no",0,"model"],"personal":["no",10,"model"],"restricted":"no","targets":["method_input:author_policy#/methods/author_policy/args/$defs/PolicyRule/oneOf/3/properties/required_policy_revision","method_input:update_policy#/methods/update_policy/args/$defs/PolicyRule/oneOf/3/properties/required_policy_revision","method_result:author_policy#/methods/author_policy/returns/$defs/PolicyRule/oneOf/3/properties/required_policy_revision","method_result:get_policy#/methods/get_policy/returns/$defs/PolicyRule/oneOf/3/properties/required_policy_revision","method_result:list_policies#/methods/list_policies/returns/$defs/PolicyRule/oneOf/3/properties/required_policy_revision","method_result:revoke_policy#/methods/revoke_policy/returns/$defs/PolicyRule/oneOf/3/properties/required_policy_revision","method_result:update_policy#/methods/update_policy/returns/$defs/PolicyRule/oneOf/3/properties/required_policy_revision"]},
{"run":0,"category":0,"type":[0,860],"secret":["no",0,"model"],"personal":["no",10,"model"],"restricted":"no","targets":["method_input:author_policy#/methods/author_policy/args/$defs/TagDisposition","method_input:register_tag_semantics#/methods/register_tag_semantics/args/$defs/TagDisposition","method_input:update_policy#/methods/update_policy/args/$defs/TagDisposition","method_result:author_policy#/methods/author_policy/returns/$defs/TagDisposition","method_result:get_policy#/methods/get_policy/returns/$defs/TagDisposition","method_result:get_tag#/methods/get_tag/returns/$defs/TagDisposition","method_result:list_policies#/methods/list_policies/returns/$defs/TagDisposition","method_result:list_tags#/methods/list_tags/returns/$defs/TagDisposition","method_result:register_tag_semantics#/methods/register_tag_semantics/returns/$defs/TagDisposition","method_result:revoke_policy#/methods/revoke_policy/returns/$defs/TagDisposition","method_result:update_policy#/methods/update_policy/returns/$defs/TagDisposition"]},
{"run":0,"secret":["no",20,"schema"],"personal":["no",70,"schema"],"restricted":"no","targets":["method_input:author_policy#/methods/author_policy/args/additionalProperties"]},
{"run":0,"secret":["no",20,"contents"],"personal":["no",30,"contents"],"restricted":"no","targets":["method_input:author_policy#/methods/author_policy/args/properties/canonical_mappings"]},
{"run":0,"secret":["no",50,"contents"],"personal":["no",60,"contents"],"restricted":"no","targets":["method_input:author_policy#/methods/author_policy/args/properties/canonical_mappings/items"]},
{"run":0,"category":1,"type":[5,1000],"secret":["no",0,"model"],"personal":["no",0,"model"],"restricted":"no","targets":["method_input:author_policy#/methods/author_policy/args/properties/expected_revision"]},
{"run":0,"category":1,"type":[1,840],"secret":["no",10,"model"],"personal":["no",10,"model"],"restricted":"no","targets":["method_input:author_policy#/methods/author_policy/args/properties/policy_id"]},
{"run":0,"secret":["no",30,"contents"],"personal":["no",20,"contents"],"restricted":"no","targets":["method_input:author_policy#/methods/author_policy/args/properties/rule"]},
{"run":0,"secret":["no",40,"contents"],"personal":["no",50,"contents"],"restricted":"no","targets":["method_input:get_policy#/methods/get_policy/args"]},
{"run":0,"secret":["no",10,"schema"],"personal":["no",20,"schema"],"restricted":"no","targets":["method_input:get_policy#/methods/get_policy/args/additionalProperties"]},
{"run":0,"category":1,"type":[1,870],"secret":["no",10,"model"],"personal":["no",10,"model"],"restricted":"no","targets":["method_input:get_policy#/methods/get_policy/args/properties/policy_id"]},
{"run":0,"secret":["no",100,"contents"],"personal":["no",50,"contents"],"restricted":"no","targets":["method_input:get_protected_method_marker#/methods/get_protected_method_marker/args"]},
{"run":0,"secret":["no",10,"schema"],"personal":["no",20,"schema"],"restricted":"no","targets":["method_input:get_protected_method_marker#/methods/get_protected_method_marker/args/additionalProperties"]},
{"run":0,"category":3,"type":[3,1000],"secret":["no",10,"model"],"personal":["no",10,"model"],"restricted":"no","targets":["method_input:get_protected_method_marker#/methods/get_protected_method_marker/args/properties/method_key"]},
{"run":0,"category":1,"type":[2,1000],"secret":["no",10,"model"],"personal":["no",0,"model"],"restricted":"no","targets":["method_input:get_protected_method_marker#/methods/get_protected_method_marker/args/properties/plugin_id"]},
{"run":0,"category":1,"type":[6,990],"secret":["no",0,"model"],"personal":["no",0,"model"],"restricted":"no","targets":["method_input:get_protected_method_marker#/methods/get_protected_method_marker/args/properties/schema_hash"]},
{"run":0,"secret":["no",30,"contents"],"personal":["no",30,"contents"],"restricted":"no","targets":["method_input:get_tag#/methods/get_tag/args"]},
{"run":0,"secret":["no",10,"schema"],"personal":["no",20,"schema"],"restricted":"no","targets":["method_input:get_tag#/methods/get_tag/args/additionalProperties"]},
{"run":0,"category":1,"type":[1,980],"secret":["no",0,"model"],"personal":["no",10,"model"],"restricted":"no","targets":["method_input:get_tag#/methods/get_tag/args/properties/tag_id"]},
{"run":0,"secret":["no",40,"contents"],"personal":["no",30,"contents"],"restricted":"no","targets":["method_input:list_policies#/methods/list_policies/args"]},
{"run":0,"secret":["no",10,"schema"],"personal":["no",20,"schema"],"restricted":"no","targets":["method_input:list_policies#/methods/list_policies/args/additionalProperties"]},
{"run":0,"category":1,"type":[7,1000],"secret":["no",10,"model"],"personal":["no",10,"model"],"restricted":"no","targets":["method_input:list_policies#/methods/list_policies/args/properties/cursor"]},
{"run":0,"category":5,"secret":["no",0,"model"],"personal":["no",0,"model"],"restricted":"no","targets":["method_input:list_policies#/methods/list_policies/args/properties/limit"]},
{"run":0,"secret":["no",30,"contents"],"personal":["no",20,"contents"],"restricted":"no","targets":["method_input:list_tags#/methods/list_tags/args"]},
{"run":0,"secret":["no",10,"schema"],"personal":["no",10,"schema"],"restricted":"no","targets":["method_input:list_tags#/methods/list_tags/args/additionalProperties"]},
{"run":0,"category":1,"type":[7,1000],"secret":["no",10,"model"],"personal":["no",10,"model"],"restricted":"no","targets":["method_input:list_tags#/methods/list_tags/args/properties/cursor"]},
{"run":0,"category":5,"secret":["no",0,"model"],"personal":["no",0,"model"],"restricted":"no","targets":["method_input:list_tags#/methods/list_tags/args/properties/limit"]},
{"run":0,"secret":["no",30,"contents"],"personal":["no",30,"contents"],"restricted":"no","targets":["method_input:register_tag_semantics#/methods/register_tag_semantics/args"]},
{"run":0,"secret":["no",10,"contents"],"personal":["no",10,"contents"],"restricted":"no","targets":["method_input:register_tag_semantics#/methods/register_tag_semantics/args/$defs/OpenFlowBindingRequest"]},
{"run":0,"secret":["no",20,"schema"],"personal":["no",10,"schema"],"restricted":"no","targets":["method_input:register_tag_semantics#/methods/register_tag_semantics/args/$defs/OpenFlowBindingRequest/additionalProperties"]},
{"run":0,"category":1,"type":[1,780],"secret":["no",10,"model"],"personal":["no",10,"model"],"restricted":"no","targets":["method_input:register_tag_semantics#/methods/register_tag_semantics/args/$defs/OpenFlowBindingRequest/properties/binding_id"]},
{"run":0,"category":1,"type":[1,990],"secret":["no",10,"model"],"personal":["no",0,"model"],"restricted":"no","targets":["method_input:register_tag_semantics#/methods/register_tag_semantics/args/$defs/OpenFlowBindingRequest/properties/network_tag_id"]},
{"run":0,"secret":["no",10,"contents"],"personal":["no",10,"contents"],"restricted":"no","targets":["method_input:register_tag_semantics#/methods/register_tag_semantics/args/$defs/SchemaTagAssociationRequest"]},
{"run":0,"secret":["no",20,"schema"],"personal":["no",20,"schema"],"restricted":"no","targets":["method_input:register_tag_semantics#/methods/register_tag_semantics/args/$defs/SchemaTagAssociationRequest/additionalProperties"]},
{"run":0,"category":3,"type":[3,990],"secret":["no",0,"model"],"personal":["no",10,"model"],"restricted":"no","targets":["method_input:register_tag_semantics#/methods/register_tag_semantics/args/$defs/SchemaTagAssociationRequest/properties/method_key"]},
{"run":0,"category":1,"type":[2,1000],"secret":["no",0,"model"],"personal":["no",0,"model"],"restricted":"no","targets":["method_input:register_tag_semantics#/methods/register_tag_semantics/args/$defs/SchemaTagAssociationRequest/properties/plugin_id"]},
{"run":0,"secret":["no",10,"schema"],"personal":["no",10,"schema"],"restricted":"no","targets":["method_input:register_tag_semantics#/methods/register_tag_semantics/args/additionalProperties"]},
{"run":0,"secret":["no",20,"contents"],"personal":["no",10,"contents"],"restricted":"no","targets":["method_input:register_tag_semantics#/methods/register_tag_semantics/args/properties/associations"]},
{"run":0,"secret":["no",20,"contents"],"personal":["no",10,"contents"],"restricted":"no","targets":["method_input:register_tag_semantics#/methods/register_tag_semantics/args/properties/associations/items"]},
{"run":0,"category":0,"type":[0,920],"secret":["no",0,"contents"],"personal":["no",0,"contents"],"restricted":"no","targets":["method_input:register_tag_semantics#/methods/register_tag_semantics/args/properties/default_disposition"]},
{"run":0,"category":0,"type":[0,960],"secret":["no",10,"contents"],"personal":["no",10,"contents"],"restricted":"no","targets":["method_input:register_tag_semantics#/methods/register_tag_semantics/args/properties/default_disposition/anyOf/0"]},
{"run":0,"category":0,"secret":["no",0,"schema"],"personal":["no",10,"schema"],"restricted":"no","targets":["method_input:register_tag_semantics#/methods/register_tag_semantics/args/properties/default_disposition/anyOf/1"]},
{"run":0,"category":4,"type":[4,990],"secret":["no",10,"model"],"personal":["no",10,"model"],"restricted":"no","targets":["method_input:register_tag_semantics#/methods/register_tag_semantics/args/properties/description"]},
{"run":0,"category":1,"type":[5,1000],"secret":["no",0,"model"],"personal":["no",0,"model"],"restricted":"no","targets":["method_input:register_tag_semantics#/methods/register_tag_semantics/args/properties/expected_revision"]},
{"run":0,"category":1,"type":[8,990],"secret":["no",10,"model"],"personal":["no",10,"model"],"restricted":"no","targets":["method_input:register_tag_semantics#/methods/register_tag_semantics/args/properties/name"]},
{"run":0,"secret":["no",20,"contents"],"personal":["no",10,"contents"],"restricted":"no","targets":["method_input:register_tag_semantics#/methods/register_tag_semantics/args/properties/openflow_binding"]},
{"run":0,"secret":["no",80,"contents"],"personal":["no",20,"contents"],"restricted":"no","targets":["method_input:register_tag_semantics#/methods/register_tag_semantics/args/properties/openflow_binding/anyOf/0"]},
{"run":0,"category":0,"secret":["no",10,"schema"],"personal":["no",10,"schema"],"restricted":"no","targets":["method_input:register_tag_semantics#/methods/register_tag_semantics/args/properties/openflow_binding/anyOf/1"]},
{"run":0,"category":1,"type":[1,980],"secret":["no",0,"model"],"personal":["no",10,"model"],"restricted":"no","targets":["method_input:register_tag_semantics#/methods/register_tag_semantics/args/properties/tag_id"]},
{"run":0,"secret":["no",60,"contents"],"personal":["no",70,"contents"],"restricted":"no","targets":["method_input:revoke_policy#/methods/revoke_policy/args"]},
{"run":0,"secret":["no",10,"schema"],"personal":["no",30,"schema"],"restricted":"no","targets":["method_input:revoke_policy#/methods/revoke_policy/args/additionalProperties"]},
{"run":0,"category":1,"type":[5,1000],"secret":["no",0,"model"],"personal":["no",0,"model"],"restricted":"no","targets":["method_input:revoke_policy#/methods/revoke_policy/args/properties/expected_revision"]},
{"run":0,"category":1,"type":[1,900],"secret":["no",10,"model"],"personal":["no",10,"model"],"restricted":"no","targets":["method_input:revoke_policy#/methods/revoke_policy/args/properties/policy_id"]},
{"run":0,"category":4,"type":[4,1000],"secret":["no",10,"model"],"personal":["no",40,"model"],"restricted":"no","targets":["method_input:revoke_policy#/methods/revoke_policy/args/properties/reason"]},
{"run":0,"secret":["no",80,"contents"],"personal":["no",40,"contents"],"restricted":"no","targets":["method_input:set_protected_method_marker#/methods/set_protected_method_marker/args"]},
{"run":0,"secret":["no",50,"contents"],"personal":["no",20,"contents"],"restricted":"no","targets":["method_input:set_protected_method_marker#/methods/set_protected_method_marker/args/$defs/ProtectedMethodMarkerRequest"]},
{"run":0,"secret":["no",30,"schema"],"personal":["no",30,"schema"],"restricted":"no","targets":["method_input:set_protected_method_marker#/methods/set_protected_method_marker/args/$defs/ProtectedMethodMarkerRequest/additionalProperties"]},
{"run":0,"category":3,"type":[3,1000],"secret":["no",10,"model"],"personal":["no",10,"model"],"restricted":"no","targets":["method_input:set_protected_method_marker#/methods/set_protected_method_marker/args/$defs/ProtectedMethodMarkerRequest/properties/method_key"]},
{"run":0,"category":1,"type":[2,1000],"secret":["no",10,"model"],"personal":["no",10,"model"],"restricted":"no","targets":["method_input:set_protected_method_marker#/methods/set_protected_method_marker/args/$defs/ProtectedMethodMarkerRequest/properties/plugin_id"]},
{"run":0,"category":6,"secret":["no",0,"schema"],"personal":["no",0,"schema"],"restricted":"no","targets":["method_input:set_protected_method_marker#/methods/set_protected_method_marker/args/$defs/ProtectedMethodMarkerRequest/properties/requires_policy"]},
{"run":0,"category":1,"type":[6,990],"secret":["no",0,"model"],"personal":["no",0,"model"],"restricted":"no","targets":["method_input:set_protected_method_marker#/methods/set_protected_method_marker/args/$defs/ProtectedMethodMarkerRequest/properties/schema_hash"]},
{"run":0,"secret":["no",20,"schema"],"personal":["no",20,"schema"],"restricted":"no","targets":["method_input:set_protected_method_marker#/methods/set_protected_method_marker/args/additionalProperties"]},
{"run":0,"category":1,"type":[5,1000],"secret":["no",10,"model"],"personal":["no",0,"model"],"restricted":"no","targets":["method_input:set_protected_method_marker#/methods/set_protected_method_marker/args/properties/expected_revision"]},
{"run":0,"secret":["no",40,"contents"],"personal":["no",20,"contents"],"restricted":"no","targets":["method_input:set_protected_method_marker#/methods/set_protected_method_marker/args/properties/marker"]},
{"run":0,"secret":["no",80,"contents"],"personal":["no",50,"contents"],"restricted":"no","targets":["method_input:update_policy#/methods/update_policy/args"]},
{"run":0,"secret":["no",20,"schema"],"personal":["no",20,"schema"],"restricted":"no","targets":["method_input:update_policy#/methods/update_policy/args/additionalProperties"]},
{"run":0,"secret":["no",20,"contents"],"personal":["no",30,"contents"],"restricted":"no","targets":["method_input:update_policy#/methods/update_policy/args/properties/canonical_mappings"]},
{"run":0,"secret":["no",40,"contents"],"personal":["no",30,"contents"],"restricted":"no","targets":["method_input:update_policy#/methods/update_policy/args/properties/canonical_mappings/items"]},
{"run":0,"category":1,"type":[5,1000],"secret":["no",10,"model"],"personal":["no",0,"model"],"restricted":"no","targets":["method_input:update_policy#/methods/update_policy/args/properties/expected_revision"]},
{"run":0,"category":1,"type":[1,890],"secret":["no",10,"model"],"personal":["no",10,"model"],"restricted":"no","targets":["method_input:update_policy#/methods/update_policy/args/properties/policy_id"]},
{"run":0,"secret":["no",30,"contents"],"personal":["no",20,"contents"],"restricted":"no","targets":["method_input:update_policy#/methods/update_policy/args/properties/rule"]},
{"run":0,"secret":["no",80,"contents"],"personal":["yes",230,"contents"],"restricted":"yes","reasons":[0],"targets":["method_result:author_policy#/methods/author_policy/returns"]},
{"run":0,"secret":["unresolved",10,"contents"],"personal":["unresolved",10,"contents"],"restricted":"unresolved","targets":["method_result:author_policy#/methods/author_policy/returns/$defs/CanonicalMappingRef","method_result:get_policy#/methods/get_policy/returns/$defs/CanonicalMappingRef","method_result:list_policies#/methods/list_policies/returns/$defs/CanonicalMappingRef","method_result:revoke_policy#/methods/revoke_policy/returns/$defs/CanonicalMappingRef","method_result:update_policy#/methods/update_policy/returns/$defs/CanonicalMappingRef"]},
{"run":0,"secret":["no",30,"schema"],"personal":["no",50,"schema"],"restricted":"no","targets":["method_result:author_policy#/methods/author_policy/returns/$defs/CanonicalMappingRef/additionalProperties","method_result:get_policy#/methods/get_policy/returns/$defs/CanonicalMappingRef/additionalProperties","method_result:list_policies#/methods/list_policies/returns/$defs/CanonicalMappingRef/additionalProperties","method_result:revoke_policy#/methods/revoke_policy/returns/$defs/CanonicalMappingRef/additionalProperties","method_result:update_policy#/methods/update_policy/returns/$defs/CanonicalMappingRef/additionalProperties"]},
{"run":0,"category":0,"type":[0,990],"secret":["no",0,"model"],"personal":["no",10,"model"],"restricted":"no","targets":["method_result:author_policy#/methods/author_policy/returns/$defs/CanonicalMappingRef/properties/direction","method_result:get_policy#/methods/get_policy/returns/$defs/CanonicalMappingRef/properties/direction","method_result:list_policies#/methods/list_policies/returns/$defs/CanonicalMappingRef/properties/direction","method_result:revoke_policy#/methods/revoke_policy/returns/$defs/CanonicalMappingRef/properties/direction","method_result:update_policy#/methods/update_policy/returns/$defs/CanonicalMappingRef/properties/direction"]},
{"run":0,"category":1,"type":[5,990],"secret":["no",10,"model"],"personal":["no",10,"model"],"restricted":"no","targets":["method_result:author_policy#/methods/author_policy/returns/$defs/CanonicalMappingRef/properties/generation","method_result:get_policy#/methods/get_policy/returns/$defs/CanonicalMappingRef/properties/generation","method_result:list_policies#/methods/list_policies/returns/$defs/CanonicalMappingRef/properties/generation","method_result:revoke_policy#/methods/revoke_policy/returns/$defs/CanonicalMappingRef/properties/generation","method_result:update_policy#/methods/update_policy/returns/$defs/CanonicalMappingRef/properties/generation"]},
{"run":0,"category":1,"type":[1,900],"secret":["no",10,"model"],"personal":["no",10,"model"],"restricted":"no","targets":["method_result:author_policy#/methods/author_policy/returns/$defs/CanonicalMappingRef/properties/mapping_id","method_result:get_policy#/methods/get_policy/returns/$defs/CanonicalMappingRef/properties/mapping_id","method_result:list_policies#/methods/list_policies/returns/$defs/CanonicalMappingRef/properties/mapping_id","method_result:revoke_policy#/methods/revoke_policy/returns/$defs/CanonicalMappingRef/properties/mapping_id","method_result:update_policy#/methods/update_policy/returns/$defs/CanonicalMappingRef/properties/mapping_id"]},
{"run":0,"category":0,"secret":["no",0,"schema"],"personal":["no",0,"schema"],"restricted":"no","targets":["method_result:author_policy#/methods/author_policy/returns/$defs/CanonicalMappingRef/properties/resolved","method_result:get_policy#/methods/get_policy/returns/$defs/CanonicalMappingRef/properties/resolved","method_result:list_policies#/methods/list_policies/returns/$defs/CanonicalMappingRef/properties/resolved","method_result:revoke_policy#/methods/revoke_policy/returns/$defs/CanonicalMappingRef/properties/resolved","method_result:update_policy#/methods/update_policy/returns/$defs/CanonicalMappingRef/properties/resolved"]},
{"run":0,"category":0,"secret":["no",10,"model"],"personal":["no",20,"model"],"restricted":"no","targets":["method_result:author_policy#/methods/author_policy/returns/$defs/CanonicalMappingRef/properties/source","method_result:get_policy#/methods/get_policy/returns/$defs/CanonicalMappingRef/properties/source","method_result:list_policies#/methods/list_policies/returns/$defs/CanonicalMappingRef/properties/source","method_result:revoke_policy#/methods/revoke_policy/returns/$defs/CanonicalMappingRef/properties/source","method_result:update_policy#/methods/update_policy/returns/$defs/CanonicalMappingRef/properties/source"]},
{"run":0,"category":1,"secret":["no",10,"model"],"personal":["no",20,"model"],"restricted":"no","targets":["method_result:author_policy#/methods/author_policy/returns/$defs/CanonicalMappingRef/properties/source_ref","method_result:get_policy#/methods/get_policy/returns/$defs/CanonicalMappingRef/properties/source_ref","method_result:list_policies#/methods/list_policies/returns/$defs/CanonicalMappingRef/properties/source_ref","method_result:revoke_policy#/methods/revoke_policy/returns/$defs/CanonicalMappingRef/properties/source_ref","method_result:update_policy#/methods/update_policy/returns/$defs/CanonicalMappingRef/properties/source_ref"]},
{"run":0,"category":1,"type":[6,980],"secret":["no",0,"model"],"personal":["no",10,"model"],"restricted":"no","targets":["method_result:author_policy#/methods/author_policy/returns/$defs/CanonicalMappingRef/properties/source_sha256","method_result:get_policy#/methods/get_policy/returns/$defs/CanonicalMappingRef/properties/source_sha256","method_result:list_policies#/methods/list_policies/returns/$defs/CanonicalMappingRef/properties/source_sha256","method_result:revoke_policy#/methods/revoke_policy/returns/$defs/CanonicalMappingRef/properties/source_sha256","method_result:update_policy#/methods/update_policy/returns/$defs/CanonicalMappingRef/properties/source_sha256"]},
{"run":0,"category":1,"secret":["no",20,"model"],"personal":["no",220,"model"],"restricted":"unresolved","targets":["method_result:author_policy#/methods/author_policy/returns/$defs/CanonicalMappingRef/properties/subid","method_result:get_policy#/methods/get_policy/returns/$defs/CanonicalMappingRef/properties/subid","method_result:list_policies#/methods/list_policies/returns/$defs/CanonicalMappingRef/properties/subid","method_result:revoke_policy#/methods/revoke_policy/returns/$defs/CanonicalMappingRef/properties/subid","method_result:update_policy#/methods/update_policy/returns/$defs/CanonicalMappingRef/properties/subid"]},
{"run":0,"secret":["no",10,"contents"],"personal":["yes",20,"contents"],"restricted":"yes","reasons":[0],"targets":["method_result:author_policy#/methods/author_policy/returns/$defs/PolicyRecord","method_result:get_policy#/methods/get_policy/returns/$defs/PolicyRecord","method_result:list_policies#/methods/list_policies/returns/$defs/PolicyRecord","method_result:revoke_policy#/methods/revoke_policy/returns/$defs/PolicyRecord","method_result:update_policy#/methods/update_policy/returns/$defs/PolicyRecord"]},
{"run":0,"secret":["no",30,"schema"],"personal":["no",70,"schema"],"restricted":"no","targets":["method_result:author_policy#/methods/author_policy/returns/$defs/PolicyRecord/additionalProperties","method_result:get_policy#/methods/get_policy/returns/$defs/PolicyRecord/additionalProperties","method_result:list_policies#/methods/list_policies/returns/$defs/PolicyRecord/additionalProperties","method_result:revoke_policy#/methods/revoke_policy/returns/$defs/PolicyRecord/additionalProperties","method_result:update_policy#/methods/update_policy/returns/$defs/PolicyRecord/additionalProperties"]},
{"run":0,"category":0,"secret":["no",0,"schema"],"personal":["no",0,"schema"],"restricted":"no","targets":["method_result:author_policy#/methods/author_policy/returns/$defs/PolicyRecord/properties/active","method_result:get_policy#/methods/get_policy/returns/$defs/PolicyRecord/properties/active","method_result:list_policies#/methods/list_policies/returns/$defs/PolicyRecord/properties/active","method_result:revoke_policy#/methods/revoke_policy/returns/$defs/PolicyRecord/properties/active","method_result:update_policy#/methods/update_policy/returns/$defs/PolicyRecord/properties/active"]},
{"run":0,"secret":["unresolved",20,"contents"],"personal":["unresolved",20,"contents"],"restricted":"unresolved","targets":["method_result:author_policy#/methods/author_policy/returns/$defs/PolicyRecord/properties/canonical_mappings","method_result:get_policy#/methods/get_policy/returns/$defs/PolicyRecord/properties/canonical_mappings","method_result:list_policies#/methods/list_policies/returns/$defs/PolicyRecord/properties/canonical_mappings","method_result:revoke_policy#/methods/revoke_policy/returns/$defs/PolicyRecord/properties/canonical_mappings","method_result:update_policy#/methods/update_policy/returns/$defs/PolicyRecord/properties/canonical_mappings"]},
{"run":0,"secret":["unresolved",10,"contents"],"personal":["unresolved",10,"contents"],"restricted":"unresolved","targets":["method_result:author_policy#/methods/author_policy/returns/$defs/PolicyRecord/properties/canonical_mappings/items","method_result:get_policy#/methods/get_policy/returns/$defs/PolicyRecord/properties/canonical_mappings/items","method_result:list_policies#/methods/list_policies/returns/$defs/PolicyRecord/properties/canonical_mappings/items","method_result:revoke_policy#/methods/revoke_policy/returns/$defs/PolicyRecord/properties/canonical_mappings/items","method_result:update_policy#/methods/update_policy/returns/$defs/PolicyRecord/properties/canonical_mappings/items"]},
{"run":0,"category":7,"type":[9,1000],"secret":["no",10,"panel"],"personal":["yes",760,"tiebreak"],"restricted":"yes","reasons":[0],"targets":["method_result:author_policy#/methods/author_policy/returns/$defs/PolicyRecord/properties/owner_id","method_result:get_policy#/methods/get_policy/returns/$defs/PolicyRecord/properties/owner_id","method_result:list_policies#/methods/list_policies/returns/$defs/PolicyRecord/properties/owner_id","method_result:revoke_policy#/methods/revoke_policy/returns/$defs/PolicyRecord/properties/owner_id","method_result:update_policy#/methods/update_policy/returns/$defs/PolicyRecord/properties/owner_id"]},
{"run":0,"category":1,"type":[1,880],"secret":["no",10,"model"],"personal":["no",10,"model"],"restricted":"no","targets":["method_result:author_policy#/methods/author_policy/returns/$defs/PolicyRecord/properties/policy_id","method_result:get_policy#/methods/get_policy/returns/$defs/PolicyRecord/properties/policy_id","method_result:list_policies#/methods/list_policies/returns/$defs/PolicyRecord/properties/policy_id","method_result:revoke_policy#/methods/revoke_policy/returns/$defs/PolicyRecord/properties/policy_id","method_result:update_policy#/methods/update_policy/returns/$defs/PolicyRecord/properties/policy_id"]},
{"run":0,"category":1,"type":[5,1000],"secret":["no",0,"model"],"personal":["no",0,"model"],"restricted":"no","targets":["method_result:author_policy#/methods/author_policy/returns/$defs/PolicyRecord/properties/revision","method_result:get_policy#/methods/get_policy/returns/$defs/PolicyRecord/properties/revision","method_result:list_policies#/methods/list_policies/returns/$defs/PolicyRecord/properties/revision","method_result:revoke_policy#/methods/revoke_policy/returns/$defs/PolicyRecord/properties/revision","method_result:update_policy#/methods/update_policy/returns/$defs/PolicyRecord/properties/revision"]},
{"run":0,"category":4,"type":[4,1000],"secret":["no",10,"model"],"personal":["no",30,"model"],"restricted":"no","targets":["method_result:author_policy#/methods/author_policy/returns/$defs/PolicyRecord/properties/revocation_reason","method_result:get_policy#/methods/get_policy/returns/$defs/PolicyRecord/properties/revocation_reason","method_result:list_policies#/methods/list_policies/returns/$defs/PolicyRecord/properties/revocation_reason","method_result:revoke_policy#/methods/revoke_policy/returns/$defs/PolicyRecord/properties/revocation_reason","method_result:update_policy#/methods/update_policy/returns/$defs/PolicyRecord/properties/revocation_reason"]},
{"run":0,"secret":["no",20,"contents"],"personal":["no",20,"contents"],"restricted":"no","targets":["method_result:author_policy#/methods/author_policy/returns/$defs/PolicyRecord/properties/rule","method_result:get_policy#/methods/get_policy/returns/$defs/PolicyRecord/properties/rule","method_result:list_policies#/methods/list_policies/returns/$defs/PolicyRecord/properties/rule","method_result:revoke_policy#/methods/revoke_policy/returns/$defs/PolicyRecord/properties/rule","method_result:update_policy#/methods/update_policy/returns/$defs/PolicyRecord/properties/rule"]},
{"run":0,"secret":["no",10,"schema"],"personal":["no",70,"schema"],"restricted":"no","targets":["method_result:author_policy#/methods/author_policy/returns/additionalProperties"]},
{"run":0,"secret":["no",30,"contents"],"personal":["yes",40,"contents"],"restricted":"yes","reasons":[0],"targets":["method_result:author_policy#/methods/author_policy/returns/properties/policy"]},
{"run":0,"category":1,"type":[5,1000],"secret":["no",0,"model"],"personal":["no",0,"model"],"restricted":"no","targets":["method_result:author_policy#/methods/author_policy/returns/properties/rule_revision"]},
{"run":0,"secret":["no",50,"contents"],"personal":["yes",40,"contents"],"restricted":"yes","reasons":[0],"targets":["method_result:get_policy#/methods/get_policy/returns"]},
{"run":0,"secret":["no",20,"schema"],"personal":["no",20,"schema"],"restricted":"no","targets":["method_result:get_policy#/methods/get_policy/returns/additionalProperties"]},
{"run":0,"secret":["no",50,"contents"],"personal":["yes",30,"contents"],"restricted":"yes","reasons":[0],"targets":["method_result:get_policy#/methods/get_policy/returns/properties/policy"]},
{"run":0,"secret":["no",60,"contents"],"personal":["yes",30,"contents"],"restricted":"yes","reasons":[0],"targets":["method_result:get_policy#/methods/get_policy/returns/properties/policy/anyOf/0"]},
{"run":0,"category":6,"secret":["no",10,"schema"],"personal":["no",10,"schema"],"restricted":"no","targets":["method_result:get_policy#/methods/get_policy/returns/properties/policy/anyOf/1"]},
{"run":0,"secret":["no",110,"contents"],"personal":["no",40,"contents"],"restricted":"no","targets":["method_result:get_protected_method_marker#/methods/get_protected_method_marker/returns"]},
{"run":0,"secret":["no",30,"contents"],"personal":["no",20,"contents"],"restricted":"no","targets":["method_result:get_protected_method_marker#/methods/get_protected_method_marker/returns/$defs/ProtectedMethodMarker","method_result:set_protected_method_marker#/methods/set_protected_method_marker/returns/$defs/ProtectedMethodMarker"]},
{"run":0,"secret":["no",20,"schema"],"personal":["no",20,"schema"],"restricted":"no","targets":["method_result:get_protected_method_marker#/methods/get_protected_method_marker/returns/$defs/ProtectedMethodMarker/additionalProperties","method_result:set_protected_method_marker#/methods/set_protected_method_marker/returns/$defs/ProtectedMethodMarker/additionalProperties"]},
{"run":0,"category":3,"type":[3,1000],"secret":["no",10,"model"],"personal":["no",10,"model"],"restricted":"no","targets":["method_result:get_protected_method_marker#/methods/get_protected_method_marker/returns/$defs/ProtectedMethodMarker/properties/method_key","method_result:set_protected_method_marker#/methods/set_protected_method_marker/returns/$defs/ProtectedMethodMarker/properties/method_key"]},
{"run":0,"category":1,"type":[2,1000],"secret":["no",0,"model"],"personal":["no",0,"model"],"restricted":"no","targets":["method_result:get_protected_method_marker#/methods/get_protected_method_marker/returns/$defs/ProtectedMethodMarker/properties/plugin_id","method_result:set_protected_method_marker#/methods/set_protected_method_marker/returns/$defs/ProtectedMethodMarker/properties/plugin_id"]},
{"run":0,"category":6,"secret":["no",0,"schema"],"personal":["no",0,"schema"],"restricted":"no","targets":["method_result:get_protected_method_marker#/methods/get_protected_method_marker/returns/$defs/ProtectedMethodMarker/properties/requires_policy","method_result:set_protected_method_marker#/methods/set_protected_method_marker/returns/$defs/ProtectedMethodMarker/properties/requires_policy"]},
{"run":0,"category":1,"type":[5,1000],"secret":["no",0,"model"],"personal":["no",0,"model"],"restricted":"no","targets":["method_result:get_protected_method_marker#/methods/get_protected_method_marker/returns/$defs/ProtectedMethodMarker/properties/revision","method_result:set_protected_method_marker#/methods/set_protected_method_marker/returns/$defs/ProtectedMethodMarker/properties/revision"]},
{"run":0,"category":1,"type":[6,1000],"secret":["no",0,"model"],"personal":["no",0,"model"],"restricted":"no","targets":["method_result:get_protected_method_marker#/methods/get_protected_method_marker/returns/$defs/ProtectedMethodMarker/properties/schema_hash","method_result:set_protected_method_marker#/methods/set_protected_method_marker/returns/$defs/ProtectedMethodMarker/properties/schema_hash"]},
{"run":0,"secret":["no",30,"schema"],"personal":["no",20,"schema"],"restricted":"no","targets":["method_result:get_protected_method_marker#/methods/get_protected_method_marker/returns/additionalProperties"]},
{"run":0,"category":3,"secret":["no",100,"contents"],"personal":["no",30,"contents"],"restricted":"no","targets":["method_result:get_protected_method_marker#/methods/get_protected_method_marker/returns/properties/marker"]},
{"run":0,"secret":["no",60,"contents"],"personal":["no",40,"contents"],"restricted":"no","targets":["method_result:get_protected_method_marker#/methods/get_protected_method_marker/returns/properties/marker/anyOf/0"]},
{"run":0,"category":3,"secret":["no",20,"schema"],"personal":["no",20,"schema"],"restricted":"no","targets":["method_result:get_protected_method_marker#/methods/get_protected_method_marker/returns/properties/marker/anyOf/1"]},
{"run":0,"secret":["no",50,"contents"],"personal":["no",30,"contents"],"restricted":"no","targets":["method_result:get_tag#/methods/get_tag/returns"]},
{"run":0,"secret":["no",10,"contents"],"personal":["no",0,"contents"],"restricted":"no","targets":["method_result:get_tag#/methods/get_tag/returns/$defs/OpenFlowBindingRef","method_result:list_tags#/methods/list_tags/returns/$defs/OpenFlowBindingRef","method_result:register_tag_semantics#/methods/register_tag_semantics/returns/$defs/OpenFlowBindingRef"]},
{"run":0,"secret":["no",30,"schema"],"personal":["no",10,"schema"],"restricted":"no","targets":["method_result:get_tag#/methods/get_tag/returns/$defs/OpenFlowBindingRef/additionalProperties","method_result:list_tags#/methods/list_tags/returns/$defs/OpenFlowBindingRef/additionalProperties","method_result:register_tag_semantics#/methods/register_tag_semantics/returns/$defs/OpenFlowBindingRef/additionalProperties"]},
{"run":0,"category":1,"type":[1,910],"secret":["no",10,"model"],"personal":["no",10,"model"],"restricted":"no","targets":["method_result:get_tag#/methods/get_tag/returns/$defs/OpenFlowBindingRef/properties/binding_id","method_result:list_tags#/methods/list_tags/returns/$defs/OpenFlowBindingRef/properties/binding_id","method_result:register_tag_semantics#/methods/register_tag_semantics/returns/$defs/OpenFlowBindingRef/properties/binding_id"]},
{"run":0,"category":3,"type":[3,1000],"secret":["no",10,"model"],"personal":["no",0,"model"],"restricted":"no","targets":["method_result:get_tag#/methods/get_tag/returns/$defs/OpenFlowBindingRef/properties/method_key","method_result:list_tags#/methods/list_tags/returns/$defs/OpenFlowBindingRef/properties/method_key","method_result:register_tag_semantics#/methods/register_tag_semantics/returns/$defs/OpenFlowBindingRef/properties/method_key"]},
{"run":0,"category":1,"type":[1,930],"secret":["no",0,"model"],"personal":["no",0,"model"],"restricted":"no","targets":["method_result:get_tag#/methods/get_tag/returns/$defs/OpenFlowBindingRef/properties/network_tag_id","method_result:list_tags#/methods/list_tags/returns/$defs/OpenFlowBindingRef/properties/network_tag_id","method_result:register_tag_semantics#/methods/register_tag_semantics/returns/$defs/OpenFlowBindingRef/properties/network_tag_id","state#/fields/tags/field_type/array/object/openflow_binding/field_type/object/network_tag_id"]},
{"run":0,"category":1,"type":[2,1000],"secret":["no",0,"model"],"personal":["no",0,"model"],"restricted":"no","targets":["method_result:get_tag#/methods/get_tag/returns/$defs/OpenFlowBindingRef/properties/plugin_id","method_result:list_tags#/methods/list_tags/returns/$defs/OpenFlowBindingRef/properties/plugin_id","method_result:register_tag_semantics#/methods/register_tag_semantics/returns/$defs/OpenFlowBindingRef/properties/plugin_id"]},
{"run":0,"category":1,"type":[5,1000],"secret":["no",0,"model"],"personal":["no",0,"model"],"restricted":"no","targets":["method_result:get_tag#/methods/get_tag/returns/$defs/OpenFlowBindingRef/properties/revision","method_result:list_tags#/methods/list_tags/returns/$defs/OpenFlowBindingRef/properties/revision","method_result:register_tag_semantics#/methods/register_tag_semantics/returns/$defs/OpenFlowBindingRef/properties/revision"]},
{"run":0,"category":1,"type":[6,990],"secret":["no",0,"model"],"personal":["no",0,"model"],"restricted":"no","targets":["method_result:get_tag#/methods/get_tag/returns/$defs/OpenFlowBindingRef/properties/schema_hash","method_result:list_tags#/methods/list_tags/returns/$defs/OpenFlowBindingRef/properties/schema_hash","method_result:register_tag_semantics#/methods/register_tag_semantics/returns/$defs/OpenFlowBindingRef/properties/schema_hash"]},
{"run":0,"secret":["no",10,"contents"],"personal":["no",10,"contents"],"restricted":"no","targets":["method_result:get_tag#/methods/get_tag/returns/$defs/SchemaTagAssociation","method_result:list_tags#/methods/list_tags/returns/$defs/SchemaTagAssociation","method_result:register_tag_semantics#/methods/register_tag_semantics/returns/$defs/SchemaTagAssociation"]},
{"run":0,"secret":["no",10,"schema"],"personal":["no",20,"schema"],"restricted":"no","targets":["method_result:get_tag#/methods/get_tag/returns/$defs/SchemaTagAssociation/additionalProperties","method_result:list_tags#/methods/list_tags/returns/$defs/SchemaTagAssociation/additionalProperties","method_result:register_tag_semantics#/methods/register_tag_semantics/returns/$defs/SchemaTagAssociation/additionalProperties"]},
{"run":0,"category":3,"type":[3,1000],"secret":["no",10,"model"],"personal":["no",0,"model"],"restricted":"no","targets":["method_result:get_tag#/methods/get_tag/returns/$defs/SchemaTagAssociation/properties/method_key","method_result:list_tags#/methods/list_tags/returns/$defs/SchemaTagAssociation/properties/method_key","method_result:register_tag_semantics#/methods/register_tag_semantics/returns/$defs/SchemaTagAssociation/properties/method_key"]},
{"run":0,"category":1,"type":[2,1000],"secret":["no",0,"model"],"personal":["no",0,"model"],"restricted":"no","targets":["method_result:get_tag#/methods/get_tag/returns/$defs/SchemaTagAssociation/properties/plugin_id","method_result:list_tags#/methods/list_tags/returns/$defs/SchemaTagAssociation/properties/plugin_id","method_result:register_tag_semantics#/methods/register_tag_semantics/returns/$defs/SchemaTagAssociation/properties/plugin_id"]},
{"run":0,"category":1,"type":[6,1000],"secret":["no",0,"model"],"personal":["no",0,"model"],"restricted":"no","targets":["method_result:get_tag#/methods/get_tag/returns/$defs/SchemaTagAssociation/properties/schema_hash","method_result:list_tags#/methods/list_tags/returns/$defs/SchemaTagAssociation/properties/schema_hash","method_result:register_tag_semantics#/methods/register_tag_semantics/returns/$defs/SchemaTagAssociation/properties/schema_hash"]},
{"run":0,"category":1,"type":[1,980],"secret":["no",0,"model"],"personal":["no",0,"model"],"restricted":"no","targets":["method_result:get_tag#/methods/get_tag/returns/$defs/SchemaTagAssociation/properties/tag_id","method_result:list_tags#/methods/list_tags/returns/$defs/SchemaTagAssociation/properties/tag_id","method_result:register_tag_semantics#/methods/register_tag_semantics/returns/$defs/SchemaTagAssociation/properties/tag_id"]},
{"run":0,"secret":["no",10,"contents"],"personal":["no",10,"contents"],"restricted":"no","targets":["method_result:get_tag#/methods/get_tag/returns/$defs/TagDescriptor","method_result:list_tags#/methods/list_tags/returns/$defs/TagDescriptor","method_result:register_tag_semantics#/methods/register_tag_semantics/returns/$defs/TagDescriptor"]},
{"run":0,"secret":["no",20,"schema"],"personal":["no",20,"schema"],"restricted":"no","targets":["method_result:get_tag#/methods/get_tag/returns/$defs/TagDescriptor/additionalProperties","method_result:list_tags#/methods/list_tags/returns/$defs/TagDescriptor/additionalProperties","method_result:register_tag_semantics#/methods/register_tag_semantics/returns/$defs/TagDescriptor/additionalProperties"]},
{"run":0,"secret":["no",10,"contents"],"personal":["no",10,"contents"],"restricted":"no","targets":["method_result:get_tag#/methods/get_tag/returns/$defs/TagDescriptor/properties/associations","method_result:list_tags#/methods/list_tags/returns/$defs/TagDescriptor/properties/associations","method_result:register_tag_semantics#/methods/register_tag_semantics/returns/$defs/TagDescriptor/properties/associations"]},
{"run":0,"secret":["no",20,"contents"],"personal":["no",20,"contents"],"restricted":"no","targets":["method_result:get_tag#/methods/get_tag/returns/$defs/TagDescriptor/properties/associations/items","method_result:list_tags#/methods/list_tags/returns/$defs/TagDescriptor/properties/associations/items","method_result:register_tag_semantics#/methods/register_tag_semantics/returns/$defs/TagDescriptor/properties/associations/items"]},
{"run":0,"category":0,"type":[0,870],"secret":["no",0,"contents"],"personal":["no",10,"contents"],"restricted":"no","targets":["method_result:get_tag#/methods/get_tag/returns/$defs/TagDescriptor/properties/default_disposition","method_result:list_tags#/methods/list_tags/returns/$defs/TagDescriptor/properties/default_disposition","method_result:register_tag_semantics#/methods/register_tag_semantics/returns/$defs/TagDescriptor/properties/default_disposition"]},
{"run":0,"category":0,"type":[0,990],"secret":["no",0,"contents"],"personal":["no",10,"contents"],"restricted":"no","targets":["method_result:get_tag#/methods/get_tag/returns/$defs/TagDescriptor/properties/default_disposition/anyOf/0","method_result:list_tags#/methods/list_tags/returns/$defs/TagDescriptor/properties/default_disposition/anyOf/0","method_result:register_tag_semantics#/methods/register_tag_semantics/returns/$defs/TagDescriptor/properties/default_disposition/anyOf/0"]},
{"run":0,"category":0,"secret":["no",0,"schema"],"personal":["no",10,"schema"],"restricted":"no","targets":["method_result:get_tag#/methods/get_tag/returns/$defs/TagDescriptor/properties/default_disposition/anyOf/1","method_result:list_tags#/methods/list_tags/returns/$defs/TagDescriptor/properties/default_disposition/anyOf/1","method_result:register_tag_semantics#/methods/register_tag_semantics/returns/$defs/TagDescriptor/properties/default_disposition/anyOf/1"]},
{"run":0,"category":4,"type":[4,980],"secret":["no",10,"model"],"personal":["no",10,"model"],"restricted":"no","targets":["method_result:get_tag#/methods/get_tag/returns/$defs/TagDescriptor/properties/description","method_result:list_tags#/methods/list_tags/returns/$defs/TagDescriptor/properties/description","method_result:register_tag_semantics#/methods/register_tag_semantics/returns/$defs/TagDescriptor/properties/description"]},
{"run":0,"category":1,"type":[8,990],"secret":["no",10,"model"],"personal":["no",10,"model"],"restricted":"no","targets":["method_result:get_tag#/methods/get_tag/returns/$defs/TagDescriptor/properties/name","method_result:list_tags#/methods/list_tags/returns/$defs/TagDescriptor/properties/name","method_result:register_tag_semantics#/methods/register_tag_semantics/returns/$defs/TagDescriptor/properties/name"]},
{"run":0,"secret":["no",30,"contents"],"personal":["no",10,"contents"],"restricted":"no","targets":["method_result:get_tag#/methods/get_tag/returns/$defs/TagDescriptor/properties/openflow_binding","method_result:list_tags#/methods/list_tags/returns/$defs/TagDescriptor/properties/openflow_binding","method_result:register_tag_semantics#/methods/register_tag_semantics/returns/$defs/TagDescriptor/properties/openflow_binding"]},
{"run":0,"secret":["no",20,"contents"],"personal":["no",10,"contents"],"restricted":"no","targets":["method_result:get_tag#/methods/get_tag/returns/$defs/TagDescriptor/properties/openflow_binding/anyOf/0","method_result:list_tags#/methods/list_tags/returns/$defs/TagDescriptor/properties/openflow_binding/anyOf/0","method_result:register_tag_semantics#/methods/register_tag_semantics/returns/$defs/TagDescriptor/properties/openflow_binding/anyOf/0"]},
{"run":0,"category":1,"secret":["no",10,"schema"],"personal":["no",0,"schema"],"restricted":"no","targets":["method_result:get_tag#/methods/get_tag/returns/$defs/TagDescriptor/properties/openflow_binding/anyOf/1","method_result:list_tags#/methods/list_tags/returns/$defs/TagDescriptor/properties/openflow_binding/anyOf/1","method_result:register_tag_semantics#/methods/register_tag_semantics/returns/$defs/TagDescriptor/properties/openflow_binding/anyOf/1"]},
{"run":0,"category":1,"type":[5,1000],"secret":["no",0,"model"],"personal":["no",0,"model"],"restricted":"no","targets":["method_result:get_tag#/methods/get_tag/returns/$defs/TagDescriptor/properties/revision","method_result:list_tags#/methods/list_tags/returns/$defs/TagDescriptor/properties/revision","method_result:register_tag_semantics#/methods/register_tag_semantics/returns/$defs/TagDescriptor/properties/revision"]},
{"run":0,"category":1,"type":[1,970],"secret":["no",0,"model"],"personal":["no",0,"model"],"restricted":"no","targets":["method_result:get_tag#/methods/get_tag/returns/$defs/TagDescriptor/properties/tag_id","method_result:list_tags#/methods/list_tags/returns/$defs/TagDescriptor/properties/tag_id","method_result:register_tag_semantics#/methods/register_tag_semantics/returns/$defs/TagDescriptor/properties/tag_id"]},
{"run":0,"secret":["no",10,"schema"],"personal":["no",10,"schema"],"restricted":"no","targets":["method_result:get_tag#/methods/get_tag/returns/additionalProperties"]},
{"run":0,"category":3,"secret":["no",20,"contents"],"personal":["no",40,"contents"],"restricted":"no","targets":["method_result:get_tag#/methods/get_tag/returns/properties/tag"]},
{"run":0,"secret":["no",20,"contents"],"personal":["no",10,"contents"],"restricted":"no","targets":["method_result:get_tag#/methods/get_tag/returns/properties/tag/anyOf/0"]},
{"run":0,"category":0,"secret":["no",10,"schema"],"personal":["no",10,"schema"],"restricted":"no","targets":["method_result:get_tag#/methods/get_tag/returns/properties/tag/anyOf/1"]},
{"run":0,"secret":["no",50,"contents"],"personal":["yes",30,"contents"],"restricted":"yes","reasons":[0],"targets":["method_result:list_policies#/methods/list_policies/returns"]},
{"run":0,"secret":["no",10,"schema"],"personal":["no",30,"schema"],"restricted":"no","targets":["method_result:list_policies#/methods/list_policies/returns/additionalProperties"]},
{"run":0,"category":1,"type":[7,1000],"secret":["no",10,"model"],"personal":["no",0,"model"],"restricted":"no","targets":["method_result:list_policies#/methods/list_policies/returns/properties/next_cursor"]},
{"run":0,"secret":["no",10,"contents"],"personal":["yes",20,"contents"],"restricted":"yes","reasons":[0],"targets":["method_result:list_policies#/methods/list_policies/returns/properties/policies"]},
{"run":0,"secret":["no",30,"contents"],"personal":["yes",20,"contents"],"restricted":"yes","reasons":[0],"targets":["method_result:list_policies#/methods/list_policies/returns/properties/policies/items"]},
{"run":0,"secret":["no",30,"contents"],"personal":["no",10,"contents"],"restricted":"no","targets":["method_result:list_tags#/methods/list_tags/returns"]},
{"run":0,"secret":["no",10,"schema"],"personal":["no",10,"schema"],"restricted":"no","targets":["method_result:list_tags#/methods/list_tags/returns/additionalProperties"]},
{"run":0,"category":1,"type":[7,1000],"secret":["no",10,"model"],"personal":["no",0,"model"],"restricted":"no","targets":["method_result:list_tags#/methods/list_tags/returns/properties/next_cursor"]},
{"run":0,"secret":["no",10,"contents"],"personal":["no",10,"contents"],"restricted":"no","targets":["method_result:list_tags#/methods/list_tags/returns/properties/tags"]},
{"run":0,"secret":["no",10,"contents"],"personal":["no",10,"contents"],"restricted":"no","targets":["method_result:list_tags#/methods/list_tags/returns/properties/tags/items"]},
{"run":0,"secret":["no",30,"contents"],"personal":["no",20,"contents"],"restricted":"no","targets":["method_result:register_tag_semantics#/methods/register_tag_semantics/returns"]},
{"run":0,"secret":["no",10,"schema"],"personal":["no",10,"schema"],"restricted":"no","targets":["method_result:register_tag_semantics#/methods/register_tag_semantics/returns/additionalProperties"]},
{"run":0,"category":1,"type":[5,1000],"secret":["no",0,"model"],"personal":["no",0,"model"],"restricted":"no","targets":["method_result:register_tag_semantics#/methods/register_tag_semantics/returns/properties/registry_revision"]},
{"run":0,"secret":["no",10,"contents"],"personal":["no",10,"contents"],"restricted":"no","targets":["method_result:register_tag_semantics#/methods/register_tag_semantics/returns/properties/tag"]},
{"run":0,"secret":["no",50,"contents"],"personal":["yes",50,"contents"],"restricted":"yes","reasons":[0],"targets":["method_result:revoke_policy#/methods/revoke_policy/returns"]},
{"run":0,"secret":["no",10,"schema"],"personal":["no",20,"schema"],"restricted":"no","targets":["method_result:revoke_policy#/methods/revoke_policy/returns/additionalProperties"]},
{"run":0,"secret":["no",20,"contents"],"personal":["yes",30,"contents"],"restricted":"yes","reasons":[0],"targets":["method_result:revoke_policy#/methods/revoke_policy/returns/properties/policy"]},
{"run":0,"category":1,"type":[5,1000],"secret":["no",0,"model"],"personal":["no",0,"model"],"restricted":"no","targets":["method_result:revoke_policy#/methods/revoke_policy/returns/properties/rule_revision"]},
{"run":0,"secret":["no",60,"contents"],"personal":["no",30,"contents"],"restricted":"no","targets":["method_result:set_protected_method_marker#/methods/set_protected_method_marker/returns"]},
{"run":0,"secret":["no",10,"schema"],"personal":["no",20,"schema"],"restricted":"no","targets":["method_result:set_protected_method_marker#/methods/set_protected_method_marker/returns/additionalProperties"]},
{"run":0,"secret":["no",50,"contents"],"personal":["no",30,"contents"],"restricted":"no","targets":["method_result:set_protected_method_marker#/methods/set_protected_method_marker/returns/properties/marker"]},
{"run":0,"secret":["no",40,"contents"],"personal":["yes",40,"contents"],"restricted":"yes","reasons":[0],"targets":["method_result:update_policy#/methods/update_policy/returns"]},
{"run":0,"secret":["no",20,"schema"],"personal":["no",20,"schema"],"restricted":"no","targets":["method_result:update_policy#/methods/update_policy/returns/additionalProperties"]},
{"run":0,"secret":["no",30,"contents"],"personal":["yes",10,"contents"],"restricted":"yes","reasons":[0],"targets":["method_result:update_policy#/methods/update_policy/returns/properties/policy"]},
{"run":0,"category":1,"type":[5,1000],"secret":["no",0,"model"],"personal":["no",0,"model"],"restricted":"no","targets":["method_result:update_policy#/methods/update_policy/returns/properties/rule_revision"]},
{"run":0,"secret":["no",20,"contents"],"personal":["yes",10,"contents"],"restricted":"yes","reasons":[0],"targets":["state#/fields/policies"]},
{"run":0,"secret":["no",20,"contents"],"personal":["yes",30,"contents"],"restricted":"yes","reasons":[0],"targets":["state#/fields/policies/field_type/array"]},
{"run":0,"category":0,"secret":["no",10,"schema"],"personal":["no",0,"schema"],"restricted":"no","targets":["state#/fields/policies/field_type/array/object/active"]},
{"run":0,"secret":["no",20,"contents"],"personal":["no",20,"contents"],"restricted":"no","targets":["state#/fields/policies/field_type/array/object/canonical_mappings"]},
{"run":0,"secret":["no",30,"contents"],"personal":["no",30,"contents"],"restricted":"no","targets":["state#/fields/policies/field_type/array/object/canonical_mappings/field_type/array"]},
{"run":0,"category":0,"type":[0,990],"secret":["no",0,"model"],"personal":["no",10,"model"],"restricted":"no","targets":["state#/fields/policies/field_type/array/object/canonical_mappings/field_type/array/object/direction"]},
{"run":0,"category":1,"type":[5,970],"secret":["no",10,"model"],"personal":["no",10,"model"],"restricted":"no","targets":["state#/fields/policies/field_type/array/object/canonical_mappings/field_type/array/object/generation"]},
{"run":0,"category":1,"type":[1,720],"secret":["no",10,"model"],"personal":["no",10,"model"],"restricted":"no","targets":["state#/fields/policies/field_type/array/object/canonical_mappings/field_type/array/object/mapping_id"]},
{"run":0,"category":0,"secret":["no",0,"schema"],"personal":["no",0,"schema"],"restricted":"no","targets":["state#/fields/policies/field_type/array/object/canonical_mappings/field_type/array/object/resolved"]},
{"run":0,"category":1,"secret":["no",20,"model"],"personal":["no",20,"model"],"restricted":"no","targets":["state#/fields/policies/field_type/array/object/canonical_mappings/field_type/array/object/source"]},
{"run":0,"category":3,"secret":["no",10,"model"],"personal":["no",10,"model"],"restricted":"no","targets":["state#/fields/policies/field_type/array/object/canonical_mappings/field_type/array/object/source_ref"]},
{"run":0,"category":1,"type":[6,970],"secret":["no",0,"model"],"personal":["no",10,"model"],"restricted":"no","targets":["state#/fields/policies/field_type/array/object/canonical_mappings/field_type/array/object/source_sha256"]},
{"run":0,"category":1,"secret":["no",20,"model"],"personal":["no",200,"model"],"restricted":"no","targets":["state#/fields/policies/field_type/array/object/canonical_mappings/field_type/array/object/subid"]},
{"run":0,"category":7,"type":[9,1000],"secret":["no",10,"panel"],"personal":["yes",500,"tiebreak"],"restricted":"yes","reasons":[0],"targets":["state#/fields/policies/field_type/array/object/owner_id"]},
{"run":0,"category":1,"type":[1,810],"secret":["no",10,"model"],"personal":["no",10,"model"],"restricted":"no","targets":["state#/fields/policies/field_type/array/object/policy_id"]},
{"run":0,"category":1,"type":[5,1000],"secret":["no",0,"model"],"personal":["no",0,"model"],"restricted":"no","targets":["state#/fields/policies/field_type/array/object/revision"]},
{"run":0,"category":4,"type":[4,990],"secret":["no",10,"model"],"personal":["no",20,"model"],"restricted":"no","targets":["state#/fields/policies/field_type/array/object/revocation_reason"]},
{"run":0,"secret":["no",30,"contents"],"personal":["no",30,"contents"],"restricted":"no","targets":["state#/fields/policies/field_type/array/object/rule"]},
{"run":0,"secret":["no",50,"contents"],"personal":["no",90,"contents"],"restricted":"no","targets":["state#/fields/policies/field_type/array/object/rule/field_type/one_of/0"]},
{"run":0,"category":0,"type":[0,1000],"secret":["no",10,"model"],"personal":["no",10,"model"],"restricted":"no","targets":["state#/fields/policies/field_type/array/object/rule/field_type/one_of/0/object/disposition"]},
{"run":0,"category":0,"type":[0,1000],"secret":["no",10,"model"],"personal":["no",20,"model"],"restricted":"no","targets":["state#/fields/policies/field_type/array/object/rule/field_type/one_of/0/object/kind"]},
{"run":0,"secret":["no",20,"contents"],"personal":["no",90,"contents"],"restricted":"no","targets":["state#/fields/policies/field_type/array/object/rule/field_type/one_of/0/object/selector"]},
{"run":0,"secret":["no",30,"contents"],"personal":["no",150,"contents"],"restricted":"no","targets":["state#/fields/policies/field_type/array/object/rule/field_type/one_of/0/object/selector/field_type/one_of/0"]},
{"run":0,"category":8,"secret":["no",10,"model"],"personal":["no",30,"model"],"restricted":"no","targets":["state#/fields/policies/field_type/array/object/rule/field_type/one_of/0/object/selector/field_type/one_of/0/object/field_path"]},
{"run":0,"category":0,"type":[0,1000],"secret":["no",10,"model"],"personal":["no",10,"model"],"restricted":"no","targets":["state#/fields/policies/field_type/array/object/rule/field_type/one_of/0/object/selector/field_type/one_of/0/object/kind"]},
{"run":0,"category":1,"type":[2,1000],"secret":["no",0,"model"],"personal":["no",10,"model"],"restricted":"no","targets":["state#/fields/policies/field_type/array/object/rule/field_type/one_of/0/object/selector/field_type/one_of/0/object/plugin_id"]},
{"run":0,"secret":["no",60,"contents"],"personal":["no",150,"contents"],"restricted":"no","targets":["state#/fields/policies/field_type/array/object/rule/field_type/one_of/0/object/selector/field_type/one_of/1"]},
{"run":0,"category":0,"secret":["no",10,"model"],"personal":["no",40,"model"],"restricted":"no","targets":["state#/fields/policies/field_type/array/object/rule/field_type/one_of/0/object/selector/field_type/one_of/1/object/classification"]},
{"run":0,"category":0,"type":[0,1000],"secret":["no",10,"model"],"personal":["no",20,"model"],"restricted":"no","targets":["state#/fields/policies/field_type/array/object/rule/field_type/one_of/0/object/selector/field_type/one_of/1/object/kind"]},
{"run":0,"secret":["no",60,"contents"],"personal":["no",90,"contents"],"restricted":"no","targets":["state#/fields/policies/field_type/array/object/rule/field_type/one_of/1"]},
{"run":0,"category":0,"type":[0,1000],"secret":["no",10,"model"],"personal":["no",10,"model"],"restricted":"no","targets":["state#/fields/policies/field_type/array/object/rule/field_type/one_of/1/object/kind"]},
{"run":0,"category":3,"type":[3,980],"secret":["no",10,"model"],"personal":["no",10,"model"],"restricted":"no","targets":["state#/fields/policies/field_type/array/object/rule/field_type/one_of/1/object/method_key"]},
{"run":0,"category":1,"type":[2,1000],"secret":["no",10,"model"],"personal":["no",0,"model"],"restricted":"no","targets":["state#/fields/policies/field_type/array/object/rule/field_type/one_of/1/object/plugin_id"]},
{"run":0,"category":4,"type":[4,1000],"secret":["no",10,"model"],"personal":["no",20,"model"],"restricted":"no","targets":["state#/fields/policies/field_type/array/object/rule/field_type/one_of/1/object/reason"]},
{"run":0,"secret":["no",80,"contents"],"personal":["no",100,"contents"],"restricted":"no","targets":["state#/fields/policies/field_type/array/object/rule/field_type/one_of/2"]},
{"run":0,"category":0,"type":[0,1000],"secret":["no",10,"model"],"personal":["no",10,"model"],"restricted":"no","targets":["state#/fields/policies/field_type/array/object/rule/field_type/one_of/2/object/disposition"]},
{"run":0,"category":0,"type":[0,1000],"secret":["no",10,"model"],"personal":["no",10,"model"],"restricted":"no","targets":["state#/fields/policies/field_type/array/object/rule/field_type/one_of/2/object/kind"]},
{"run":0,"category":1,"type":[1,930],"secret":["no",10,"model"],"personal":["no",10,"model"],"restricted":"no","targets":["state#/fields/policies/field_type/array/object/rule/field_type/one_of/2/object/tag_id"]},
{"run":0,"secret":["no",90,"contents"],"personal":["no",120,"contents"],"restricted":"no","targets":["state#/fields/policies/field_type/array/object/rule/field_type/one_of/3"]},
{"run":0,"secret":["no",10,"contents"],"personal":["no",10,"contents"],"restricted":"no","targets":["state#/fields/policies/field_type/array/object/rule/field_type/one_of/3/object/allowed_provider_routes"]},
{"run":0,"category":1,"secret":["no",20,"model"],"personal":["no",10,"model"],"restricted":"no","targets":["state#/fields/policies/field_type/array/object/rule/field_type/one_of/3/object/allowed_provider_routes/field_type/array"]},
{"run":0,"category":0,"type":[0,760],"secret":["no",10,"model"],"personal":["no",10,"model"],"restricted":"no","targets":["state#/fields/policies/field_type/array/object/rule/field_type/one_of/3/object/destination_class"]},
{"run":0,"category":0,"type":[0,1000],"secret":["no",10,"model"],"personal":["no",10,"model"],"restricted":"no","targets":["state#/fields/policies/field_type/array/object/rule/field_type/one_of/3/object/kind"]},
{"run":0,"category":1,"type":[5,1000],"secret":["no",0,"model"],"personal":["no",0,"model"],"restricted":"no","targets":["state#/fields/policies/field_type/array/object/rule/field_type/one_of/3/object/required_policy_revision"]},
{"run":0,"category":3,"type":[3,920],"secret":["no",10,"contents"],"personal":["no",10,"contents"],"restricted":"no","targets":["state#/fields/protected_methods"]},
{"run":0,"secret":["no",30,"contents"],"personal":["no",20,"contents"],"restricted":"no","targets":["state#/fields/protected_methods/field_type/array"]},
{"run":0,"category":3,"type":[3,1000],"secret":["no",10,"model"],"personal":["no",10,"model"],"restricted":"no","targets":["state#/fields/protected_methods/field_type/array/object/method_key"]},
{"run":0,"category":1,"type":[2,1000],"secret":["no",10,"model"],"personal":["no",0,"model"],"restricted":"no","targets":["state#/fields/protected_methods/field_type/array/object/plugin_id"]},
{"run":0,"category":6,"secret":["no",10,"schema"],"personal":["no",0,"schema"],"restricted":"no","targets":["state#/fields/protected_methods/field_type/array/object/requires_policy"]},
{"run":0,"category":1,"type":[5,1000],"secret":["no",0,"model"],"personal":["no",0,"model"],"restricted":"no","targets":["state#/fields/protected_methods/field_type/array/object/revision"]},
{"run":0,"category":1,"type":[6,1000],"secret":["no",0,"model"],"personal":["no",0,"model"],"restricted":"no","targets":["state#/fields/protected_methods/field_type/array/object/schema_hash"]},
{"run":0,"category":1,"type":[5,1000],"secret":["no",0,"model"],"personal":["no",0,"model"],"restricted":"no","targets":["state#/fields/revision"]},
{"run":0,"category":0,"type":[10,1000],"secret":["no",10,"contents"],"personal":["no",20,"contents"],"restricted":"no","targets":["state#/fields/tags"]},
{"run":0,"secret":["no",10,"contents"],"personal":["no",20,"contents"],"restricted":"no","targets":["state#/fields/tags/field_type/array"]},
{"run":0,"secret":["no",10,"contents"],"personal":["no",20,"contents"],"restricted":"no","targets":["state#/fields/tags/field_type/array/object/associations"]},
{"run":0,"secret":["no",30,"contents"],"personal":["no",50,"contents"],"restricted":"no","targets":["state#/fields/tags/field_type/array/object/associations/field_type/array"]},
{"run":0,"category":3,"type":[3,990],"secret":["no",10,"model"],"personal":["no",10,"model"],"restricted":"no","targets":["state#/fields/tags/field_type/array/object/associations/field_type/array/object/method_key"]},
{"run":0,"category":1,"type":[2,1000],"secret":["no",10,"model"],"personal":["no",0,"model"],"restricted":"no","targets":["state#/fields/tags/field_type/array/object/associations/field_type/array/object/plugin_id"]},
{"run":0,"category":1,"type":[6,1000],"secret":["no",0,"model"],"personal":["no",0,"model"],"restricted":"no","targets":["state#/fields/tags/field_type/array/object/associations/field_type/array/object/schema_hash"]},
{"run":0,"category":1,"type":[1,1000],"secret":["no",0,"model"],"personal":["no",0,"model"],"restricted":"no","targets":["state#/fields/tags/field_type/array/object/associations/field_type/array/object/tag_id"]},
{"run":0,"category":0,"type":[0,990],"secret":["no",0,"model"],"personal":["no",10,"model"],"restricted":"no","targets":["state#/fields/tags/field_type/array/object/default_disposition"]},
{"run":0,"category":4,"type":[4,980],"secret":["no",0,"model"],"personal":["no",10,"model"],"restricted":"no","targets":["state#/fields/tags/field_type/array/object/description"]},
{"run":0,"category":1,"type":[8,960],"secret":["no",0,"model"],"personal":["no",10,"model"],"restricted":"no","targets":["state#/fields/tags/field_type/array/object/name"]},
{"run":0,"secret":["no",30,"contents"],"personal":["no",10,"contents"],"restricted":"no","targets":["state#/fields/tags/field_type/array/object/openflow_binding"]},
{"run":0,"category":1,"type":[1,870],"secret":["no",10,"model"],"personal":["no",10,"model"],"restricted":"no","targets":["state#/fields/tags/field_type/array/object/openflow_binding/field_type/object/binding_id"]},
{"run":0,"category":3,"type":[3,990],"secret":["no",20,"model"],"personal":["no",10,"model"],"restricted":"no","targets":["state#/fields/tags/field_type/array/object/openflow_binding/field_type/object/method_key"]},
{"run":0,"category":1,"type":[2,1000],"secret":["no",10,"model"],"personal":["no",0,"model"],"restricted":"no","targets":["state#/fields/tags/field_type/array/object/openflow_binding/field_type/object/plugin_id"]},
{"run":0,"category":1,"type":[5,1000],"secret":["no",0,"model"],"personal":["no",0,"model"],"restricted":"no","targets":["state#/fields/tags/field_type/array/object/openflow_binding/field_type/object/revision"]},
{"run":0,"category":1,"type":[6,1000],"secret":["no",0,"model"],"personal":["no",0,"model"],"restricted":"no","targets":["state#/fields/tags/field_type/array/object/openflow_binding/field_type/object/schema_hash"]},
{"run":0,"category":1,"type":[5,1000],"secret":["no",0,"model"],"personal":["no",0,"model"],"restricted":"no","targets":["state#/fields/tags/field_type/array/object/revision"]},
{"run":0,"category":1,"type":[1,990],"secret":["no",0,"model"],"personal":["no",0,"model"],"restricted":"no","targets":["state#/fields/tags/field_type/array/object/tag_id"]}
]}"####,
    }
}
// End source-owned Jev field context.
