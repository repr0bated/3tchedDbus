//! Owner-scoped decision records and pure deterministic gate contracts.
//!
//! The bridge supplies the verified caller, sealed-catalog resolution, policy
//! snapshot and canonical persistence; this plugin declares that API and does
//! not create an alternate dispatch or state-write path.

use anyhow::{Result, bail, ensure};
use async_trait::async_trait;
use op_state::{ApplyResult, Checkpoint, PluginCapabilities, StateDiff, StatePlugin};
use op_state_store::{CapabilityDecl, PluginSchema, SideEffect};
use simd_json::OwnedValue as Value;
use std::sync::Arc;

use super::plugin_scaffold_helpers::method_decl_from_schemars_with_output;
use super::routing_decision_methods::*;
use super::schema_tag_registry_methods::PolicyRule;

const NAME: &str = "routing_decision";
const READ_CAP: &str = "cap.governance.routing-decision.read@v1";
const WRITE_CAP: &str = "cap.governance.routing-decision.record@v1";

pub struct RoutingDecisionPlugin;

#[async_trait]
impl StatePlugin for RoutingDecisionPlugin {
    fn name(&self) -> &str {
        NAME
    }
    fn version(&self) -> &str {
        "1.0.0"
    }
    fn schema(&self) -> Option<PluginSchema> {
        Some(routing_decision_schema().subsidiary(|capability| {
            matches!(
                capability,
                "cap.governance.routing-decision.read@v1"
                    | "cap.governance.routing-decision.record@v1"
            )
        }))
    }
    async fn calculate_diff(&self, _: &Value, _: &Value) -> Result<StateDiff> {
        bail!("routing decisions use the private admitted publisher")
    }
    async fn apply_state(&self, _: &StateDiff) -> Result<ApplyResult> {
        bail!("routing decisions use the private admitted publisher")
    }
    async fn verify_state(&self, _: &Value) -> Result<bool> {
        Ok(false)
    }
    async fn create_checkpoint(&self) -> Result<Checkpoint> {
        bail!("routing_decision has no generic checkpoint surface")
    }
    async fn rollback(&self, _: &Checkpoint) -> Result<()> {
        bail!("routing_decision has no generic rollback surface")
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

pub fn routing_decision_schema() -> PluginSchema {
    let state_contract = serde_json::to_value(schemars::schema_for!(DecisionState))
        .expect("routing decision state schema serializes");
    let mut schema = super::schemars_adapter::plugin_schema_from_json(
        NAME,
        "1.0.0",
        "Verified-caller scoped shadow decisions and deterministic policy evaluation",
        &state_contract,
    );
    schema.category = "governance".into();
    schema.capabilities.insert(
        READ_CAP.into(),
        CapabilityDecl {
            id: READ_CAP.into(),
            description: "Read decision records within the verified owner scope".into(),
        },
    );
    schema.capabilities.insert(
        WRITE_CAP.into(),
        CapabilityDecl {
            id: WRITE_CAP.into(),
            description: "Record proposal-only shadow decisions within the verified owner scope"
                .into(),
        },
    );
    add_method::<ListDecisionsInput, ListDecisionsOutput>(
        &mut schema,
        "list_decisions",
        SideEffect::Read,
        READ_CAP,
        "obs.software.routing-decision.list@v1",
    );
    add_method::<DecisionIdInput, GetDecisionOutput>(
        &mut schema,
        "get_decision",
        SideEffect::Read,
        READ_CAP,
        "obs.software.routing-decision.get@v1",
    );
    add_method::<RecordDecisionInput, RecordDecisionOutput>(
        &mut schema,
        "record_shadow_decision",
        SideEffect::Mutation,
        WRITE_CAP,
        "mut.software.routing-decision.record-shadow@v1",
    );
    schema
}

/// Build the trusted decision envelope from server-resolved inputs. Candidate
/// strings, identity, policy, outcome and execution evidence are never trusted
/// from `RecordDecisionInput`.
pub fn build_shadow_record(
    decision_id: String,
    proposal: RecordDecisionInput,
    caller: VerifiedCaller,
    operation: ResolvedOperationRef,
    gate_input: GateInput,
    openflow_binding: Option<super::schema_tag_registry_methods::OpenFlowBindingRef>,
) -> Result<DecisionRecord> {
    proposal.validate()?;
    caller.validate()?;
    operation.validate()?;
    ensure!(
        proposal.candidate.plugin_id == operation.plugin_id,
        "candidate plugin does not match resolved operation"
    );
    ensure!(
        proposal.candidate.method_key == operation.method_key,
        "candidate method does not match resolved operation"
    );
    ensure!(
        proposal.candidate.schema_hash == operation.schema_hash,
        "candidate schema hash is stale"
    );
    ensure!(
        gate_input.caller == caller && gate_input.operation == operation,
        "gate context does not match trusted record context"
    );
    ensure!(
        gate_input.classification == proposal.classification_proposal,
        "gate classification does not match recorded proposal"
    );
    if let Some(binding) = &openflow_binding {
        binding.validate()?;
        ensure!(
            operation.plugin_id == binding.plugin_id
                && operation.method_key == binding.method_key
                && operation.schema_hash == binding.schema_hash,
            "OpenFlow binding does not match resolved operation"
        );
        if let Some(tag_id) = gate_input.resolved_tag.as_ref().map(|tag| tag.tag_id) {
            ensure!(
                tag_id == binding.network_tag_id,
                "OpenFlow binding does not match resolved network tag"
            );
        }
    }
    let mut gate_result = evaluate_gate(&gate_input);
    let mut canonical_mappings: Vec<super::schema_tag_registry_methods::CanonicalMappingRef> =
        if gate_result.outcome == GateOutcome::Denied {
            // A decisive capability/method/tag denial does not need to carry
            // mapping evidence from unrelated active policy rows.
            Vec::new()
        } else {
            gate_input
                .policy_snapshot
                .as_ref()
                .map(|snapshot| {
                    snapshot
                        .records
                        .iter()
                        .filter(|record| {
                            record.active
                                && match &record.rule {
                                    PolicyRule::DenyMethod {
                                        plugin_id,
                                        method_key,
                                        ..
                                    } => {
                                        plugin_id == &operation.plugin_id
                                            && method_key == &operation.method_key
                                    }
                                    PolicyRule::FieldTagConstraint { selector, .. } => {
                                        operation.matches_field_selector(selector)
                                    }
                                    PolicyRule::TagConstraint { tag_id, .. } => {
                                        gate_input.resolved_tag.as_ref().map(|tag| tag.tag_id)
                                            == Some(*tag_id)
                                    }
                                    PolicyRule::EgressRule { .. } => {
                                        gate_input.requested_effect == RequestedEffect::Egress
                                    }
                                }
                        })
                        .flat_map(|record| {
                            record
                                .canonical_mappings
                                .iter()
                                .filter(|mapping| mapping.subid == operation.subid)
                                .cloned()
                        })
                        .collect()
                })
                .unwrap_or_default()
        };
    if canonical_mappings.len() > 64 {
        gate_result = GateResult {
            outcome: GateOutcome::Hold,
            rule_revision: gate_result.rule_revision,
            diagnostic: Some(GateDiagnostic {
                code: "canonical_mapping_capacity".into(),
                detail: "applicable mapping evidence exceeds the decision bound".into(),
            }),
        };
        canonical_mappings.clear();
    }
    let mapping_generation = canonical_mappings
        .first()
        .map(|mapping| mapping.generation.as_str());
    if gate_result.outcome != GateOutcome::Denied
        && mapping_generation.is_some_and(|generation| {
            canonical_mappings
                .iter()
                .any(|mapping| mapping.generation.as_str() != generation)
        })
    {
        gate_result = GateResult {
            outcome: GateOutcome::Hold,
            rule_revision: gate_result.rule_revision,
            diagnostic: Some(GateDiagnostic {
                code: "canonical_mapping_generation_mismatch".into(),
                detail: "decision evidence spans different Qdrant generations".into(),
            }),
        };
        canonical_mappings.clear();
    }
    let record = DecisionRecord {
        decision_id,
        verified_identity: caller,
        operation_ref: operation,
        classification_proposal: proposal.classification_proposal,
        classification_origin_verified: false,
        resolved_tag: gate_input.resolved_tag,
        policy_owner_id: gate_input
            .policy_snapshot
            .as_ref()
            .map(|snapshot| snapshot.owner_id.clone()),
        policy_revision: gate_result.rule_revision,
        canonical_mappings,
        gate_result,
        openflow_binding,
        execution_ref: None,
        shadow_mode: true,
    };
    record.validate()?;
    Ok(record)
}

inventory::submit! {
    crate::default_registry::PluginReg::new(NAME, |_ctx| Arc::new(RoutingDecisionPlugin))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::state_plugins::schema_tag_registry_methods::{
        CanonicalMappingRef, PolicyRecord, PolicyRule, PolicySnapshot, ProtectedMethodMarker,
        ResolvedTagRef, SchemaTagAssociation, TagDisposition,
    };
    use std::collections::BTreeSet;

    fn base() -> GateInput {
        GateInput {
            caller: VerifiedCaller {
                principal_id: "principal-a".into(),
                session_id: "session-a".into(),
                owner_id: "owner-a".into(),
                container: None,
                project_scope: None,
                capabilities: BTreeSet::from(["cap.network.openflow.write@v2".into()]),
            },
            policy_owner_id: "registry-owner".into(),
            operation: ResolvedOperationRef {
                schema_field_tags: vec![],
                field_tag_facts: None,
                plugin_id: "openflow".into(),
                method_key: "add_flow".into(),
                transport_name: "AddFlow".into(),
                schema_hash: "schema-abc".into(),
                schema_version: "2.0.0".into(),
                catalog_hash: "catalog-abc".into(),
                subid: "mut.network.openflow.flow.add@v2".into(),
                required_capability: Some("cap.network.openflow.write@v2".into()),
            },
            classification: None,
            current_taxonomy_revision: Some(1),
            resolved_tag: None,
            tag_associations: vec![],
            policy_snapshot: Some(PolicySnapshot {
                owner_id: "registry-owner".into(),
                rule_revision: 1,
                marker: Some(ProtectedMethodMarker {
                    plugin_id: "openflow".into(),
                    method_key: "add_flow".into(),
                    schema_hash: "schema-abc".into(),
                    requires_policy: true,
                    revision: 1,
                }),
                records: Vec::new(),
            }),
            policy_read_succeeded: true,
            marker_lookup_succeeded: true,
            requested_effect: RequestedEffect::Local,
            residual_validation_passed: false,
            destination_class: None,
            provider_route: None,
        }
    }

    #[test]
    fn missing_or_unreadable_marker_holds() {
        let mut input = base();
        input.policy_read_succeeded = false;
        assert_eq!(evaluate_gate(&input).outcome, GateOutcome::Hold);
        input.policy_read_succeeded = true;
        input.policy_snapshot.as_mut().unwrap().marker = None;
        input.marker_lookup_succeeded = false;
        assert_eq!(evaluate_gate(&input).outcome, GateOutcome::Hold);
    }

    #[test]
    fn successful_lookup_confirming_no_marker_leaves_existing_admission_as_authority() {
        let mut input = base();
        input.policy_snapshot.as_mut().unwrap().marker = None;
        assert_eq!(evaluate_gate(&input).outcome, GateOutcome::AuthorizedLocal);
    }

    #[test]
    fn required_marker_without_applicable_policy_is_unresolved() {
        assert_eq!(evaluate_gate(&base()).outcome, GateOutcome::Unresolved);
    }

    #[test]
    fn denied_capability_and_method_deny_are_deterministic() {
        let mut input = base();
        input.caller.capabilities.clear();
        assert_eq!(evaluate_gate(&input).outcome, GateOutcome::Denied);
        input
            .caller
            .capabilities
            .insert("cap.network.openflow.write@v2".into());
        input.classification = Some(ClassificationProposal {
            tag: Some("local-only".into()),
            asserted_origin: ClassificationOrigin::UserSelection,
            taxonomy_revision: Some(1),
            classifier_version: None,
            uncertainty: None,
        });
        input.resolved_tag = Some(ResolvedTagRef {
            tag_id: 7,
            revision: 1,
            name: "local-only".into(),
        });
        input.tag_associations.push(SchemaTagAssociation {
            plugin_id: "openflow".into(),
            method_key: "add_flow".into(),
            schema_hash: "schema-abc".into(),
            tag_id: 7,
        });
        input
            .policy_snapshot
            .as_mut()
            .unwrap()
            .records
            .push(PolicyRecord {
                owner_id: "registry-owner".into(),
                policy_id: "unresolved-tag".into(),
                revision: 1,
                active: true,
                revocation_reason: None,
                rule: PolicyRule::TagConstraint {
                    tag_id: 7,
                    disposition: TagDisposition::LocalOnly,
                },
                canonical_mappings: vec![CanonicalMappingRef {
                    mapping_id: "mapping-unresolved".into(),
                    subid: "mut.network.openflow.flow.add@v2".into(),
                    generation: "qdrant-gen-old".into(),
                    source: "OSCAL canonical dataset".into(),
                    source_ref: "qdrant://oscal/unresolved".into(),
                    source_sha256: "b".repeat(64),
                    direction: "maps_to".into(),
                    resolved: false,
                }],
            });
        input
            .policy_snapshot
            .as_mut()
            .unwrap()
            .records
            .push(PolicyRecord {
                owner_id: "registry-owner".into(),
                policy_id: "deny-add".into(),
                revision: 1,
                active: true,
                revocation_reason: None,
                rule: PolicyRule::DenyMethod {
                    plugin_id: "openflow".into(),
                    method_key: "add_flow".into(),
                    reason: "review required".into(),
                },
                canonical_mappings: vec![CanonicalMappingRef {
                    mapping_id: "mapping-a".into(),
                    subid: "mut.network.openflow.flow.add@v2".into(),
                    generation: "qdrant-gen-a".into(),
                    source: "OSCAL canonical dataset".into(),
                    source_ref: "qdrant://oscal/item-a".into(),
                    source_sha256: "a".repeat(64),
                    direction: "maps_to".into(),
                    resolved: true,
                }],
            });
        assert_eq!(evaluate_gate(&input).outcome, GateOutcome::Denied);
    }

    #[test]
    fn unresolved_qdrant_reference_and_missing_egress_rule_fail_closed() {
        let mut input = base();
        input.classification = Some(ClassificationProposal {
            tag: Some("local-only".into()),
            asserted_origin: ClassificationOrigin::UserSelection,
            taxonomy_revision: Some(1),
            classifier_version: None,
            uncertainty: None,
        });
        input.resolved_tag = Some(ResolvedTagRef {
            tag_id: 7,
            revision: 1,
            name: "local-only".into(),
        });
        input.tag_associations.push(SchemaTagAssociation {
            plugin_id: "openflow".into(),
            method_key: "add_flow".into(),
            schema_hash: "schema-abc".into(),
            tag_id: 7,
        });
        input
            .policy_snapshot
            .as_mut()
            .unwrap()
            .records
            .push(PolicyRecord {
                owner_id: "registry-owner".into(),
                policy_id: "deny-add".into(),
                revision: 1,
                active: true,
                revocation_reason: None,
                rule: PolicyRule::TagConstraint {
                    tag_id: 7,
                    disposition: TagDisposition::LocalOnly,
                },
                canonical_mappings: vec![CanonicalMappingRef {
                    mapping_id: "mapping-a".into(),
                    subid: "mut.network.openflow.flow.add@v2".into(),
                    generation: "qdrant-gen-a".into(),
                    source: "OSCAL canonical dataset".into(),
                    source_ref: "qdrant://oscal/item-a".into(),
                    source_sha256: "a".repeat(64),
                    direction: "maps_to".into(),
                    resolved: false,
                }],
            });
        assert_eq!(evaluate_gate(&input).outcome, GateOutcome::Hold);

        let mut egress = base();
        egress.requested_effect = RequestedEffect::Egress;
        assert_eq!(evaluate_gate(&egress).outcome, GateOutcome::Unresolved);
    }

    #[test]
    fn mixed_generations_across_applicable_policies_hold_without_publishing_mapping_evidence() {
        let mut input = base();
        input.classification = Some(ClassificationProposal {
            tag: Some("local-only".into()),
            asserted_origin: ClassificationOrigin::UserSelection,
            taxonomy_revision: Some(1),
            classifier_version: None,
            uncertainty: None,
        });
        input.resolved_tag = Some(ResolvedTagRef {
            tag_id: 7,
            revision: 1,
            name: "local-only".into(),
        });
        input.tag_associations.push(SchemaTagAssociation {
            plugin_id: "openflow".into(),
            method_key: "add_flow".into(),
            schema_hash: "schema-abc".into(),
            tag_id: 7,
        });
        for (policy_id, generation) in [
            ("local-a", "qdrant-generation-a"),
            ("local-b", "qdrant-generation-b"),
        ] {
            input
                .policy_snapshot
                .as_mut()
                .unwrap()
                .records
                .push(PolicyRecord {
                    owner_id: "registry-owner".into(),
                    policy_id: policy_id.into(),
                    revision: 1,
                    active: true,
                    revocation_reason: None,
                    rule: PolicyRule::TagConstraint {
                        tag_id: 7,
                        disposition: TagDisposition::LocalOnly,
                    },
                    canonical_mappings: vec![CanonicalMappingRef {
                        mapping_id: format!("mapping-{policy_id}"),
                        subid: "mut.network.openflow.flow.add@v2".into(),
                        generation: generation.into(),
                        source: "OSCAL canonical dataset".into(),
                        source_ref: format!("qdrant://oscal/{policy_id}"),
                        source_sha256: "a".repeat(64),
                        direction: "maps_to".into(),
                        resolved: true,
                    }],
                });
        }
        let proposal = RecordDecisionInput {
            candidate: CandidateOperation {
                plugin_id: "openflow".into(),
                method_key: "add_flow".into(),
                schema_hash: "schema-abc".into(),
            },
            classification_proposal: input.classification.clone(),
            shadow_mode: true,
        };
        let record = build_shadow_record(
            "decision-mixed-generation".into(),
            proposal,
            input.caller.clone(),
            input.operation.clone(),
            input,
            None,
        )
        .unwrap();
        assert_eq!(record.gate_result.outcome, GateOutcome::Hold);
        assert_eq!(
            record.gate_result.diagnostic.as_ref().unwrap().code,
            "canonical_mapping_generation_mismatch"
        );
        assert!(record.canonical_mappings.is_empty());
    }

    #[test]
    fn egress_requires_explicit_route_bound_rule_and_revision() {
        let mut input = base();
        input.requested_effect = RequestedEffect::Egress;
        input.destination_class = Some("public-web".into());
        input.provider_route = Some("provider-a".into());
        input
            .policy_snapshot
            .as_mut()
            .unwrap()
            .records
            .push(PolicyRecord {
                owner_id: "registry-owner".into(),
                policy_id: "egress-web".into(),
                revision: 1,
                active: true,
                revocation_reason: None,
                rule: PolicyRule::EgressRule {
                    destination_class: "public-web".into(),
                    allowed_provider_routes: vec!["provider-a".into()],
                    required_policy_revision: 1,
                },
                canonical_mappings: vec![CanonicalMappingRef {
                    mapping_id: "mapping-a".into(),
                    subid: "mut.network.openflow.flow.add@v2".into(),
                    generation: "qdrant-gen-a".into(),
                    source: "OSCAL canonical dataset".into(),
                    source_ref: "qdrant://oscal/item-a".into(),
                    source_sha256: "a".repeat(64),
                    direction: "maps_to".into(),
                    resolved: true,
                }],
            });
        // The old method-level route alone is insufficient without direct
        // classified field evidence from the sealed catalog.
        assert_eq!(evaluate_gate(&input).outcome, GateOutcome::Hold);
        let path = "method_input:add_flow#/methods/add_flow/args/properties/table".to_string();
        input.operation.schema_field_tags = vec![path.clone()];
        input.operation.field_tag_facts = Some(std::collections::BTreeMap::from([(
            path, super::super::routing_decision_methods::FieldTagFacts::reviewed_public_fixture()
        )]));
        assert_eq!(evaluate_gate(&input).outcome, GateOutcome::AuthorizedEgress);
        input.provider_route = Some("provider-b".into());
        assert_eq!(evaluate_gate(&input).outcome, GateOutcome::Denied);
    }

    #[test]
    fn proposal_cannot_author_identity_or_gate_outcome() {
        let forged = serde_json::from_value::<RecordDecisionInput>(serde_json::json!({
            "candidate":{"plugin_id":"openflow","method_key":"add_flow","schema_hash":"schema-abc"},
            "classification_proposal":null,"shadow_mode":true,"verified_identity":{"principal_id":"forged"},"gate_outcome":"authorized_local"
        }));
        assert!(forged.is_err());
        let proposal: RecordDecisionInput = serde_json::from_value(serde_json::json!({
            "candidate":{"plugin_id":"openflow","method_key":"add_flow","schema_hash":"schema-abc"},
            "classification_proposal":{"tag":"asserted-label","asserted_origin":"model_proposal","taxonomy_revision":1,"classifier_version":"caller-claimed-model","uncertainty":0.1},"shadow_mode":true
        })).unwrap();
        let mut input = base();
        input
            .policy_snapshot
            .as_mut()
            .unwrap()
            .marker
            .as_mut()
            .unwrap()
            .requires_policy = false;
        input.classification = proposal.classification_proposal.clone();
        input.resolved_tag = Some(ResolvedTagRef {
            tag_id: 9,
            revision: 1,
            name: "asserted-label".into(),
        });
        input.tag_associations.push(SchemaTagAssociation {
            plugin_id: "openflow".into(),
            method_key: "add_flow".into(),
            schema_hash: "schema-abc".into(),
            tag_id: 9,
        });
        let record = build_shadow_record(
            "decision-a".into(),
            proposal,
            input.caller.clone(),
            input.operation.clone(),
            input,
            None,
        )
        .unwrap();
        assert_eq!(record.verified_identity.principal_id, "principal-a");
        assert_eq!(record.gate_result.outcome, GateOutcome::AuthorizedLocal);
        assert!(!record.classification_origin_verified);
        assert_eq!(
            record
                .classification_proposal
                .as_ref()
                .unwrap()
                .asserted_origin,
            ClassificationOrigin::ModelProposal
        );
    }

    #[test]
    fn caller_asserted_classification_origin_and_stale_taxonomy_never_become_verified_evidence() {
        let mut input = base();
        input.classification = Some(ClassificationProposal {
            tag: Some("local-only".into()),
            asserted_origin: ClassificationOrigin::ModelProposal,
            taxonomy_revision: Some(1),
            classifier_version: Some("caller-claimed-model".into()),
            uncertainty: Some(0.1),
        });
        input.current_taxonomy_revision = Some(2);
        let stale = evaluate_gate(&input);
        assert_eq!(stale.outcome, GateOutcome::Unresolved);
        assert_eq!(
            stale.diagnostic.as_ref().unwrap().code,
            "taxonomy_revision_stale"
        );
        input.current_taxonomy_revision = None;
        let unavailable = evaluate_gate(&input);
        assert_eq!(unavailable.outcome, GateOutcome::Unresolved);
        assert_eq!(
            unavailable.diagnostic.as_ref().unwrap().code,
            "taxonomy_unavailable"
        );
        input.current_taxonomy_revision = Some(1);
        let unresolved_tag = evaluate_gate(&input);
        assert_eq!(unresolved_tag.outcome, GateOutcome::Unresolved);
        assert_eq!(
            unresolved_tag.diagnostic.as_ref().unwrap().code,
            "classification_tag_unresolved"
        );
    }

    #[test]
    fn schema_exposes_only_typed_admitted_methods() {
        let schema = routing_decision_schema();
        assert!(schema.validate_capability_closure().ok());
        assert_eq!(
            schema
                .methods
                .get("record_shadow_decision")
                .unwrap()
                .side_effect,
            SideEffect::Mutation
        );
        assert!(schema.fields.contains_key("revision"));
        assert!(schema.fields.contains_key("records"));
        assert!(
            schema.public_state.paths.is_empty(),
            "private decision records must not enter shared state projection"
        );
    }

    #[test]
    fn recheck_rejects_policy_revision_change_after_queueing() {
        let previous = base();
        let mut current = previous.clone();
        current.policy_snapshot.as_mut().unwrap().rule_revision += 1;
        let result = recheck_before_dispatch(&previous, &current);
        assert_eq!(result.outcome, GateOutcome::Hold);
        assert_eq!(
            result.diagnostic.as_ref().unwrap().code,
            "policy_revision_changed"
        );
    }
}

// Source-owned Jev field context. Candidate classifications require review.
inventory::submit! {
    op_blob::field_context::PluginFieldContexts {
        plugin_id: "routing_decision",
        contract_sha256: "5b7a879223a33fedb182033064ee5b91710e367fbdbdcd788e186459a3745de6",
        annotations_json: r####"{"version":2,"runs":[{"model":"jev-1.16.0","questions_sha256":"ccbfe5b0f3852cf895b03e49d8f616019e7b471535a6ecde2ba77def254c27a3","date":"2026-12-28"}],"categories":["identifiers_references","quantities","coding_vcs_software_architecture","enumerations_sets_choice","ai_search_analytics","devops_cloud_sre","workflow_distributed_systems_orchestration","observability_audit_governance","text_markup_structured_content","security_secrets_cryptography"],"types":["cursor","method_ref","plugin_ref","digest","enum","version","score","record_ref","workflow_run_id","actor_ref","chain_link","explanation","capability_ref","tag_list","name","container_ref","permission","session_ref"],"restricted_reasons":["personal"],"labels":[
{"run":0,"secret":["no",70,"contents"],"personal":["no",130,"contents"],"restricted":"no","targets":["method_input:get_decision#/methods/get_decision/args"]},
{"run":0,"secret":["no",20,"schema"],"personal":["no",30,"schema"],"restricted":"no","targets":["method_input:get_decision#/methods/get_decision/args/additionalProperties"]},
{"run":0,"category":0,"secret":["no",10,"model"],"personal":["no",10,"model"],"restricted":"no","targets":["method_input:get_decision#/methods/get_decision/args/properties/decision_id"]},
{"run":0,"secret":["no",80,"contents"],"personal":["no",100,"contents"],"restricted":"no","targets":["method_input:list_decisions#/methods/list_decisions/args"]},
{"run":0,"secret":["no",20,"schema"],"personal":["no",40,"schema"],"restricted":"no","targets":["method_input:list_decisions#/methods/list_decisions/args/additionalProperties"]},
{"run":0,"category":0,"type":[0,1000],"secret":["no",20,"model"],"personal":["no",10,"model"],"restricted":"no","targets":["method_input:list_decisions#/methods/list_decisions/args/properties/cursor"]},
{"run":0,"category":1,"secret":["no",0,"model"],"personal":["no",0,"model"],"restricted":"no","targets":["method_input:list_decisions#/methods/list_decisions/args/properties/limit"]},
{"run":0,"secret":["no",10,"contents"],"personal":["no",60,"contents"],"restricted":"no","targets":["method_input:record_shadow_decision#/methods/record_shadow_decision/args"]},
{"run":0,"secret":["no",30,"contents"],"personal":["no",20,"contents"],"restricted":"no","targets":["method_input:record_shadow_decision#/methods/record_shadow_decision/args/$defs/CandidateOperation"]},
{"run":0,"secret":["no",30,"schema"],"personal":["no",40,"schema"],"restricted":"no","targets":["method_input:record_shadow_decision#/methods/record_shadow_decision/args/$defs/CandidateOperation/additionalProperties"]},
{"run":0,"category":2,"type":[1,1000],"secret":["no",10,"model"],"personal":["no",10,"model"],"restricted":"no","targets":["method_input:record_shadow_decision#/methods/record_shadow_decision/args/$defs/CandidateOperation/properties/method_key"]},
{"run":0,"category":0,"type":[2,1000],"secret":["no",10,"model"],"personal":["no",0,"model"],"restricted":"no","targets":["method_input:record_shadow_decision#/methods/record_shadow_decision/args/$defs/CandidateOperation/properties/plugin_id"]},
{"run":0,"category":0,"type":[3,990],"secret":["no",0,"model"],"personal":["no",0,"model"],"restricted":"no","targets":["method_input:record_shadow_decision#/methods/record_shadow_decision/args/$defs/CandidateOperation/properties/schema_hash"]},
{"run":0,"category":3,"type":[4,750],"secret":["no",10,"model"],"personal":["no",10,"model"],"restricted":"no","targets":["method_input:record_shadow_decision#/methods/record_shadow_decision/args/$defs/ClassificationOrigin","method_result:get_decision#/methods/get_decision/returns/$defs/ClassificationOrigin","method_result:list_decisions#/methods/list_decisions/returns/$defs/ClassificationOrigin","method_result:record_shadow_decision#/methods/record_shadow_decision/returns/$defs/ClassificationOrigin"]},
{"run":0,"secret":["no",10,"contents"],"personal":["no",20,"contents"],"restricted":"no","targets":["method_input:record_shadow_decision#/methods/record_shadow_decision/args/$defs/ClassificationProposal","method_result:get_decision#/methods/get_decision/returns/$defs/ClassificationProposal","method_result:list_decisions#/methods/list_decisions/returns/$defs/ClassificationProposal","method_result:record_shadow_decision#/methods/record_shadow_decision/returns/$defs/ClassificationProposal"]},
{"run":0,"secret":["no",20,"schema"],"personal":["no",40,"schema"],"restricted":"no","targets":["method_input:record_shadow_decision#/methods/record_shadow_decision/args/$defs/ClassificationProposal/additionalProperties","method_result:get_decision#/methods/get_decision/returns/$defs/ClassificationProposal/additionalProperties","method_result:list_decisions#/methods/list_decisions/returns/$defs/ClassificationProposal/additionalProperties","method_result:record_shadow_decision#/methods/record_shadow_decision/returns/$defs/ClassificationProposal/additionalProperties"]},
{"run":0,"category":3,"type":[4,1000],"secret":["no",10,"contents"],"personal":["no",20,"contents"],"restricted":"no","targets":["method_input:record_shadow_decision#/methods/record_shadow_decision/args/$defs/ClassificationProposal/properties/asserted_origin","method_result:get_decision#/methods/get_decision/returns/$defs/ClassificationProposal/properties/asserted_origin","method_result:list_decisions#/methods/list_decisions/returns/$defs/ClassificationProposal/properties/asserted_origin","method_result:record_shadow_decision#/methods/record_shadow_decision/returns/$defs/ClassificationProposal/properties/asserted_origin","state#/fields/records/field_type/array/object/classification_proposal/field_type/object/asserted_origin"]},
{"run":0,"category":0,"type":[5,1000],"secret":["no",0,"model"],"personal":["no",0,"model"],"restricted":"no","targets":["method_input:record_shadow_decision#/methods/record_shadow_decision/args/$defs/ClassificationProposal/properties/classifier_version","method_result:get_decision#/methods/get_decision/returns/$defs/ClassificationProposal/properties/classifier_version","method_result:list_decisions#/methods/list_decisions/returns/$defs/ClassificationProposal/properties/classifier_version","method_result:record_shadow_decision#/methods/record_shadow_decision/returns/$defs/ClassificationProposal/properties/classifier_version"]},
{"run":0,"category":4,"secret":["no",10,"model"],"personal":["no",20,"model"],"restricted":"no","targets":["method_input:record_shadow_decision#/methods/record_shadow_decision/args/$defs/ClassificationProposal/properties/tag","method_result:get_decision#/methods/get_decision/returns/$defs/ClassificationProposal/properties/tag","method_result:list_decisions#/methods/list_decisions/returns/$defs/ClassificationProposal/properties/tag","method_result:record_shadow_decision#/methods/record_shadow_decision/returns/$defs/ClassificationProposal/properties/tag"]},
{"run":0,"category":0,"type":[5,1000],"secret":["no",0,"model"],"personal":["no",0,"model"],"restricted":"no","targets":["method_input:record_shadow_decision#/methods/record_shadow_decision/args/$defs/ClassificationProposal/properties/taxonomy_revision","method_result:get_decision#/methods/get_decision/returns/$defs/ClassificationProposal/properties/taxonomy_revision","method_result:list_decisions#/methods/list_decisions/returns/$defs/ClassificationProposal/properties/taxonomy_revision","method_result:record_shadow_decision#/methods/record_shadow_decision/returns/$defs/ClassificationProposal/properties/taxonomy_revision"]},
{"run":0,"category":4,"type":[6,980],"secret":["no",0,"model"],"personal":["no",0,"model"],"restricted":"no","targets":["method_input:record_shadow_decision#/methods/record_shadow_decision/args/$defs/ClassificationProposal/properties/uncertainty","method_result:get_decision#/methods/get_decision/returns/$defs/ClassificationProposal/properties/uncertainty","method_result:list_decisions#/methods/list_decisions/returns/$defs/ClassificationProposal/properties/uncertainty","method_result:record_shadow_decision#/methods/record_shadow_decision/returns/$defs/ClassificationProposal/properties/uncertainty"]},
{"run":0,"secret":["no",20,"schema"],"personal":["no",40,"schema"],"restricted":"no","targets":["method_input:record_shadow_decision#/methods/record_shadow_decision/args/additionalProperties"]},
{"run":0,"secret":["no",30,"contents"],"personal":["no",30,"contents"],"restricted":"no","targets":["method_input:record_shadow_decision#/methods/record_shadow_decision/args/properties/candidate"]},
{"run":0,"secret":["no",20,"contents"],"personal":["no",30,"contents"],"restricted":"no","targets":["method_input:record_shadow_decision#/methods/record_shadow_decision/args/properties/classification_proposal"]},
{"run":0,"secret":["no",20,"contents"],"personal":["no",60,"contents"],"restricted":"no","targets":["method_input:record_shadow_decision#/methods/record_shadow_decision/args/properties/classification_proposal/anyOf/0"]},
{"run":0,"category":4,"secret":["no",10,"schema"],"personal":["no",10,"schema"],"restricted":"no","targets":["method_input:record_shadow_decision#/methods/record_shadow_decision/args/properties/classification_proposal/anyOf/1"]},
{"run":0,"category":5,"secret":["no",0,"schema"],"personal":["no",0,"schema"],"restricted":"no","targets":["method_input:record_shadow_decision#/methods/record_shadow_decision/args/properties/shadow_mode"]},
{"run":0,"secret":["no",90,"contents"],"personal":["yes",100,"contents"],"restricted":"yes","reasons":[0],"targets":["method_result:get_decision#/methods/get_decision/returns"]},
{"run":0,"secret":["unresolved",10,"contents"],"personal":["unresolved",10,"contents"],"restricted":"unresolved","targets":["method_result:get_decision#/methods/get_decision/returns/$defs/CanonicalMappingRef","method_result:list_decisions#/methods/list_decisions/returns/$defs/CanonicalMappingRef","method_result:record_shadow_decision#/methods/record_shadow_decision/returns/$defs/CanonicalMappingRef"]},
{"run":0,"secret":["no",20,"schema"],"personal":["no",30,"schema"],"restricted":"no","targets":["method_result:get_decision#/methods/get_decision/returns/$defs/CanonicalMappingRef/additionalProperties","method_result:list_decisions#/methods/list_decisions/returns/$defs/CanonicalMappingRef/additionalProperties","method_result:record_shadow_decision#/methods/record_shadow_decision/returns/$defs/CanonicalMappingRef/additionalProperties"]},
{"run":0,"category":3,"type":[4,990],"secret":["no",0,"model"],"personal":["no",10,"model"],"restricted":"no","targets":["method_result:get_decision#/methods/get_decision/returns/$defs/CanonicalMappingRef/properties/direction","method_result:list_decisions#/methods/list_decisions/returns/$defs/CanonicalMappingRef/properties/direction","method_result:record_shadow_decision#/methods/record_shadow_decision/returns/$defs/CanonicalMappingRef/properties/direction"]},
{"run":0,"category":0,"type":[5,990],"secret":["no",10,"model"],"personal":["no",10,"model"],"restricted":"no","targets":["method_result:get_decision#/methods/get_decision/returns/$defs/CanonicalMappingRef/properties/generation","method_result:list_decisions#/methods/list_decisions/returns/$defs/CanonicalMappingRef/properties/generation","method_result:record_shadow_decision#/methods/record_shadow_decision/returns/$defs/CanonicalMappingRef/properties/generation"]},
{"run":0,"category":0,"type":[7,850],"secret":["no",10,"model"],"personal":["no",10,"model"],"restricted":"no","targets":["method_result:get_decision#/methods/get_decision/returns/$defs/CanonicalMappingRef/properties/mapping_id","method_result:list_decisions#/methods/list_decisions/returns/$defs/CanonicalMappingRef/properties/mapping_id","method_result:record_shadow_decision#/methods/record_shadow_decision/returns/$defs/CanonicalMappingRef/properties/mapping_id"]},
{"run":0,"category":3,"secret":["no",0,"schema"],"personal":["no",0,"schema"],"restricted":"no","targets":["method_result:get_decision#/methods/get_decision/returns/$defs/CanonicalMappingRef/properties/resolved","method_result:list_decisions#/methods/list_decisions/returns/$defs/CanonicalMappingRef/properties/resolved","method_result:record_shadow_decision#/methods/record_shadow_decision/returns/$defs/CanonicalMappingRef/properties/resolved"]},
{"run":0,"category":3,"type":[4,810],"secret":["no",10,"model"],"personal":["no",30,"model"],"restricted":"no","targets":["method_result:get_decision#/methods/get_decision/returns/$defs/CanonicalMappingRef/properties/source","method_result:list_decisions#/methods/list_decisions/returns/$defs/CanonicalMappingRef/properties/source","method_result:record_shadow_decision#/methods/record_shadow_decision/returns/$defs/CanonicalMappingRef/properties/source"]},
{"run":0,"category":0,"type":[7,900],"secret":["no",10,"model"],"personal":["no",20,"model"],"restricted":"no","targets":["method_result:get_decision#/methods/get_decision/returns/$defs/CanonicalMappingRef/properties/source_ref","method_result:list_decisions#/methods/list_decisions/returns/$defs/CanonicalMappingRef/properties/source_ref","method_result:record_shadow_decision#/methods/record_shadow_decision/returns/$defs/CanonicalMappingRef/properties/source_ref"]},
{"run":0,"category":0,"type":[3,980],"secret":["no",0,"model"],"personal":["no",10,"model"],"restricted":"no","targets":["method_result:get_decision#/methods/get_decision/returns/$defs/CanonicalMappingRef/properties/source_sha256","method_result:list_decisions#/methods/list_decisions/returns/$defs/CanonicalMappingRef/properties/source_sha256","method_result:record_shadow_decision#/methods/record_shadow_decision/returns/$defs/CanonicalMappingRef/properties/source_sha256"]},
{"run":0,"category":0,"secret":["no",20,"model"],"personal":["no",230,"model"],"restricted":"unresolved","targets":["method_result:get_decision#/methods/get_decision/returns/$defs/CanonicalMappingRef/properties/subid","method_result:list_decisions#/methods/list_decisions/returns/$defs/CanonicalMappingRef/properties/subid","method_result:record_shadow_decision#/methods/record_shadow_decision/returns/$defs/CanonicalMappingRef/properties/subid"]},
{"run":0,"secret":["no",20,"contents"],"personal":["yes",30,"contents"],"restricted":"yes","reasons":[0],"targets":["method_result:get_decision#/methods/get_decision/returns/$defs/DecisionRecord","method_result:list_decisions#/methods/list_decisions/returns/$defs/DecisionRecord","method_result:record_shadow_decision#/methods/record_shadow_decision/returns/$defs/DecisionRecord"]},
{"run":0,"secret":["no",30,"schema"],"personal":["no",50,"schema"],"restricted":"no","targets":["method_result:get_decision#/methods/get_decision/returns/$defs/DecisionRecord/additionalProperties","method_result:list_decisions#/methods/list_decisions/returns/$defs/DecisionRecord/additionalProperties","method_result:record_shadow_decision#/methods/record_shadow_decision/returns/$defs/DecisionRecord/additionalProperties"]},
{"run":0,"secret":["unresolved",10,"contents"],"personal":["unresolved",20,"contents"],"restricted":"unresolved","targets":["method_result:get_decision#/methods/get_decision/returns/$defs/DecisionRecord/properties/canonical_mappings","method_result:list_decisions#/methods/list_decisions/returns/$defs/DecisionRecord/properties/canonical_mappings","method_result:record_shadow_decision#/methods/record_shadow_decision/returns/$defs/DecisionRecord/properties/canonical_mappings"]},
{"run":0,"secret":["unresolved",10,"contents"],"personal":["unresolved",20,"contents"],"restricted":"unresolved","targets":["method_result:get_decision#/methods/get_decision/returns/$defs/DecisionRecord/properties/canonical_mappings/items","method_result:list_decisions#/methods/list_decisions/returns/$defs/DecisionRecord/properties/canonical_mappings/items","method_result:record_shadow_decision#/methods/record_shadow_decision/returns/$defs/DecisionRecord/properties/canonical_mappings/items"]},
{"run":0,"category":3,"secret":["no",10,"schema"],"personal":["no",0,"schema"],"restricted":"no","targets":["method_result:get_decision#/methods/get_decision/returns/$defs/DecisionRecord/properties/classification_origin_verified","method_result:list_decisions#/methods/list_decisions/returns/$defs/DecisionRecord/properties/classification_origin_verified","method_result:record_shadow_decision#/methods/record_shadow_decision/returns/$defs/DecisionRecord/properties/classification_origin_verified","state#/fields/records/field_type/array/object/classification_origin_verified"]},
{"run":0,"secret":["no",10,"contents"],"personal":["no",30,"contents"],"restricted":"no","targets":["method_result:get_decision#/methods/get_decision/returns/$defs/DecisionRecord/properties/classification_proposal","method_result:list_decisions#/methods/list_decisions/returns/$defs/DecisionRecord/properties/classification_proposal","method_result:record_shadow_decision#/methods/record_shadow_decision/returns/$defs/DecisionRecord/properties/classification_proposal"]},
{"run":0,"secret":["no",10,"contents"],"personal":["no",40,"contents"],"restricted":"no","targets":["method_result:get_decision#/methods/get_decision/returns/$defs/DecisionRecord/properties/classification_proposal/anyOf/0","method_result:list_decisions#/methods/list_decisions/returns/$defs/DecisionRecord/properties/classification_proposal/anyOf/0","method_result:record_shadow_decision#/methods/record_shadow_decision/returns/$defs/DecisionRecord/properties/classification_proposal/anyOf/0"]},
{"run":0,"category":3,"secret":["no",0,"schema"],"personal":["no",10,"schema"],"restricted":"no","targets":["method_result:get_decision#/methods/get_decision/returns/$defs/DecisionRecord/properties/classification_proposal/anyOf/1","method_result:list_decisions#/methods/list_decisions/returns/$defs/DecisionRecord/properties/classification_proposal/anyOf/1","method_result:record_shadow_decision#/methods/record_shadow_decision/returns/$defs/DecisionRecord/properties/classification_proposal/anyOf/1"]},
{"run":0,"category":0,"secret":["no",10,"model"],"personal":["no",10,"model"],"restricted":"no","targets":["method_result:get_decision#/methods/get_decision/returns/$defs/DecisionRecord/properties/decision_id","method_result:list_decisions#/methods/list_decisions/returns/$defs/DecisionRecord/properties/decision_id","method_result:record_shadow_decision#/methods/record_shadow_decision/returns/$defs/DecisionRecord/properties/decision_id"]},
{"run":0,"category":6,"type":[8,850],"secret":["no",20,"contents"],"personal":["no",10,"contents"],"restricted":"no","targets":["method_result:get_decision#/methods/get_decision/returns/$defs/DecisionRecord/properties/execution_ref","method_result:list_decisions#/methods/list_decisions/returns/$defs/DecisionRecord/properties/execution_ref","method_result:record_shadow_decision#/methods/record_shadow_decision/returns/$defs/DecisionRecord/properties/execution_ref"]},
{"run":0,"secret":["no",20,"contents"],"personal":["no",20,"contents"],"restricted":"no","targets":["method_result:get_decision#/methods/get_decision/returns/$defs/DecisionRecord/properties/execution_ref/anyOf/0","method_result:list_decisions#/methods/list_decisions/returns/$defs/DecisionRecord/properties/execution_ref/anyOf/0","method_result:record_shadow_decision#/methods/record_shadow_decision/returns/$defs/DecisionRecord/properties/execution_ref/anyOf/0"]},
{"run":0,"category":0,"secret":["no",10,"schema"],"personal":["no",10,"schema"],"restricted":"no","targets":["method_result:get_decision#/methods/get_decision/returns/$defs/DecisionRecord/properties/execution_ref/anyOf/1","method_result:list_decisions#/methods/list_decisions/returns/$defs/DecisionRecord/properties/execution_ref/anyOf/1","method_result:record_shadow_decision#/methods/record_shadow_decision/returns/$defs/DecisionRecord/properties/execution_ref/anyOf/1"]},
{"run":0,"secret":["no",10,"contents"],"personal":["no",20,"contents"],"restricted":"no","targets":["method_result:get_decision#/methods/get_decision/returns/$defs/DecisionRecord/properties/gate_result","method_result:list_decisions#/methods/list_decisions/returns/$defs/DecisionRecord/properties/gate_result","method_result:record_shadow_decision#/methods/record_shadow_decision/returns/$defs/DecisionRecord/properties/gate_result"]},
{"run":0,"secret":["no",20,"contents"],"personal":["no",10,"contents"],"restricted":"no","targets":["method_result:get_decision#/methods/get_decision/returns/$defs/DecisionRecord/properties/openflow_binding","method_result:list_decisions#/methods/list_decisions/returns/$defs/DecisionRecord/properties/openflow_binding","method_result:record_shadow_decision#/methods/record_shadow_decision/returns/$defs/DecisionRecord/properties/openflow_binding"]},
{"run":0,"secret":["no",20,"contents"],"personal":["no",10,"contents"],"restricted":"no","targets":["method_result:get_decision#/methods/get_decision/returns/$defs/DecisionRecord/properties/openflow_binding/anyOf/0","method_result:list_decisions#/methods/list_decisions/returns/$defs/DecisionRecord/properties/openflow_binding/anyOf/0","method_result:record_shadow_decision#/methods/record_shadow_decision/returns/$defs/DecisionRecord/properties/openflow_binding/anyOf/0"]},
{"run":0,"category":0,"secret":["no",10,"schema"],"personal":["no",10,"schema"],"restricted":"no","targets":["method_result:get_decision#/methods/get_decision/returns/$defs/DecisionRecord/properties/openflow_binding/anyOf/1","method_result:list_decisions#/methods/list_decisions/returns/$defs/DecisionRecord/properties/openflow_binding/anyOf/1","method_result:record_shadow_decision#/methods/record_shadow_decision/returns/$defs/DecisionRecord/properties/openflow_binding/anyOf/1"]},
{"run":0,"secret":["no",10,"contents"],"personal":["no",10,"contents"],"restricted":"no","targets":["method_result:get_decision#/methods/get_decision/returns/$defs/DecisionRecord/properties/operation_ref","method_result:list_decisions#/methods/list_decisions/returns/$defs/DecisionRecord/properties/operation_ref","method_result:record_shadow_decision#/methods/record_shadow_decision/returns/$defs/DecisionRecord/properties/operation_ref"]},
{"run":0,"category":7,"type":[9,990],"secret":["no",10,"panel"],"personal":["yes",670,"tiebreak"],"restricted":"yes","reasons":[0],"targets":["method_result:get_decision#/methods/get_decision/returns/$defs/DecisionRecord/properties/policy_owner_id","method_result:list_decisions#/methods/list_decisions/returns/$defs/DecisionRecord/properties/policy_owner_id","method_result:record_shadow_decision#/methods/record_shadow_decision/returns/$defs/DecisionRecord/properties/policy_owner_id"]},
{"run":0,"category":0,"type":[5,1000],"secret":["no",0,"model"],"personal":["no",0,"model"],"restricted":"no","targets":["method_result:get_decision#/methods/get_decision/returns/$defs/DecisionRecord/properties/policy_revision","method_result:list_decisions#/methods/list_decisions/returns/$defs/DecisionRecord/properties/policy_revision","method_result:record_shadow_decision#/methods/record_shadow_decision/returns/$defs/DecisionRecord/properties/policy_revision"]},
{"run":0,"category":3,"secret":["no",10,"contents"],"personal":["no",20,"contents"],"restricted":"no","targets":["method_result:get_decision#/methods/get_decision/returns/$defs/DecisionRecord/properties/resolved_tag","method_result:list_decisions#/methods/list_decisions/returns/$defs/DecisionRecord/properties/resolved_tag","method_result:record_shadow_decision#/methods/record_shadow_decision/returns/$defs/DecisionRecord/properties/resolved_tag"]},
{"run":0,"secret":["no",10,"contents"],"personal":["no",30,"contents"],"restricted":"no","targets":["method_result:get_decision#/methods/get_decision/returns/$defs/DecisionRecord/properties/resolved_tag/anyOf/0","method_result:list_decisions#/methods/list_decisions/returns/$defs/DecisionRecord/properties/resolved_tag/anyOf/0","method_result:record_shadow_decision#/methods/record_shadow_decision/returns/$defs/DecisionRecord/properties/resolved_tag/anyOf/0"]},
{"run":0,"category":3,"secret":["no",10,"schema"],"personal":["no",10,"schema"],"restricted":"no","targets":["method_result:get_decision#/methods/get_decision/returns/$defs/DecisionRecord/properties/resolved_tag/anyOf/1","method_result:list_decisions#/methods/list_decisions/returns/$defs/DecisionRecord/properties/resolved_tag/anyOf/1","method_result:record_shadow_decision#/methods/record_shadow_decision/returns/$defs/DecisionRecord/properties/resolved_tag/anyOf/1"]},
{"run":0,"category":5,"secret":["no",0,"schema"],"personal":["no",0,"schema"],"restricted":"no","targets":["method_result:get_decision#/methods/get_decision/returns/$defs/DecisionRecord/properties/shadow_mode","method_result:list_decisions#/methods/list_decisions/returns/$defs/DecisionRecord/properties/shadow_mode","method_result:record_shadow_decision#/methods/record_shadow_decision/returns/$defs/DecisionRecord/properties/shadow_mode"]},
{"run":0,"secret":["no",30,"contents"],"personal":["yes",530,"contents"],"restricted":"yes","reasons":[0],"targets":["method_result:get_decision#/methods/get_decision/returns/$defs/DecisionRecord/properties/verified_identity","method_result:list_decisions#/methods/list_decisions/returns/$defs/DecisionRecord/properties/verified_identity","method_result:record_shadow_decision#/methods/record_shadow_decision/returns/$defs/DecisionRecord/properties/verified_identity"]},
{"run":0,"secret":["no",30,"contents"],"personal":["no",20,"contents"],"restricted":"no","targets":["method_result:get_decision#/methods/get_decision/returns/$defs/ExecutionReference","method_result:list_decisions#/methods/list_decisions/returns/$defs/ExecutionReference","method_result:record_shadow_decision#/methods/record_shadow_decision/returns/$defs/ExecutionReference"]},
{"run":0,"secret":["no",40,"schema"],"personal":["no",40,"schema"],"restricted":"no","targets":["method_result:get_decision#/methods/get_decision/returns/$defs/ExecutionReference/additionalProperties","method_result:list_decisions#/methods/list_decisions/returns/$defs/ExecutionReference/additionalProperties","method_result:record_shadow_decision#/methods/record_shadow_decision/returns/$defs/ExecutionReference/additionalProperties"]},
{"run":0,"category":7,"type":[10,930],"secret":["no",0,"model"],"personal":["no",10,"model"],"restricted":"no","targets":["method_result:get_decision#/methods/get_decision/returns/$defs/ExecutionReference/properties/event_hash","method_result:list_decisions#/methods/list_decisions/returns/$defs/ExecutionReference/properties/event_hash","method_result:record_shadow_decision#/methods/record_shadow_decision/returns/$defs/ExecutionReference/properties/event_hash"]},
{"run":0,"category":0,"secret":["no",10,"model"],"personal":["no",10,"model"],"restricted":"no","targets":["method_result:get_decision#/methods/get_decision/returns/$defs/ExecutionReference/properties/event_id","method_result:list_decisions#/methods/list_decisions/returns/$defs/ExecutionReference/properties/event_id","method_result:record_shadow_decision#/methods/record_shadow_decision/returns/$defs/ExecutionReference/properties/event_id"]},
{"run":0,"category":0,"type":[7,940],"secret":["no",20,"model"],"personal":["no",10,"model"],"restricted":"no","targets":["method_result:get_decision#/methods/get_decision/returns/$defs/ExecutionReference/properties/observed_state_ref","method_result:list_decisions#/methods/list_decisions/returns/$defs/ExecutionReference/properties/observed_state_ref","method_result:record_shadow_decision#/methods/record_shadow_decision/returns/$defs/ExecutionReference/properties/observed_state_ref"]},
{"run":0,"category":6,"secret":["no",10,"model"],"personal":["no",10,"model"],"restricted":"no","targets":["method_result:get_decision#/methods/get_decision/returns/$defs/ExecutionReference/properties/operation_id","method_result:list_decisions#/methods/list_decisions/returns/$defs/ExecutionReference/properties/operation_id","method_result:record_shadow_decision#/methods/record_shadow_decision/returns/$defs/ExecutionReference/properties/operation_id"]},
{"run":0,"category":3,"type":[4,840],"secret":["no",10,"model"],"personal":["no",20,"model"],"restricted":"no","targets":["method_result:get_decision#/methods/get_decision/returns/$defs/ExecutionReference/properties/outcome","method_result:list_decisions#/methods/list_decisions/returns/$defs/ExecutionReference/properties/outcome","method_result:record_shadow_decision#/methods/record_shadow_decision/returns/$defs/ExecutionReference/properties/outcome"]},
{"run":0,"category":7,"type":[10,890],"secret":["no",0,"model"],"personal":["no",10,"model"],"restricted":"no","targets":["method_result:get_decision#/methods/get_decision/returns/$defs/ExecutionReference/properties/terminal_event_hash","method_result:list_decisions#/methods/list_decisions/returns/$defs/ExecutionReference/properties/terminal_event_hash","method_result:record_shadow_decision#/methods/record_shadow_decision/returns/$defs/ExecutionReference/properties/terminal_event_hash"]},
{"run":0,"category":0,"secret":["no",10,"model"],"personal":["no",10,"model"],"restricted":"no","targets":["method_result:get_decision#/methods/get_decision/returns/$defs/ExecutionReference/properties/terminal_event_id","method_result:list_decisions#/methods/list_decisions/returns/$defs/ExecutionReference/properties/terminal_event_id","method_result:record_shadow_decision#/methods/record_shadow_decision/returns/$defs/ExecutionReference/properties/terminal_event_id"]},
{"run":0,"secret":["no",20,"contents"],"personal":["no",20,"contents"],"restricted":"no","targets":["method_result:get_decision#/methods/get_decision/returns/$defs/GateDiagnostic","method_result:list_decisions#/methods/list_decisions/returns/$defs/GateDiagnostic","method_result:record_shadow_decision#/methods/record_shadow_decision/returns/$defs/GateDiagnostic"]},
{"run":0,"secret":["no",30,"schema"],"personal":["no",40,"schema"],"restricted":"no","targets":["method_result:get_decision#/methods/get_decision/returns/$defs/GateDiagnostic/additionalProperties","method_result:list_decisions#/methods/list_decisions/returns/$defs/GateDiagnostic/additionalProperties","method_result:record_shadow_decision#/methods/record_shadow_decision/returns/$defs/GateDiagnostic/additionalProperties"]},
{"run":0,"category":3,"secret":["no",10,"model"],"personal":["no",10,"model"],"restricted":"no","targets":["method_result:get_decision#/methods/get_decision/returns/$defs/GateDiagnostic/properties/code","method_result:list_decisions#/methods/list_decisions/returns/$defs/GateDiagnostic/properties/code","method_result:record_shadow_decision#/methods/record_shadow_decision/returns/$defs/GateDiagnostic/properties/code"]},
{"run":0,"category":8,"type":[11,970],"secret":["no",30,"model"],"personal":["no",40,"model"],"restricted":"no","targets":["method_result:get_decision#/methods/get_decision/returns/$defs/GateDiagnostic/properties/detail","method_result:list_decisions#/methods/list_decisions/returns/$defs/GateDiagnostic/properties/detail","method_result:record_shadow_decision#/methods/record_shadow_decision/returns/$defs/GateDiagnostic/properties/detail"]},
{"run":0,"category":3,"type":[4,960],"secret":["no",10,"model"],"personal":["no",10,"model"],"restricted":"no","targets":["method_result:get_decision#/methods/get_decision/returns/$defs/GateOutcome","method_result:list_decisions#/methods/list_decisions/returns/$defs/GateOutcome","method_result:record_shadow_decision#/methods/record_shadow_decision/returns/$defs/GateOutcome"]},
{"run":0,"secret":["no",20,"contents"],"personal":["no",20,"contents"],"restricted":"no","targets":["method_result:get_decision#/methods/get_decision/returns/$defs/GateResult","method_result:list_decisions#/methods/list_decisions/returns/$defs/GateResult","method_result:record_shadow_decision#/methods/record_shadow_decision/returns/$defs/GateResult"]},
{"run":0,"secret":["no",20,"schema"],"personal":["no",30,"schema"],"restricted":"no","targets":["method_result:get_decision#/methods/get_decision/returns/$defs/GateResult/additionalProperties","method_result:list_decisions#/methods/list_decisions/returns/$defs/GateResult/additionalProperties","method_result:record_shadow_decision#/methods/record_shadow_decision/returns/$defs/GateResult/additionalProperties"]},
{"run":0,"category":8,"type":[11,940],"secret":["no",30,"contents"],"personal":["no",40,"contents"],"restricted":"no","targets":["method_result:get_decision#/methods/get_decision/returns/$defs/GateResult/properties/diagnostic","method_result:list_decisions#/methods/list_decisions/returns/$defs/GateResult/properties/diagnostic","method_result:record_shadow_decision#/methods/record_shadow_decision/returns/$defs/GateResult/properties/diagnostic"]},
{"run":0,"secret":["no",30,"contents"],"personal":["no",70,"contents"],"restricted":"no","targets":["method_result:get_decision#/methods/get_decision/returns/$defs/GateResult/properties/diagnostic/anyOf/0","method_result:list_decisions#/methods/list_decisions/returns/$defs/GateResult/properties/diagnostic/anyOf/0","method_result:record_shadow_decision#/methods/record_shadow_decision/returns/$defs/GateResult/properties/diagnostic/anyOf/0"]},
{"run":0,"category":2,"secret":["no",10,"schema"],"personal":["no",10,"schema"],"restricted":"no","targets":["method_result:get_decision#/methods/get_decision/returns/$defs/GateResult/properties/diagnostic/anyOf/1","method_result:list_decisions#/methods/list_decisions/returns/$defs/GateResult/properties/diagnostic/anyOf/1","method_result:record_shadow_decision#/methods/record_shadow_decision/returns/$defs/GateResult/properties/diagnostic/anyOf/1"]},
{"run":0,"category":3,"type":[4,790],"secret":["no",10,"contents"],"personal":["no",20,"contents"],"restricted":"no","targets":["method_result:get_decision#/methods/get_decision/returns/$defs/GateResult/properties/outcome","method_result:list_decisions#/methods/list_decisions/returns/$defs/GateResult/properties/outcome","method_result:record_shadow_decision#/methods/record_shadow_decision/returns/$defs/GateResult/properties/outcome"]},
{"run":0,"category":0,"type":[5,1000],"secret":["no",0,"model"],"personal":["no",0,"model"],"restricted":"no","targets":["method_result:get_decision#/methods/get_decision/returns/$defs/GateResult/properties/rule_revision","method_result:list_decisions#/methods/list_decisions/returns/$defs/GateResult/properties/rule_revision","method_result:record_shadow_decision#/methods/record_shadow_decision/returns/$defs/GateResult/properties/rule_revision"]},
{"run":0,"secret":["no",10,"contents"],"personal":["no",0,"contents"],"restricted":"no","targets":["method_result:get_decision#/methods/get_decision/returns/$defs/OpenFlowBindingRef","method_result:list_decisions#/methods/list_decisions/returns/$defs/OpenFlowBindingRef","method_result:record_shadow_decision#/methods/record_shadow_decision/returns/$defs/OpenFlowBindingRef"]},
{"run":0,"secret":["no",30,"schema"],"personal":["no",10,"schema"],"restricted":"no","targets":["method_result:get_decision#/methods/get_decision/returns/$defs/OpenFlowBindingRef/additionalProperties","method_result:list_decisions#/methods/list_decisions/returns/$defs/OpenFlowBindingRef/additionalProperties","method_result:record_shadow_decision#/methods/record_shadow_decision/returns/$defs/OpenFlowBindingRef/additionalProperties"]},
{"run":0,"category":0,"type":[7,910],"secret":["no",10,"model"],"personal":["no",10,"model"],"restricted":"no","targets":["method_result:get_decision#/methods/get_decision/returns/$defs/OpenFlowBindingRef/properties/binding_id","method_result:list_decisions#/methods/list_decisions/returns/$defs/OpenFlowBindingRef/properties/binding_id","method_result:record_shadow_decision#/methods/record_shadow_decision/returns/$defs/OpenFlowBindingRef/properties/binding_id"]},
{"run":0,"category":2,"type":[1,990],"secret":["no",10,"model"],"personal":["no",0,"model"],"restricted":"no","targets":["method_result:get_decision#/methods/get_decision/returns/$defs/OpenFlowBindingRef/properties/method_key","method_result:list_decisions#/methods/list_decisions/returns/$defs/OpenFlowBindingRef/properties/method_key","method_result:record_shadow_decision#/methods/record_shadow_decision/returns/$defs/OpenFlowBindingRef/properties/method_key"]},
{"run":0,"category":0,"type":[7,930],"secret":["no",0,"model"],"personal":["no",0,"model"],"restricted":"no","targets":["method_result:get_decision#/methods/get_decision/returns/$defs/OpenFlowBindingRef/properties/network_tag_id","method_result:list_decisions#/methods/list_decisions/returns/$defs/OpenFlowBindingRef/properties/network_tag_id","method_result:record_shadow_decision#/methods/record_shadow_decision/returns/$defs/OpenFlowBindingRef/properties/network_tag_id"]},
{"run":0,"category":0,"type":[2,1000],"secret":["no",0,"model"],"personal":["no",0,"model"],"restricted":"no","targets":["method_result:get_decision#/methods/get_decision/returns/$defs/OpenFlowBindingRef/properties/plugin_id","method_result:list_decisions#/methods/list_decisions/returns/$defs/OpenFlowBindingRef/properties/plugin_id","method_result:record_shadow_decision#/methods/record_shadow_decision/returns/$defs/OpenFlowBindingRef/properties/plugin_id"]},
{"run":0,"category":0,"type":[5,1000],"secret":["no",0,"model"],"personal":["no",0,"model"],"restricted":"no","targets":["method_result:get_decision#/methods/get_decision/returns/$defs/OpenFlowBindingRef/properties/revision","method_result:list_decisions#/methods/list_decisions/returns/$defs/OpenFlowBindingRef/properties/revision","method_result:record_shadow_decision#/methods/record_shadow_decision/returns/$defs/OpenFlowBindingRef/properties/revision"]},
{"run":0,"category":0,"type":[3,990],"secret":["no",0,"model"],"personal":["no",0,"model"],"restricted":"no","targets":["method_result:get_decision#/methods/get_decision/returns/$defs/OpenFlowBindingRef/properties/schema_hash","method_result:list_decisions#/methods/list_decisions/returns/$defs/OpenFlowBindingRef/properties/schema_hash","method_result:record_shadow_decision#/methods/record_shadow_decision/returns/$defs/OpenFlowBindingRef/properties/schema_hash"]},
{"run":0,"secret":["no",20,"contents"],"personal":["no",10,"contents"],"restricted":"no","targets":["method_result:get_decision#/methods/get_decision/returns/$defs/ResolvedOperationRef","method_result:list_decisions#/methods/list_decisions/returns/$defs/ResolvedOperationRef","method_result:record_shadow_decision#/methods/record_shadow_decision/returns/$defs/ResolvedOperationRef"]},
{"run":0,"secret":["no",20,"schema"],"personal":["no",20,"schema"],"restricted":"no","targets":["method_result:get_decision#/methods/get_decision/returns/$defs/ResolvedOperationRef/additionalProperties","method_result:list_decisions#/methods/list_decisions/returns/$defs/ResolvedOperationRef/additionalProperties","method_result:record_shadow_decision#/methods/record_shadow_decision/returns/$defs/ResolvedOperationRef/additionalProperties"]},
{"run":0,"category":0,"type":[3,1000],"secret":["no",0,"model"],"personal":["no",0,"model"],"restricted":"no","targets":["method_result:get_decision#/methods/get_decision/returns/$defs/ResolvedOperationRef/properties/catalog_hash","method_result:list_decisions#/methods/list_decisions/returns/$defs/ResolvedOperationRef/properties/catalog_hash","method_result:record_shadow_decision#/methods/record_shadow_decision/returns/$defs/ResolvedOperationRef/properties/catalog_hash"]},
{"run":0,"category":2,"type":[1,1000],"secret":["no",10,"model"],"personal":["no",10,"model"],"restricted":"no","targets":["method_result:get_decision#/methods/get_decision/returns/$defs/ResolvedOperationRef/properties/method_key","method_result:list_decisions#/methods/list_decisions/returns/$defs/ResolvedOperationRef/properties/method_key","method_result:record_shadow_decision#/methods/record_shadow_decision/returns/$defs/ResolvedOperationRef/properties/method_key"]},
{"run":0,"category":0,"type":[2,1000],"secret":["no",10,"model"],"personal":["no",0,"model"],"restricted":"no","targets":["method_result:get_decision#/methods/get_decision/returns/$defs/ResolvedOperationRef/properties/plugin_id","method_result:list_decisions#/methods/list_decisions/returns/$defs/ResolvedOperationRef/properties/plugin_id","method_result:record_shadow_decision#/methods/record_shadow_decision/returns/$defs/ResolvedOperationRef/properties/plugin_id"]},
{"run":0,"category":6,"type":[12,990],"secret":["no",10,"model"],"personal":["no",10,"model"],"restricted":"no","targets":["method_result:get_decision#/methods/get_decision/returns/$defs/ResolvedOperationRef/properties/required_capability","method_result:list_decisions#/methods/list_decisions/returns/$defs/ResolvedOperationRef/properties/required_capability","method_result:record_shadow_decision#/methods/record_shadow_decision/returns/$defs/ResolvedOperationRef/properties/required_capability"]},
{"run":0,"secret":["no",10,"contents"],"personal":["no",10,"contents"],"restricted":"no","targets":["method_result:get_decision#/methods/get_decision/returns/$defs/ResolvedOperationRef/properties/schema_field_tags","method_result:list_decisions#/methods/list_decisions/returns/$defs/ResolvedOperationRef/properties/schema_field_tags","method_result:record_shadow_decision#/methods/record_shadow_decision/returns/$defs/ResolvedOperationRef/properties/schema_field_tags","state#/fields/records/field_type/array/object/operation_ref/field_type/object/schema_field_tags"]},
{"run":0,"category":3,"type":[13,710],"secret":["no",10,"model"],"personal":["no",10,"model"],"restricted":"no","targets":["method_result:get_decision#/methods/get_decision/returns/$defs/ResolvedOperationRef/properties/schema_field_tags/items","method_result:list_decisions#/methods/list_decisions/returns/$defs/ResolvedOperationRef/properties/schema_field_tags/items","method_result:record_shadow_decision#/methods/record_shadow_decision/returns/$defs/ResolvedOperationRef/properties/schema_field_tags/items"]},
{"run":0,"category":0,"type":[3,1000],"secret":["no",0,"model"],"personal":["no",0,"model"],"restricted":"no","targets":["method_result:get_decision#/methods/get_decision/returns/$defs/ResolvedOperationRef/properties/schema_hash","method_result:list_decisions#/methods/list_decisions/returns/$defs/ResolvedOperationRef/properties/schema_hash","method_result:record_shadow_decision#/methods/record_shadow_decision/returns/$defs/ResolvedOperationRef/properties/schema_hash"]},
{"run":0,"category":0,"type":[5,1000],"secret":["no",0,"model"],"personal":["no",0,"model"],"restricted":"no","targets":["method_result:get_decision#/methods/get_decision/returns/$defs/ResolvedOperationRef/properties/schema_version","method_result:list_decisions#/methods/list_decisions/returns/$defs/ResolvedOperationRef/properties/schema_version","method_result:record_shadow_decision#/methods/record_shadow_decision/returns/$defs/ResolvedOperationRef/properties/schema_version"]},
{"run":0,"category":2,"secret":["no",20,"model"],"personal":["no",170,"model"],"restricted":"no","targets":["method_result:get_decision#/methods/get_decision/returns/$defs/ResolvedOperationRef/properties/subid","method_result:list_decisions#/methods/list_decisions/returns/$defs/ResolvedOperationRef/properties/subid","method_result:record_shadow_decision#/methods/record_shadow_decision/returns/$defs/ResolvedOperationRef/properties/subid"]},
{"run":0,"category":0,"type":[14,790],"secret":["no",10,"model"],"personal":["no",0,"model"],"restricted":"no","targets":["method_result:get_decision#/methods/get_decision/returns/$defs/ResolvedOperationRef/properties/transport_name","method_result:list_decisions#/methods/list_decisions/returns/$defs/ResolvedOperationRef/properties/transport_name","method_result:record_shadow_decision#/methods/record_shadow_decision/returns/$defs/ResolvedOperationRef/properties/transport_name"]},
{"run":0,"secret":["no",10,"contents"],"personal":["no",20,"contents"],"restricted":"no","targets":["method_result:get_decision#/methods/get_decision/returns/$defs/ResolvedTagRef","method_result:list_decisions#/methods/list_decisions/returns/$defs/ResolvedTagRef","method_result:record_shadow_decision#/methods/record_shadow_decision/returns/$defs/ResolvedTagRef"]},
{"run":0,"secret":["no",20,"schema"],"personal":["no",20,"schema"],"restricted":"no","targets":["method_result:get_decision#/methods/get_decision/returns/$defs/ResolvedTagRef/additionalProperties","method_result:list_decisions#/methods/list_decisions/returns/$defs/ResolvedTagRef/additionalProperties","method_result:record_shadow_decision#/methods/record_shadow_decision/returns/$defs/ResolvedTagRef/additionalProperties"]},
{"run":0,"category":0,"type":[14,920],"secret":["no",0,"model"],"personal":["no",10,"model"],"restricted":"no","targets":["method_result:get_decision#/methods/get_decision/returns/$defs/ResolvedTagRef/properties/name","method_result:list_decisions#/methods/list_decisions/returns/$defs/ResolvedTagRef/properties/name","method_result:record_shadow_decision#/methods/record_shadow_decision/returns/$defs/ResolvedTagRef/properties/name"]},
{"run":0,"category":0,"type":[5,1000],"secret":["no",0,"model"],"personal":["no",0,"model"],"restricted":"no","targets":["method_result:get_decision#/methods/get_decision/returns/$defs/ResolvedTagRef/properties/revision","method_result:list_decisions#/methods/list_decisions/returns/$defs/ResolvedTagRef/properties/revision","method_result:record_shadow_decision#/methods/record_shadow_decision/returns/$defs/ResolvedTagRef/properties/revision"]},
{"run":0,"category":0,"type":[7,980],"secret":["no",10,"model"],"personal":["no",10,"model"],"restricted":"no","targets":["method_result:get_decision#/methods/get_decision/returns/$defs/ResolvedTagRef/properties/tag_id","method_result:list_decisions#/methods/list_decisions/returns/$defs/ResolvedTagRef/properties/tag_id","method_result:record_shadow_decision#/methods/record_shadow_decision/returns/$defs/ResolvedTagRef/properties/tag_id"]},
{"run":0,"secret":["no",50,"contents"],"personal":["yes",700,"contents"],"restricted":"yes","reasons":[0],"targets":["method_result:get_decision#/methods/get_decision/returns/$defs/VerifiedCaller","method_result:list_decisions#/methods/list_decisions/returns/$defs/VerifiedCaller","method_result:record_shadow_decision#/methods/record_shadow_decision/returns/$defs/VerifiedCaller"]},
{"run":0,"secret":["no",50,"schema"],"personal":["no",150,"schema"],"restricted":"no","targets":["method_result:get_decision#/methods/get_decision/returns/$defs/VerifiedCaller/additionalProperties","method_result:list_decisions#/methods/list_decisions/returns/$defs/VerifiedCaller/additionalProperties","method_result:record_shadow_decision#/methods/record_shadow_decision/returns/$defs/VerifiedCaller/additionalProperties"]},
{"run":0,"category":6,"type":[12,880],"secret":["no",30,"contents"],"personal":["no",60,"contents"],"restricted":"no","targets":["method_result:get_decision#/methods/get_decision/returns/$defs/VerifiedCaller/properties/capabilities","method_result:list_decisions#/methods/list_decisions/returns/$defs/VerifiedCaller/properties/capabilities","method_result:record_shadow_decision#/methods/record_shadow_decision/returns/$defs/VerifiedCaller/properties/capabilities"]},
{"run":0,"category":6,"type":[12,940],"secret":["no",10,"model"],"personal":["no",20,"model"],"restricted":"no","targets":["method_result:get_decision#/methods/get_decision/returns/$defs/VerifiedCaller/properties/capabilities/items","method_result:list_decisions#/methods/list_decisions/returns/$defs/VerifiedCaller/properties/capabilities/items","method_result:record_shadow_decision#/methods/record_shadow_decision/returns/$defs/VerifiedCaller/properties/capabilities/items"]},
{"run":0,"category":0,"type":[15,1000],"secret":["no",30,"model"],"personal":["no",20,"model"],"restricted":"no","targets":["method_result:get_decision#/methods/get_decision/returns/$defs/VerifiedCaller/properties/container","method_result:list_decisions#/methods/list_decisions/returns/$defs/VerifiedCaller/properties/container","method_result:record_shadow_decision#/methods/record_shadow_decision/returns/$defs/VerifiedCaller/properties/container"]},
{"run":0,"category":7,"type":[9,990],"secret":["no",10,"panel"],"personal":["yes",400,"panel"],"restricted":"yes","reasons":[0],"targets":["method_result:get_decision#/methods/get_decision/returns/$defs/VerifiedCaller/properties/owner_id","method_result:list_decisions#/methods/list_decisions/returns/$defs/VerifiedCaller/properties/owner_id","method_result:record_shadow_decision#/methods/record_shadow_decision/returns/$defs/VerifiedCaller/properties/owner_id"]},
{"run":0,"category":0,"secret":["no",20,"panel"],"personal":["yes",490,"panel"],"restricted":"yes","reasons":[0],"targets":["method_result:get_decision#/methods/get_decision/returns/$defs/VerifiedCaller/properties/principal_id","method_result:list_decisions#/methods/list_decisions/returns/$defs/VerifiedCaller/properties/principal_id","method_result:record_shadow_decision#/methods/record_shadow_decision/returns/$defs/VerifiedCaller/properties/principal_id"]},
{"run":0,"category":9,"type":[16,750],"secret":["no",10,"model"],"personal":["no",10,"model"],"restricted":"no","targets":["method_result:get_decision#/methods/get_decision/returns/$defs/VerifiedCaller/properties/project_scope","method_result:list_decisions#/methods/list_decisions/returns/$defs/VerifiedCaller/properties/project_scope","method_result:record_shadow_decision#/methods/record_shadow_decision/returns/$defs/VerifiedCaller/properties/project_scope"]},
{"run":0,"category":0,"type":[17,1000],"secret":["no",300,"panel"],"personal":["no",70,"panel"],"restricted":"no","targets":["method_result:get_decision#/methods/get_decision/returns/$defs/VerifiedCaller/properties/session_id","method_result:list_decisions#/methods/list_decisions/returns/$defs/VerifiedCaller/properties/session_id","method_result:record_shadow_decision#/methods/record_shadow_decision/returns/$defs/VerifiedCaller/properties/session_id"]},
{"run":0,"secret":["no",20,"schema"],"personal":["no",40,"schema"],"restricted":"no","targets":["method_result:get_decision#/methods/get_decision/returns/additionalProperties"]},
{"run":0,"secret":["no",20,"contents"],"personal":["yes",50,"contents"],"restricted":"yes","reasons":[0],"targets":["method_result:get_decision#/methods/get_decision/returns/properties/decision"]},
{"run":0,"secret":["no",50,"contents"],"personal":["yes",100,"contents"],"restricted":"yes","reasons":[0],"targets":["method_result:get_decision#/methods/get_decision/returns/properties/decision/anyOf/0"]},
{"run":0,"category":3,"secret":["no",10,"schema"],"personal":["no",20,"schema"],"restricted":"no","targets":["method_result:get_decision#/methods/get_decision/returns/properties/decision/anyOf/1"]},
{"run":0,"secret":["no",80,"contents"],"personal":["yes",60,"contents"],"restricted":"yes","reasons":[0],"targets":["method_result:list_decisions#/methods/list_decisions/returns"]},
{"run":0,"secret":["no",20,"schema"],"personal":["no",30,"schema"],"restricted":"no","targets":["method_result:list_decisions#/methods/list_decisions/returns/additionalProperties"]},
{"run":0,"secret":["no",20,"contents"],"personal":["yes",20,"contents"],"restricted":"yes","reasons":[0],"targets":["method_result:list_decisions#/methods/list_decisions/returns/properties/decisions"]},
{"run":0,"secret":["no",30,"contents"],"personal":["yes",40,"contents"],"restricted":"yes","reasons":[0],"targets":["method_result:list_decisions#/methods/list_decisions/returns/properties/decisions/items"]},
{"run":0,"category":0,"type":[0,1000],"secret":["no",10,"model"],"personal":["no",0,"model"],"restricted":"no","targets":["method_result:list_decisions#/methods/list_decisions/returns/properties/next_cursor"]},
{"run":0,"secret":["no",40,"contents"],"personal":["yes",90,"contents"],"restricted":"yes","reasons":[0],"targets":["method_result:record_shadow_decision#/methods/record_shadow_decision/returns"]},
{"run":0,"secret":["no",20,"schema"],"personal":["no",30,"schema"],"restricted":"no","targets":["method_result:record_shadow_decision#/methods/record_shadow_decision/returns/additionalProperties"]},
{"run":0,"secret":["no",20,"contents"],"personal":["yes",40,"contents"],"restricted":"yes","reasons":[0],"targets":["method_result:record_shadow_decision#/methods/record_shadow_decision/returns/properties/decision"]},
{"run":0,"secret":["no",50,"contents"],"personal":["yes",60,"contents"],"restricted":"yes","reasons":[0],"targets":["state#/fields/records"]},
{"run":0,"secret":["no",30,"contents"],"personal":["yes",50,"contents"],"restricted":"yes","reasons":[0],"targets":["state#/fields/records/field_type/array"]},
{"run":0,"secret":["unresolved",10,"contents"],"personal":["unresolved",10,"contents"],"restricted":"unresolved","targets":["state#/fields/records/field_type/array/object/canonical_mappings"]},
{"run":0,"secret":["unresolved",30,"contents"],"personal":["unresolved",40,"contents"],"restricted":"unresolved","targets":["state#/fields/records/field_type/array/object/canonical_mappings/field_type/array"]},
{"run":0,"category":3,"type":[4,980],"secret":["no",10,"model"],"personal":["no",10,"model"],"restricted":"no","targets":["state#/fields/records/field_type/array/object/canonical_mappings/field_type/array/object/direction"]},
{"run":0,"category":0,"type":[5,980],"secret":["no",10,"model"],"personal":["no",10,"model"],"restricted":"no","targets":["state#/fields/records/field_type/array/object/canonical_mappings/field_type/array/object/generation"]},
{"run":0,"category":0,"secret":["no",10,"model"],"personal":["no",20,"model"],"restricted":"no","targets":["state#/fields/records/field_type/array/object/canonical_mappings/field_type/array/object/mapping_id"]},
{"run":0,"category":3,"secret":["no",0,"schema"],"personal":["no",0,"schema"],"restricted":"no","targets":["state#/fields/records/field_type/array/object/canonical_mappings/field_type/array/object/resolved"]},
{"run":0,"category":0,"secret":["no",20,"model"],"personal":["no",30,"model"],"restricted":"no","targets":["state#/fields/records/field_type/array/object/canonical_mappings/field_type/array/object/source"]},
{"run":0,"category":0,"type":[7,860],"secret":["no",10,"model"],"personal":["no",30,"model"],"restricted":"no","targets":["state#/fields/records/field_type/array/object/canonical_mappings/field_type/array/object/source_ref"]},
{"run":0,"category":0,"type":[3,970],"secret":["no",10,"model"],"personal":["no",10,"model"],"restricted":"no","targets":["state#/fields/records/field_type/array/object/canonical_mappings/field_type/array/object/source_sha256"]},
{"run":0,"category":0,"secret":["no",20,"model"],"personal":["no",220,"model"],"restricted":"unresolved","targets":["state#/fields/records/field_type/array/object/canonical_mappings/field_type/array/object/subid"]},
{"run":0,"secret":["no",20,"contents"],"personal":["no",10,"contents"],"restricted":"no","targets":["state#/fields/records/field_type/array/object/classification_proposal"]},
{"run":0,"category":0,"type":[5,990],"secret":["no",0,"model"],"personal":["no",0,"model"],"restricted":"no","targets":["state#/fields/records/field_type/array/object/classification_proposal/field_type/object/classifier_version"]},
{"run":0,"category":4,"secret":["no",0,"model"],"personal":["no",20,"model"],"restricted":"no","targets":["state#/fields/records/field_type/array/object/classification_proposal/field_type/object/tag"]},
{"run":0,"category":0,"type":[5,1000],"secret":["no",0,"model"],"personal":["no",0,"model"],"restricted":"no","targets":["state#/fields/records/field_type/array/object/classification_proposal/field_type/object/taxonomy_revision"]},
{"run":0,"category":4,"type":[6,980],"secret":["no",0,"model"],"personal":["no",0,"model"],"restricted":"no","targets":["state#/fields/records/field_type/array/object/classification_proposal/field_type/object/uncertainty"]},
{"run":0,"category":0,"secret":["no",10,"model"],"personal":["no",10,"model"],"restricted":"no","targets":["state#/fields/records/field_type/array/object/decision_id"]},
{"run":0,"secret":["no",40,"contents"],"personal":["no",10,"contents"],"restricted":"no","targets":["state#/fields/records/field_type/array/object/execution_ref"]},
{"run":0,"category":7,"type":[10,980],"secret":["no",0,"model"],"personal":["no",10,"model"],"restricted":"no","targets":["state#/fields/records/field_type/array/object/execution_ref/field_type/object/event_hash"]},
{"run":0,"category":0,"secret":["no",10,"model"],"personal":["no",10,"model"],"restricted":"no","targets":["state#/fields/records/field_type/array/object/execution_ref/field_type/object/event_id"]},
{"run":0,"category":0,"type":[7,950],"secret":["no",10,"model"],"personal":["no",10,"model"],"restricted":"no","targets":["state#/fields/records/field_type/array/object/execution_ref/field_type/object/observed_state_ref"]},
{"run":0,"category":6,"secret":["no",10,"model"],"personal":["no",10,"model"],"restricted":"no","targets":["state#/fields/records/field_type/array/object/execution_ref/field_type/object/operation_id"]},
{"run":0,"category":3,"type":[4,950],"secret":["no",10,"model"],"personal":["no",10,"model"],"restricted":"no","targets":["state#/fields/records/field_type/array/object/execution_ref/field_type/object/outcome"]},
{"run":0,"category":7,"type":[10,860],"secret":["no",0,"model"],"personal":["no",10,"model"],"restricted":"no","targets":["state#/fields/records/field_type/array/object/execution_ref/field_type/object/terminal_event_hash"]},
{"run":0,"category":0,"secret":["no",10,"model"],"personal":["no",10,"model"],"restricted":"no","targets":["state#/fields/records/field_type/array/object/execution_ref/field_type/object/terminal_event_id"]},
{"run":0,"secret":["no",30,"contents"],"personal":["no",20,"contents"],"restricted":"no","targets":["state#/fields/records/field_type/array/object/gate_result"]},
{"run":0,"secret":["no",40,"contents"],"personal":["no",60,"contents"],"restricted":"no","targets":["state#/fields/records/field_type/array/object/gate_result/field_type/object/diagnostic"]},
{"run":0,"category":3,"secret":["no",10,"model"],"personal":["no",10,"model"],"restricted":"no","targets":["state#/fields/records/field_type/array/object/gate_result/field_type/object/diagnostic/field_type/object/code"]},
{"run":0,"category":8,"type":[11,950],"secret":["no",30,"model"],"personal":["no",50,"model"],"restricted":"no","targets":["state#/fields/records/field_type/array/object/gate_result/field_type/object/diagnostic/field_type/object/detail"]},
{"run":0,"category":3,"type":[4,1000],"secret":["no",10,"model"],"personal":["no",10,"model"],"restricted":"no","targets":["state#/fields/records/field_type/array/object/gate_result/field_type/object/outcome"]},
{"run":0,"category":0,"type":[5,1000],"secret":["no",0,"model"],"personal":["no",0,"model"],"restricted":"no","targets":["state#/fields/records/field_type/array/object/gate_result/field_type/object/rule_revision"]},
{"run":0,"secret":["no",30,"contents"],"personal":["no",10,"contents"],"restricted":"no","targets":["state#/fields/records/field_type/array/object/openflow_binding"]},
{"run":0,"category":0,"type":[7,850],"secret":["no",10,"model"],"personal":["no",10,"model"],"restricted":"no","targets":["state#/fields/records/field_type/array/object/openflow_binding/field_type/object/binding_id"]},
{"run":0,"category":2,"type":[1,970],"secret":["no",20,"model"],"personal":["no",10,"model"],"restricted":"no","targets":["state#/fields/records/field_type/array/object/openflow_binding/field_type/object/method_key"]},
{"run":0,"category":0,"type":[7,870],"secret":["no",10,"model"],"personal":["no",0,"model"],"restricted":"no","targets":["state#/fields/records/field_type/array/object/openflow_binding/field_type/object/network_tag_id"]},
{"run":0,"category":0,"type":[2,1000],"secret":["no",10,"model"],"personal":["no",0,"model"],"restricted":"no","targets":["state#/fields/records/field_type/array/object/openflow_binding/field_type/object/plugin_id"]},
{"run":0,"category":0,"type":[5,1000],"secret":["no",0,"model"],"personal":["no",0,"model"],"restricted":"no","targets":["state#/fields/records/field_type/array/object/openflow_binding/field_type/object/revision"]},
{"run":0,"category":0,"type":[3,990],"secret":["no",0,"model"],"personal":["no",0,"model"],"restricted":"no","targets":["state#/fields/records/field_type/array/object/openflow_binding/field_type/object/schema_hash"]},
{"run":0,"secret":["no",20,"contents"],"personal":["no",20,"contents"],"restricted":"no","targets":["state#/fields/records/field_type/array/object/operation_ref"]},
{"run":0,"category":0,"type":[3,1000],"secret":["no",0,"model"],"personal":["no",0,"model"],"restricted":"no","targets":["state#/fields/records/field_type/array/object/operation_ref/field_type/object/catalog_hash"]},
{"run":0,"category":2,"type":[1,1000],"secret":["no",10,"model"],"personal":["no",10,"model"],"restricted":"no","targets":["state#/fields/records/field_type/array/object/operation_ref/field_type/object/method_key"]},
{"run":0,"category":0,"type":[2,1000],"secret":["no",10,"model"],"personal":["no",0,"model"],"restricted":"no","targets":["state#/fields/records/field_type/array/object/operation_ref/field_type/object/plugin_id"]},
{"run":0,"category":6,"type":[12,990],"secret":["no",10,"model"],"personal":["no",10,"model"],"restricted":"no","targets":["state#/fields/records/field_type/array/object/operation_ref/field_type/object/required_capability"]},
{"run":0,"category":3,"type":[13,850],"secret":["no",10,"model"],"personal":["no",20,"model"],"restricted":"no","targets":["state#/fields/records/field_type/array/object/operation_ref/field_type/object/schema_field_tags/field_type/array"]},
{"run":0,"category":0,"type":[3,1000],"secret":["no",0,"model"],"personal":["no",0,"model"],"restricted":"no","targets":["state#/fields/records/field_type/array/object/operation_ref/field_type/object/schema_hash"]},
{"run":0,"category":0,"type":[5,990],"secret":["no",0,"model"],"personal":["no",0,"model"],"restricted":"no","targets":["state#/fields/records/field_type/array/object/operation_ref/field_type/object/schema_version"]},
{"run":0,"category":0,"secret":["no",30,"model"],"personal":["no",130,"model"],"restricted":"no","targets":["state#/fields/records/field_type/array/object/operation_ref/field_type/object/subid"]},
{"run":0,"category":0,"type":[14,730],"secret":["no",10,"model"],"personal":["no",10,"model"],"restricted":"no","targets":["state#/fields/records/field_type/array/object/operation_ref/field_type/object/transport_name"]},
{"run":0,"category":7,"type":[9,970],"secret":["no",10,"panel"],"personal":["yes",550,"tiebreak"],"restricted":"yes","reasons":[0],"targets":["state#/fields/records/field_type/array/object/policy_owner_id"]},
{"run":0,"category":0,"type":[5,1000],"secret":["no",0,"model"],"personal":["no",0,"model"],"restricted":"no","targets":["state#/fields/records/field_type/array/object/policy_revision"]},
{"run":0,"secret":["no",20,"contents"],"personal":["no",20,"contents"],"restricted":"no","targets":["state#/fields/records/field_type/array/object/resolved_tag"]},
{"run":0,"category":0,"type":[14,900],"secret":["no",10,"model"],"personal":["no",20,"model"],"restricted":"no","targets":["state#/fields/records/field_type/array/object/resolved_tag/field_type/object/name"]},
{"run":0,"category":0,"type":[5,1000],"secret":["no",0,"model"],"personal":["no",10,"model"],"restricted":"no","targets":["state#/fields/records/field_type/array/object/resolved_tag/field_type/object/revision"]},
{"run":0,"category":0,"type":[7,970],"secret":["no",10,"model"],"personal":["no",10,"model"],"restricted":"no","targets":["state#/fields/records/field_type/array/object/resolved_tag/field_type/object/tag_id"]},
{"run":0,"category":5,"secret":["no",10,"schema"],"personal":["no",0,"schema"],"restricted":"no","targets":["state#/fields/records/field_type/array/object/shadow_mode"]},
{"run":0,"secret":["no",50,"contents"],"personal":["yes",470,"contents"],"restricted":"yes","reasons":[0],"targets":["state#/fields/records/field_type/array/object/verified_identity"]},
{"run":0,"secret":["no",20,"contents"],"personal":["no",200,"contents"],"restricted":"no","targets":["state#/fields/records/field_type/array/object/verified_identity/field_type/object/capabilities"]},
{"run":0,"category":6,"type":[12,910],"secret":["no",30,"model"],"personal":["no",100,"model"],"restricted":"no","targets":["state#/fields/records/field_type/array/object/verified_identity/field_type/object/capabilities/field_type/array"]},
{"run":0,"category":0,"type":[15,980],"secret":["no",30,"model"],"personal":["no",40,"model"],"restricted":"no","targets":["state#/fields/records/field_type/array/object/verified_identity/field_type/object/container"]},
{"run":0,"category":7,"type":[9,1000],"secret":["no",10,"panel"],"personal":["yes",820,"panel"],"restricted":"yes","reasons":[0],"targets":["state#/fields/records/field_type/array/object/verified_identity/field_type/object/owner_id"]},
{"run":0,"category":7,"secret":["no",20,"panel"],"personal":["yes",710,"panel"],"restricted":"yes","reasons":[0],"targets":["state#/fields/records/field_type/array/object/verified_identity/field_type/object/principal_id"]},
{"run":0,"category":9,"type":[16,810],"secret":["no",10,"model"],"personal":["no",20,"model"],"restricted":"no","targets":["state#/fields/records/field_type/array/object/verified_identity/field_type/object/project_scope"]},
{"run":0,"category":0,"type":[17,990],"secret":["no",340,"panel"],"personal":["no",150,"panel"],"restricted":"no","targets":["state#/fields/records/field_type/array/object/verified_identity/field_type/object/session_id"]},
{"run":0,"category":0,"type":[5,1000],"secret":["no",0,"model"],"personal":["no",10,"model"],"restricted":"no","targets":["state#/fields/revision"]}
]}"####,
    }
}
// End source-owned Jev field context.
