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
        contract_sha256: "e8c810cd666d3189e441bc8d41300eac6a84780f580ca0ce217ab691c85038b6",
        annotations_json: r####"{
"group#828442235ecca14cf89dc2e132783fa6a619ea3d8998c35ec533d3cb661d25d2":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"828442235ecca14cf89dc2e132783fa6a619ea3d8998c35ec533d3cb661d25d2","unstructured":"yes","targets":["method_input:record_shadow_decision#/methods/record_shadow_decision/args/$defs/CandidateOperation/properties/plugin_id"]},
"group#8ffbdb385afab4a30ee56657be0bfef9401985ee241d0f87180697298da1ee56":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"action","source_fingerprint":"8ffbdb385afab4a30ee56657be0bfef9401985ee241d0f87180697298da1ee56","unstructured":"yes","targets":["method_input:record_shadow_decision#/methods/record_shadow_decision/args/$defs/CandidateOperation/properties/method_key"]},
"group#e066be1e9178a462b964fb6d819705c4c104ecf33e9fb923fa7eb51f3e9f7d2e":{"direct_pii":"unresolved","domain":"software","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"evidence","source_fingerprint":"e066be1e9178a462b964fb6d819705c4c104ecf33e9fb923fa7eb51f3e9f7d2e","unstructured":"yes","targets":["method_input:record_shadow_decision#/methods/record_shadow_decision/args/$defs/CandidateOperation/properties/schema_hash"]},
"group#e23832d1ac3a16c2fac6faa70340dd04b7df84c382f20e5b153a4991591653ed":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"e23832d1ac3a16c2fac6faa70340dd04b7df84c382f20e5b153a4991591653ed","unstructured":"yes","targets":["method_input:record_shadow_decision#/methods/record_shadow_decision/args/$defs/ClassificationProposal/properties/tag","method_result:get_decision#/methods/get_decision/returns/$defs/ClassificationProposal/properties/tag","method_result:list_decisions#/methods/list_decisions/returns/$defs/ClassificationProposal/properties/tag","method_result:record_shadow_decision#/methods/record_shadow_decision/returns/$defs/ClassificationProposal/properties/tag"]},
"group#01f13c675a05a5b104e95277e1b059abbfb44ed1c6e831906de9dc88c35287e0":{"direct_pii":"unresolved","domain":"audit","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"evidence","source_fingerprint":"01f13c675a05a5b104e95277e1b059abbfb44ed1c6e831906de9dc88c35287e0","unstructured":"no","targets":["method_input:record_shadow_decision#/methods/record_shadow_decision/args/$defs/ClassificationProposal/properties/asserted_origin","method_result:get_decision#/methods/get_decision/returns/$defs/ClassificationProposal/properties/asserted_origin","method_result:list_decisions#/methods/list_decisions/returns/$defs/ClassificationProposal/properties/asserted_origin","method_result:record_shadow_decision#/methods/record_shadow_decision/returns/$defs/ClassificationProposal/properties/asserted_origin","state#/fields/records/field_type/array/object/classification_proposal/field_type/object/asserted_origin"]},
"group#f0f53c33993c969a0632e94dfab03ce8f8bd77c4a3e5385548494d5de7ce1ff8":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"f0f53c33993c969a0632e94dfab03ce8f8bd77c4a3e5385548494d5de7ce1ff8","unstructured":"no","targets":["method_input:record_shadow_decision#/methods/record_shadow_decision/args/$defs/ClassificationProposal/properties/taxonomy_revision","method_result:get_decision#/methods/get_decision/returns/$defs/ClassificationProposal/properties/taxonomy_revision","method_result:list_decisions#/methods/list_decisions/returns/$defs/ClassificationProposal/properties/taxonomy_revision","method_result:record_shadow_decision#/methods/record_shadow_decision/returns/$defs/ClassificationProposal/properties/taxonomy_revision"]},
"group#49e1e5fe013499f1825f88b87cd495bafa6850fe15a5c5e817b0c5119ee1ca84":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"49e1e5fe013499f1825f88b87cd495bafa6850fe15a5c5e817b0c5119ee1ca84","unstructured":"yes","targets":["method_input:record_shadow_decision#/methods/record_shadow_decision/args/$defs/ClassificationProposal/properties/classifier_version","method_result:get_decision#/methods/get_decision/returns/$defs/ClassificationProposal/properties/classifier_version","method_result:list_decisions#/methods/list_decisions/returns/$defs/ClassificationProposal/properties/classifier_version","method_result:record_shadow_decision#/methods/record_shadow_decision/returns/$defs/ClassificationProposal/properties/classifier_version"]},
"group#96a2ba4e2562d09cee0910235b08a6806461d6f0ceac357c4486f0a30eba96bf":{"direct_pii":"unresolved","domain":"ai_agent","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"measurement","source_fingerprint":"96a2ba4e2562d09cee0910235b08a6806461d6f0ceac357c4486f0a30eba96bf","unstructured":"no","targets":["method_input:record_shadow_decision#/methods/record_shadow_decision/args/$defs/ClassificationProposal/properties/uncertainty","method_result:get_decision#/methods/get_decision/returns/$defs/ClassificationProposal/properties/uncertainty","method_result:list_decisions#/methods/list_decisions/returns/$defs/ClassificationProposal/properties/uncertainty","method_result:record_shadow_decision#/methods/record_shadow_decision/returns/$defs/ClassificationProposal/properties/uncertainty"]},
"group#f291eef050a346fbdb228e87d13927baf4f2bc0cb26d9c6d91264bf4c575ef36":{"direct_pii":"unresolved","domain":"identity_access","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"identity","source_fingerprint":"f291eef050a346fbdb228e87d13927baf4f2bc0cb26d9c6d91264bf4c575ef36","unstructured":"yes","targets":["method_result:get_decision#/methods/get_decision/returns/$defs/VerifiedCaller/properties/principal_id","method_result:list_decisions#/methods/list_decisions/returns/$defs/VerifiedCaller/properties/principal_id","method_result:record_shadow_decision#/methods/record_shadow_decision/returns/$defs/VerifiedCaller/properties/principal_id"]},
"group#705dc53a16ba312c5644722c122f8c8e3ab9b7a4ea17fe2c1f8147b884a94a57":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"705dc53a16ba312c5644722c122f8c8e3ab9b7a4ea17fe2c1f8147b884a94a57","unstructured":"yes","targets":["method_result:get_decision#/methods/get_decision/returns/$defs/VerifiedCaller/properties/session_id","method_result:list_decisions#/methods/list_decisions/returns/$defs/VerifiedCaller/properties/session_id","method_result:record_shadow_decision#/methods/record_shadow_decision/returns/$defs/VerifiedCaller/properties/session_id"]},
"group#2298789ff2af945c20aed4424d37b8e17207b45daa2a838c61137182c3d48860":{"direct_pii":"unresolved","domain":"identity_access","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"yes","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"2298789ff2af945c20aed4424d37b8e17207b45daa2a838c61137182c3d48860","unstructured":"yes","targets":["method_result:get_decision#/methods/get_decision/returns/$defs/VerifiedCaller/properties/owner_id","method_result:list_decisions#/methods/list_decisions/returns/$defs/VerifiedCaller/properties/owner_id","method_result:record_shadow_decision#/methods/record_shadow_decision/returns/$defs/VerifiedCaller/properties/owner_id"]},
"group#7bddccf6f004fe749364e95b627d38f777d795ecaec7072687af9277b28e45dd":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"container","source_fingerprint":"7bddccf6f004fe749364e95b627d38f777d795ecaec7072687af9277b28e45dd","unstructured":"yes","targets":["method_result:get_decision#/methods/get_decision/returns/$defs/VerifiedCaller/properties/container","method_result:list_decisions#/methods/list_decisions/returns/$defs/VerifiedCaller/properties/container","method_result:record_shadow_decision#/methods/record_shadow_decision/returns/$defs/VerifiedCaller/properties/container"]},
"group#8367e81e3e6f10822b0ab9e38a805ed55b75e56875fc83264b7db45e50664c22":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"8367e81e3e6f10822b0ab9e38a805ed55b75e56875fc83264b7db45e50664c22","unstructured":"yes","targets":["method_result:get_decision#/methods/get_decision/returns/$defs/VerifiedCaller/properties/project_scope","method_result:list_decisions#/methods/list_decisions/returns/$defs/VerifiedCaller/properties/project_scope","method_result:record_shadow_decision#/methods/record_shadow_decision/returns/$defs/VerifiedCaller/properties/project_scope"]},
"group#da24a6d4734270fd7cced01bab13083cf264d0e40f0796e7fdd10a914c58f3c9":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"da24a6d4734270fd7cced01bab13083cf264d0e40f0796e7fdd10a914c58f3c9","unstructured":"yes","targets":["method_result:get_decision#/methods/get_decision/returns/$defs/VerifiedCaller/properties/capabilities","method_result:list_decisions#/methods/list_decisions/returns/$defs/VerifiedCaller/properties/capabilities","method_result:record_shadow_decision#/methods/record_shadow_decision/returns/$defs/VerifiedCaller/properties/capabilities"]},
"group#aab3c3346f6b93a3fad4f76fe4b39f40ff425814a251c28ccebf7a11905d2baf":{"direct_pii":"unresolved","domain":"software","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"aab3c3346f6b93a3fad4f76fe4b39f40ff425814a251c28ccebf7a11905d2baf","unstructured":"yes","targets":["method_result:get_decision#/methods/get_decision/returns/$defs/ResolvedOperationRef/properties/plugin_id","method_result:list_decisions#/methods/list_decisions/returns/$defs/ResolvedOperationRef/properties/plugin_id","method_result:record_shadow_decision#/methods/record_shadow_decision/returns/$defs/ResolvedOperationRef/properties/plugin_id"]},
"group#6276e08cf02041be3f081c966592fc3e3c51a82a82f8a2b7d4d2423a22cefe9e":{"direct_pii":"unresolved","domain":"software","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"action","source_fingerprint":"6276e08cf02041be3f081c966592fc3e3c51a82a82f8a2b7d4d2423a22cefe9e","unstructured":"yes","targets":["method_result:get_decision#/methods/get_decision/returns/$defs/ResolvedOperationRef/properties/method_key","method_result:list_decisions#/methods/list_decisions/returns/$defs/ResolvedOperationRef/properties/method_key","method_result:record_shadow_decision#/methods/record_shadow_decision/returns/$defs/ResolvedOperationRef/properties/method_key"]},
"group#a812e26c22e88a7e394206dea25bde727bec3093ec63b1a62bd13e385e57ff54":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"a812e26c22e88a7e394206dea25bde727bec3093ec63b1a62bd13e385e57ff54","unstructured":"yes","targets":["method_result:get_decision#/methods/get_decision/returns/$defs/ResolvedOperationRef/properties/transport_name","method_result:list_decisions#/methods/list_decisions/returns/$defs/ResolvedOperationRef/properties/transport_name","method_result:record_shadow_decision#/methods/record_shadow_decision/returns/$defs/ResolvedOperationRef/properties/transport_name"]},
"group#8c16d4082aea7849f2127438b103e69311e1cbb1ac58fd9257aa033586c639d6":{"direct_pii":"unresolved","domain":"software","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"evidence","source_fingerprint":"8c16d4082aea7849f2127438b103e69311e1cbb1ac58fd9257aa033586c639d6","unstructured":"yes","targets":["method_result:get_decision#/methods/get_decision/returns/$defs/ResolvedOperationRef/properties/schema_hash","method_result:list_decisions#/methods/list_decisions/returns/$defs/ResolvedOperationRef/properties/schema_hash","method_result:record_shadow_decision#/methods/record_shadow_decision/returns/$defs/ResolvedOperationRef/properties/schema_hash"]},
"group#b1e34d6c9c5d8a88cff1a6f89fc0a84ebf95cd2fff05ecd7840b5be545f4e455":{"direct_pii":"no","domain":"software","evidence":[{"chunk_id":"chk_ver_648dd804ba66bded1ca50c03_structured-v3_21","chunk_sha256":"21c4c28f63df28a19eea90d1eb65a1e78fc3ff3632cfe1e0d3c44cdbb584f416","source_sha256":"ed28b68c8e56cc7d39f0c6076a5d7da3e8100fbe25abf5bb731120bd34f8817e","source_uri":"https://github.com/usnistgov/OSCAL/releases/download/v1.2.3/oscal_mapping_schema.json","version_id":"ver_648dd804ba66bded1ca50c03"}],"evidence_sufficient":"yes","linkable_pii":"no","model":"jev-1.16.0","proprietary_ip":"no","restricted":"no","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"no","semantic_role":"unresolved","source_fingerprint":"b1e34d6c9c5d8a88cff1a6f89fc0a84ebf95cd2fff05ecd7840b5be545f4e455","unstructured":"yes","targets":["method_result:get_decision#/methods/get_decision/returns/$defs/ResolvedOperationRef/properties/schema_version","method_result:list_decisions#/methods/list_decisions/returns/$defs/ResolvedOperationRef/properties/schema_version","method_result:record_shadow_decision#/methods/record_shadow_decision/returns/$defs/ResolvedOperationRef/properties/schema_version"]},
"group#e66bd6cb73b3638fa8a4a1d833de846553398f3f4020679a879b9f03b8845062":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"evidence","source_fingerprint":"e66bd6cb73b3638fa8a4a1d833de846553398f3f4020679a879b9f03b8845062","unstructured":"yes","targets":["method_result:get_decision#/methods/get_decision/returns/$defs/ResolvedOperationRef/properties/catalog_hash","method_result:list_decisions#/methods/list_decisions/returns/$defs/ResolvedOperationRef/properties/catalog_hash","method_result:record_shadow_decision#/methods/record_shadow_decision/returns/$defs/ResolvedOperationRef/properties/catalog_hash"]},
"group#85b67f5468f75e3977960f4efc87f78647c3b4fc794c5df6c2ecfd86f49469fb":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"85b67f5468f75e3977960f4efc87f78647c3b4fc794c5df6c2ecfd86f49469fb","unstructured":"yes","targets":["method_result:get_decision#/methods/get_decision/returns/$defs/ResolvedOperationRef/properties/subid","method_result:list_decisions#/methods/list_decisions/returns/$defs/ResolvedOperationRef/properties/subid","method_result:record_shadow_decision#/methods/record_shadow_decision/returns/$defs/ResolvedOperationRef/properties/subid"]},
"group#7479d7b10259f665f5030464bc11f620565782a3b723565747a5567798eff2f9":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"7479d7b10259f665f5030464bc11f620565782a3b723565747a5567798eff2f9","unstructured":"yes","targets":["method_result:get_decision#/methods/get_decision/returns/$defs/ResolvedOperationRef/properties/required_capability","method_result:list_decisions#/methods/list_decisions/returns/$defs/ResolvedOperationRef/properties/required_capability","method_result:record_shadow_decision#/methods/record_shadow_decision/returns/$defs/ResolvedOperationRef/properties/required_capability"]},
"group#511345e0f8842d484f7b076c18fe165b12f8c6989995dd64c7fc1b72e20c1e40":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"511345e0f8842d484f7b076c18fe165b12f8c6989995dd64c7fc1b72e20c1e40","unstructured":"yes","targets":["method_result:get_decision#/methods/get_decision/returns/$defs/GateDiagnostic/properties/code","method_result:list_decisions#/methods/list_decisions/returns/$defs/GateDiagnostic/properties/code","method_result:record_shadow_decision#/methods/record_shadow_decision/returns/$defs/GateDiagnostic/properties/code"]},
"group#ee36db17d7a248e539f2162bfd7cea3485c18579a9eb5559c69be22a2b45eec8":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"content","source_fingerprint":"ee36db17d7a248e539f2162bfd7cea3485c18579a9eb5559c69be22a2b45eec8","unstructured":"yes","targets":["method_result:get_decision#/methods/get_decision/returns/$defs/GateDiagnostic/properties/detail","method_result:list_decisions#/methods/list_decisions/returns/$defs/GateDiagnostic/properties/detail","method_result:record_shadow_decision#/methods/record_shadow_decision/returns/$defs/GateDiagnostic/properties/detail"]},
"group#511de3841710540fad61c09a1c4cdad6baf6ff705f2efff02d9ffb5270046162":{"direct_pii":"no","domain":"audit","evidence":[{"chunk_id":"chk_ver_1b13b976f8a7fa5a91d8ad04_structured-v2_2037","chunk_sha256":"a15ba5a1f561b94fe05e3adcc71852d82e3101010aada071c6eadbd6f2585a4b","source_sha256":"64ca6b4161de51ab6af098a7d101d326f14c95e1abf721396cd8a049e8115eeb","source_uri":"https://raw.githubusercontent.com/usnistgov/oscal-content/refs/tags/v1.6.0/nist.gov/SP800-53/rev5/json/NIST_SP-800-53_rev5_catalog.json","version_id":"ver_1b13b976f8a7fa5a91d8ad04"}],"evidence_sufficient":"yes","linkable_pii":"no","model":"jev-1.16.0","proprietary_ip":"no","restricted":"no","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"no","semantic_role":"outcome","source_fingerprint":"511de3841710540fad61c09a1c4cdad6baf6ff705f2efff02d9ffb5270046162","unstructured":"no","targets":["method_result:get_decision#/methods/get_decision/returns/$defs/GateResult/properties/outcome","method_result:list_decisions#/methods/list_decisions/returns/$defs/GateResult/properties/outcome","method_result:record_shadow_decision#/methods/record_shadow_decision/returns/$defs/GateResult/properties/outcome"]},
"group#6c57256fd7d7ae1a2a67e034073217c515dd7b2e7273235221aab37085327d82":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"6c57256fd7d7ae1a2a67e034073217c515dd7b2e7273235221aab37085327d82","unstructured":"no","targets":["method_result:get_decision#/methods/get_decision/returns/$defs/GateResult/properties/rule_revision","method_result:list_decisions#/methods/list_decisions/returns/$defs/GateResult/properties/rule_revision","method_result:record_shadow_decision#/methods/record_shadow_decision/returns/$defs/GateResult/properties/rule_revision"]},
"group#adeee58d987d76ae16dfdece036a9b047aebaab78738c286a416941ae7940088":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"adeee58d987d76ae16dfdece036a9b047aebaab78738c286a416941ae7940088","unstructured":"yes","targets":["method_result:get_decision#/methods/get_decision/returns/$defs/GateResult/properties/diagnostic","method_result:list_decisions#/methods/list_decisions/returns/$defs/GateResult/properties/diagnostic","method_result:record_shadow_decision#/methods/record_shadow_decision/returns/$defs/GateResult/properties/diagnostic"]},
"group#744317f460cd62b3d695dc3fb4a7a8f0a24a0df2fd69e3f5df19f265c24e8a64":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"744317f460cd62b3d695dc3fb4a7a8f0a24a0df2fd69e3f5df19f265c24e8a64","unstructured":"yes","targets":["method_result:get_decision#/methods/get_decision/returns/$defs/ExecutionReference/properties/operation_id","method_result:list_decisions#/methods/list_decisions/returns/$defs/ExecutionReference/properties/operation_id","method_result:record_shadow_decision#/methods/record_shadow_decision/returns/$defs/ExecutionReference/properties/operation_id"]},
"group#125151a834adec47f2977eae47c236613007ef28f121944cf5fbb3d7c6953aa2":{"direct_pii":"no","domain":"audit","evidence":[{"chunk_id":"chk_ver_489314cd0f2450476711cec5_structured-v3_51","chunk_sha256":"a7de6199eb05d6c61f1ee9d29c70fbf8d5112e644d89331e39fb2dee35927408","source_sha256":"f53c67f5f64cc49c9b3512834d2baa2f8da841cf2cc0c361e6d77ecce0f3d077","source_uri":"https://raw.githubusercontent.com/oscal-compass/compliance-trestle/ebd4da3f4758b74f4536c2b6e176a2740c573cf1/release-schemas/oscal_complete_schema.json","version_id":"ver_489314cd0f2450476711cec5"}],"evidence_sufficient":"yes","linkable_pii":"no","model":"jev-1.16.0","proprietary_ip":"no","restricted":"no","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"no","semantic_role":"unresolved","source_fingerprint":"125151a834adec47f2977eae47c236613007ef28f121944cf5fbb3d7c6953aa2","unstructured":"yes","targets":["method_result:get_decision#/methods/get_decision/returns/$defs/ExecutionReference/properties/event_id","method_result:list_decisions#/methods/list_decisions/returns/$defs/ExecutionReference/properties/event_id","method_result:record_shadow_decision#/methods/record_shadow_decision/returns/$defs/ExecutionReference/properties/event_id"]},
"group#4953f51ab06ec7560dce8c00a59ec99397efcbcb5c673204f23ae3ecc0cb8f09":{"direct_pii":"unresolved","domain":"audit","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"evidence","source_fingerprint":"4953f51ab06ec7560dce8c00a59ec99397efcbcb5c673204f23ae3ecc0cb8f09","unstructured":"yes","targets":["method_result:get_decision#/methods/get_decision/returns/$defs/ExecutionReference/properties/event_hash","method_result:list_decisions#/methods/list_decisions/returns/$defs/ExecutionReference/properties/event_hash","method_result:record_shadow_decision#/methods/record_shadow_decision/returns/$defs/ExecutionReference/properties/event_hash"]},
"group#c91bf5a11592411c5f354e01d8dc13a184c381dfbafbbce2ccf9acd37688a88b":{"direct_pii":"unresolved","domain":"audit","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"reference","source_fingerprint":"c91bf5a11592411c5f354e01d8dc13a184c381dfbafbbce2ccf9acd37688a88b","unstructured":"yes","targets":["method_result:get_decision#/methods/get_decision/returns/$defs/ExecutionReference/properties/terminal_event_id","method_result:list_decisions#/methods/list_decisions/returns/$defs/ExecutionReference/properties/terminal_event_id","method_result:record_shadow_decision#/methods/record_shadow_decision/returns/$defs/ExecutionReference/properties/terminal_event_id"]},
"group#dec411b6cf43cca01e34ecc804708d61bd305667241a8a4891ee5ca8c905c607":{"direct_pii":"unresolved","domain":"audit","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"evidence","source_fingerprint":"dec411b6cf43cca01e34ecc804708d61bd305667241a8a4891ee5ca8c905c607","unstructured":"yes","targets":["method_result:get_decision#/methods/get_decision/returns/$defs/ExecutionReference/properties/terminal_event_hash","method_result:list_decisions#/methods/list_decisions/returns/$defs/ExecutionReference/properties/terminal_event_hash","method_result:record_shadow_decision#/methods/record_shadow_decision/returns/$defs/ExecutionReference/properties/terminal_event_hash"]},
"group#ed857f40658a719522a0ede1f79909cbb3a421adb67c43593b88ffac57ad8738":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"ed857f40658a719522a0ede1f79909cbb3a421adb67c43593b88ffac57ad8738","unstructured":"yes","targets":["method_result:get_decision#/methods/get_decision/returns/$defs/ExecutionReference/properties/observed_state_ref","method_result:list_decisions#/methods/list_decisions/returns/$defs/ExecutionReference/properties/observed_state_ref","method_result:record_shadow_decision#/methods/record_shadow_decision/returns/$defs/ExecutionReference/properties/observed_state_ref"]},
"group#a5bfcf9367349b17045966fb83b64e0414a6596312a1958695f2fa10e468cc0b":{"direct_pii":"unresolved","domain":"audit","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"outcome","source_fingerprint":"a5bfcf9367349b17045966fb83b64e0414a6596312a1958695f2fa10e468cc0b","unstructured":"yes","targets":["method_result:get_decision#/methods/get_decision/returns/$defs/ExecutionReference/properties/outcome","method_result:list_decisions#/methods/list_decisions/returns/$defs/ExecutionReference/properties/outcome","method_result:record_shadow_decision#/methods/record_shadow_decision/returns/$defs/ExecutionReference/properties/outcome"]},
"group#b08ff8c41a716f4faa5698cd4ca9c23d5a96b0ded907873a1e07d3f0fffc686d":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"identifier","source_fingerprint":"b08ff8c41a716f4faa5698cd4ca9c23d5a96b0ded907873a1e07d3f0fffc686d","unstructured":"yes","targets":["method_result:get_decision#/methods/get_decision/returns/$defs/DecisionRecord/properties/decision_id","method_result:list_decisions#/methods/list_decisions/returns/$defs/DecisionRecord/properties/decision_id","method_result:record_shadow_decision#/methods/record_shadow_decision/returns/$defs/DecisionRecord/properties/decision_id"]},
"group#348fb313d2aec6cbd5bf950b185ee1e8adc599c174ba1b38ca8b52381003b222":{"direct_pii":"unresolved","domain":"identity_access","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"yes","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"identity","source_fingerprint":"348fb313d2aec6cbd5bf950b185ee1e8adc599c174ba1b38ca8b52381003b222","unstructured":"yes","targets":["method_result:get_decision#/methods/get_decision/returns/$defs/DecisionRecord/properties/verified_identity","method_result:list_decisions#/methods/list_decisions/returns/$defs/DecisionRecord/properties/verified_identity","method_result:record_shadow_decision#/methods/record_shadow_decision/returns/$defs/DecisionRecord/properties/verified_identity"]},
"group#9ad757b1853cf62979bf86f7f9395409dea1c78122ce66a631ff396e57d08e04":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"action","source_fingerprint":"9ad757b1853cf62979bf86f7f9395409dea1c78122ce66a631ff396e57d08e04","unstructured":"unresolved","targets":["method_result:get_decision#/methods/get_decision/returns/$defs/DecisionRecord/properties/operation_ref","method_result:list_decisions#/methods/list_decisions/returns/$defs/DecisionRecord/properties/operation_ref","method_result:record_shadow_decision#/methods/record_shadow_decision/returns/$defs/DecisionRecord/properties/operation_ref"]},
"group#75c2c799bf58c3b897fce7fcacb1d34f774fa1fcf08c66cde9d94bb783737b3c":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"75c2c799bf58c3b897fce7fcacb1d34f774fa1fcf08c66cde9d94bb783737b3c","unstructured":"yes","targets":["method_result:get_decision#/methods/get_decision/returns/$defs/DecisionRecord/properties/classification_proposal","method_result:list_decisions#/methods/list_decisions/returns/$defs/DecisionRecord/properties/classification_proposal","method_result:record_shadow_decision#/methods/record_shadow_decision/returns/$defs/DecisionRecord/properties/classification_proposal"]},
"group#6af2fe2007cab94e69c493efd02b03b2647d5e46ab1f787b3f1e06bcb3706008":{"direct_pii":"unresolved","domain":"audit","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"evidence","source_fingerprint":"6af2fe2007cab94e69c493efd02b03b2647d5e46ab1f787b3f1e06bcb3706008","unstructured":"no","targets":["method_result:get_decision#/methods/get_decision/returns/$defs/DecisionRecord/properties/classification_origin_verified","method_result:list_decisions#/methods/list_decisions/returns/$defs/DecisionRecord/properties/classification_origin_verified","method_result:record_shadow_decision#/methods/record_shadow_decision/returns/$defs/DecisionRecord/properties/classification_origin_verified","state#/fields/records/field_type/array/object/classification_origin_verified"]},
"group#df3ca48c136dc1f41c3408f09738fad088fd8c00d42aa54c585e1e0e9bf797d0":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"df3ca48c136dc1f41c3408f09738fad088fd8c00d42aa54c585e1e0e9bf797d0","unstructured":"yes","targets":["method_result:get_decision#/methods/get_decision/returns/$defs/DecisionRecord/properties/resolved_tag","method_result:list_decisions#/methods/list_decisions/returns/$defs/DecisionRecord/properties/resolved_tag","method_result:record_shadow_decision#/methods/record_shadow_decision/returns/$defs/DecisionRecord/properties/resolved_tag"]},
"group#eb2408883bf9584571487f4bc584e5b9ccdefb19b6888bbc968372292dddfb5e":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"eb2408883bf9584571487f4bc584e5b9ccdefb19b6888bbc968372292dddfb5e","unstructured":"yes","targets":["method_result:get_decision#/methods/get_decision/returns/$defs/DecisionRecord/properties/policy_owner_id","method_result:list_decisions#/methods/list_decisions/returns/$defs/DecisionRecord/properties/policy_owner_id","method_result:record_shadow_decision#/methods/record_shadow_decision/returns/$defs/DecisionRecord/properties/policy_owner_id"]},
"group#f99e2d8b774eae623f3a57ed408f4923fff3fb8a3a506d7934bc67c845be5d52":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"f99e2d8b774eae623f3a57ed408f4923fff3fb8a3a506d7934bc67c845be5d52","unstructured":"no","targets":["method_result:get_decision#/methods/get_decision/returns/$defs/DecisionRecord/properties/policy_revision","method_result:list_decisions#/methods/list_decisions/returns/$defs/DecisionRecord/properties/policy_revision","method_result:record_shadow_decision#/methods/record_shadow_decision/returns/$defs/DecisionRecord/properties/policy_revision"]},
"group#95fbe39bd6c1f88e03b5c432b4a10ccf49c5890f2808e549d918e5f8ef7f9d89":{"direct_pii":"no","domain":"privacy_compliance","evidence":[{"chunk_id":"chk_ver_8a7c1cd4af7964e33b9b6e46_structured-v3_27","chunk_sha256":"769b89b14721853ec038c8d4a51ddd79c072aece3013b7d59ed47857f3a4c32a","source_sha256":"5b8f6f9b8117bb42ad8466d11d1695f0be9cc31350c2a3aea770614d96d70d3f","source_uri":"https://raw.githubusercontent.com/oscal-compass/compliance-trestle/ebd4da3f4758b74f4536c2b6e176a2740c573cf1/release-schemas/oscal_mapping_schema.json","version_id":"ver_8a7c1cd4af7964e33b9b6e46"}],"evidence_sufficient":"yes","linkable_pii":"no","model":"jev-1.16.0","proprietary_ip":"no","restricted":"no","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"no","semantic_role":"relationship","source_fingerprint":"95fbe39bd6c1f88e03b5c432b4a10ccf49c5890f2808e549d918e5f8ef7f9d89","unstructured":"yes","targets":["method_result:get_decision#/methods/get_decision/returns/$defs/DecisionRecord/properties/canonical_mappings","method_result:list_decisions#/methods/list_decisions/returns/$defs/DecisionRecord/properties/canonical_mappings","method_result:record_shadow_decision#/methods/record_shadow_decision/returns/$defs/DecisionRecord/properties/canonical_mappings"]},
"group#a23c1c7fbebef995db042b8d966c7d76470e25335e53141afd45355535d37767":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"outcome","source_fingerprint":"a23c1c7fbebef995db042b8d966c7d76470e25335e53141afd45355535d37767","unstructured":"yes","targets":["method_result:get_decision#/methods/get_decision/returns/$defs/DecisionRecord/properties/gate_result","method_result:list_decisions#/methods/list_decisions/returns/$defs/DecisionRecord/properties/gate_result","method_result:record_shadow_decision#/methods/record_shadow_decision/returns/$defs/DecisionRecord/properties/gate_result"]},
"group#cbb899723c609cc12cdccdeceda409c01efd36746f1593cdfc200b74cbd6b6a9":{"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"cbb899723c609cc12cdccdeceda409c01efd36746f1593cdfc200b74cbd6b6a9","unstructured":"yes","targets":["method_result:get_decision#/methods/get_decision/returns/$defs/DecisionRecord/properties/openflow_binding","method_result:list_decisions#/methods/list_decisions/returns/$defs/DecisionRecord/properties/openflow_binding","method_result:record_shadow_decision#/methods/record_shadow_decision/returns/$defs/DecisionRecord/properties/openflow_binding"]},
"group#1af818cf9810ae9006768160eb736d2078c1771cb0591da1e367fa7be8321aa0":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"reference","source_fingerprint":"1af818cf9810ae9006768160eb736d2078c1771cb0591da1e367fa7be8321aa0","unstructured":"yes","targets":["method_result:get_decision#/methods/get_decision/returns/$defs/DecisionRecord/properties/execution_ref","method_result:list_decisions#/methods/list_decisions/returns/$defs/DecisionRecord/properties/execution_ref","method_result:record_shadow_decision#/methods/record_shadow_decision/returns/$defs/DecisionRecord/properties/execution_ref"]},
"group#e4a5c7da91e6ddfa1fa5b2ff1c62540b639e39191b2c7b3ffac505d3f101f4f0":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"e4a5c7da91e6ddfa1fa5b2ff1c62540b639e39191b2c7b3ffac505d3f101f4f0","unstructured":"no","targets":["method_result:get_decision#/methods/get_decision/returns/$defs/DecisionRecord/properties/shadow_mode","method_result:list_decisions#/methods/list_decisions/returns/$defs/DecisionRecord/properties/shadow_mode","method_result:record_shadow_decision#/methods/record_shadow_decision/returns/$defs/DecisionRecord/properties/shadow_mode"]},
"group#887851652c3a5e3f23a0ef84f107e1dcdbbde1f3b2fd123709c640d3bb56cbbd":{"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"887851652c3a5e3f23a0ef84f107e1dcdbbde1f3b2fd123709c640d3bb56cbbd","unstructured":"unresolved","targets":["method_result:get_decision#/methods/get_decision/returns/$defs/OpenFlowBindingRef/properties/network_tag_id","method_result:list_decisions#/methods/list_decisions/returns/$defs/OpenFlowBindingRef/properties/network_tag_id","method_result:record_shadow_decision#/methods/record_shadow_decision/returns/$defs/OpenFlowBindingRef/properties/network_tag_id"]},
"group#6f7d02b3a3157d1ccd74df00c1a72178cc3c61ec0f25db0ff4a7c041dd7f2db7":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"container","source_fingerprint":"6f7d02b3a3157d1ccd74df00c1a72178cc3c61ec0f25db0ff4a7c041dd7f2db7","unstructured":"yes","targets":["state#/fields/records"]},
"group#b90f152a990b66cf2fb8f318f75f648d6736b4058c785d1908a78adff67d3fde":{"direct_pii":"unresolved","domain":"software","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"container","source_fingerprint":"b90f152a990b66cf2fb8f318f75f648d6736b4058c785d1908a78adff67d3fde","unstructured":"yes","targets":["state#/fields/records/field_type/array"]},
"group#ad0f357ffbe28750a01048ae77c0c5b1ded34655b859830f196196e504e44a4d":{"direct_pii":"unresolved","domain":"software","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"ad0f357ffbe28750a01048ae77c0c5b1ded34655b859830f196196e504e44a4d","unstructured":"unresolved","targets":["state#/fields/records/field_type/array/object/canonical_mappings"]},
"group#38d25cfe74f5c5b31e3127986dca8b5dc1ff575a0abb238113b664d2ee8a38a0":{"direct_pii":"unresolved","domain":"software","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"container","source_fingerprint":"38d25cfe74f5c5b31e3127986dca8b5dc1ff575a0abb238113b664d2ee8a38a0","unstructured":"yes","targets":["state#/fields/records/field_type/array/object/canonical_mappings/field_type/array"]},
"group#f9db6c4c6202b3bdb8071ebf88cce30d20d1ffa2ac796b31dc91cba216218955":{"direct_pii":"unresolved","domain":"software","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"f9db6c4c6202b3bdb8071ebf88cce30d20d1ffa2ac796b31dc91cba216218955","unstructured":"yes","targets":["state#/fields/records/field_type/array/object/canonical_mappings/field_type/array/object/direction"]},
"group#832505e2ee1e7bab153be7506b0ca5cd2da2e7d93ab96f32dcb9f0d49443f6dd":{"direct_pii":"unresolved","domain":"software","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"832505e2ee1e7bab153be7506b0ca5cd2da2e7d93ab96f32dcb9f0d49443f6dd","unstructured":"yes","targets":["state#/fields/records/field_type/array/object/canonical_mappings/field_type/array/object/generation"]},
"group#77bd98fd0daf6c426093e8ef2bdf965d2d237c017355724c479c01720d78f56e":{"direct_pii":"unresolved","domain":"software","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"reference","source_fingerprint":"77bd98fd0daf6c426093e8ef2bdf965d2d237c017355724c479c01720d78f56e","unstructured":"yes","targets":["state#/fields/records/field_type/array/object/canonical_mappings/field_type/array/object/mapping_id"]},
"group#fa6c1af84c4657705ee628eac38a48455cef6fa795b30a6a199d399f7f9f9d68":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"fa6c1af84c4657705ee628eac38a48455cef6fa795b30a6a199d399f7f9f9d68","unstructured":"no","targets":["state#/fields/records/field_type/array/object/canonical_mappings/field_type/array/object/resolved"]},
"group#9a098f98b86310f18bae197c88c742efbd685a22eec13235364e88ec8a113cdd":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"reference","source_fingerprint":"9a098f98b86310f18bae197c88c742efbd685a22eec13235364e88ec8a113cdd","unstructured":"yes","targets":["state#/fields/records/field_type/array/object/canonical_mappings/field_type/array/object/source"]},
"group#45d43e4f736ee00b3d77d3918214db43f38c418bedce6c952e533cf731dddef0":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"reference","source_fingerprint":"45d43e4f736ee00b3d77d3918214db43f38c418bedce6c952e533cf731dddef0","unstructured":"yes","targets":["state#/fields/records/field_type/array/object/canonical_mappings/field_type/array/object/source_ref"]},
"group#7bf0608f83f4b6ece0b84cd8ba5a7722c3fb4d6fb6f2f1e4e1e39c1a36e33b11":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"evidence","source_fingerprint":"7bf0608f83f4b6ece0b84cd8ba5a7722c3fb4d6fb6f2f1e4e1e39c1a36e33b11","unstructured":"yes","targets":["state#/fields/records/field_type/array/object/canonical_mappings/field_type/array/object/source_sha256"]},
"group#0756601fc68eda2493dd1e04d0218b3c792e21b5defd4df934115309adba715e":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"reference","source_fingerprint":"0756601fc68eda2493dd1e04d0218b3c792e21b5defd4df934115309adba715e","unstructured":"yes","targets":["state#/fields/records/field_type/array/object/canonical_mappings/field_type/array/object/subid"]},
"group#35bae9b9883b3e22a9ff383e00db3c24ba5be7e7650adc90e5cb57556f8677f4":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"35bae9b9883b3e22a9ff383e00db3c24ba5be7e7650adc90e5cb57556f8677f4","unstructured":"yes","targets":["state#/fields/records/field_type/array/object/classification_proposal"]},
"group#417e244b00d5928c97a1bb52e4b220a5554e2bc930d2c82210ae88b8e328f5e5":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"417e244b00d5928c97a1bb52e4b220a5554e2bc930d2c82210ae88b8e328f5e5","unstructured":"yes","targets":["state#/fields/records/field_type/array/object/classification_proposal/field_type/object/classifier_version"]},
"group#aeb0e085facb48f7ecf3ce07645edfc798c2701296a40f11f2efad8c71f76f9c":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"aeb0e085facb48f7ecf3ce07645edfc798c2701296a40f11f2efad8c71f76f9c","unstructured":"yes","targets":["state#/fields/records/field_type/array/object/classification_proposal/field_type/object/tag"]},
"group#17bcf5f89c99b27cabbb0db39801c954e1288436d78b2984141f35f0bdb7fffa":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"17bcf5f89c99b27cabbb0db39801c954e1288436d78b2984141f35f0bdb7fffa","unstructured":"no","targets":["state#/fields/records/field_type/array/object/classification_proposal/field_type/object/taxonomy_revision"]},
"group#efecbf06c4dff290b67dc94c72a9d6e20e8375aa0c6dcf71dbc20918fec8efef":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"measurement","source_fingerprint":"efecbf06c4dff290b67dc94c72a9d6e20e8375aa0c6dcf71dbc20918fec8efef","unstructured":"no","targets":["state#/fields/records/field_type/array/object/classification_proposal/field_type/object/uncertainty"]},
"group#1a921dcfdca01316a4410a54d43f20acf0ba6f75a72df34178b2aef661476053":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"1a921dcfdca01316a4410a54d43f20acf0ba6f75a72df34178b2aef661476053","unstructured":"yes","targets":["state#/fields/records/field_type/array/object/decision_id"]},
"group#2a67e90314a9c4e1a4e46683f63ad6cbcc86b68e7857c625c368a62ea4ba7306":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"reference","source_fingerprint":"2a67e90314a9c4e1a4e46683f63ad6cbcc86b68e7857c625c368a62ea4ba7306","unstructured":"yes","targets":["state#/fields/records/field_type/array/object/execution_ref"]},
"group#2bd6dbf4045615eacd23de6f86d93bd8caa26c4996606dcefe3adec4e91ce0d2":{"direct_pii":"unresolved","domain":"audit","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"evidence","source_fingerprint":"2bd6dbf4045615eacd23de6f86d93bd8caa26c4996606dcefe3adec4e91ce0d2","unstructured":"yes","targets":["state#/fields/records/field_type/array/object/execution_ref/field_type/object/event_hash"]},
"group#252b2427bfea0e2a919b04a51e1bf260c5453f5e7c87e482ec0ff5491d08994c":{"direct_pii":"unresolved","domain":"audit","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"252b2427bfea0e2a919b04a51e1bf260c5453f5e7c87e482ec0ff5491d08994c","unstructured":"yes","targets":["state#/fields/records/field_type/array/object/execution_ref/field_type/object/event_id"]},
"group#f811c085537db97a1207564124ec23f8fd7c9a9678d50f0794b9147a9d0f454b":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"f811c085537db97a1207564124ec23f8fd7c9a9678d50f0794b9147a9d0f454b","unstructured":"yes","targets":["state#/fields/records/field_type/array/object/execution_ref/field_type/object/observed_state_ref"]},
"group#68ef3b0c619ded7969988a95f3c5612bb6ad5def4d476dcd7f43a1980686d9a2":{"direct_pii":"unresolved","domain":"audit","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"action","source_fingerprint":"68ef3b0c619ded7969988a95f3c5612bb6ad5def4d476dcd7f43a1980686d9a2","unstructured":"yes","targets":["state#/fields/records/field_type/array/object/execution_ref/field_type/object/operation_id"]},
"group#048101e172c44dd633e1480b382a40caaa0f5b82d639e4c7eeb7a70b6586cbb7":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"outcome","source_fingerprint":"048101e172c44dd633e1480b382a40caaa0f5b82d639e4c7eeb7a70b6586cbb7","unstructured":"yes","targets":["state#/fields/records/field_type/array/object/execution_ref/field_type/object/outcome"]},
"group#6d901c83e93c43f63ca1a390327de2b19390e32b09a1fd341134c2cba41967c8":{"direct_pii":"unresolved","domain":"audit","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"evidence","source_fingerprint":"6d901c83e93c43f63ca1a390327de2b19390e32b09a1fd341134c2cba41967c8","unstructured":"yes","targets":["state#/fields/records/field_type/array/object/execution_ref/field_type/object/terminal_event_hash"]},
"group#00e0858f34fe35e5b7036392108c7e3176a80b105d7bd3bcf58857635060f113":{"direct_pii":"unresolved","domain":"audit","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"reference","source_fingerprint":"00e0858f34fe35e5b7036392108c7e3176a80b105d7bd3bcf58857635060f113","unstructured":"yes","targets":["state#/fields/records/field_type/array/object/execution_ref/field_type/object/terminal_event_id"]},
"group#30a421b6f26a36d3049f1d7b1659a89c02769ca8fa0a7d72aad4ae965744f71c":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"30a421b6f26a36d3049f1d7b1659a89c02769ca8fa0a7d72aad4ae965744f71c","unstructured":"unresolved","targets":["state#/fields/records/field_type/array/object/gate_result"]},
"group#279d7559507c1660b2c61b06f5b0aad5e5dd50781b5a474b06641a8371538d92":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"container","source_fingerprint":"279d7559507c1660b2c61b06f5b0aad5e5dd50781b5a474b06641a8371538d92","unstructured":"yes","targets":["state#/fields/records/field_type/array/object/gate_result/field_type/object/diagnostic"]},
"group#df4604c6e2923a70ba2105f38feb7e944c90d1dc16ab5b45515309e8c0e303fc":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"df4604c6e2923a70ba2105f38feb7e944c90d1dc16ab5b45515309e8c0e303fc","unstructured":"yes","targets":["state#/fields/records/field_type/array/object/gate_result/field_type/object/diagnostic/field_type/object/code"]},
"group#a9e9579758d84f0d840400bd4823a3ac77cff1fca7c6ba4990d2e12f0b3056fe":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"content","source_fingerprint":"a9e9579758d84f0d840400bd4823a3ac77cff1fca7c6ba4990d2e12f0b3056fe","unstructured":"yes","targets":["state#/fields/records/field_type/array/object/gate_result/field_type/object/diagnostic/field_type/object/detail"]},
"group#51c0771511260c3e7dd9d0b5b714f8bf95c4ac48836b770e7670f0d57d38ba65":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"outcome","source_fingerprint":"51c0771511260c3e7dd9d0b5b714f8bf95c4ac48836b770e7670f0d57d38ba65","unstructured":"no","targets":["state#/fields/records/field_type/array/object/gate_result/field_type/object/outcome"]},
"group#10a773cb96272715fb62c8dd99379a3c89c5f0f21f032dff9354a76606bd7f8c":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"10a773cb96272715fb62c8dd99379a3c89c5f0f21f032dff9354a76606bd7f8c","unstructured":"no","targets":["state#/fields/records/field_type/array/object/gate_result/field_type/object/rule_revision"]},
"group#6b3b76da4981ddaf7ee6003299b2127bd578d7f67993c8a1fba0cca32205c5fa":{"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"container","source_fingerprint":"6b3b76da4981ddaf7ee6003299b2127bd578d7f67993c8a1fba0cca32205c5fa","unstructured":"yes","targets":["state#/fields/records/field_type/array/object/openflow_binding"]},
"group#30bde7c3637d1ce5278263d672db0955c364752880483ec4d774c9bbf8b10ec1":{"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"30bde7c3637d1ce5278263d672db0955c364752880483ec4d774c9bbf8b10ec1","unstructured":"yes","targets":["state#/fields/records/field_type/array/object/openflow_binding/field_type/object/binding_id"]},
"group#580c3513ab8d62511972d272ef69a15e93b0fe34381be20f4348454074b1ae51":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"580c3513ab8d62511972d272ef69a15e93b0fe34381be20f4348454074b1ae51","unstructured":"yes","targets":["state#/fields/records/field_type/array/object/openflow_binding/field_type/object/method_key"]},
"group#df87089f92cd728a7184361064f39d3ce4f174182e73d7da39dce8a6f398346b":{"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"df87089f92cd728a7184361064f39d3ce4f174182e73d7da39dce8a6f398346b","unstructured":"unresolved","targets":["state#/fields/records/field_type/array/object/openflow_binding/field_type/object/network_tag_id"]},
"group#3efae84db1eaac3d09c77c602e717bf11b9e08ab8af9ca346bce742788751764":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"3efae84db1eaac3d09c77c602e717bf11b9e08ab8af9ca346bce742788751764","unstructured":"yes","targets":["state#/fields/records/field_type/array/object/openflow_binding/field_type/object/plugin_id"]},
"group#35a69f9d4491265e5d9f2dc2a10d9dc4b63ca6dc7360df9b3c0ac6f365d697f2":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"35a69f9d4491265e5d9f2dc2a10d9dc4b63ca6dc7360df9b3c0ac6f365d697f2","unstructured":"no","targets":["state#/fields/records/field_type/array/object/openflow_binding/field_type/object/revision"]},
"group#fce3efdfc255114315f1ba3ad9415613924704885423c00e9d0268643e562ff2":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"evidence","source_fingerprint":"fce3efdfc255114315f1ba3ad9415613924704885423c00e9d0268643e562ff2","unstructured":"yes","targets":["state#/fields/records/field_type/array/object/openflow_binding/field_type/object/schema_hash"]},
"group#b29ecb0c13fae162a65eadc697818b3f3f8e21a616f78d959114a646b3ad48d8":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"b29ecb0c13fae162a65eadc697818b3f3f8e21a616f78d959114a646b3ad48d8","unstructured":"yes","targets":["state#/fields/records/field_type/array/object/operation_ref"]},
"group#69b3e86fc9105af6224ab0af9caa225c2d84608139d34799b222a80ac9237c5c":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"evidence","source_fingerprint":"69b3e86fc9105af6224ab0af9caa225c2d84608139d34799b222a80ac9237c5c","unstructured":"yes","targets":["state#/fields/records/field_type/array/object/operation_ref/field_type/object/catalog_hash"]},
"group#5ac937c062e831d3ba4c14fe87dda4cd56f8d7865b89d08816f9b7f2a2f4b808":{"direct_pii":"unresolved","domain":"software","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"action","source_fingerprint":"5ac937c062e831d3ba4c14fe87dda4cd56f8d7865b89d08816f9b7f2a2f4b808","unstructured":"yes","targets":["state#/fields/records/field_type/array/object/operation_ref/field_type/object/method_key"]},
"group#621f61cafc5a68aded23acf5c4b842fc03efe4998d2831d174ea6a06bc1a572b":{"direct_pii":"unresolved","domain":"software","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"621f61cafc5a68aded23acf5c4b842fc03efe4998d2831d174ea6a06bc1a572b","unstructured":"yes","targets":["state#/fields/records/field_type/array/object/operation_ref/field_type/object/plugin_id"]},
"group#3df29eead9c9a112c655ac3be0bdbea0a0e51568cb15c0e9072974043d76c263":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"3df29eead9c9a112c655ac3be0bdbea0a0e51568cb15c0e9072974043d76c263","unstructured":"yes","targets":["state#/fields/records/field_type/array/object/operation_ref/field_type/object/required_capability"]},
"group#df7a3304fd43d9e81f96cfd1c4476c95137363da269f434d2d55a0e8abe9dcb8":{"direct_pii":"unresolved","domain":"software","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"evidence","source_fingerprint":"df7a3304fd43d9e81f96cfd1c4476c95137363da269f434d2d55a0e8abe9dcb8","unstructured":"yes","targets":["state#/fields/records/field_type/array/object/operation_ref/field_type/object/schema_hash"]},
"group#e98d41e6899a3e36bbb7e191336b12fe978cecb3e6ede55889f62896ff3b6fff":{"direct_pii":"no","domain":"software","evidence":[{"chunk_id":"chk_ver_8a7c1cd4af7964e33b9b6e46_structured-v3_21","chunk_sha256":"21c4c28f63df28a19eea90d1eb65a1e78fc3ff3632cfe1e0d3c44cdbb584f416","source_sha256":"5b8f6f9b8117bb42ad8466d11d1695f0be9cc31350c2a3aea770614d96d70d3f","source_uri":"https://raw.githubusercontent.com/oscal-compass/compliance-trestle/ebd4da3f4758b74f4536c2b6e176a2740c573cf1/release-schemas/oscal_mapping_schema.json","version_id":"ver_8a7c1cd4af7964e33b9b6e46"}],"evidence_sufficient":"yes","linkable_pii":"no","model":"jev-1.16.0","proprietary_ip":"no","restricted":"no","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"no","semantic_role":"unresolved","source_fingerprint":"e98d41e6899a3e36bbb7e191336b12fe978cecb3e6ede55889f62896ff3b6fff","unstructured":"yes","targets":["state#/fields/records/field_type/array/object/operation_ref/field_type/object/schema_version"]},
"group#e688992eb23b9af34f66fa8b74034ab72059abad04d9b4334db299569a54d582":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"e688992eb23b9af34f66fa8b74034ab72059abad04d9b4334db299569a54d582","unstructured":"yes","targets":["state#/fields/records/field_type/array/object/operation_ref/field_type/object/subid"]},
"group#8dbb2315b8fa6c0e12f9df63e6acd597fa9007cb7e904d50c4df7e99cc337e7f":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"8dbb2315b8fa6c0e12f9df63e6acd597fa9007cb7e904d50c4df7e99cc337e7f","unstructured":"yes","targets":["state#/fields/records/field_type/array/object/operation_ref/field_type/object/transport_name"]},
"group#215f5659df778647303654b1398c02cd8e720f09cbd3fb593880c49b439f6932":{"direct_pii":"unresolved","domain":"privacy_compliance","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"215f5659df778647303654b1398c02cd8e720f09cbd3fb593880c49b439f6932","unstructured":"yes","targets":["state#/fields/records/field_type/array/object/policy_owner_id"]},
"group#2102ef766909ec8f211eb8be7b526550d238d7811ecd71a40afe133f3687a96d":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"policy","source_fingerprint":"2102ef766909ec8f211eb8be7b526550d238d7811ecd71a40afe133f3687a96d","unstructured":"no","targets":["state#/fields/records/field_type/array/object/policy_revision"]},
"group#92a4fdf589c0e3dee314ecbfe713f38cc683855c6ef52b15a43614349a1a0464":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"92a4fdf589c0e3dee314ecbfe713f38cc683855c6ef52b15a43614349a1a0464","unstructured":"unresolved","targets":["state#/fields/records/field_type/array/object/resolved_tag"]},
"group#4b77657f9ba8c59568d2f2eeb65cb9970378d2e9b8a6ccfedab5ab7baabbbb6b":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"4b77657f9ba8c59568d2f2eeb65cb9970378d2e9b8a6ccfedab5ab7baabbbb6b","unstructured":"yes","targets":["state#/fields/records/field_type/array/object/resolved_tag/field_type/object/name"]},
"group#9ced48290070ced9ec3124d71b923e61643e0cd494b45d5269db92842ecd4736":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"9ced48290070ced9ec3124d71b923e61643e0cd494b45d5269db92842ecd4736","unstructured":"no","targets":["state#/fields/records/field_type/array/object/resolved_tag/field_type/object/revision"]},
"group#a10b92737c6eb217bb995682b6b1e0d407254a1181b60204ae0cc10457116d65":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"a10b92737c6eb217bb995682b6b1e0d407254a1181b60204ae0cc10457116d65","unstructured":"no","targets":["state#/fields/records/field_type/array/object/resolved_tag/field_type/object/tag_id"]},
"group#f2430e4349a2045f5ca822d3629352f199e2b6124f6d52ae04cd3ecb1e3128ef":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"configuration","source_fingerprint":"f2430e4349a2045f5ca822d3629352f199e2b6124f6d52ae04cd3ecb1e3128ef","unstructured":"no","targets":["state#/fields/records/field_type/array/object/shadow_mode"]},
"group#dfbb638c4f9c9d305125335eb14d7c561cf437879517af72ed3ac8e04406eb69":{"direct_pii":"unresolved","domain":"identity_access","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"identity","source_fingerprint":"dfbb638c4f9c9d305125335eb14d7c561cf437879517af72ed3ac8e04406eb69","unstructured":"yes","targets":["state#/fields/records/field_type/array/object/verified_identity"]},
"group#810954af1a44765bdfe13d0dfd4140031a5eb5979231c78f588930d7b34ab2bb":{"direct_pii":"unresolved","domain":"identity_access","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"810954af1a44765bdfe13d0dfd4140031a5eb5979231c78f588930d7b34ab2bb","unstructured":"yes","targets":["state#/fields/records/field_type/array/object/verified_identity/field_type/object/capabilities"]},
"group#7243cb228eaea088f828202addf9040cb1c65435dc057a9b86d7f1657404317e":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"7243cb228eaea088f828202addf9040cb1c65435dc057a9b86d7f1657404317e","unstructured":"yes","targets":["state#/fields/records/field_type/array/object/verified_identity/field_type/object/capabilities/field_type/array"]},
"group#11c89c27cb7eb69c8abb7677f6728d41904f884f0cd6c409f478219e2741b559":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"container","source_fingerprint":"11c89c27cb7eb69c8abb7677f6728d41904f884f0cd6c409f478219e2741b559","unstructured":"yes","targets":["state#/fields/records/field_type/array/object/verified_identity/field_type/object/container"]},
"group#5252eff47efab72281b8ed4b515835997f7a84e3f7f897d44aaa020aa2ecdd3e":{"direct_pii":"unresolved","domain":"identity_access","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"5252eff47efab72281b8ed4b515835997f7a84e3f7f897d44aaa020aa2ecdd3e","unstructured":"yes","targets":["state#/fields/records/field_type/array/object/verified_identity/field_type/object/owner_id"]},
"group#6b931a09d372773d89e998dad62a179ff122770d74990ffcbbce86eb71e24bf4":{"direct_pii":"unresolved","domain":"identity_access","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"yes","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"6b931a09d372773d89e998dad62a179ff122770d74990ffcbbce86eb71e24bf4","unstructured":"yes","targets":["state#/fields/records/field_type/array/object/verified_identity/field_type/object/principal_id"]},
"group#fff67358a9f7757c58e7584095c9610eb241183bd64b837d1e7b8beb70b00090":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"fff67358a9f7757c58e7584095c9610eb241183bd64b837d1e7b8beb70b00090","unstructured":"yes","targets":["state#/fields/records/field_type/array/object/verified_identity/field_type/object/project_scope"]},
"group#e2a791e9be5cf90acf9213f916c0262be77a1dd49ced6d084393ee1368894f8c":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"e2a791e9be5cf90acf9213f916c0262be77a1dd49ced6d084393ee1368894f8c","unstructured":"yes","targets":["state#/fields/records/field_type/array/object/verified_identity/field_type/object/session_id"]},
"group#6ae874a87fc6330f4d6f7b487f8d3e4aefa6565558bb7d16be26ea51c7061563":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"6ae874a87fc6330f4d6f7b487f8d3e4aefa6565558bb7d16be26ea51c7061563","unstructured":"no","targets":["state#/fields/revision"]},
"group#dfd6a68c9336eee7779dade8c62aa1369d14033a61dd24433dcc7c4335186066":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"container","source_fingerprint":"dfd6a68c9336eee7779dade8c62aa1369d14033a61dd24433dcc7c4335186066","unstructured":"yes","targets":["method_input:get_decision#/methods/get_decision/args"]},
"group#a0850d0d5e0576b2675bbad53304a1f23cf589fbb82c38a9c5cb0b5f97431e78":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"a0850d0d5e0576b2675bbad53304a1f23cf589fbb82c38a9c5cb0b5f97431e78","unstructured":"no","targets":["method_input:get_decision#/methods/get_decision/args/additionalProperties"]},
"group#93696fdc0490b749534e4f5ffa38330477177f6356983100d91597527324e5b0":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"93696fdc0490b749534e4f5ffa38330477177f6356983100d91597527324e5b0","unstructured":"yes","targets":["method_input:get_decision#/methods/get_decision/args/properties/decision_id"]},
"group#4e86c5684194c4d5f91e4420b4a66da6c206aeff7eae1447e1b39725a15c7dfe":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"container","source_fingerprint":"4e86c5684194c4d5f91e4420b4a66da6c206aeff7eae1447e1b39725a15c7dfe","unstructured":"yes","targets":["method_result:get_decision#/methods/get_decision/returns"]},
"group#4634f124b171d18244395310514147ca867f28d699915ea45af5c87749a1848b":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"reference","source_fingerprint":"4634f124b171d18244395310514147ca867f28d699915ea45af5c87749a1848b","unstructured":"no","targets":["method_result:get_decision#/methods/get_decision/returns/$defs/CanonicalMappingRef","method_result:list_decisions#/methods/list_decisions/returns/$defs/CanonicalMappingRef","method_result:record_shadow_decision#/methods/record_shadow_decision/returns/$defs/CanonicalMappingRef"]},
"group#9da3f2f52d7b75e2b5f243867a5d60dd7eb61fc765e829a3bbc9d4c22148b601":{"direct_pii":"unresolved","domain":"software","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"9da3f2f52d7b75e2b5f243867a5d60dd7eb61fc765e829a3bbc9d4c22148b601","unstructured":"no","targets":["method_result:get_decision#/methods/get_decision/returns/$defs/CanonicalMappingRef/additionalProperties","method_result:list_decisions#/methods/list_decisions/returns/$defs/CanonicalMappingRef/additionalProperties","method_result:record_shadow_decision#/methods/record_shadow_decision/returns/$defs/CanonicalMappingRef/additionalProperties"]},
"group#d5090d9b7093eed0110af788453cdce099be9d50968e1df8526de0ff270abcc1":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"d5090d9b7093eed0110af788453cdce099be9d50968e1df8526de0ff270abcc1","unstructured":"unresolved","targets":["method_result:get_decision#/methods/get_decision/returns/$defs/CanonicalMappingRef/properties/direction","method_result:list_decisions#/methods/list_decisions/returns/$defs/CanonicalMappingRef/properties/direction","method_result:record_shadow_decision#/methods/record_shadow_decision/returns/$defs/CanonicalMappingRef/properties/direction"]},
"group#6ec20c2ec2c146e43793f941bcfb0ad37fcb42c863df5ebe54de8d2dbcc6ae12":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"6ec20c2ec2c146e43793f941bcfb0ad37fcb42c863df5ebe54de8d2dbcc6ae12","unstructured":"yes","targets":["method_result:get_decision#/methods/get_decision/returns/$defs/CanonicalMappingRef/properties/generation","method_result:list_decisions#/methods/list_decisions/returns/$defs/CanonicalMappingRef/properties/generation","method_result:record_shadow_decision#/methods/record_shadow_decision/returns/$defs/CanonicalMappingRef/properties/generation"]},
"group#dc515c7690633bf446ee73fcaa10f32dd32bea3248262f17ade5593a819a9586":{"direct_pii":"no","domain":"unresolved","evidence":[{"chunk_id":"chk_ver_8a7c1cd4af7964e33b9b6e46_structured-v3_27","chunk_sha256":"769b89b14721853ec038c8d4a51ddd79c072aece3013b7d59ed47857f3a4c32a","source_sha256":"5b8f6f9b8117bb42ad8466d11d1695f0be9cc31350c2a3aea770614d96d70d3f","source_uri":"https://raw.githubusercontent.com/oscal-compass/compliance-trestle/ebd4da3f4758b74f4536c2b6e176a2740c573cf1/release-schemas/oscal_mapping_schema.json","version_id":"ver_8a7c1cd4af7964e33b9b6e46"}],"evidence_sufficient":"yes","linkable_pii":"no","model":"jev-1.16.0","proprietary_ip":"no","restricted":"no","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"no","semantic_role":"unresolved","source_fingerprint":"dc515c7690633bf446ee73fcaa10f32dd32bea3248262f17ade5593a819a9586","unstructured":"yes","targets":["method_result:get_decision#/methods/get_decision/returns/$defs/CanonicalMappingRef/properties/mapping_id","method_result:list_decisions#/methods/list_decisions/returns/$defs/CanonicalMappingRef/properties/mapping_id","method_result:record_shadow_decision#/methods/record_shadow_decision/returns/$defs/CanonicalMappingRef/properties/mapping_id"]},
"group#9b54247a4b947a96c5bd4acd7d61b4534edd54636ad43d51d81f47a163d727fd":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"9b54247a4b947a96c5bd4acd7d61b4534edd54636ad43d51d81f47a163d727fd","unstructured":"no","targets":["method_result:get_decision#/methods/get_decision/returns/$defs/CanonicalMappingRef/properties/resolved","method_result:list_decisions#/methods/list_decisions/returns/$defs/CanonicalMappingRef/properties/resolved","method_result:record_shadow_decision#/methods/record_shadow_decision/returns/$defs/CanonicalMappingRef/properties/resolved"]},
"group#27af7beec03ce63a88d7c358ebf3a05b4243924f0b2ce6b6781e80d34065e72f":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"27af7beec03ce63a88d7c358ebf3a05b4243924f0b2ce6b6781e80d34065e72f","unstructured":"yes","targets":["method_result:get_decision#/methods/get_decision/returns/$defs/CanonicalMappingRef/properties/source","method_result:list_decisions#/methods/list_decisions/returns/$defs/CanonicalMappingRef/properties/source","method_result:record_shadow_decision#/methods/record_shadow_decision/returns/$defs/CanonicalMappingRef/properties/source"]},
"group#2fd3c35a5db5b26e60247329f2115a90d94c1da01cbe2ff5ef0a927f30e2de66":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"reference","source_fingerprint":"2fd3c35a5db5b26e60247329f2115a90d94c1da01cbe2ff5ef0a927f30e2de66","unstructured":"yes","targets":["method_result:get_decision#/methods/get_decision/returns/$defs/CanonicalMappingRef/properties/source_ref","method_result:list_decisions#/methods/list_decisions/returns/$defs/CanonicalMappingRef/properties/source_ref","method_result:record_shadow_decision#/methods/record_shadow_decision/returns/$defs/CanonicalMappingRef/properties/source_ref"]},
"group#492e8eeaf1fd0a5e3ba21e8ac3b395d6778d6e6fe2fcdec4c9b019e16773e135":{"direct_pii":"unresolved","domain":"audit","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"evidence","source_fingerprint":"492e8eeaf1fd0a5e3ba21e8ac3b395d6778d6e6fe2fcdec4c9b019e16773e135","unstructured":"yes","targets":["method_result:get_decision#/methods/get_decision/returns/$defs/CanonicalMappingRef/properties/source_sha256","method_result:list_decisions#/methods/list_decisions/returns/$defs/CanonicalMappingRef/properties/source_sha256","method_result:record_shadow_decision#/methods/record_shadow_decision/returns/$defs/CanonicalMappingRef/properties/source_sha256"]},
"group#2a06546d252144dfd02195696e66fc6f55a37134bdd3b4b8e0772598efea6144":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"2a06546d252144dfd02195696e66fc6f55a37134bdd3b4b8e0772598efea6144","unstructured":"yes","targets":["method_result:get_decision#/methods/get_decision/returns/$defs/CanonicalMappingRef/properties/subid","method_result:list_decisions#/methods/list_decisions/returns/$defs/CanonicalMappingRef/properties/subid","method_result:record_shadow_decision#/methods/record_shadow_decision/returns/$defs/CanonicalMappingRef/properties/subid"]},
"group#f5ef7ae26a9a577a3281030a548e0cb5afea6eedfd6c35a57460d453d0b83ca0":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"f5ef7ae26a9a577a3281030a548e0cb5afea6eedfd6c35a57460d453d0b83ca0","unstructured":"yes","targets":["method_input:record_shadow_decision#/methods/record_shadow_decision/args/$defs/ClassificationOrigin","method_result:get_decision#/methods/get_decision/returns/$defs/ClassificationOrigin","method_result:list_decisions#/methods/list_decisions/returns/$defs/ClassificationOrigin","method_result:record_shadow_decision#/methods/record_shadow_decision/returns/$defs/ClassificationOrigin"]},
"group#17a07a8c4d6055b486ed42e59e0c5f4c6f1791493bb7cca595ca5bfa485ce841":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"17a07a8c4d6055b486ed42e59e0c5f4c6f1791493bb7cca595ca5bfa485ce841","unstructured":"unresolved","targets":["method_input:record_shadow_decision#/methods/record_shadow_decision/args/$defs/ClassificationProposal","method_result:get_decision#/methods/get_decision/returns/$defs/ClassificationProposal","method_result:list_decisions#/methods/list_decisions/returns/$defs/ClassificationProposal","method_result:record_shadow_decision#/methods/record_shadow_decision/returns/$defs/ClassificationProposal"]},
"group#b7dfd30fcdcea888d48361bb24d35173054272b9fea0e5105bcc146eee9e10f7":{"direct_pii":"unresolved","domain":"software","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"container","source_fingerprint":"b7dfd30fcdcea888d48361bb24d35173054272b9fea0e5105bcc146eee9e10f7","unstructured":"no","targets":["method_input:record_shadow_decision#/methods/record_shadow_decision/args/$defs/ClassificationProposal/additionalProperties","method_result:get_decision#/methods/get_decision/returns/$defs/ClassificationProposal/additionalProperties","method_result:list_decisions#/methods/list_decisions/returns/$defs/ClassificationProposal/additionalProperties","method_result:record_shadow_decision#/methods/record_shadow_decision/returns/$defs/ClassificationProposal/additionalProperties"]},
"group#d90ea8f5caa47873aa6850db3575429b10616389d111cfcc6770b5391e1cc75a":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"container","source_fingerprint":"d90ea8f5caa47873aa6850db3575429b10616389d111cfcc6770b5391e1cc75a","unstructured":"no","targets":["method_result:get_decision#/methods/get_decision/returns/$defs/DecisionRecord","method_result:list_decisions#/methods/list_decisions/returns/$defs/DecisionRecord","method_result:record_shadow_decision#/methods/record_shadow_decision/returns/$defs/DecisionRecord"]},
"group#ad666b55fc44cc9155747bec2b84b1e054de48d671e56b33f44a069e145a21de":{"direct_pii":"unresolved","domain":"software","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"container","source_fingerprint":"ad666b55fc44cc9155747bec2b84b1e054de48d671e56b33f44a069e145a21de","unstructured":"no","targets":["method_result:get_decision#/methods/get_decision/returns/$defs/DecisionRecord/additionalProperties","method_result:list_decisions#/methods/list_decisions/returns/$defs/DecisionRecord/additionalProperties","method_result:record_shadow_decision#/methods/record_shadow_decision/returns/$defs/DecisionRecord/additionalProperties"]},
"group#b69184a703b69c69b6f1ebb13ab1849b3ae1eafcf0c858830b3a437217945d08":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"b69184a703b69c69b6f1ebb13ab1849b3ae1eafcf0c858830b3a437217945d08","unstructured":"unresolved","targets":["method_result:get_decision#/methods/get_decision/returns/$defs/DecisionRecord/properties/canonical_mappings/items","method_result:list_decisions#/methods/list_decisions/returns/$defs/DecisionRecord/properties/canonical_mappings/items","method_result:record_shadow_decision#/methods/record_shadow_decision/returns/$defs/DecisionRecord/properties/canonical_mappings/items"]},
"group#eae7edf879f1ff9728c5fa11a4db7da5db40ca060dd5ee298c6464462430344e":{"direct_pii":"unresolved","domain":"software","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"eae7edf879f1ff9728c5fa11a4db7da5db40ca060dd5ee298c6464462430344e","unstructured":"unresolved","targets":["method_result:get_decision#/methods/get_decision/returns/$defs/DecisionRecord/properties/classification_proposal/anyOf/0","method_result:list_decisions#/methods/list_decisions/returns/$defs/DecisionRecord/properties/classification_proposal/anyOf/0","method_result:record_shadow_decision#/methods/record_shadow_decision/returns/$defs/DecisionRecord/properties/classification_proposal/anyOf/0"]},
"group#ba6d3d483f48e4e444857507e3f7d27eb8a8ecfcfebefd6933400ea1215a1c04":{"direct_pii":"unresolved","domain":"software","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"ba6d3d483f48e4e444857507e3f7d27eb8a8ecfcfebefd6933400ea1215a1c04","unstructured":"no","targets":["method_result:get_decision#/methods/get_decision/returns/$defs/DecisionRecord/properties/classification_proposal/anyOf/1","method_result:list_decisions#/methods/list_decisions/returns/$defs/DecisionRecord/properties/classification_proposal/anyOf/1","method_result:record_shadow_decision#/methods/record_shadow_decision/returns/$defs/DecisionRecord/properties/classification_proposal/anyOf/1"]},
"group#16e9049d1d1f3490f374bfbcfe8c2d482dd4bb643965021795b1d45aef59fbd3":{"direct_pii":"unresolved","domain":"software","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"reference","source_fingerprint":"16e9049d1d1f3490f374bfbcfe8c2d482dd4bb643965021795b1d45aef59fbd3","unstructured":"no","targets":["method_result:get_decision#/methods/get_decision/returns/$defs/DecisionRecord/properties/execution_ref/anyOf/0","method_result:list_decisions#/methods/list_decisions/returns/$defs/DecisionRecord/properties/execution_ref/anyOf/0","method_result:record_shadow_decision#/methods/record_shadow_decision/returns/$defs/DecisionRecord/properties/execution_ref/anyOf/0"]},
"group#83f8adbbc013c0eefdc21eb03d109df5e8844f1b1f4624d63d2ab7c7704d286f":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"83f8adbbc013c0eefdc21eb03d109df5e8844f1b1f4624d63d2ab7c7704d286f","unstructured":"no","targets":["method_result:get_decision#/methods/get_decision/returns/$defs/DecisionRecord/properties/execution_ref/anyOf/1","method_result:list_decisions#/methods/list_decisions/returns/$defs/DecisionRecord/properties/execution_ref/anyOf/1","method_result:record_shadow_decision#/methods/record_shadow_decision/returns/$defs/DecisionRecord/properties/execution_ref/anyOf/1"]},
"group#7dea0f5779c72f713185387943e9903c63f419b076619a52a701adf74c1a9488":{"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"reference","source_fingerprint":"7dea0f5779c72f713185387943e9903c63f419b076619a52a701adf74c1a9488","unstructured":"unresolved","targets":["method_result:get_decision#/methods/get_decision/returns/$defs/DecisionRecord/properties/openflow_binding/anyOf/0","method_result:list_decisions#/methods/list_decisions/returns/$defs/DecisionRecord/properties/openflow_binding/anyOf/0","method_result:record_shadow_decision#/methods/record_shadow_decision/returns/$defs/DecisionRecord/properties/openflow_binding/anyOf/0"]},
"group#70269dcfffc93a1721c7f1a2e22d90d4f9fbb452d5e9a49575d0f34bda0be459":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"70269dcfffc93a1721c7f1a2e22d90d4f9fbb452d5e9a49575d0f34bda0be459","unstructured":"no","targets":["method_result:get_decision#/methods/get_decision/returns/$defs/DecisionRecord/properties/openflow_binding/anyOf/1","method_result:list_decisions#/methods/list_decisions/returns/$defs/DecisionRecord/properties/openflow_binding/anyOf/1","method_result:record_shadow_decision#/methods/record_shadow_decision/returns/$defs/DecisionRecord/properties/openflow_binding/anyOf/1"]},
"group#b64ec3e1a0d0570bf5bdd05fb18d5e3e8a9817c6d669116f643c0ca05bb191c3":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"reference","source_fingerprint":"b64ec3e1a0d0570bf5bdd05fb18d5e3e8a9817c6d669116f643c0ca05bb191c3","unstructured":"unresolved","targets":["method_result:get_decision#/methods/get_decision/returns/$defs/DecisionRecord/properties/resolved_tag/anyOf/0","method_result:list_decisions#/methods/list_decisions/returns/$defs/DecisionRecord/properties/resolved_tag/anyOf/0","method_result:record_shadow_decision#/methods/record_shadow_decision/returns/$defs/DecisionRecord/properties/resolved_tag/anyOf/0"]},
"group#51ae1645c60e44a57d05bbd04ce5849bb59ebd9d34c8e7f0c6679d52cfcd4b5d":{"direct_pii":"unresolved","domain":"software","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"51ae1645c60e44a57d05bbd04ce5849bb59ebd9d34c8e7f0c6679d52cfcd4b5d","unstructured":"no","targets":["method_result:get_decision#/methods/get_decision/returns/$defs/DecisionRecord/properties/resolved_tag/anyOf/1","method_result:list_decisions#/methods/list_decisions/returns/$defs/DecisionRecord/properties/resolved_tag/anyOf/1","method_result:record_shadow_decision#/methods/record_shadow_decision/returns/$defs/DecisionRecord/properties/resolved_tag/anyOf/1"]},
"group#e8c25eff2a9310ca3661ffa5174d1c4e1bf76f59014507cbb983c224ebaa4d39":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"reference","source_fingerprint":"e8c25eff2a9310ca3661ffa5174d1c4e1bf76f59014507cbb983c224ebaa4d39","unstructured":"unresolved","targets":["method_result:get_decision#/methods/get_decision/returns/$defs/ExecutionReference","method_result:list_decisions#/methods/list_decisions/returns/$defs/ExecutionReference","method_result:record_shadow_decision#/methods/record_shadow_decision/returns/$defs/ExecutionReference"]},
"group#9906e737f6be0189c016a06aa4960161e0479fc2b92960bbd986a2208dd5f3c2":{"direct_pii":"unresolved","domain":"software","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"container","source_fingerprint":"9906e737f6be0189c016a06aa4960161e0479fc2b92960bbd986a2208dd5f3c2","unstructured":"no","targets":["method_result:get_decision#/methods/get_decision/returns/$defs/ExecutionReference/additionalProperties","method_result:list_decisions#/methods/list_decisions/returns/$defs/ExecutionReference/additionalProperties","method_result:record_shadow_decision#/methods/record_shadow_decision/returns/$defs/ExecutionReference/additionalProperties"]},
"group#796c16a5e059171eadf4e4146edd90abb80c6e47d88dd89d39a2f44adfc9a546":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"796c16a5e059171eadf4e4146edd90abb80c6e47d88dd89d39a2f44adfc9a546","unstructured":"unresolved","targets":["method_result:get_decision#/methods/get_decision/returns/$defs/GateDiagnostic","method_result:list_decisions#/methods/list_decisions/returns/$defs/GateDiagnostic","method_result:record_shadow_decision#/methods/record_shadow_decision/returns/$defs/GateDiagnostic"]},
"group#6e9d38dace10170a3fd34c6fb5c1b98ae76710cb1faf9db43390363f3fd74b49":{"direct_pii":"unresolved","domain":"software","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"container","source_fingerprint":"6e9d38dace10170a3fd34c6fb5c1b98ae76710cb1faf9db43390363f3fd74b49","unstructured":"no","targets":["method_result:get_decision#/methods/get_decision/returns/$defs/GateDiagnostic/additionalProperties","method_result:list_decisions#/methods/list_decisions/returns/$defs/GateDiagnostic/additionalProperties","method_result:record_shadow_decision#/methods/record_shadow_decision/returns/$defs/GateDiagnostic/additionalProperties"]},
"group#b1720d2595bc1df70029492ddf7b1e9d6f7b0f5a13c5160d5c486dffd673aec1":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"outcome","source_fingerprint":"b1720d2595bc1df70029492ddf7b1e9d6f7b0f5a13c5160d5c486dffd673aec1","unstructured":"yes","targets":["method_result:get_decision#/methods/get_decision/returns/$defs/GateOutcome","method_result:list_decisions#/methods/list_decisions/returns/$defs/GateOutcome","method_result:record_shadow_decision#/methods/record_shadow_decision/returns/$defs/GateOutcome"]},
"group#24c6818d0d9d1938b1a84519c6bb8a038d57036a9134aaa74d2c602faee1c566":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"outcome","source_fingerprint":"24c6818d0d9d1938b1a84519c6bb8a038d57036a9134aaa74d2c602faee1c566","unstructured":"unresolved","targets":["method_result:get_decision#/methods/get_decision/returns/$defs/GateResult","method_result:list_decisions#/methods/list_decisions/returns/$defs/GateResult","method_result:record_shadow_decision#/methods/record_shadow_decision/returns/$defs/GateResult"]},
"group#c974614fcfc9ce5ff97ed6585f1d9b6fd8bed52a3b92cfedbc8e7b8f0013b3cb":{"direct_pii":"unresolved","domain":"software","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"container","source_fingerprint":"c974614fcfc9ce5ff97ed6585f1d9b6fd8bed52a3b92cfedbc8e7b8f0013b3cb","unstructured":"no","targets":["method_result:get_decision#/methods/get_decision/returns/$defs/GateResult/additionalProperties","method_result:list_decisions#/methods/list_decisions/returns/$defs/GateResult/additionalProperties","method_result:record_shadow_decision#/methods/record_shadow_decision/returns/$defs/GateResult/additionalProperties"]},
"group#cd5ce62e9f4866a040ecc03b4ae0b19884335f2f7d4c1a7cef8a59ae3205f377":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"cd5ce62e9f4866a040ecc03b4ae0b19884335f2f7d4c1a7cef8a59ae3205f377","unstructured":"unresolved","targets":["method_result:get_decision#/methods/get_decision/returns/$defs/GateResult/properties/diagnostic/anyOf/0","method_result:list_decisions#/methods/list_decisions/returns/$defs/GateResult/properties/diagnostic/anyOf/0","method_result:record_shadow_decision#/methods/record_shadow_decision/returns/$defs/GateResult/properties/diagnostic/anyOf/0"]},
"group#0b40afa025866eeb6a5b0f3a08a3b035b1fcd2374f673af16a4bf6f76e990741":{"direct_pii":"unresolved","domain":"software","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"0b40afa025866eeb6a5b0f3a08a3b035b1fcd2374f673af16a4bf6f76e990741","unstructured":"no","targets":["method_result:get_decision#/methods/get_decision/returns/$defs/GateResult/properties/diagnostic/anyOf/1","method_result:list_decisions#/methods/list_decisions/returns/$defs/GateResult/properties/diagnostic/anyOf/1","method_result:record_shadow_decision#/methods/record_shadow_decision/returns/$defs/GateResult/properties/diagnostic/anyOf/1"]},
"group#0d70b50cbebb2e5c55999c1693fbb4885795aa7f03c9a19baecf46d9f53a2703":{"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"reference","source_fingerprint":"0d70b50cbebb2e5c55999c1693fbb4885795aa7f03c9a19baecf46d9f53a2703","unstructured":"no","targets":["method_result:get_decision#/methods/get_decision/returns/$defs/OpenFlowBindingRef","method_result:list_decisions#/methods/list_decisions/returns/$defs/OpenFlowBindingRef","method_result:record_shadow_decision#/methods/record_shadow_decision/returns/$defs/OpenFlowBindingRef"]},
"group#5716d6c541acac2fad9b9fbc9a97758e9b09bef600df304cc94008ca8852165c":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"container","source_fingerprint":"5716d6c541acac2fad9b9fbc9a97758e9b09bef600df304cc94008ca8852165c","unstructured":"no","targets":["method_result:get_decision#/methods/get_decision/returns/$defs/OpenFlowBindingRef/additionalProperties","method_result:list_decisions#/methods/list_decisions/returns/$defs/OpenFlowBindingRef/additionalProperties","method_result:record_shadow_decision#/methods/record_shadow_decision/returns/$defs/OpenFlowBindingRef/additionalProperties"]},
"group#9a905936cc9cd5c944b4276e748748862ec7f29dfd86adad2929ee9bce13c3d5":{"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"9a905936cc9cd5c944b4276e748748862ec7f29dfd86adad2929ee9bce13c3d5","unstructured":"yes","targets":["method_result:get_decision#/methods/get_decision/returns/$defs/OpenFlowBindingRef/properties/binding_id","method_result:list_decisions#/methods/list_decisions/returns/$defs/OpenFlowBindingRef/properties/binding_id","method_result:record_shadow_decision#/methods/record_shadow_decision/returns/$defs/OpenFlowBindingRef/properties/binding_id"]},
"group#110ec98a418a1fa0fefab2212376f647dc1e94ab7f64577b7e07828ca76cf631":{"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"110ec98a418a1fa0fefab2212376f647dc1e94ab7f64577b7e07828ca76cf631","unstructured":"yes","targets":["method_result:get_decision#/methods/get_decision/returns/$defs/OpenFlowBindingRef/properties/method_key","method_result:list_decisions#/methods/list_decisions/returns/$defs/OpenFlowBindingRef/properties/method_key","method_result:record_shadow_decision#/methods/record_shadow_decision/returns/$defs/OpenFlowBindingRef/properties/method_key"]},
"group#00370525c7ad861d1e629d196d5dfcc14574e563673ea806456e715fd2823842":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"00370525c7ad861d1e629d196d5dfcc14574e563673ea806456e715fd2823842","unstructured":"yes","targets":["method_result:get_decision#/methods/get_decision/returns/$defs/OpenFlowBindingRef/properties/plugin_id","method_result:list_decisions#/methods/list_decisions/returns/$defs/OpenFlowBindingRef/properties/plugin_id","method_result:record_shadow_decision#/methods/record_shadow_decision/returns/$defs/OpenFlowBindingRef/properties/plugin_id"]},
"group#1a75f0f42483123a09d62895d67a424ed78c6344f3036d7b74118ff97e83a6c8":{"direct_pii":"unresolved","domain":"software","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"1a75f0f42483123a09d62895d67a424ed78c6344f3036d7b74118ff97e83a6c8","unstructured":"no","targets":["method_result:get_decision#/methods/get_decision/returns/$defs/OpenFlowBindingRef/properties/revision","method_result:list_decisions#/methods/list_decisions/returns/$defs/OpenFlowBindingRef/properties/revision","method_result:record_shadow_decision#/methods/record_shadow_decision/returns/$defs/OpenFlowBindingRef/properties/revision"]},
"group#9b7f9b79f2de11fd690e6717003ed83cca48f72ce8ad78add646e828f1bd015b":{"direct_pii":"unresolved","domain":"software","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"evidence","source_fingerprint":"9b7f9b79f2de11fd690e6717003ed83cca48f72ce8ad78add646e828f1bd015b","unstructured":"yes","targets":["method_result:get_decision#/methods/get_decision/returns/$defs/OpenFlowBindingRef/properties/schema_hash","method_result:list_decisions#/methods/list_decisions/returns/$defs/OpenFlowBindingRef/properties/schema_hash","method_result:record_shadow_decision#/methods/record_shadow_decision/returns/$defs/OpenFlowBindingRef/properties/schema_hash"]},
"group#d32261022cf8af6b47f419bd4aeabb6a416f709f93fd79eee6e46b12e71ea565":{"direct_pii":"unresolved","domain":"software","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"d32261022cf8af6b47f419bd4aeabb6a416f709f93fd79eee6e46b12e71ea565","unstructured":"unresolved","targets":["method_result:get_decision#/methods/get_decision/returns/$defs/ResolvedOperationRef","method_result:list_decisions#/methods/list_decisions/returns/$defs/ResolvedOperationRef","method_result:record_shadow_decision#/methods/record_shadow_decision/returns/$defs/ResolvedOperationRef"]},
"group#a37b64ad6f7607c776cc698deea82662e51754074dbe869afa5242a3e44591bc":{"direct_pii":"unresolved","domain":"software","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"a37b64ad6f7607c776cc698deea82662e51754074dbe869afa5242a3e44591bc","unstructured":"no","targets":["method_result:get_decision#/methods/get_decision/returns/$defs/ResolvedOperationRef/additionalProperties","method_result:list_decisions#/methods/list_decisions/returns/$defs/ResolvedOperationRef/additionalProperties","method_result:record_shadow_decision#/methods/record_shadow_decision/returns/$defs/ResolvedOperationRef/additionalProperties"]},
"group#c5b9a13b142a02449f78e6194c21c47a1b2f560b30151434ef29c1c4431b7c04":{"direct_pii":"unresolved","domain":"software","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"c5b9a13b142a02449f78e6194c21c47a1b2f560b30151434ef29c1c4431b7c04","unstructured":"no","targets":["method_result:get_decision#/methods/get_decision/returns/$defs/ResolvedTagRef","method_result:list_decisions#/methods/list_decisions/returns/$defs/ResolvedTagRef","method_result:record_shadow_decision#/methods/record_shadow_decision/returns/$defs/ResolvedTagRef"]},
"group#ccd6c6ecb014b7a931151a750d9b603680c60fea8156363f02654d5cc1e40e16":{"direct_pii":"unresolved","domain":"software","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"container","source_fingerprint":"ccd6c6ecb014b7a931151a750d9b603680c60fea8156363f02654d5cc1e40e16","unstructured":"no","targets":["method_result:get_decision#/methods/get_decision/returns/$defs/ResolvedTagRef/additionalProperties","method_result:list_decisions#/methods/list_decisions/returns/$defs/ResolvedTagRef/additionalProperties","method_result:record_shadow_decision#/methods/record_shadow_decision/returns/$defs/ResolvedTagRef/additionalProperties"]},
"group#20bf0abce207610f6d9107b57e0f2814c87bec16bdfd56024b5db86925b75faa":{"direct_pii":"unresolved","domain":"software","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"20bf0abce207610f6d9107b57e0f2814c87bec16bdfd56024b5db86925b75faa","unstructured":"yes","targets":["method_result:get_decision#/methods/get_decision/returns/$defs/ResolvedTagRef/properties/name","method_result:list_decisions#/methods/list_decisions/returns/$defs/ResolvedTagRef/properties/name","method_result:record_shadow_decision#/methods/record_shadow_decision/returns/$defs/ResolvedTagRef/properties/name"]},
"group#1c85c68c3b76dfe47d90a4bd48c6de58e004efe1ca09cc24c2e557b8f6464d18":{"direct_pii":"unresolved","domain":"software","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"1c85c68c3b76dfe47d90a4bd48c6de58e004efe1ca09cc24c2e557b8f6464d18","unstructured":"no","targets":["method_result:get_decision#/methods/get_decision/returns/$defs/ResolvedTagRef/properties/revision","method_result:list_decisions#/methods/list_decisions/returns/$defs/ResolvedTagRef/properties/revision","method_result:record_shadow_decision#/methods/record_shadow_decision/returns/$defs/ResolvedTagRef/properties/revision"]},
"group#baf549737ce661b36f1789eb8f5c7fb2dc3a8960bcb4b1cb71a7deaf17dad8c6":{"direct_pii":"unresolved","domain":"software","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"identifier","source_fingerprint":"baf549737ce661b36f1789eb8f5c7fb2dc3a8960bcb4b1cb71a7deaf17dad8c6","unstructured":"no","targets":["method_result:get_decision#/methods/get_decision/returns/$defs/ResolvedTagRef/properties/tag_id","method_result:list_decisions#/methods/list_decisions/returns/$defs/ResolvedTagRef/properties/tag_id","method_result:record_shadow_decision#/methods/record_shadow_decision/returns/$defs/ResolvedTagRef/properties/tag_id"]},
"group#ce872ea44434a0a6b8b05665df0a79be50ec202cc051748ab290ae649c45089a":{"direct_pii":"unresolved","domain":"identity_access","evidence":[{"chunk_id":"chk_ver_2cce6fbde62d2997efd282ad_structured-v3_4","chunk_sha256":"375e19f7efd25d1203322ddc04fcb64980b66a5857debb30029d4d59d0fb1d33","source_sha256":"4f9e277a177adbcca9527612ce450a33dc6096773fa229d413d801d196c61985","source_uri":"https://raw.githubusercontent.com/oscal-compass/compliance-trestle/ebd4da3f4758b74f4536c2b6e176a2740c573cf1/release-schemas/oscal_assessment-results_schema.json","version_id":"ver_2cce6fbde62d2997efd282ad"}],"evidence_sufficient":"yes","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"no","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"no","semantic_role":"identity","source_fingerprint":"ce872ea44434a0a6b8b05665df0a79be50ec202cc051748ab290ae649c45089a","unstructured":"unresolved","targets":["method_result:get_decision#/methods/get_decision/returns/$defs/VerifiedCaller","method_result:list_decisions#/methods/list_decisions/returns/$defs/VerifiedCaller","method_result:record_shadow_decision#/methods/record_shadow_decision/returns/$defs/VerifiedCaller"]},
"group#34b616c0733970da3b772d8a588a6a33b55e92182f169eb010caed3aea4c3f9b":{"direct_pii":"unresolved","domain":"software","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"container","source_fingerprint":"34b616c0733970da3b772d8a588a6a33b55e92182f169eb010caed3aea4c3f9b","unstructured":"no","targets":["method_result:get_decision#/methods/get_decision/returns/$defs/VerifiedCaller/additionalProperties","method_result:list_decisions#/methods/list_decisions/returns/$defs/VerifiedCaller/additionalProperties","method_result:record_shadow_decision#/methods/record_shadow_decision/returns/$defs/VerifiedCaller/additionalProperties"]},
"group#7e5cf299a2b7955a51a4e132e13548f506ec23f81171aa4b5ca98edb7c05336d":{"direct_pii":"unresolved","domain":"identity_access","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"7e5cf299a2b7955a51a4e132e13548f506ec23f81171aa4b5ca98edb7c05336d","unstructured":"yes","targets":["method_result:get_decision#/methods/get_decision/returns/$defs/VerifiedCaller/properties/capabilities/items","method_result:list_decisions#/methods/list_decisions/returns/$defs/VerifiedCaller/properties/capabilities/items","method_result:record_shadow_decision#/methods/record_shadow_decision/returns/$defs/VerifiedCaller/properties/capabilities/items"]},
"group#287b8263dccc12e5fcd51a8b09fc3e49fbb58dd56880eadf91ffd33f58803eb6":{"direct_pii":"unresolved","domain":"software","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"287b8263dccc12e5fcd51a8b09fc3e49fbb58dd56880eadf91ffd33f58803eb6","unstructured":"no","targets":["method_result:get_decision#/methods/get_decision/returns/additionalProperties"]},
"group#e32d99c404a22f01fb9244d532f1cde52f6a93e0a7d5450e6f20930b048db8e6":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"e32d99c404a22f01fb9244d532f1cde52f6a93e0a7d5450e6f20930b048db8e6","unstructured":"unresolved","targets":["method_result:get_decision#/methods/get_decision/returns/properties/decision"]},
"group#79ad9437e5faeae3c11e155147a1740b52d9826babffc79ca528054b8e6acc4d":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"79ad9437e5faeae3c11e155147a1740b52d9826babffc79ca528054b8e6acc4d","unstructured":"yes","targets":["method_result:get_decision#/methods/get_decision/returns/properties/decision/anyOf/0"]},
"group#9323af04ca689e8a086048af527d8f09a1eb9965fb5383af00fed9b4f0f55431":{"direct_pii":"unresolved","domain":"software","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"9323af04ca689e8a086048af527d8f09a1eb9965fb5383af00fed9b4f0f55431","unstructured":"no","targets":["method_result:get_decision#/methods/get_decision/returns/properties/decision/anyOf/1"]},
"group#9d3b3e16eaba993b463dee3c5c8a58966265b629581daf1b7015023a4cd3a73a":{"direct_pii":"unresolved","domain":"software","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"container","source_fingerprint":"9d3b3e16eaba993b463dee3c5c8a58966265b629581daf1b7015023a4cd3a73a","unstructured":"no","targets":["method_input:list_decisions#/methods/list_decisions/args"]},
"group#f51daa977d1a326f8771c299e9d1e1f674d863fc06bdf6f6aea0a6d6c13496a8":{"direct_pii":"unresolved","domain":"software","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"f51daa977d1a326f8771c299e9d1e1f674d863fc06bdf6f6aea0a6d6c13496a8","unstructured":"no","targets":["method_input:list_decisions#/methods/list_decisions/args/additionalProperties"]},
"group#6bc281fe71924e7827b207eeb3c1dc73db550af67bc893633138e141983fc780":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"6bc281fe71924e7827b207eeb3c1dc73db550af67bc893633138e141983fc780","unstructured":"yes","targets":["method_input:list_decisions#/methods/list_decisions/args/properties/cursor"]},
"group#e052528c74e7a6b1b4595e0a2ed3c8c9d96013f746a90a40cfb87eefbf364d89":{"direct_pii":"unresolved","domain":"software","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"e052528c74e7a6b1b4595e0a2ed3c8c9d96013f746a90a40cfb87eefbf364d89","unstructured":"no","targets":["method_input:list_decisions#/methods/list_decisions/args/properties/limit"]},
"group#7a5a53e1ccbf8535905f48fb6714921e26d1b72c92e1ab094ae168fafe5a29be":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"container","source_fingerprint":"7a5a53e1ccbf8535905f48fb6714921e26d1b72c92e1ab094ae168fafe5a29be","unstructured":"unresolved","targets":["method_result:list_decisions#/methods/list_decisions/returns"]},
"group#851edcf628026508a1a7e69ced401e8d9a1a891e833366aad33b1154df7fe7cd":{"direct_pii":"unresolved","domain":"software","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"851edcf628026508a1a7e69ced401e8d9a1a891e833366aad33b1154df7fe7cd","unstructured":"no","targets":["method_result:list_decisions#/methods/list_decisions/returns/additionalProperties"]},
"group#d207bb7001e9f05234a63177decba4d5837d49d674461396113f181085adde7e":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"container","source_fingerprint":"d207bb7001e9f05234a63177decba4d5837d49d674461396113f181085adde7e","unstructured":"yes","targets":["method_result:list_decisions#/methods/list_decisions/returns/properties/decisions"]},
"group#facd88d7f4465452dd3b7c5dab81365120bef5f010d9b81fb6e66ae4fd1d763a":{"direct_pii":"unresolved","domain":"audit","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"facd88d7f4465452dd3b7c5dab81365120bef5f010d9b81fb6e66ae4fd1d763a","unstructured":"yes","targets":["method_result:list_decisions#/methods/list_decisions/returns/properties/decisions/items"]},
"group#a82342fecd0559b1adc1e99cba3f9f30feb9317b7a9d16ec23bba6280acef27e":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"a82342fecd0559b1adc1e99cba3f9f30feb9317b7a9d16ec23bba6280acef27e","unstructured":"yes","targets":["method_result:list_decisions#/methods/list_decisions/returns/properties/next_cursor"]},
"group#a8734e3533ea2c0f80cb7a475e78e89b18b6fcd5d1e34ee77c820b19bb6ea0fe":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"container","source_fingerprint":"a8734e3533ea2c0f80cb7a475e78e89b18b6fcd5d1e34ee77c820b19bb6ea0fe","unstructured":"unresolved","targets":["method_input:record_shadow_decision#/methods/record_shadow_decision/args"]},
"group#d1ccffccb6022aa80d457ba5b08bd3b13c6b44f86c06e2c077ffd81b62cc872a":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"d1ccffccb6022aa80d457ba5b08bd3b13c6b44f86c06e2c077ffd81b62cc872a","unstructured":"unresolved","targets":["method_input:record_shadow_decision#/methods/record_shadow_decision/args/$defs/CandidateOperation"]},
"group#e974ffa0baa14fc6c39655d7210c917c5082e54595b7dc243d058f86a9a629c6":{"direct_pii":"unresolved","domain":"software","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"container","source_fingerprint":"e974ffa0baa14fc6c39655d7210c917c5082e54595b7dc243d058f86a9a629c6","unstructured":"no","targets":["method_input:record_shadow_decision#/methods/record_shadow_decision/args/$defs/CandidateOperation/additionalProperties"]},
"group#53b82219dccb041918c0a791127a10e2c0392f4770da77d2a73da0c6deb476ce":{"direct_pii":"unresolved","domain":"software","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"53b82219dccb041918c0a791127a10e2c0392f4770da77d2a73da0c6deb476ce","unstructured":"no","targets":["method_input:record_shadow_decision#/methods/record_shadow_decision/args/additionalProperties"]},
"group#ee08edd8c3349498c8e35440ffd7a9d192f02eee5e6f603af1ac671bdbf9e343":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"ee08edd8c3349498c8e35440ffd7a9d192f02eee5e6f603af1ac671bdbf9e343","unstructured":"unresolved","targets":["method_input:record_shadow_decision#/methods/record_shadow_decision/args/properties/candidate"]},
"group#db9cd2bf0b0448c3b2c50527b9c27de7a75295416131742a8b2a27e66bae2678":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"db9cd2bf0b0448c3b2c50527b9c27de7a75295416131742a8b2a27e66bae2678","unstructured":"unresolved","targets":["method_input:record_shadow_decision#/methods/record_shadow_decision/args/properties/classification_proposal"]},
"group#d647b866b2576036089a5d8e3ca45f210955afe33abf0c81efc44b4a7a65af51":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"d647b866b2576036089a5d8e3ca45f210955afe33abf0c81efc44b4a7a65af51","unstructured":"yes","targets":["method_input:record_shadow_decision#/methods/record_shadow_decision/args/properties/classification_proposal/anyOf/0"]},
"group#cdfc7ac02fa52e018a76cd05f0e06af4932762fc285bb4cfe9b6ef71e94197e9":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"cdfc7ac02fa52e018a76cd05f0e06af4932762fc285bb4cfe9b6ef71e94197e9","unstructured":"no","targets":["method_input:record_shadow_decision#/methods/record_shadow_decision/args/properties/classification_proposal/anyOf/1"]},
"group#86646caa2c3683c7d4346c72a3d0fc5ecba44495d8f7841499960065159c580a":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"configuration","source_fingerprint":"86646caa2c3683c7d4346c72a3d0fc5ecba44495d8f7841499960065159c580a","unstructured":"no","targets":["method_input:record_shadow_decision#/methods/record_shadow_decision/args/properties/shadow_mode"]},
"group#44b01b7d20ce4d93009bc61c7c3178ef8a06a31cff7b542304e3e7a85b6172ca":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"container","source_fingerprint":"44b01b7d20ce4d93009bc61c7c3178ef8a06a31cff7b542304e3e7a85b6172ca","unstructured":"no","targets":["method_result:record_shadow_decision#/methods/record_shadow_decision/returns"]},
"group#5e9f5a3b6cb8c35ea2b764b7c1ce38d86549e29854c5284e055d49e72d7b3873":{"direct_pii":"unresolved","domain":"software","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"5e9f5a3b6cb8c35ea2b764b7c1ce38d86549e29854c5284e055d49e72d7b3873","unstructured":"no","targets":["method_result:record_shadow_decision#/methods/record_shadow_decision/returns/additionalProperties"]},
"group#42d2fb891639d7cf1b20af3617c172f9586778006e359626fdaa68c91c1b7794":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"42d2fb891639d7cf1b20af3617c172f9586778006e359626fdaa68c91c1b7794","unstructured":"yes","targets":["method_result:record_shadow_decision#/methods/record_shadow_decision/returns/properties/decision"]}
}"####,
    }
}
// End source-owned Jev field context.
