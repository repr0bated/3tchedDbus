//! Typed proposal, gate, and owner-scoped decision-record contracts.

use anyhow::{Result, ensure};
use schemars::JsonSchema;
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, BTreeSet};
use op_state_store::{PluginSchema, field_semantic_context::{FieldSemanticClassification, Judgment}};

use super::schema_tag_registry_methods::{
    CanonicalMappingRef, FieldClassificationTag, FieldTagSelector, MAX_ID_BYTES, MAX_PAGE_SIZE, MAX_TEXT_BYTES, OpenFlowBindingRef,
    PolicyRecord, PolicyRule, PolicySnapshot, ResolvedTagRef, SchemaTagAssociation, TagDisposition,
    validate_text,
};

#[derive(Debug, Clone, Serialize, Deserialize, JsonSchema, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct CandidateOperation {
    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":260,"context":"workflow_operation","ip":[20,980],"pii":[30,980]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"5364be7ac8c866b7b1d4dbdedfb09661b2ca9ec846d33f2907827a1fd3453aab","st":[57,760,3],"unstructured":"yes","semantic_type_hint":"resource_identifier"} */ pub plugin_id: String,
    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":340,"context":"workflow_operation","ip":[50,960],"pii":[30,970]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"action","source_fingerprint":"779b30d3aa252cbc5f9595d3804167833651af0d7f3d095d730b2f4d68f30542","st":[57,400,3],"unstructured":"yes","semantic_type_hint":"unknown"} */ pub method_key: String,
    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"software","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":310,"context":"code_schema","ip":[60,950],"pii":[50,960]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"evidence","source_fingerprint":"2b4bc69aa8f922573baacadf81f5bc1cee4176a98849f10fc16b4a2979b94e9e","st":[26,1000,3],"unstructured":"yes","semantic_type_hint":"hash_digest"} */ pub schema_hash: String,
}

impl CandidateOperation {
    pub fn validate(&self) -> Result<()> {
        validate_text(&self.plugin_id, "candidate plugin_id", MAX_ID_BYTES)?;
        validate_text(&self.method_key, "candidate method_key", MAX_ID_BYTES)?;
        validate_text(&self.schema_hash, "candidate schema_hash", MAX_ID_BYTES)
    }
}

#[derive(Debug, Clone, Serialize, Deserialize, JsonSchema, PartialEq)]
#[serde(deny_unknown_fields)]
pub struct ClassificationProposal {
    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":790,"context":"compliance_audit","ip":[20,990],"pii":[70,950]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"0b5fec896effbe51e66bec1d59dbede25ab2c14d74c2ecf83a9b798dbfd562c0","st":[66,720,3],"unstructured":"yes","semantic_type_hint":"text"} */ pub tag: Option<String>,
    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"audit","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":990,"context":"compliance_audit","ip":[10,990],"pii":[80,940]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"evidence","source_fingerprint":"51c31682af09fe75b4d98f80d5a3ad7929bb983bb486365470466a4acfb8f500","st":[19,650,3],"unstructured":"no","semantic_type_hint":"enum_discriminator"} */ /// Caller-asserted provenance; not backend-verified origin evidence.
    pub asserted_origin: ClassificationOrigin,
    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":730,"context":"compliance_audit","ip":[10,990],"pii":[20,990]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"7a119ab7f10eeddfbec39df4309918f7fd942d8f85bddab3b2a3aa0debe780ad","st":[76,850,3],"unstructured":"no","semantic_type_hint":"version"} */ pub taxonomy_revision: Option<u64>,
    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":680,"context":"compliance_audit","ip":[10,990],"pii":[40,950]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"7174c85d6937ce9b13861289d8d924316931a166192da1e8e89bfdfb2aaf620d","st":[76,980,3],"unstructured":"yes","semantic_type_hint":"version"} */ pub classifier_version: Option<String>,
    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"ai_agent","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":690,"context":"compliance_audit","ip":[10,990],"pii":[40,970]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"measurement","source_fingerprint":"ae1a90ee80ef54a683665b261227a87b7e9d54fd03f2d2a2e69225d3a4dbaee5","st":[36,890,3],"unstructured":"no","semantic_type_hint":"measurement"} */ pub uncertainty: Option<f64>,
}

#[derive(Debug, Clone, Copy, Serialize, Deserialize, JsonSchema, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum ClassificationOrigin {
    Declaration,
    UserSelection,
    KeywordMatch,
    ModelProposal,
}

impl ClassificationProposal {
    pub fn validate(&self) -> Result<()> {
        if let Some(tag) = &self.tag {
            validate_text(tag, "classification tag", MAX_ID_BYTES)?;
        }
        if let Some(version) = &self.classifier_version {
            validate_text(version, "classifier_version", MAX_ID_BYTES)?;
        }
        if let Some(value) = self.uncertainty {
            ensure!(
                value.is_finite() && (0.0..=1.0).contains(&value),
                "uncertainty must be finite and between zero and one"
            );
        }
        ensure!(
            self.tag.is_some(),
            "classification proposal must contain a tag label"
        );
        Ok(())
    }
}

/// Backend-authenticated identity. Never accepted in a public proposal DTO.
#[derive(Debug, Clone, Serialize, Deserialize, JsonSchema, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct VerifiedCaller {
    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"identity_access","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":990,"context":"identity_access","ip":[10,1000],"pii":[680,320]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"identity","source_fingerprint":"ed22f29e9840b7f1cdc4b71ba07e1c094a4ac6a4e251c0972901d895e4e2a80a","st":[72,960,3],"unstructured":"yes","semantic_type_hint":"user_identifier"} */ pub principal_id: String,
    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":980,"context":"identity_access","ip":[10,1000],"pii":[560,430]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"1499ca4518a6d173064b6308f9aa62100a8428610a2c8a43ac0ea87e84bde481","st":[60,960,1],"unstructured":"yes","semantic_type_hint":"session_identifier"} */ pub session_id: String,
    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"identity_access","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"yes","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":990,"context":"identity_access","ip":[10,990],"pii":[550,440]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"6a81950fa2602886e65171df8e8dfd59f834a4a0cd85f6f70971656fec1047ee","st":[72,530,3],"unstructured":"yes","semantic_type_hint":"unknown"} */ pub owner_id: String,
    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":890,"context":"identity_access","ip":[30,970],"pii":[370,620]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"container","source_fingerprint":"31cad5908863905053253ff814b532e380c900de25722502766397af48cb9edd","st":[57,400,3],"unstructured":"yes","semantic_type_hint":"unknown"} */ pub container: Option<String>,
    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":980,"context":"identity_access","ip":[30,970],"pii":[200,810]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"9e414b72ed0ddfe25e41f399ce1833b8d822d9e5fa311fec2b9bc683de8344c4","st":[24,320,3],"unstructured":"yes","semantic_type_hint":"unknown"} */ pub project_scope: Option<String>,
    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":990,"context":"identity_access","ip":[10,990],"pii":[170,840]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"5c6d9e52fba44e341607c312de6390bd18861ccce71286c0e059000a939ba9c4","st":[47,500,3],"unstructured":"yes","semantic_type_hint":"unknown"} */ pub capabilities: BTreeSet<String>,
}

impl VerifiedCaller {
    pub fn validate(&self) -> Result<()> {
        validate_text(&self.principal_id, "principal_id", MAX_ID_BYTES)?;
        validate_text(&self.session_id, "session_id", MAX_ID_BYTES)?;
        validate_text(&self.owner_id, "owner_id", MAX_ID_BYTES)?;
        if let Some(value) = &self.container {
            validate_text(value, "container", MAX_ID_BYTES)?;
        }
        if let Some(value) = &self.project_scope {
            validate_text(value, "project_scope", MAX_ID_BYTES)?;
        }
        ensure!(
            self.capabilities.len() <= 256,
            "too many verified capabilities"
        );
        for capability in &self.capabilities {
            validate_text(capability, "verified capability", MAX_ID_BYTES)?;
        }
        Ok(())
    }
}

#[derive(Debug, Clone, Serialize, Deserialize, JsonSchema, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct ResolvedOperationRef {
    /// Exact classified schema fields associated with this operation, not a
    /// caller proposal or a second tag registry. Pinned by catalog_hash.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub schema_field_tags: Vec<String>,
    /// Facts reconstructed only from the trusted sealed schema. Never accepted
    /// from wire/persisted decisions; a stored record is not an authorization.
    #[serde(skip)]
    #[schemars(skip)]
    pub field_tag_facts: Option<BTreeMap<String, FieldTagFacts>>,
    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"software","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":360,"context":"structural_metadata","ip":[30,970],"pii":[20,980]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"675b89d6e4da2ca0f96e4880b4d6e8effa6107e7e98dc6f8f8424389dad787d0","st":[57,900,3],"unstructured":"yes","semantic_type_hint":"resource_identifier"} */ pub plugin_id: String,
    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"software","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":200,"context":"structural_metadata","ip":[20,980],"pii":[30,980]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"action","source_fingerprint":"7a30ab59bd746c35478b9b6d58b9c27fdc3dc75a3f15304e8938d52ffa578afd","st":[57,660,3],"unstructured":"yes","semantic_type_hint":"resource_identifier"} */ pub method_key: String,
    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":290,"context":"structural_metadata","ip":[30,980],"pii":[30,980]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"3abe0cae272f8c2089b515345b722ca4853c033492b4bcb18dbcebe29d9ee750","st":[57,430,3],"unstructured":"yes","semantic_type_hint":"unknown"} */ pub transport_name: String,
    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"software","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":480,"context":"code_schema","ip":[20,980],"pii":[30,970]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"evidence","source_fingerprint":"7dc64c3aa1a7e369b432de40fa9b017feee3e8639eae95b25da8b3e7225c8f0e","st":[26,1000,3],"unstructured":"yes","semantic_type_hint":"hash_digest"} */ pub schema_hash: String,
    /* x-3tched-field-context: {"direct_pii":"no","domain":"software","evidence":[{"chunk_id":"chk_ver_648dd804ba66bded1ca50c03_structured-v3_21","chunk_sha256":"21c4c28f63df28a19eea90d1eb65a1e78fc3ff3632cfe1e0d3c44cdbb584f416","source_sha256":"ed28b68c8e56cc7d39f0c6076a5d7da3e8100fbe25abf5bb731120bd34f8817e","source_uri":"https://github.com/usnistgov/OSCAL/releases/download/v1.2.3/oscal_mapping_schema.json","version_id":"ver_648dd804ba66bded1ca50c03"}],"evidence_sufficient":"yes","linkable_pii":"no","model":"jev-1.16.0","proprietary_ip":"no","restricted":"no","review_required":true,"routing":{"confidence":680,"context":"code_schema"},"rubric":"field-context-grounded-v3-shared","secret":"no","semantic_role":"unresolved","source_fingerprint":"5d7ede8c5eaa88b0e8c82417c6742564b29dd5aa8a010af29cf6525c9c6f3ac8","st":[76,1000,3],"unstructured":"yes","semantic_type_hint":"version"} */ pub schema_version: String,
    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":380,"context":"structural_metadata","ip":[20,980],"pii":[30,980]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"evidence","source_fingerprint":"86f66ef2a44f361248e3acb0e1d560eb9dbc0fdcffc006bbfb8c2c7a98ea32e9","st":[26,990,3],"unstructured":"yes","semantic_type_hint":"hash_digest"} */ pub catalog_hash: String,
    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":580,"context":"structural_metadata","ip":[30,970],"pii":[70,930]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"ea00aff6678189066b185c8047e0d480bf57f8af588d50ec8ce773a90299edca","st":[24,770,3],"unstructured":"yes","semantic_type_hint":"generic_identifier"} */ pub subid: String,
    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":620,"context":"identity_access","ip":[20,980],"pii":[60,950]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"c69165b925b9666cb2ea80a9c7f6af7fef3aa778a4505390bfc428703ab2b947","st":[47,950,3],"unstructured":"yes","semantic_type_hint":"permission_role"} */ pub required_capability: Option<String>,
}

/// Compact per-evaluation facts, never an independently persisted classification.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct FieldTagFacts {
    direct_pii: bool,
    linkable_pii: bool,
    proprietary_ip: bool,
    secret: bool,
    restricted: bool,
    unresolved: bool,
}

impl FieldTagFacts {
    fn from_label(label: &FieldSemanticClassification) -> Self {
        Self {
            direct_pii: label.direct_pii == Judgment::Yes,
            linkable_pii: label.linkable_pii == Judgment::Yes,
            proprietary_ip: label.proprietary_ip == Judgment::Yes,
            secret: label.secret == Judgment::Yes,
            restricted: label.restricted == Judgment::Yes,
            unresolved: label.review_required || label.evidence_sufficient != Judgment::Yes
                || [label.direct_pii, label.linkable_pii, label.proprietary_ip,
                    label.secret, label.restricted].contains(&Judgment::Unresolved),
        }
    }

    fn sensitive(&self) -> bool {
        self.direct_pii || self.linkable_pii || self.proprietary_ip || self.secret || self.restricted
    }

    #[cfg(test)]
    pub(super) fn reviewed_public_fixture() -> Self {
        Self { direct_pii: false, linkable_pii: false, proprietary_ip: false,
            secret: false, restricted: false, unresolved: false }
    }

    fn matches(&self, classification: FieldClassificationTag) -> bool {
        match classification {
            FieldClassificationTag::DirectPii => self.direct_pii,
            FieldClassificationTag::LinkablePii => self.linkable_pii,
            FieldClassificationTag::ProprietaryIp => self.proprietary_ip,
            FieldClassificationTag::Secret => self.secret,
            FieldClassificationTag::Restricted => self.restricted,
            FieldClassificationTag::Unresolved => self.unresolved,
        }
    }
}

/// Check exact field identity, independent of a manually registered method tag.
pub fn schema_contains_field_tag(schema: &PluginSchema, path: &str) -> bool {
    schema.field_classifications.iter().any(|(key, label)| {
        if label.targets.is_empty() { key == path }
        else { label.targets.iter().any(|target| target == path) }
    })
}

impl ResolvedOperationRef {
    /// Resolve only the actual input/result schema roots and explicit state
    /// field-write bindings for the operation. The group key is not a tag;
    /// each canonical occurrence path is a separate tag.
    pub fn bind_schema_field_tags(&mut self, schema: &PluginSchema) -> Result<()> {
        ensure!(schema.name == self.plugin_id, "field tag schema/plugin mismatch");
        ensure!(schema.methods.contains_key(&self.method_key), "field tag method is not sealed");
        self.schema_field_tags.clear();
        self.field_tag_facts = None;
        if schema.field_classifications.is_empty() {
            return Ok(());
        }
        let input = format!("method_input:{}#", self.method_key);
        let output = format!("method_result:{}#", self.method_key);
        let state_prefixes: Vec<String> = schema.field_writes.iter()
            .filter(|(_, declaration)| declaration.method == self.method_key)
            .map(|(field, _)| format!("state#/fields/{}", field.replace('~', "~0").replace('/', "~1")))
            .collect();
        let mut facts = BTreeMap::new();
        for (key, label) in &schema.field_classifications {
            let paths: &[String] = if label.targets.is_empty() {
                std::slice::from_ref(key)
            } else {
                &label.targets
            };
            for path in paths {
                if !(path.starts_with(&input) || path.starts_with(&output)
                    || state_prefixes.iter().any(|state| path == state || path.strip_prefix(state).is_some_and(|rest| rest.starts_with('/')))) {
                    continue;
                }
                label.validate().map_err(anyhow::Error::msg)?;
                ensure!(facts.insert(path.clone(), FieldTagFacts::from_label(label)).is_none(),
                    "duplicate sealed field tag");
                ensure!(facts.len() <= 16384, "sealed operation field tag capacity exceeded");
            }
        }
        self.schema_field_tags = facts.keys().cloned().collect();
        // A classified plugin alone does not establish coverage of an
        // unclassified method. Missing method tags remain unavailable.
        self.field_tag_facts = (!facts.is_empty()).then_some(facts);
        Ok(())
    }

    pub fn matches_field_selector(&self, selector: &FieldTagSelector) -> bool {
        let Some(facts) = self.field_tag_facts.as_ref() else { return false; };
        match selector {
            FieldTagSelector::ExactField { plugin_id, field_path } =>
                plugin_id == &self.plugin_id && facts.contains_key(field_path),
            FieldTagSelector::Classification { classification } =>
                facts.values().any(|tag| tag.matches(*classification)),
        }
    }

    pub fn validate(&self) -> Result<()> {
        ensure!(self.schema_field_tags.len() <= 16384, "sealed field tag capacity exceeded");
        ensure!(self.schema_field_tags.windows(2).all(|pair| pair[0] < pair[1]),
            "field tags must be unique and in canonical order");
        if let Some(facts) = &self.field_tag_facts {
            ensure!(facts.keys().eq(self.schema_field_tags.iter()), "field tag evidence mismatch");
        }
        for (name, value) in [
            ("plugin_id", &self.plugin_id),
            ("method_key", &self.method_key),
            ("transport_name", &self.transport_name),
            ("schema_hash", &self.schema_hash),
            ("schema_version", &self.schema_version),
            ("catalog_hash", &self.catalog_hash),
            ("subid", &self.subid),
        ] {
            validate_text(value, name, MAX_ID_BYTES)?;
        }
        if let Some(capability) = &self.required_capability {
            validate_text(capability, "required_capability", MAX_ID_BYTES)?;
        }
        Ok(())
    }
}

#[derive(Debug, Clone, Copy, Serialize, Deserialize, JsonSchema, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum RequestedEffect {
    Local,
    Egress,
}

#[derive(Debug, Clone, Copy, Serialize, Deserialize, JsonSchema, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum GateOutcome {
    AuthorizedLocal,
    AuthorizedEgress,
    Denied,
    Unresolved,
    Hold,
}

#[derive(Debug, Clone, Serialize, Deserialize, JsonSchema, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct GateDiagnostic {
    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":680,"context":"compliance_audit","ip":[10,990],"pii":[80,930]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"f0a97f5e7cba43d4129884c91794103f141d120dbd46b074d6f0aa89c09cc590","st":[24,260,3],"unstructured":"yes","semantic_type_hint":"unknown"} */ pub code: String,
    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":810,"context":"compliance_audit","ip":[20,980],"pii":[310,700]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"content","source_fingerprint":"0fad779e0936af2f6ae8d0c193d74afeaf122d04bc6ab8b1cee7eacd5610e209","st":[20,460,3],"unstructured":"yes","semantic_type_hint":"unknown"} */ pub detail: String,
}

#[derive(Debug, Clone, Serialize, Deserialize, JsonSchema, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct GateResult {
    /* x-3tched-field-context: {"direct_pii":"no","domain":"audit","evidence":[{"chunk_id":"chk_ver_1b13b976f8a7fa5a91d8ad04_structured-v2_2037","chunk_sha256":"a15ba5a1f561b94fe05e3adcc71852d82e3101010aada071c6eadbd6f2585a4b","source_sha256":"64ca6b4161de51ab6af098a7d101d326f14c95e1abf721396cd8a049e8115eeb","source_uri":"https://raw.githubusercontent.com/usnistgov/oscal-content/refs/tags/v1.6.0/nist.gov/SP800-53/rev5/json/NIST_SP-800-53_rev5_catalog.json","version_id":"ver_1b13b976f8a7fa5a91d8ad04"}],"evidence_sufficient":"yes","linkable_pii":"no","model":"jev-1.16.0","proprietary_ip":"no","restricted":"no","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"no","semantic_role":"outcome","source_fingerprint":"2772420fdf5771d448a16d33aaf3eac7ca57a6e09a7ee15ec91813ed1b546b71","st":[65,670,3],"unstructured":"no","semantic_type_hint":"structured_record"} */ pub outcome: GateOutcome,
    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":770,"context":"compliance_audit","ip":[20,990],"pii":[30,970]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"da48e92134aaa3fafe1c2153f40f4cef3d02d710ec6fad74dfd994ca66fc726f","st":[76,680,3],"unstructured":"no","semantic_type_hint":"version"} */ pub rule_revision: Option<u64>,
    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":580,"context":"compliance_audit","ip":[90,910],"pii":[460,550]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"01708c62fdbca3573e5bb12c5dc245d8c9160b2894e2ad43a396d74aa1dfb597","st":[65,590,3],"unstructured":"yes","semantic_type_hint":"unknown"} */ pub diagnostic: Option<GateDiagnostic>,
}

#[derive(Debug, Clone, Serialize, Deserialize, JsonSchema, PartialEq)]
#[serde(deny_unknown_fields)]
pub struct GateInput {
    pub caller: VerifiedCaller,
    /// Stable policy namespace selected by the backend, not derived from the
    /// caller's principal/session scope.
    pub policy_owner_id: String,
    pub operation: ResolvedOperationRef,
    pub classification: Option<ClassificationProposal>,
    /// Taxonomy revision read by the backend for this evaluation.
    pub current_taxonomy_revision: Option<u64>,
    /// Tag identity fetched from the reviewed registry, never from the caller's
    /// classification proposal.
    pub resolved_tag: Option<ResolvedTagRef>,
    /// Registry-resolved tag links for this exact sealed operation.
    pub tag_associations: Vec<SchemaTagAssociation>,
    /// `None` means the marker/policy source could not be read. It is not
    /// interpreted as an unprotected operation.
    pub policy_snapshot: Option<PolicySnapshot>,
    pub policy_read_succeeded: bool,
    pub marker_lookup_succeeded: bool,
    pub requested_effect: RequestedEffect,
    pub residual_validation_passed: bool,
    pub destination_class: Option<String>,
    pub provider_route: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize, JsonSchema, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct ExecutionReference {
    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":470,"context":"workflow_operation","ip":[20,990],"pii":[90,920]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"3a021baf75f6384c624bde0e058def7f48b94e720e06ec1a0a03713ef75bf1bb","st":[57,620,3],"unstructured":"yes","semantic_type_hint":"unknown"} */ pub operation_id: String,
    /* x-3tched-field-context: {"direct_pii":"no","domain":"audit","evidence":[{"chunk_id":"chk_ver_489314cd0f2450476711cec5_structured-v3_51","chunk_sha256":"a7de6199eb05d6c61f1ee9d29c70fbf8d5112e644d89331e39fb2dee35927408","source_sha256":"f53c67f5f64cc49c9b3512834d2baa2f8da841cf2cc0c361e6d77ecce0f3d077","source_uri":"https://raw.githubusercontent.com/oscal-compass/compliance-trestle/ebd4da3f4758b74f4536c2b6e176a2740c573cf1/release-schemas/oscal_complete_schema.json","version_id":"ver_489314cd0f2450476711cec5"}],"evidence_sufficient":"yes","linkable_pii":"no","model":"jev-1.16.0","proprietary_ip":"no","restricted":"no","review_required":true,"routing":{"confidence":390,"context":"workflow_operation"},"rubric":"field-context-grounded-v3-shared","secret":"no","semantic_role":"unresolved","source_fingerprint":"d650c8d83609dd728610a82ca56aa30e50010b54c4c6c4e67c68250782c4d579","st":[24,570,3],"unstructured":"yes","semantic_type_hint":"unknown"} */ pub event_id: String,
    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"audit","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":420,"context":"workflow_operation","ip":[10,990],"pii":[230,780]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"evidence","source_fingerprint":"7819c2c402ac35f0b8ad52e5e1fe3b63e677ef665247bc71c09dbb8677e22b3d","st":[26,1000,3],"unstructured":"yes","semantic_type_hint":"hash_digest"} */ pub event_hash: String,
    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"audit","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":570,"context":"workflow_operation","ip":[10,990],"pii":[130,880]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"reference","source_fingerprint":"0f6147be417423790c70d6c9330764e0f567d25a8c36225926ba0f3532c60df3","st":[57,710,3],"unstructured":"yes","semantic_type_hint":"resource_identifier"} */ pub terminal_event_id: Option<String>,
    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"audit","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":420,"context":"workflow_operation","ip":[20,980],"pii":[190,820]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"evidence","source_fingerprint":"cb27ab63d33ed06fff4e6b7974c6ddf6e835c983feec1e3db4123694ea99bb79","st":[26,1000,3],"unstructured":"yes","semantic_type_hint":"hash_digest"} */ pub terminal_event_hash: Option<String>,
    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":400,"context":"workflow_operation","ip":[40,960],"pii":[180,830]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"8f2cbf8704bf6b1cfa1a53d235553bbd4d14d40e4799f7727241ad3db5578b6f","st":[57,440,3],"unstructured":"yes","semantic_type_hint":"unknown"} */ pub observed_state_ref: Option<String>,
    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"audit","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":800,"context":"workflow_operation","ip":[10,990],"pii":[110,910]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"outcome","source_fingerprint":"21bdf3228af092ba7753230782a39d3d31583966be68642e7c3c7ef16d5eb8a6","st":[64,740,3],"unstructured":"yes","semantic_type_hint":"status"} */ pub outcome: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize, JsonSchema, PartialEq)]
#[serde(deny_unknown_fields)]
pub struct DecisionRecord {
    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":400,"context":"structural_metadata","ip":[10,990],"pii":[110,900]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"identifier","source_fingerprint":"7bc4784873c55237a98aca75f44884b0c5d505a289ea7305f86cb63c546a10d6","st":[57,710,3],"unstructured":"yes","semantic_type_hint":"resource_identifier"} */ pub decision_id: String,
    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"identity_access","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"yes","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":960,"context":"identity_access","ip":[10,990],"pii":[1180,470]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"identity","source_fingerprint":"4c9e26cff7e7cbec5c1f714f92f4e2d06f9df4e2a1ddbf31ebbfad1fb8c6406e","st":[65,620,3],"unstructured":"yes","semantic_type_hint":"unknown"} */ pub verified_identity: VerifiedCaller,
    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":300,"context":"workflow_operation","ip":[30,980],"pii":[90,920]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"action","source_fingerprint":"66082d38fb0ff9bf7430f421138eb6193caa6eb914632e020d66a46eb602e313","st":[59,490,3],"unstructured":"unresolved","semantic_type_hint":"unknown"} */ pub operation_ref: ResolvedOperationRef,
    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":760,"context":"compliance_audit","ip":[80,920],"pii":[460,550]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"2ae131d841cdad78e660a9519a31e2502557950863bd7b6790679b6293b4ddd6","st":[70,770,3],"unstructured":"yes","semantic_type_hint":"unknown"} */ pub classification_proposal: Option<ClassificationProposal>,
    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"audit","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":940,"context":"compliance_audit","ip":[10,1000],"pii":[30,980]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"evidence","source_fingerprint":"5a2f87283d373cf49fa5d229c0e52fe97c7993663a40d4fd597cd097777904e0","st":[1,1000,3],"unstructured":"no","semantic_type_hint":"boolean_flag"} */ /// True only when a backend independently verified the proposal's origin.
    /// The first slice has no such verifier and always stores false.
    pub classification_origin_verified: bool,
    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":670,"context":"compliance_audit","ip":[20,980],"pii":[70,940]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"f96e0afa6be8842176745df1a754409a945d708703aa91b4d019517e050627a0","st":[70,890,3],"unstructured":"yes","semantic_type_hint":"unknown"} */ pub resolved_tag: Option<ResolvedTagRef>,
    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":690,"context":"compliance_audit","ip":[20,980],"pii":[660,500]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"7f2493b28ccc1128f19a8446b2953508a74a738b23720e0a5fd9893b5930be1a","st":[72,410,3],"unstructured":"yes","semantic_type_hint":"unknown"} */ pub policy_owner_id: Option<String>,
    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":830,"context":"compliance_audit","ip":[10,990],"pii":[30,980]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"a7ed5a997a23ac2a13fbb3d076b9d15566b6c699bebcb7ee29a0fe6028a28002","st":[76,770,3],"unstructured":"no","semantic_type_hint":"version"} */ pub policy_revision: Option<u64>,
    /* x-3tched-field-context: {"direct_pii":"no","domain":"privacy_compliance","evidence":[{"chunk_id":"chk_ver_8a7c1cd4af7964e33b9b6e46_structured-v3_27","chunk_sha256":"769b89b14721853ec038c8d4a51ddd79c072aece3013b7d59ed47857f3a4c32a","source_sha256":"5b8f6f9b8117bb42ad8466d11d1695f0be9cc31350c2a3aea770614d96d70d3f","source_uri":"https://raw.githubusercontent.com/oscal-compass/compliance-trestle/ebd4da3f4758b74f4536c2b6e176a2740c573cf1/release-schemas/oscal_mapping_schema.json","version_id":"ver_8a7c1cd4af7964e33b9b6e46"}],"evidence_sufficient":"yes","linkable_pii":"no","model":"jev-1.16.0","proprietary_ip":"no","restricted":"no","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"no","semantic_role":"relationship","source_fingerprint":"fee7962627a01abe7f40ef9329e5bd8f34bb0ae9016cd7d02d559631c28bb814","st":[3,1000,3],"unstructured":"yes","semantic_type_hint":"collection"} */ pub canonical_mappings: Vec<CanonicalMappingRef>,
    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":810,"context":"compliance_audit","ip":[30,970],"pii":[90,920]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"outcome","source_fingerprint":"7e79c17efc1977f5e197828c73e4139c71a8a110fe9488ec01d8389a1317b270","st":[59,520,3],"unstructured":"yes","semantic_type_hint":"unknown"} */ pub gate_result: GateResult,
    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":500,"context":"infrastructure","ip":[30,980],"pii":[40,960]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"0b1caa53569bccdd3d000b597cefd0e1f2cb84c89730a1c3af21932a11379f47","st":[70,710,3],"unstructured":"yes","semantic_type_hint":"unknown"} */ pub openflow_binding: Option<OpenFlowBindingRef>,
    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":270,"context":"structural_metadata","ip":[10,990],"pii":[50,950]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"reference","source_fingerprint":"8642886eaa372701b104a0542d82c0643774798d0f5095fda3b1a094c52487ad","st":[65,500,3],"unstructured":"yes","semantic_type_hint":"unknown"} */ pub execution_ref: Option<ExecutionReference>,
    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":760,"context":"compliance_audit","ip":[0,1000],"pii":[20,990]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"24a8d5491c227af8179cfb3c7fa8c5b4a6ddcc36d64fa02d8e1bca487860c474","st":[1,1000,3],"unstructured":"no","semantic_type_hint":"boolean_flag"} */ pub shadow_mode: bool,
}

/// The exact private document committed by `routing_decision` publication.
#[derive(Debug, Clone, Serialize, Deserialize, JsonSchema, PartialEq)]
#[serde(deny_unknown_fields)]
pub struct DecisionState {
    #[schemars(extend("readOnly" = true, "x-opdbus-private" = true))]
    pub revision: u64,
    #[schemars(extend("readOnly" = true, "x-opdbus-private" = true))]
    pub records: Vec<DecisionRecord>,
}

impl DecisionState {
    pub fn validate(&self) -> Result<()> {
        ensure!(
            self.records.len() <= 10_000,
            "decision state exceeds retained-record bound"
        );
        ensure!(
            self.records.is_empty() || self.revision > 0,
            "nonempty decision state requires a positive revision"
        );
        let mut ids = BTreeSet::new();
        for record in &self.records {
            record.validate()?;
            ensure!(
                ids.insert(record.decision_id.as_str()),
                "duplicate decision_id"
            );
        }
        Ok(())
    }

    pub fn validate_for_owner(&self, owner_id: &str) -> Result<()> {
        validate_text(owner_id, "owner_id", MAX_ID_BYTES)?;
        self.validate()?;
        ensure!(
            self.records
                .iter()
                .all(|record| record.verified_identity.owner_id == owner_id),
            "decision state contains a record for another owner"
        );
        Ok(())
    }
}

impl DecisionRecord {
    pub fn validate(&self) -> Result<()> {
        validate_text(&self.decision_id, "decision_id", MAX_ID_BYTES)?;
        self.verified_identity.validate()?;
        self.operation_ref.validate()?;
        if let Some(proposal) = &self.classification_proposal {
            proposal.validate()?;
        }
        ensure!(
            !self.classification_origin_verified,
            "classification origin has no backend verifier in this slice"
        );
        if let Some(tag) = &self.resolved_tag {
            tag.validate()?;
        }
        if let Some(owner_id) = &self.policy_owner_id {
            validate_text(owner_id, "policy_owner_id", MAX_ID_BYTES)?;
        }
        ensure!(
            self.canonical_mappings.len() <= 64,
            "too many canonical mappings"
        );
        for mapping in &self.canonical_mappings {
            mapping.validate()?;
        }
        if let Some(binding) = &self.openflow_binding {
            binding.validate()?;
        }
        if let Some(diagnostic) = &self.gate_result.diagnostic {
            validate_text(&diagnostic.code, "gate diagnostic code", MAX_ID_BYTES)?;
            validate_text(&diagnostic.detail, "gate diagnostic detail", MAX_TEXT_BYTES)?;
        }
        if let Some(reference) = &self.execution_ref {
            validate_text(&reference.operation_id, "operation_id", MAX_ID_BYTES)?;
            validate_text(&reference.event_id, "event_id", MAX_ID_BYTES)?;
            validate_text(&reference.event_hash, "event_hash", MAX_ID_BYTES)?;
            if let Some(id) = &reference.terminal_event_id {
                validate_text(id, "terminal_event_id", MAX_ID_BYTES)?;
            }
            if let Some(hash) = &reference.terminal_event_hash {
                validate_text(hash, "terminal_event_hash", MAX_ID_BYTES)?;
            }
            if let Some(state_ref) = &reference.observed_state_ref {
                validate_text(state_ref, "observed_state_ref", MAX_ID_BYTES)?;
            }
            if let Some(outcome) = &reference.outcome {
                validate_text(outcome, "execution outcome", MAX_ID_BYTES)?;
            }
        }
        Ok(())
    }
}

/// Public proposal has no principal, operation_ref, policy, outcome, receipt,
/// or network mutation fields. Those are resolved/authored by the backend.
#[derive(Debug, Clone, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct RecordDecisionInput {
    pub candidate: CandidateOperation,
    pub classification_proposal: Option<ClassificationProposal>,
    #[serde(default = "default_shadow_mode")]
    pub shadow_mode: bool,
}
fn default_shadow_mode() -> bool {
    true
}

impl RecordDecisionInput {
    pub fn validate(&self) -> Result<()> {
        self.candidate.validate()?;
        if let Some(classification) = &self.classification_proposal {
            classification.validate()?;
        }
        ensure!(
            self.shadow_mode,
            "only shadow-mode decision recording is implemented"
        );
        Ok(())
    }
}

#[derive(Debug, Clone, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct RecordDecisionOutput {
    pub decision: DecisionRecord,
}

#[derive(Debug, Clone, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct ListDecisionsInput {
    #[schemars(range(min = 1, max = 100))]
    pub limit: u16,
    pub cursor: Option<String>,
}

impl ListDecisionsInput {
    pub fn validate(&self) -> Result<()> {
        ensure!(
            (1..=MAX_PAGE_SIZE).contains(&self.limit),
            "limit is out of bounds"
        );
        if let Some(cursor) = &self.cursor {
            validate_text(cursor, "cursor", MAX_ID_BYTES)?;
        }
        Ok(())
    }
}

#[derive(Debug, Clone, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct DecisionIdInput {
    pub decision_id: String,
}

impl DecisionIdInput {
    pub fn validate(&self) -> Result<()> {
        validate_text(&self.decision_id, "decision_id", MAX_ID_BYTES)
    }
}

#[derive(Debug, Clone, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct ListDecisionsOutput {
    pub decisions: Vec<DecisionRecord>,
    pub next_cursor: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct GetDecisionOutput {
    pub decision: Option<DecisionRecord>,
}

#[derive(Debug, Clone, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct RecheckInput {
    pub previous: GateInput,
    pub current: GateInput,
}

#[derive(Debug, Clone, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct RecheckOutput {
    pub result: GateResult,
}

/// Pure deterministic policy evaluation. Missing marker/policy evidence is a
/// hold; unresolved canonical references can never become an allow.
pub fn evaluate_gate(input: &GateInput) -> GateResult {
    let known_revision = input
        .policy_snapshot
        .as_ref()
        .map(|snapshot| snapshot.rule_revision)
        .filter(|revision| *revision > 0);
    let unresolved = |code: &str, detail: &str| GateResult {
        outcome: GateOutcome::Unresolved,
        rule_revision: known_revision,
        diagnostic: Some(GateDiagnostic {
            code: code.into(),
            detail: detail.into(),
        }),
    };
    let hold = |code: &str, detail: &str| GateResult {
        outcome: GateOutcome::Hold,
        rule_revision: known_revision,
        diagnostic: Some(GateDiagnostic {
            code: code.into(),
            detail: detail.into(),
        }),
    };
    if input.caller.validate().is_err()
        || input.operation.validate().is_err()
        || validate_text(&input.policy_owner_id, "policy_owner_id", MAX_ID_BYTES).is_err()
    {
        return hold(
            "invalid_context",
            "verified caller, policy owner, or resolved operation is malformed",
        );
    }
    if let Some(proposal) = &input.classification {
        if proposal.validate().is_err() {
            return unresolved(
                "invalid_classification",
                "classification proposal failed validation",
            );
        }
        let Some(current) = input
            .current_taxonomy_revision
            .filter(|revision| *revision > 0)
        else {
            return unresolved(
                "taxonomy_unavailable",
                "current taxonomy revision is unavailable",
            );
        };
        if proposal.taxonomy_revision != Some(current) {
            return unresolved(
                "taxonomy_revision_stale",
                "classification proposal does not pin the current taxonomy revision",
            );
        }
    }
    if !input.policy_read_succeeded {
        return hold(
            "policy_unavailable",
            "policy or protected-method marker could not be read",
        );
    }
    if !input.marker_lookup_succeeded {
        return hold(
            "marker_lookup_unavailable",
            "protected-method marker lookup did not complete",
        );
    }
    let Some(snapshot) = &input.policy_snapshot else {
        return hold("policy_unavailable", "policy snapshot is absent");
    };
    if snapshot.owner_id != input.policy_owner_id {
        return hold(
            "owner_mismatch",
            "policy snapshot is outside the configured policy-owner scope",
        );
    }
    if let Some(marker) = &snapshot.marker {
        if marker.validate().is_err()
            || marker.plugin_id != input.operation.plugin_id
            || marker.method_key != input.operation.method_key
            || marker.schema_hash != input.operation.schema_hash
        {
            return hold(
                "marker_mismatch",
                "protected-method marker does not match the resolved operation",
            );
        }
    }
    if let Some(required) = &input.operation.required_capability {
        if !input.caller.capabilities.contains(required) {
            return GateResult {
                outcome: GateOutcome::Denied,
                rule_revision: Some(snapshot.rule_revision),
                diagnostic: Some(GateDiagnostic {
                    code: "capability_denied".into(),
                    detail: "verified caller lacks the operation capability".into(),
                }),
            };
        }
    }
    if snapshot.rule_revision == 0 {
        return unresolved("policy_revision_unknown", "policy revision is missing");
    }
    if snapshot.records.len() > 256 {
        return hold(
            "policy_snapshot_oversized",
            "policy snapshot exceeds its bound",
        );
    }
    let mut seen_policy_ids = BTreeSet::new();
    for record in &snapshot.records {
        if record.validate().is_err() {
            return hold("policy_record_invalid", "policy record failed validation");
        }
        if record.owner_id != input.policy_owner_id {
            return hold(
                "owner_mismatch",
                "policy record is outside the configured policy-owner scope",
            );
        }
        if !seen_policy_ids.insert(record.policy_id.as_str()) {
            return hold(
                "policy_snapshot_duplicate",
                "policy snapshot contains duplicate policy identifiers",
            );
        }
    }
    for association in &input.tag_associations {
        if association.validate().is_err()
            || association.plugin_id != input.operation.plugin_id
            || association.method_key != input.operation.method_key
            || association.schema_hash != input.operation.schema_hash
        {
            return hold(
                "tag_association_mismatch",
                "tag association does not match the resolved sealed operation",
            );
        }
    }
    if let Some(tag) = &input.resolved_tag {
        if tag.validate().is_err() {
            return hold(
                "resolved_tag_invalid",
                "resolved tag failed registry validation",
            );
        }
        if !input
            .tag_associations
            .iter()
            .any(|association| association.tag_id == tag.tag_id)
        {
            return hold(
                "resolved_tag_unassociated",
                "resolved tag is not associated with the sealed operation",
            );
        }
        if input
            .classification
            .as_ref()
            .and_then(|proposal| proposal.tag.as_deref())
            .is_some_and(|proposed| proposed != tag.name)
        {
            return hold(
                "classification_resolution_mismatch",
                "resolved registry tag does not match the proposed label",
            );
        }
    }
    if input.classification.is_some() && input.resolved_tag.is_none() {
        return unresolved(
            "classification_tag_unresolved",
            "proposed classifier tag has no registry-resolved identity",
        );
    }
    // Explicit method denial wins before unresolved mappings on other rules.
    if snapshot.records.iter().any(|record| record.active && matches!(&record.rule,
        PolicyRule::DenyMethod { plugin_id, method_key, .. } if plugin_id == &input.operation.plugin_id && method_key == &input.operation.method_key)) {
        return GateResult { outcome: GateOutcome::Denied, rule_revision: Some(snapshot.rule_revision), diagnostic: Some(GateDiagnostic { code: "method_denied".into(), detail: "owner policy denies this operation".into() }) };
    }
    let mut applicable = Vec::new();
    for record in snapshot.records.iter().filter(|record| record.active) {
        let applies = match &record.rule {
            PolicyRule::DenyMethod { .. } => false,
            PolicyRule::FieldTagConstraint { selector, .. } => {
                let potential = match selector {
                    FieldTagSelector::ExactField { plugin_id, .. } => plugin_id == &input.operation.plugin_id,
                    FieldTagSelector::Classification { .. } => true,
                };
                if potential && input.operation.field_tag_facts.is_none() {
                    return hold("schema_field_tags_unavailable",
                        "direct field tags require the current classified sealed schema");
                }
                input.operation.matches_field_selector(selector)
            }
            PolicyRule::TagConstraint { tag_id, .. } => {
                if !input
                    .tag_associations
                    .iter()
                    .any(|association| association.tag_id == *tag_id)
                {
                    false
                } else if input.classification.is_none() || input.resolved_tag.is_none() {
                    return hold(
                        "classification_unresolved",
                        "tag policy cannot be evaluated without a resolved numeric tag id",
                    );
                } else {
                    input.resolved_tag.as_ref().map(|tag| tag.tag_id) == Some(*tag_id)
                }
            }
            PolicyRule::EgressRule { .. } => {
                input.requested_effect == RequestedEffect::Egress
                    && record
                        .canonical_mappings
                        .iter()
                        .any(|mapping| mapping.subid == input.operation.subid)
            }
        };
        if !applies {
            continue;
        }
        let matching_mappings = record
            .canonical_mappings
            .iter()
            .filter(|mapping| mapping.subid == input.operation.subid)
            .collect::<Vec<_>>();
        if matching_mappings.is_empty() {
            return unresolved(
                "canonical_mapping_missing",
                "applicable policy has no Qdrant mapping reference for the resolved method subid",
            );
        }
        if matching_mappings.iter().any(|mapping| !mapping.resolved) {
            return hold(
                "canonical_mapping_unresolved",
                "applicable policy references an unresolved canonical Qdrant mapping",
            );
        }
        applicable.push(record);
    }
    let mut mapping_generation: Option<&str> = None;
    for record in &applicable {
        for mapping in record
            .canonical_mappings
            .iter()
            .filter(|mapping| mapping.subid == input.operation.subid)
        {
            if mapping_generation
                .is_some_and(|generation| generation != mapping.generation.as_str())
            {
                return hold(
                    "canonical_mapping_generation_mismatch",
                    "applicable policies resolve through different Qdrant mapping generations",
                );
            }
            mapping_generation.get_or_insert(mapping.generation.as_str());
        }
    }
    if snapshot
        .marker
        .as_ref()
        .is_some_and(|marker| marker.requires_policy)
        && applicable.is_empty()
    {
        return unresolved(
            "applicable_policy_missing",
            "protected method has no applicable owner policy",
        );
    }
    let mut egress_permitted = false;
    for record in applicable {
        match &record.rule {
            PolicyRule::DenyMethod { .. } => {
                unreachable!("matching deny rules return before mapping checks")
            }
            PolicyRule::TagConstraint { disposition, .. } |
            PolicyRule::FieldTagConstraint { disposition, .. } => {
                let violates = match disposition {
                    TagDisposition::LocalOnly => input.requested_effect == RequestedEffect::Egress,
                    TagDisposition::RequiresResidualValidation => {
                        input.requested_effect == RequestedEffect::Egress
                            && !input.residual_validation_passed
                    }
                };
                if violates {
                    return GateResult {
                        outcome: GateOutcome::Denied,
                        rule_revision: Some(snapshot.rule_revision),
                        diagnostic: Some(GateDiagnostic {
                            code: "tag_constraint".into(),
                            detail: "requested effect violates the registered tag constraint"
                                .into(),
                        }),
                    };
                }
            }
            PolicyRule::EgressRule {
                destination_class,
                allowed_provider_routes,
                required_policy_revision,
            } => {
                if input.destination_class.as_deref() != Some(destination_class.as_str())
                    || input
                        .provider_route
                        .as_ref()
                        .is_none_or(|route| !allowed_provider_routes.contains(route))
                    || *required_policy_revision != snapshot.rule_revision
                {
                    return GateResult {
                        outcome: GateOutcome::Denied,
                        rule_revision: Some(snapshot.rule_revision),
                        diagnostic: Some(GateDiagnostic {
                            code: "egress_policy_denied".into(),
                            detail: "destination, route, or policy revision is not permitted"
                                .into(),
                        }),
                    };
                }
                egress_permitted = true;
            }
        }
    }
    if input.requested_effect == RequestedEffect::Egress {
        // A conservative schema-wide review cannot certify an actual outbound
        // payload; a future content-bound projection may narrow to actual
        // transmitted fields. Never authorize egress from absent or unresolved
        // classification evidence.
        let Some(facts) = input.operation.field_tag_facts.as_ref() else {
            return hold("schema_field_tags_unavailable", "direct field tags require the current classified sealed schema");
        };
        if facts.is_empty() || facts.values().any(|tag| tag.unresolved) {
            return hold("schema_field_tags_unresolved", "outbound fields need complete reviewed classification evidence");
        }
        for (path, tag) in facts.iter().filter(|(_, tag)| tag.sensitive()) {
            let covered = snapshot.records.iter().filter(|record| record.active)
                .any(|record| match &record.rule {
                    PolicyRule::FieldTagConstraint { selector, .. } => match selector {
                        FieldTagSelector::ExactField { plugin_id, field_path } =>
                            plugin_id == &input.operation.plugin_id && field_path == path,
                        FieldTagSelector::Classification { classification } => tag.matches(*classification),
                    },
                    _ => false,
                });
            if !covered {
                return hold("schema_field_policy_missing", "sensitive outbound field lacks an applicable field policy");
            }
        }
    }
    if input.requested_effect == RequestedEffect::Egress && !egress_permitted {
        return hold(
            "egress_policy_missing",
            "egress requires an applicable owner policy rule",
        );
    }
    GateResult {
        outcome: match input.requested_effect {
            RequestedEffect::Local => GateOutcome::AuthorizedLocal,
            RequestedEffect::Egress => GateOutcome::AuthorizedEgress,
        },
        rule_revision: Some(snapshot.rule_revision),
        diagnostic: None,
    }
}

/// Re-evaluate from current verified context; stale approvals are never reused.
pub fn recheck_before_dispatch(previous: &GateInput, current: &GateInput) -> GateResult {
    if previous.caller != current.caller || previous.operation != current.operation {
        return GateResult {
            outcome: GateOutcome::Hold,
            rule_revision: None,
            diagnostic: Some(GateDiagnostic {
                code: "context_changed".into(),
                detail: "caller or operation changed while queued".into(),
            }),
        };
    }
    let previous_revision = previous.policy_snapshot.as_ref().map(|snapshot| {
        (
            snapshot.owner_id.as_str(),
            snapshot.rule_revision,
            snapshot.marker.as_ref().map(|marker| marker.revision),
        )
    });
    let current_revision = current.policy_snapshot.as_ref().map(|snapshot| {
        (
            snapshot.owner_id.as_str(),
            snapshot.rule_revision,
            snapshot.marker.as_ref().map(|marker| marker.revision),
        )
    });
    if previous_revision != current_revision {
        return GateResult {
            outcome: GateOutcome::Hold,
            rule_revision: current
                .policy_snapshot
                .as_ref()
                .map(|snapshot| snapshot.rule_revision)
                .filter(|revision| *revision > 0),
            diagnostic: Some(GateDiagnostic {
                code: "policy_revision_changed".into(),
                detail: "policy or protected-method marker revision changed while queued".into(),
            }),
        };
    }
    evaluate_gate(current)
}

#[cfg(test)]
mod direct_schema_field_tests {
    use super::*;
    use super::super::cms::cms_schema;

    #[test]
    fn grouped_schema_occurrences_are_individual_tags_and_other_methods_are_excluded() {
        let mut schema = cms_schema();
        let input = "method_input:put_entry#/methods/put_entry/args/properties/id".to_string();
        let other = "method_input:get_site#/methods/get_site/args/properties/site_id".to_string();
        let label = FieldSemanticClassification {
            rubric: "synthetic-test".into(), model: "synthetic-test".into(),
            source_fingerprint: "a".repeat(64), semantic_role: "identifier".into(),
            domain: "application".into(), direct_pii: Judgment::Yes,
            linkable_pii: Judgment::Unresolved, proprietary_ip: Judgment::No,
            secret: Judgment::No, restricted: Judgment::Unresolved,
            unstructured: Judgment::No, evidence_sufficient: Judgment::Unresolved,
            evidence: vec![], review_required: true, targets: vec![input.clone(), other],
            routing: None, subtype: None,
        };
        schema.field_classifications.insert("group#synthetic-test".into(), label);
        let mut operation = ResolvedOperationRef {
            schema_field_tags: Vec::new(), field_tag_facts: None,
            plugin_id: "cms".into(), method_key: "put_entry".into(),
            transport_name: "put_entry".into(), schema_hash: "schema".into(),
            schema_version: "1.0.0".into(), catalog_hash: "catalog".into(),
            subid: "mut.service.cms.put-entry@v1".into(),
            required_capability: Some("cms.write".into()),
        };
        operation.bind_schema_field_tags(&schema).unwrap();
        assert_eq!(operation.schema_field_tags, vec![input.clone()]);
        assert!(operation.matches_field_selector(&FieldTagSelector::ExactField {
            plugin_id: "cms".into(), field_path: input,
        }));
        assert!(operation.matches_field_selector(&FieldTagSelector::Classification {
            classification: FieldClassificationTag::DirectPii,
        }));
        let replayed: ResolvedOperationRef =
            serde_json::from_value(serde_json::to_value(&operation).unwrap()).unwrap();
        assert_eq!(replayed.schema_field_tags, operation.schema_field_tags);
        assert!(replayed.field_tag_facts.is_none());
        assert!(!replayed.matches_field_selector(&FieldTagSelector::Classification {
            classification: FieldClassificationTag::DirectPii,
        }));
    }
}
