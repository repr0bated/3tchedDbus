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
    /* x-3tched-field-context: {"direct_pii":"no","domain":"unresolved","evidence":[{"chunk_id":"chk_ver_234957b91528e9e80d561836_structured-v3_3","chunk_sha256":"dc6846c0ae591127a15997888a555b768a40924b189e904e906857f161a6840a","source_sha256":"dee0eb55c0ebab7d00dd39a38557ae335f1f2e3745497f5cf3b6a9d46227f7e4","source_uri":"https://raw.githubusercontent.com/oscal-compass/compliance-trestle-demos/55275d2e5b29d672c74d78eefecfd53d2d46d6d5/ssp_author_demo/test_system/ra/ra-2.md","version_id":"ver_234957b91528e9e80d561836"}],"evidence_sufficient":"yes","linkable_pii":"no","model":"cheaper-inference/deepseek-v4.1-flash-1214","proprietary_ip":"no","restricted":"no","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"no","semantic_role":"identifier","source_fingerprint":"b447db3bacd981d0da9c9d56d79bc5c8688277c45679d3a8d3928149854cce9e","st":[57,800,3],"unstructured":"no","semantic_type_hint":"resource_identifier"} */ pub plugin_id: String,
    /* x-3tched-field-context: {"direct_pii":"no","domain":"unresolved","evidence":[{"chunk_id":"chk_ver_234957b91528e9e80d561836_structured-v3_3","chunk_sha256":"dc6846c0ae591127a15997888a555b768a40924b189e904e906857f161a6840a","source_sha256":"dee0eb55c0ebab7d00dd39a38557ae335f1f2e3745497f5cf3b6a9d46227f7e4","source_uri":"https://raw.githubusercontent.com/oscal-compass/compliance-trestle-demos/55275d2e5b29d672c74d78eefecfd53d2d46d6d5/ssp_author_demo/test_system/ra/ra-2.md","version_id":"ver_234957b91528e9e80d561836"}],"evidence_sufficient":"yes","linkable_pii":"no","model":"cheaper-inference/deepseek-v4.1-flash-1214","proprietary_ip":"no","restricted":"no","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"no","semantic_role":"action","source_fingerprint":"9f4bee9216f147daf271eb4719d4cb5432db482bbda8f664a7f00c8d13886bc2","st":[57,700,3],"unstructured":"no","semantic_type_hint":"resource_identifier"} */ pub method_key: String,
    /* x-3tched-field-context: {"direct_pii":"no","domain":"audit","evidence":[{"chunk_id":"chk_ver_ea67b73902df68053fc810de_structured-v3_2","chunk_sha256":"2dd74dd8f1152878e8a118fa4678899bf6183b2414b811b93009e2be7fb7165c","source_sha256":"1eca2bb40dd3e1a9e30293e24f56bb78c2472605001d918d280d293132fd5b2e","source_uri":"https://raw.githubusercontent.com/oscal-compass/compliance-trestle-demos/55275d2e5b29d672c74d78eefecfd53d2d46d6d5/ssp_author_demo/test_system/au/au-3.md","version_id":"ver_ea67b73902df68053fc810de"}],"evidence_sufficient":"yes","linkable_pii":"no","model":"cheaper-inference/deepseek-v4.1-flash-1214","proprietary_ip":"no","restricted":"no","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"no","semantic_role":"evidence","source_fingerprint":"f9635f4427489ca8cc1f8a8231b1007ebfedf19a8978833a4a6549bee333b7e7","st":[26,950,3],"unstructured":"no","semantic_type_hint":"hash_digest"} */ pub schema_hash: String,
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
    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"cheaper-inference/deepseek-v4.1-flash-1214","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"3feef626609ef2cdf289419711d1f2b9dc97c47cc18c61c14d018452ef1fcf3a","st":[19,650,3],"unstructured":"yes","semantic_type_hint":"enum_discriminator"} */ pub tag: Option<String>,
    /* x-3tched-field-context: {"direct_pii":"no","domain":"audit","evidence":[{"chunk_id":"chk_ver_ea67b73902df68053fc810de_structured-v3_2","chunk_sha256":"2dd74dd8f1152878e8a118fa4678899bf6183b2414b811b93009e2be7fb7165c","source_sha256":"1eca2bb40dd3e1a9e30293e24f56bb78c2472605001d918d280d293132fd5b2e","source_uri":"https://raw.githubusercontent.com/oscal-compass/compliance-trestle-demos/55275d2e5b29d672c74d78eefecfd53d2d46d6d5/ssp_author_demo/test_system/au/au-3.md","version_id":"ver_ea67b73902df68053fc810de"}],"evidence_sufficient":"yes","linkable_pii":"no","model":"cheaper-inference/deepseek-v4.1-flash-1214","proprietary_ip":"no","restricted":"no","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"no","semantic_role":"evidence","source_fingerprint":"3c627ce94c382a1d3c47fd3008e6f5caee7a36cc8fe74365ab0c625e3d38cb56","st":[19,900,3],"unstructured":"no","semantic_type_hint":"enum_discriminator"} */ /// Caller-asserted provenance; not backend-verified origin evidence.
    pub asserted_origin: ClassificationOrigin,
    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"cheaper-inference/deepseek-v4.1-flash-1214","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"88dd1e0e27874cd093c0ab062cd17c0eeaf89005ed4a4a5b56cfeb650a8e0ee0","st":[76,750,3],"unstructured":"no","semantic_type_hint":"version"} */ pub taxonomy_revision: Option<u64>,
    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"cheaper-inference/deepseek-v4.1-flash-1214","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"configuration","source_fingerprint":"671efa225562caaf674a02f567025a162576163acab8cfd9277028b435d15e59","st":[76,900,3],"unstructured":"no","semantic_type_hint":"version"} */ pub classifier_version: Option<String>,
    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"cheaper-inference/deepseek-v4.1-flash-1214","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"measurement","source_fingerprint":"b2a32adb7ee9636ec2d4d3f8823f641e19e88fefc9139ab8bb1666ce292c95c2","st":[41,700,3],"unstructured":"no","semantic_type_hint":"number"} */ pub uncertainty: Option<f64>,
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
    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"identity_access","evidence":[],"evidence_sufficient":"no","linkable_pii":"yes","model":"cheaper-inference/deepseek-v4.1-flash-1214","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"identity","source_fingerprint":"5a64dca85b4eacad0022c27ea2fc3694b0c59175f9e18c2e055e4cffb0fa4b88","st":[72,950,3],"unstructured":"no","semantic_type_hint":"user_identifier"} */ pub principal_id: String,
    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"identity_access","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"cheaper-inference/deepseek-v4.1-flash-1214","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"identifier","source_fingerprint":"76684be526e1972525c8423c307b4a5072e16320131dc1017ef212cd2f5d42f9","st":[60,960,1],"unstructured":"no","semantic_type_hint":"session_identifier"} */ pub session_id: String,
    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"identity_access","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"cheaper-inference/deepseek-v4.1-flash-1214","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"identifier","source_fingerprint":"23e8a6c737bc8fbca122b69b993905f0eadec8fdc6a33b334878da915b220115","st":[72,800,3],"unstructured":"no","semantic_type_hint":"user_identifier"} */ pub owner_id: String,
    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"cheaper-inference/deepseek-v4.1-flash-1214","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"container","source_fingerprint":"2e551898a31d60399e1013eb690b0c56ba7cc97271238f6d22370d144360cda0","st":[24,600,3],"unstructured":"no","semantic_type_hint":"unknown"} */ pub container: Option<String>,
    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"cheaper-inference/deepseek-v4.1-flash-1214","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"33048abc6bdb1edbc79562d38f2f25542c8c98c3f52890a978eef0760f4ad373","st":[24,650,3],"unstructured":"no","semantic_type_hint":"generic_identifier"} */ pub project_scope: Option<String>,
    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"identity_access","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"cheaper-inference/deepseek-v4.1-flash-1214","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"b82f84f26473aa4ea107d1d7f54a4a55a81fb48b1ee9f27c0a555d51c539a739","st":[3,800,3],"unstructured":"no","semantic_type_hint":"collection"} */ pub capabilities: BTreeSet<String>,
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
    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"software","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"cheaper-inference/deepseek-v4.1-flash-1214","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"container","source_fingerprint":"1bbee29ae521b5cda37f83ed7950e63c4f7d02722924ce6720adda4d73bb15ba","st":[3,900,3],"unstructured":"no","semantic_type_hint":"collection"} */ /// Exact classified schema fields associated with this operation, not a
    /// caller proposal or a second tag registry. Pinned by catalog_hash.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub schema_field_tags: Vec<String>,
    /// Facts reconstructed only from the trusted sealed schema. Never accepted
    /// from wire/persisted decisions; a stored record is not an authorization.
    #[serde(skip)]
    #[schemars(skip)]
    pub field_tag_facts: Option<BTreeMap<String, FieldTagFacts>>,
    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"software","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"cheaper-inference/deepseek-v4.1-flash-1214","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"identifier","source_fingerprint":"afafe856213ae823e7ea33e587fc151a54604089a1bc0939b19d82aed4edeaa0","st":[57,800,3],"unstructured":"no","semantic_type_hint":"resource_identifier"} */ pub plugin_id: String,
    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"software","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"cheaper-inference/deepseek-v4.1-flash-1214","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"action","source_fingerprint":"f463af87306e47b90c6b3092ba71678a26b8af678e170d85edd452f935bee397","st":[57,750,3],"unstructured":"no","semantic_type_hint":"resource_identifier"} */ pub method_key: String,
    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"cheaper-inference/deepseek-v4.1-flash-1214","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"744ad3ef3ac19ac483fafefe2614b5d65d8049439c99254e468ef4cbc4e2713b","st":[24,600,3],"unstructured":"no","semantic_type_hint":"unknown"} */ pub transport_name: String,
    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"software","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"cheaper-inference/deepseek-v4.1-flash-1214","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"evidence","source_fingerprint":"a6b442abbcbb87a6f8de1605426819bca69580c38568b736010fa08c7e2b68b0","st":[26,900,3],"unstructured":"no","semantic_type_hint":"hash_digest"} */ pub schema_hash: String,
    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"software","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"cheaper-inference/deepseek-v4.1-flash-1214","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"content","source_fingerprint":"86256780733b1960879a600fd2c43462ac174873b01d8c21391226d51d39a257","st":[76,900,3],"unstructured":"no","semantic_type_hint":"version"} */ pub schema_version: String,
    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"software","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"cheaper-inference/deepseek-v4.1-flash-1214","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"evidence","source_fingerprint":"9e1305f357196d717336901f695cab21eacd7d0f067db63bb130aa8b8dc4e84b","st":[26,900,3],"unstructured":"no","semantic_type_hint":"hash_digest"} */ pub catalog_hash: String,
    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"software","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"cheaper-inference/deepseek-v4.1-flash-1214","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"identifier","source_fingerprint":"713ea7b8c29aa9146be0de8b11e6bcff2d33acdfd2e4bacd48c3621108615571","st":[24,700,3],"unstructured":"no","semantic_type_hint":"generic_identifier"} */ pub subid: String,
    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"identity_access","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"cheaper-inference/deepseek-v4.1-flash-1214","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"policy","source_fingerprint":"9840cc994a2dd74ca5a4923a54ff8eaba5fefeb31ae765f607ed964ba7bc0dd3","st":[47,850,3],"unstructured":"no","semantic_type_hint":"permission_role"} */ pub required_capability: Option<String>,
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
    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"observability","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"cheaper-inference/deepseek-v4.1-flash-1214","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"content","source_fingerprint":"390bbeeb4b01da530f6b6128ba9a8919f15311d6aa3cb084ab0cfb213962d698","st":[19,600,3],"unstructured":"no","semantic_type_hint":"unknown"} */ pub code: String,
    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"observability","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"cheaper-inference/deepseek-v4.1-flash-1214","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"content","source_fingerprint":"553c05a2b1e5eff923750020742947f6fc49bae042584f9508bf5ae634c5dc3a","st":[20,850,3],"unstructured":"yes","semantic_type_hint":"error_message"} */ pub detail: String,
}

#[derive(Debug, Clone, Serialize, Deserialize, JsonSchema, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct GateResult {
    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"cheaper-inference/deepseek-v4.1-flash-1214","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"outcome","source_fingerprint":"8bf0e80ea9a510903e010fb3ebbf5a2aff4cade78c92594d0cb5c48e8914c23d","st":[64,750,3],"unstructured":"no","semantic_type_hint":"status"} */ pub outcome: GateOutcome,
    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"cheaper-inference/deepseek-v4.1-flash-1214","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"98dbd77cfaf8b181234da2a468dfff1d77ba4c080178ea733f98ac1d5caa7890","st":[76,700,3],"unstructured":"no","semantic_type_hint":"version"} */ pub rule_revision: Option<u64>,
    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"cheaper-inference/deepseek-v4.1-flash-1214","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"dd3d99d5d4f3d823202e25a7cc146bd78662318c9bfe0ba648117ef58dda0c26","st":[70,600,3],"unstructured":"yes","semantic_type_hint":"unknown"} */ pub diagnostic: Option<GateDiagnostic>,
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
    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"cheaper-inference/deepseek-v4.1-flash-1214","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"identifier","source_fingerprint":"22ea7aee7ebbc3857054c114074d09a4ee1e8c8a842cc92319b19b71191a6676","st":[24,700,3],"unstructured":"no","semantic_type_hint":"generic_identifier"} */ pub operation_id: String,
    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"audit","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"cheaper-inference/deepseek-v4.1-flash-1214","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"identifier","source_fingerprint":"24399a5bf49dc3f541bd5013947c592cd4831e5fdd02ee89070f357f698697e9","st":[24,700,3],"unstructured":"no","semantic_type_hint":"generic_identifier"} */ pub event_id: String,
    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"audit","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"cheaper-inference/deepseek-v4.1-flash-1214","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"evidence","source_fingerprint":"f041a47a8cc6c4bf6cc32a8ecec3969df7477809f21f94d9fdcdca0021afbef4","st":[26,900,3],"unstructured":"no","semantic_type_hint":"hash_digest"} */ pub event_hash: String,
    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"audit","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"cheaper-inference/deepseek-v4.1-flash-1214","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"reference","source_fingerprint":"ee5f63c70de6bf65cd7fe0261052d9b8cc408226ec20a4c62f709cf0fe1070c1","st":[24,700,3],"unstructured":"no","semantic_type_hint":"generic_identifier"} */ pub terminal_event_id: Option<String>,
    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"audit","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"cheaper-inference/deepseek-v4.1-flash-1214","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"evidence","source_fingerprint":"86053081412ec2d103832d3429dc98577d03c26135886d80b415f999b70ba598","st":[26,900,3],"unstructured":"no","semantic_type_hint":"hash_digest"} */ pub terminal_event_hash: Option<String>,
    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"audit","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"cheaper-inference/deepseek-v4.1-flash-1214","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"reference","source_fingerprint":"40273377d63219ab9b3c85213a1556f22c229ce784389fe08fbc9571eb37dd52","st":[24,650,3],"unstructured":"no","semantic_type_hint":"generic_identifier"} */ pub observed_state_ref: Option<String>,
    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"cheaper-inference/deepseek-v4.1-flash-1214","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"outcome","source_fingerprint":"8d79c47946915e48017f689a1f55f003509b329e67c877c8f3db88446420e159","st":[64,800,3],"unstructured":"no","semantic_type_hint":"status"} */ pub outcome: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize, JsonSchema, PartialEq)]
#[serde(deny_unknown_fields)]
pub struct DecisionRecord {
    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"cheaper-inference/deepseek-v4.1-flash-1214","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"identifier","source_fingerprint":"8976a62effb07bb6d9069f071b35a9b8215fec4548df1c322a09e89101aa24b4","st":[24,700,3],"unstructured":"no","semantic_type_hint":"generic_identifier"} */ pub decision_id: String,
    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"identity_access","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"yes","model":"cheaper-inference/deepseek-v4.1-flash-1214","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"identity","source_fingerprint":"eed91af7a32ae5f8af98ff15a5a40a20cf133c94044bd39d7dc49082fdeb3461","st":[65,700,3],"unstructured":"no","semantic_type_hint":"structured_record"} */ pub verified_identity: VerifiedCaller,
    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"cheaper-inference/deepseek-v4.1-flash-1214","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"reference","source_fingerprint":"d40a4a812c263fbdf4da135f360a0c025820b01fcb3fb5b422dad74d6b038c23","st":[65,700,3],"unstructured":"no","semantic_type_hint":"structured_record"} */ pub operation_ref: ResolvedOperationRef,
    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"cheaper-inference/deepseek-v4.1-flash-1214","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"897127c25581c2fc99bc41383d5d527a332a0c443d3905e59b6b370cb0f17702","st":[70,600,3],"unstructured":"yes","semantic_type_hint":"unknown"} */ pub classification_proposal: Option<ClassificationProposal>,
    /* x-3tched-field-context: {"direct_pii":"no","domain":"audit","evidence":[{"chunk_id":"chk_ver_d5bab68ca342a45d64340ade_structured-v3_127","chunk_sha256":"da3e8e850c11045a6e1e81e67d064f9e4b0a5d7b7f70a6f09434c0d93107af3c","source_sha256":"d2d60c631913c95ec9f4520d419ae20af023a8296079a6b3258ad399dd0c94b5","source_uri":"https://raw.githubusercontent.com/usnistgov/oscal-tools/3bce753b76b5e200777697021a77f8dee42b2300/csx/validator/generators/oscal_complete_metaschema-COMPOSED.xml","version_id":"ver_d5bab68ca342a45d64340ade"}],"evidence_sufficient":"yes","linkable_pii":"no","model":"cheaper-inference/deepseek-v4.1-flash-1214","proprietary_ip":"no","restricted":"no","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"no","semantic_role":"evidence","source_fingerprint":"49a65b5f57be23cab2c3b4f7970380358ff8b5040a976c1881ab10d917fd77e3","st":[1,950,3],"unstructured":"no","semantic_type_hint":"boolean_flag"} */ /// True only when a backend independently verified the proposal's origin.
    /// The first slice has no such verifier and always stores false.
    pub classification_origin_verified: bool,
    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"cheaper-inference/deepseek-v4.1-flash-1214","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"62510776657331e2d4429bed19632317456d0cb016a074aa3c0d61fde82394aa","st":[70,600,3],"unstructured":"yes","semantic_type_hint":"unknown"} */ pub resolved_tag: Option<ResolvedTagRef>,
    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"cheaper-inference/deepseek-v4.1-flash-1214","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"38c0750cdfc24d5e487327d2308858769ba91d2d97e9d0c65fccb6793a97427a","st":[24,750,3],"unstructured":"no","semantic_type_hint":"generic_identifier"} */ pub policy_owner_id: Option<String>,
    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"cheaper-inference/deepseek-v4.1-flash-1214","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"policy","source_fingerprint":"c68cc87715beffa4462b9b91e986a817298aadabc197761844a8b147c2b158ef","st":[76,800,3],"unstructured":"no","semantic_type_hint":"version"} */ pub policy_revision: Option<u64>,
    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"cheaper-inference/deepseek-v4.1-flash-1214","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"relationship","source_fingerprint":"144fe5f0e8579c70bed191b4c3a266cc3cbb954d37b7e0cb04d1a6121491762f","st":[3,900,3],"unstructured":"no","semantic_type_hint":"collection"} */ pub canonical_mappings: Vec<CanonicalMappingRef>,
    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"cheaper-inference/deepseek-v4.1-flash-1214","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"outcome","source_fingerprint":"fd4002e361898a8f680d05f3f18be4335f65f541b27f2375b69c1754273f6cff","st":[59,750,3],"unstructured":"no","semantic_type_hint":"schema_reference"} */ pub gate_result: GateResult,
    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"cheaper-inference/deepseek-v4.1-flash-1214","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"configuration","source_fingerprint":"2de400e66390c0c61920a522f29e5f29eaa5e485d2e6516fb606d1440a123289","st":[70,600,3],"unstructured":"no","semantic_type_hint":"unknown"} */ pub openflow_binding: Option<OpenFlowBindingRef>,
    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"cheaper-inference/deepseek-v4.1-flash-1214","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"reference","source_fingerprint":"9eaddd9072c719879471d078b99c6c4be27e674d45385ef1e4c421ae77fe5fa8","st":[24,600,3],"unstructured":"no","semantic_type_hint":"unknown"} */ pub execution_ref: Option<ExecutionReference>,
    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"cheaper-inference/deepseek-v4.1-flash-1214","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"82e94d3101aafc0ae3319b5c42d7f0137a698ade8c48287d92ab94647e907275","st":[1,950,3],"unstructured":"no","semantic_type_hint":"boolean_flag"} */ pub shadow_mode: bool,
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
