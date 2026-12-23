//! Typed, owner-scoped schema-tag and routing-policy contracts.

use anyhow::{Result, ensure};
use schemars::JsonSchema;
use serde::{Deserialize, Serialize};

pub const MAX_ID_BYTES: usize = 192;
pub const MAX_TEXT_BYTES: usize = 512;
pub const MAX_PAGE_SIZE: u16 = 100;

pub fn validate_text(value: &str, field: &str, max: usize) -> Result<()> {
    ensure!(!value.is_empty(), "{field} is empty");
    ensure!(value.len() <= max, "{field} exceeds {max} bytes");
    ensure!(
        !value.chars().any(char::is_control),
        "{field} contains control characters"
    );
    Ok(())
}

/// Reference to a network binding owned by the sealed `openflow` PluginSchema.
/// It identifies the contract and revision, but deliberately carries no FlowEntry
/// and selects no VLAN/register encoding.
#[derive(Debug, Clone, Serialize, Deserialize, JsonSchema, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct OpenFlowBindingRef {
    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"software","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":540,"context":"code_schema","ip":[40,970],"pii":[30,980]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"identifier","source_fingerprint":"ae70f91052c411da22df5947e94a9bbb711cef3de2eb9e103833202755c28ff9","unstructured":"yes"} */ pub binding_id: String,
    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"software","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":420,"context":"code_schema","ip":[10,990],"pii":[10,990]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"82652b99bc95fed6d0a0ba883574a62dd9397386ef801d6c20a82ea3971699a4","unstructured":"no"} */ pub revision: u64,
    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"software","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":540,"context":"code_schema","ip":[30,970],"pii":[20,990]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"a8205dfaaf5b6f3a1ddece5cb3e517ae51b0e737345334f5100810d45d1fb312","unstructured":"yes"} */ pub plugin_id: String,
    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"software","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":740,"context":"code_schema","ip":[30,970],"pii":[20,990]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"c9dd6637961333a761ac2f25539ad086f4b43875992e4c09bda59a53837145f2","unstructured":"yes"} */ pub method_key: String,
    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"software","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":690,"context":"code_schema","ip":[30,980],"pii":[10,990]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"evidence","source_fingerprint":"7c9e7f1fc46e8ee5b0580f9404e28354f230d10d662a3f64f64f1e7005e0c3aa","unstructured":"yes"} */ pub schema_hash: String,
    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":570,"context":"infrastructure","ip":[10,990],"pii":[20,980]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"d0aba1bc9043e45777d12286b825336527ca2878fc7af27f11d2acc69af5c476","unstructured":"unresolved"} */ /// Numeric registry tag identity; interpretation belongs to OpenFlow.
    pub network_tag_id: u32,
}

impl OpenFlowBindingRef {
    pub fn validate(&self) -> Result<()> {
        validate_text(&self.binding_id, "binding_id", MAX_ID_BYTES)?;
        ensure!(self.revision > 0, "binding revision must be positive");
        ensure!(
            self.plugin_id == "openflow",
            "network binding must reference openflow"
        );
        ensure!(
            matches!(
                self.method_key.as_str(),
                "add_flow" | "modify_flow" | "delete_flow"
            ),
            "unsupported OpenFlow binding method"
        );
        validate_text(&self.schema_hash, "schema_hash", MAX_ID_BYTES)?;
        ensure!(self.network_tag_id > 0, "network_tag_id must be positive");
        Ok(())
    }
}

/// Public binding request. The admitted resolver supplies the contract
/// revision, plugin method, and schema hash before persistence.
#[derive(Debug, Clone, Serialize, Deserialize, JsonSchema, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct OpenFlowBindingRequest {
    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"software","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":430,"context":"code_schema","ip":[40,970],"pii":[40,970]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"a6187fb36cf03cc104be44ca1f96c08ebd5be1c8570978edc534811bc6f21fe6","unstructured":"yes"} */ pub binding_id: String,
    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":330,"context":"code_schema","ip":[10,990],"pii":[40,970]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"aae7b9f85d3390a3b14f69b63e85142ae028d1460f55fb8210dd1fd808d01be2","unstructured":"unresolved"} */ pub network_tag_id: u32,
}

impl OpenFlowBindingRequest {
    pub fn validate(&self) -> Result<()> {
        validate_text(&self.binding_id, "binding_id", MAX_ID_BYTES)?;
        ensure!(self.network_tag_id > 0, "network_tag_id must be positive");
        Ok(())
    }
}

#[derive(Debug, Clone, Serialize, Deserialize, JsonSchema, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct SchemaTagAssociation {
    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"software","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":760,"context":"code_schema","ip":[40,970],"pii":[20,990]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"f36a259a1b6104ffdaf79a831ff1753209f85fd93aba2650a0e9f9ddd247450b","unstructured":"yes"} */ pub plugin_id: String,
    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"software","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":830,"context":"code_schema","ip":[40,970],"pii":[20,990]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"eeba1e4c8d77ae48987166427f09f2e88fadc9b46bd1e0129d8c3dbc9a965b06","unstructured":"yes"} */ pub method_key: String,
    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"software","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":790,"context":"code_schema","ip":[40,960],"pii":[10,990]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"evidence","source_fingerprint":"34e78d7ebb9489beced7f5b834692a65268c0e72fdae57ead12fb1e47bab8c47","unstructured":"yes"} */ pub schema_hash: String,
    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"software","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":610,"context":"code_schema","ip":[10,990],"pii":[10,990]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"identifier","source_fingerprint":"dd469e856a0517a64c3100dd79312e5931cfe7ab2188a83db5c6da3ddc98afe8","unstructured":"no"} */ pub tag_id: u32,
}

#[derive(Debug, Clone, Serialize, Deserialize, JsonSchema, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct SchemaTagAssociationRequest {
    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"software","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":760,"context":"code_schema","ip":[40,970],"pii":[20,990]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"82f3d47552ca39cb29b7c3ffb1d247d7d3df9ca58ed0943fc9be394f921c4ddd","unstructured":"yes"} */ pub plugin_id: String,
    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"software","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":790,"context":"code_schema","ip":[30,980],"pii":[30,980]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"c3fac0786b66087dcc58aa3ce67e2501062e449a9bb8901a32bc6f42ad268595","unstructured":"yes"} */ pub method_key: String,
}

impl SchemaTagAssociationRequest {
    pub fn validate(&self) -> Result<()> {
        validate_text(&self.plugin_id, "association plugin_id", MAX_ID_BYTES)?;
        validate_text(&self.method_key, "association method_key", MAX_ID_BYTES)
    }
}

impl SchemaTagAssociation {
    pub fn validate(&self) -> Result<()> {
        validate_text(&self.plugin_id, "association plugin_id", MAX_ID_BYTES)?;
        validate_text(&self.method_key, "association method_key", MAX_ID_BYTES)?;
        validate_text(&self.schema_hash, "association schema_hash", MAX_ID_BYTES)?;
        ensure!(self.tag_id > 0, "association tag_id must be positive");
        Ok(())
    }
}

#[derive(Debug, Clone, Serialize, Deserialize, JsonSchema, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct TagDescriptor {
    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"software","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":480,"context":"code_schema","ip":[10,990],"pii":[20,990]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"identifier","source_fingerprint":"08a41562fe93713dc014631e68a3197ff3e7a3f91551fd5670542da229303bd5","unstructured":"no"} */ pub tag_id: u32,
    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"software","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":630,"context":"code_schema","ip":[40,970],"pii":[60,940]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"88ece462023d06d4f43497f65a1fdaa63681cb4e5802daa7c2c28ebe6e29e572","unstructured":"yes"} */ pub name: String,
    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"software","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":720,"context":"code_schema","ip":[30,970],"pii":[130,870]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"content","source_fingerprint":"66baeca279ae382d968f55cf4b9e87a01af6f0ecf028b3088677ce8bb3da3fd9","unstructured":"yes"} */ pub description: String,
    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"privacy_compliance","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":580,"context":"code_schema","ip":[30,980],"pii":[40,970]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"8d692b0fda7d7913df6687b3e115d5d199cd9508593e658b469dec7958e2db73","unstructured":"yes"} */ pub default_disposition: Option<TagDisposition>,
    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"software","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":490,"context":"code_schema","ip":[10,990],"pii":[20,990]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"74ac08dc79fac5898ba305e6af706fe599666764b4a1ac8141317dfe66bdf9ec","unstructured":"no"} */ pub revision: u64,
    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":770,"context":"code_schema","ip":[70,940],"pii":[470,550]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"relationship","source_fingerprint":"8c2e4a7b7f25e21d2eebd296978fb5e0f7e8353ab920a76df09cc068cd26887f","unstructured":"yes"} */ pub associations: Vec<SchemaTagAssociation>,
    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":520,"context":"code_schema","ip":[90,920],"pii":[90,920]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"b509b8ad787e269dacff4493c178cf1095b82fe9d131e479a98373a4aefd33b5","unstructured":"yes"} */ pub openflow_binding: Option<OpenFlowBindingRef>,
}

#[derive(Debug, Clone, Serialize, Deserialize, JsonSchema, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct ResolvedTagRef {
    pub tag_id: u32,
    pub revision: u64,
    pub name: String,
}

impl ResolvedTagRef {
    pub fn validate(&self) -> Result<()> {
        ensure!(
            self.tag_id > 0 && self.revision > 0,
            "resolved tag id/revision must be positive"
        );
        validate_text(&self.name, "resolved tag name", MAX_ID_BYTES)
    }
}

impl TagDescriptor {
    pub fn validate(&self) -> Result<()> {
        ensure!(self.tag_id > 0, "tag_id must be positive");
        validate_text(&self.name, "tag name", MAX_ID_BYTES)?;
        validate_text(&self.description, "tag description", MAX_TEXT_BYTES)?;
        ensure!(self.revision > 0, "tag revision must be positive");
        ensure!(
            self.associations.len() <= 256,
            "too many schema-tag associations"
        );
        let mut seen_associations = std::collections::BTreeSet::new();
        for association in &self.associations {
            association.validate()?;
            ensure!(
                association.tag_id == self.tag_id,
                "association tag_id mismatch"
            );
            ensure!(
                seen_associations.insert((
                    association.plugin_id.as_str(),
                    association.method_key.as_str(),
                    association.schema_hash.as_str()
                )),
                "duplicate schema-tag association"
            );
        }
        if let Some(binding) = &self.openflow_binding {
            binding.validate()?;
            ensure!(
                binding.network_tag_id == self.tag_id,
                "OpenFlow binding tag_id mismatch"
            );
        }
        Ok(())
    }
}

#[derive(Debug, Clone, Serialize, Deserialize, JsonSchema, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct ProtectedMethodMarker {
    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"software","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":570,"context":"code_schema","ip":[70,940],"pii":[30,980]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"b0f478349f8b501cd7c606ee372b9ef4eecd4e41fb72e444f421553b4857ad6d","unstructured":"yes"} */ pub plugin_id: String,
    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"software","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":660,"context":"code_schema","ip":[60,950],"pii":[40,970]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"28fda2060299a21231474f792df657e129ea79320b6398f136c33129f5162517","unstructured":"yes"} */ pub method_key: String,
    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"software","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":720,"context":"code_schema","ip":[40,970],"pii":[30,980]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"evidence","source_fingerprint":"199005062ddac8d6506bc94966bedc28b604725696b59e45040d0af4896344f1","unstructured":"yes"} */ pub schema_hash: String,
    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":370,"context":"code_schema","ip":[10,990],"pii":[30,980]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"policy","source_fingerprint":"b08831b90403024046dbd3ed7197713669d292ea4054e1a3419f63474ccf87c1","unstructured":"no"} */ pub requires_policy: bool,
    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"software","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":410,"context":"structural_metadata","ip":[20,980],"pii":[20,980]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"cc17fe267bee58bb6867c896dd20000cb566456cbfbfee36b49cf32d36420410","unstructured":"no"} */ pub revision: u64,
}

#[derive(Debug, Clone, Serialize, Deserialize, JsonSchema, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct ProtectedMethodMarkerRequest {
    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"software","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":600,"context":"code_schema","ip":[60,950],"pii":[30,980]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"98077448556649bba0340c2c46b765ebc2097c214c3c9e19d6a86c601a8e32be","unstructured":"yes"} */ pub plugin_id: String,
    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"software","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":680,"context":"code_schema","ip":[70,940],"pii":[50,960]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"fbdad23a40dfa5889f5c294b55a0d45a6d541d811c209a0da6285fc844b13e3e","unstructured":"yes"} */ pub method_key: String,
    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"software","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":770,"context":"code_schema","ip":[40,970],"pii":[30,980]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"evidence","source_fingerprint":"2161cdee8355b91521321dd05d3b10678dcbb9241edb043d0a7db8e80a749764","unstructured":"yes"} */ pub schema_hash: String,
    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":410,"context":"compliance_audit","ip":[10,990],"pii":[20,980]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"policy","source_fingerprint":"a297d6545eed7ad5e3585736a8e4e70b22c424344aa9136d0b1d19bc6f1726ac","unstructured":"no"} */ pub requires_policy: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct SetProtectedMethodMarkerInput {
    pub marker: ProtectedMethodMarkerRequest,
    pub expected_revision: u64,
}

#[derive(Debug, Clone, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct ProtectedMethodMarkerKeyInput {
    pub plugin_id: String,
    pub method_key: String,
    pub schema_hash: String,
}

#[derive(Debug, Clone, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct GetProtectedMethodMarkerOutput {
    pub marker: Option<ProtectedMethodMarker>,
}

#[derive(Debug, Clone, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct ProtectedMethodMarkerMutationOutput {
    pub marker: ProtectedMethodMarker,
}

/// Provenance pointer into the maintained canonical OSCAL/Qdrant mappings.
/// This is a reference, never a copied mapping row or a second graph authority.
#[derive(Debug, Clone, Serialize, Deserialize, JsonSchema, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct CanonicalMappingRef {
    /* x-3tched-field-context: {"direct_pii":"no","domain":"software","evidence":[{"chunk_id":"chk_ver_8a7c1cd4af7964e33b9b6e46_structured-v3_27","chunk_sha256":"769b89b14721853ec038c8d4a51ddd79c072aece3013b7d59ed47857f3a4c32a","source_sha256":"5b8f6f9b8117bb42ad8466d11d1695f0be9cc31350c2a3aea770614d96d70d3f","source_uri":"https://raw.githubusercontent.com/oscal-compass/compliance-trestle/ebd4da3f4758b74f4536c2b6e176a2740c573cf1/release-schemas/oscal_mapping_schema.json","version_id":"ver_8a7c1cd4af7964e33b9b6e46"}],"evidence_sufficient":"yes","linkable_pii":"no","model":"jev-1.16.0","proprietary_ip":"no","restricted":"no","review_required":true,"routing":{"confidence":810,"context":"compliance_audit"},"rubric":"field-context-grounded-v3-shared","secret":"no","semantic_role":"unresolved","source_fingerprint":"9900c0c806a8effd63177f4c5577d6f5953be55b40d85dfc1b7bbc28edfb169e","unstructured":"yes"} */ pub mapping_id: String,
    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"software","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":630,"context":"compliance_audit","ip":[30,980],"pii":[80,940]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"5b1b66e258a1b4a68b89ff888ef94e1afc991518b1722890f26d992fa5343195","unstructured":"yes"} */ pub subid: String,
    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"software","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":690,"context":"compliance_audit","ip":[20,980],"pii":[40,980]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"63695847496ac8aae8fae12de40d1cdb41c59760a56ebb0dc1df50eaea4c7cab","unstructured":"yes"} */ pub generation: String,
    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":840,"context":"compliance_audit","ip":[20,980],"pii":[80,910]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"reference","source_fingerprint":"623e5c3f77bc57e64d94c812f68d1003ebce7536ec064f51ee115e9544b8a15f","unstructured":"yes"} */ pub source: String,
    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":830,"context":"compliance_audit","ip":[30,970],"pii":[80,910]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"reference","source_fingerprint":"f39a1697a5a62393606874716f36a360c8715a796e03fa60d9ad80c1a8265dde","unstructured":"yes"} */ pub source_ref: String,
    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":830,"context":"compliance_audit","ip":[20,990],"pii":[50,970]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"evidence","source_fingerprint":"b7d870efb7cc9af4f0464bdc5129fac84c0daf3bc2768d7ef325b91627512699","unstructured":"yes"} */ pub source_sha256: String,
    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":820,"context":"compliance_audit","ip":[20,990],"pii":[40,960]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"relationship","source_fingerprint":"2619e181b35e0cae984ba13f784a3c84aca02ac79497f9f84176842e9a8d54d9","unstructured":"unresolved"} */ pub direction: String,
    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"software","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":840,"context":"compliance_audit","ip":[10,990],"pii":[30,960]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"7c6f84a61ada37554c9f3bd1619989dc513f7aa0973eed5c87a0b5a0400f9016","unstructured":"no"} */ pub resolved: bool,
}

/// Untrusted policy-author request. The admitted resolver must fetch this ID
/// and construct `CanonicalMappingRef`; clients cannot assert provenance or
/// resolution status.
#[derive(Debug, Clone, Serialize, Deserialize, JsonSchema, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct CanonicalMappingRequest {
    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"software","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":790,"context":"compliance_audit","ip":[20,990],"pii":[40,950]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"77c0b5ec80ac92be0bf527ef126b1f32ace771d438be7968c246ba661fc98a5a","unstructured":"yes"} */ pub mapping_id: String,
    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"software","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":700,"context":"compliance_audit","ip":[20,980],"pii":[50,960]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"a4e159b30da00a172ae105ec1a12fd1c0405b618e49d062ab54172450bdc161e","unstructured":"yes"} */ pub subid: String,
    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"software","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":740,"context":"compliance_audit","ip":[10,990],"pii":[30,990]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"fba46247348f0f24204530a24812e55b16e7e8a636ca6c2117cf790e221c0796","unstructured":"unresolved"} */ pub direction: String,
}

impl CanonicalMappingRequest {
    pub fn validate(&self) -> Result<()> {
        validate_text(&self.mapping_id, "mapping_id", MAX_ID_BYTES)?;
        validate_text(&self.subid, "mapping subid", MAX_ID_BYTES)?;
        ensure!(
            matches!(
                self.direction.as_str(),
                "maps_to"
                    | "covered_by"
                    | "merged_into"
                    | "renumbered_to"
                    | "split_into"
                    | "reverse:maps_to"
                    | "reverse:covered_by"
            ),
            "unsupported canonical mapping direction"
        );
        Ok(())
    }
}

impl CanonicalMappingRef {
    pub fn validate(&self) -> Result<()> {
        validate_text(&self.mapping_id, "mapping_id", MAX_ID_BYTES)?;
        validate_text(&self.subid, "mapping subid", MAX_ID_BYTES)?;
        validate_text(&self.generation, "mapping generation", MAX_ID_BYTES)?;
        validate_text(&self.source, "mapping source", MAX_ID_BYTES)?;
        validate_text(&self.source_ref, "mapping source_ref", MAX_ID_BYTES)?;
        ensure!(
            self.source_sha256.len() == 64
                && self.source_sha256.bytes().all(|b| b.is_ascii_hexdigit()),
            "mapping source_sha256 must be 64 hexadecimal characters"
        );
        ensure!(
            matches!(
                self.direction.as_str(),
                "maps_to"
                    | "covered_by"
                    | "merged_into"
                    | "renumbered_to"
                    | "split_into"
                    | "reverse:maps_to"
                    | "reverse:covered_by"
            ),
            "unsupported canonical mapping direction"
        );
        Ok(())
    }
}

impl ProtectedMethodMarker {
    pub fn validate(&self) -> Result<()> {
        validate_text(&self.plugin_id, "marker plugin_id", MAX_ID_BYTES)?;
        validate_text(&self.method_key, "marker method_key", MAX_ID_BYTES)?;
        validate_text(&self.schema_hash, "marker schema_hash", MAX_ID_BYTES)?;
        ensure!(self.revision > 0, "marker revision must be positive");
        Ok(())
    }
}

impl ProtectedMethodMarkerRequest {
    pub fn validate(&self) -> Result<()> {
        validate_text(&self.plugin_id, "marker plugin_id", MAX_ID_BYTES)?;
        validate_text(&self.method_key, "marker method_key", MAX_ID_BYTES)?;
        validate_text(&self.schema_hash, "marker schema_hash", MAX_ID_BYTES)
    }
}

pub fn apply_protected_method_marker(
    markers: &mut Vec<ProtectedMethodMarker>,
    input: SetProtectedMethodMarkerInput,
    resolved_plugin_id: &str,
    resolved_method_key: &str,
    resolved_schema_hash: &str,
) -> Result<ProtectedMethodMarker> {
    input.marker.validate()?;
    ensure!(
        input.marker.plugin_id == resolved_plugin_id
            && input.marker.method_key == resolved_method_key
            && input.marker.schema_hash == resolved_schema_hash,
        "protected-method marker does not match sealed-catalog resolution"
    );
    let existing = markers.iter().position(|marker| {
        marker.plugin_id == input.marker.plugin_id && marker.method_key == input.marker.method_key
    });
    let revision = if let Some(index) = existing {
        ensure!(
            markers[index].revision == input.expected_revision,
            "stale expected_revision"
        );
        ensure!(
            input.expected_revision > 0,
            "existing marker update requires a positive expected_revision"
        );
        markers[index]
            .revision
            .checked_add(1)
            .ok_or_else(|| anyhow::anyhow!("marker revision exhausted"))?
    } else {
        ensure!(
            input.expected_revision == 0,
            "new marker expected_revision must be zero"
        );
        1
    };
    let marker = ProtectedMethodMarker {
        plugin_id: input.marker.plugin_id,
        method_key: input.marker.method_key,
        schema_hash: input.marker.schema_hash,
        requires_policy: input.marker.requires_policy,
        revision,
    };
    marker.validate()?;
    if let Some(index) = existing {
        markers[index] = marker.clone();
    } else {
        markers.push(marker.clone());
    }
    Ok(marker)
}

#[derive(Debug, Clone, Serialize, Deserialize, JsonSchema, PartialEq, Eq)]
#[serde(rename_all = "snake_case", tag = "kind", deny_unknown_fields)]
pub enum PolicyRule {
    DenyMethod {
        plugin_id: String,
        method_key: String,
        reason: String,
    },
    TagConstraint {
        tag_id: u32,
        disposition: TagDisposition,
    },
    EgressRule {
        destination_class: String,
        allowed_provider_routes: Vec<String>,
        required_policy_revision: u64,
    },
}

#[derive(Debug, Clone, Copy, Serialize, Deserialize, JsonSchema, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum TagDisposition {
    LocalOnly,
    RequiresResidualValidation,
}

impl PolicyRule {
    pub fn validate(&self) -> Result<()> {
        match self {
            Self::DenyMethod {
                plugin_id,
                method_key,
                reason,
            } => {
                validate_text(plugin_id, "policy plugin_id", MAX_ID_BYTES)?;
                validate_text(method_key, "policy method_key", MAX_ID_BYTES)?;
                validate_text(reason, "policy reason", MAX_TEXT_BYTES)
            }
            Self::TagConstraint { tag_id, .. } => {
                ensure!(*tag_id > 0, "policy tag_id must be positive");
                Ok(())
            }
            Self::EgressRule {
                destination_class,
                allowed_provider_routes,
                required_policy_revision,
            } => {
                validate_text(destination_class, "destination_class", MAX_ID_BYTES)?;
                ensure!(
                    !allowed_provider_routes.is_empty() && allowed_provider_routes.len() <= 64,
                    "provider route count is out of bounds"
                );
                for route in allowed_provider_routes {
                    validate_text(route, "provider route", MAX_ID_BYTES)?;
                }
                ensure!(
                    *required_policy_revision > 0,
                    "required policy revision must be positive"
                );
                Ok(())
            }
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize, JsonSchema, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct PolicyRecord {
    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":640,"context":"compliance_audit","ip":[20,990],"pii":[270,730]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"identity","source_fingerprint":"704b57fa720ceb4575f9b87bcdb3a319406a2bd02709a23e93d009d727b56344","unstructured":"yes"} */ pub owner_id: String,
    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":920,"context":"compliance_audit","ip":[20,990],"pii":[50,970]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"identifier","source_fingerprint":"85260a5189f5d79ac9d1b382ad58f0285b3276378476bb1ab89c334ba790605e","unstructured":"yes"} */ pub policy_id: String,
    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"software","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":820,"context":"compliance_audit","ip":[10,990],"pii":[40,950]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"860ff433189cc7234ef5aaa08c8cd95574dae0baa434ca25288ba026aa8bd775","unstructured":"no"} */ pub revision: u64,
    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":960,"context":"compliance_audit","ip":[10,990],"pii":[30,960]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"4dd8a9fbf3213dd750c81eb0285e9ee3459b4ffe4e068e3f485b8aaff5e59df9","unstructured":"no"} */ pub active: bool,
    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":980,"context":"compliance_audit","ip":[20,980],"pii":[180,840]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"2cb35a7dab1fe4aacc11150b8623d1ab2a8f6cec50777201d7b48081fb1f2cc3","unstructured":"yes"} */ pub revocation_reason: Option<String>,
    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"privacy_compliance","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":960,"context":"compliance_audit","ip":[200,810],"pii":[40,970]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"reference","source_fingerprint":"52cfc22169e4c79eddfe742c579680faa6ade4dfb965222e31ec8de52b072acc","unstructured":"unresolved"} */ pub rule: PolicyRule,
    /* x-3tched-field-context: {"direct_pii":"no","domain":"privacy_compliance","evidence":[{"chunk_id":"chk_ver_8a7c1cd4af7964e33b9b6e46_structured-v3_2","chunk_sha256":"96ec0663f0b8bd98de753ec2b5fbbc1f22f0c1456a12283069fa9223d11c017a","source_sha256":"5b8f6f9b8117bb42ad8466d11d1695f0be9cc31350c2a3aea770614d96d70d3f","source_uri":"https://raw.githubusercontent.com/oscal-compass/compliance-trestle/ebd4da3f4758b74f4536c2b6e176a2740c573cf1/release-schemas/oscal_mapping_schema.json","version_id":"ver_8a7c1cd4af7964e33b9b6e46"}],"evidence_sufficient":"yes","linkable_pii":"no","model":"jev-1.16.0","proprietary_ip":"no","restricted":"no","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"no","semantic_role":"relationship","source_fingerprint":"ab21a45d76ab79e3876d1ee16fe1e9f964c49cad59d0b9dc6e5ad181224dd12f","unstructured":"yes"} */ pub canonical_mappings: Vec<CanonicalMappingRef>,
}

impl PolicyRecord {
    pub fn validate(&self) -> Result<()> {
        validate_text(&self.owner_id, "owner_id", MAX_ID_BYTES)?;
        validate_text(&self.policy_id, "policy_id", MAX_ID_BYTES)?;
        ensure!(self.revision > 0, "policy revision must be positive");
        self.rule.validate()?;
        if let Some(reason) = &self.revocation_reason {
            validate_text(reason, "revocation_reason", MAX_TEXT_BYTES)?;
        }
        ensure!(
            self.active == self.revocation_reason.is_none(),
            "active/revocation_reason state is inconsistent"
        );
        ensure!(
            self.canonical_mappings.len() <= 64,
            "too many canonical mapping references"
        );
        for mapping in &self.canonical_mappings {
            mapping.validate()?;
        }
        ensure!(
            self.canonical_mappings.first().is_none_or(|first| self
                .canonical_mappings
                .iter()
                .all(|item| item.generation == first.generation)),
            "canonical mapping references mix Qdrant generations"
        );
        Ok(())
    }
}

#[derive(Debug, Clone, Serialize, Deserialize, JsonSchema, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct PolicySnapshot {
    pub owner_id: String,
    pub rule_revision: u64,
    pub marker: Option<ProtectedMethodMarker>,
    pub records: Vec<PolicyRecord>,
}

/// Exact private document committed by `schema_tag_registry` publication.
#[derive(Debug, Clone, Serialize, Deserialize, JsonSchema, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct RegistryState {
    #[schemars(extend("readOnly" = true, "x-opdbus-private" = true))]
    pub revision: u64,
    #[schemars(extend("readOnly" = true, "x-opdbus-private" = true))]
    pub tags: Vec<TagDescriptor>,
    #[schemars(extend("readOnly" = true, "x-opdbus-private" = true))]
    pub policies: Vec<PolicyRecord>,
    #[schemars(extend("readOnly" = true, "x-opdbus-private" = true))]
    pub protected_methods: Vec<ProtectedMethodMarker>,
}

impl RegistryState {
    pub fn validate(&self) -> Result<()> {
        ensure!(self.tags.len() <= 10_000, "registry exceeds tag bound");
        ensure!(
            self.policies.len() <= 10_000,
            "registry exceeds policy bound"
        );
        ensure!(
            self.protected_methods.len() <= 10_000,
            "registry exceeds protected-method bound"
        );
        let mut tag_ids = std::collections::BTreeSet::new();
        let mut tag_names = std::collections::BTreeSet::new();
        for tag in &self.tags {
            tag.validate()?;
            ensure!(tag_ids.insert(tag.tag_id), "duplicate tag_id");
            ensure!(tag_names.insert(tag.name.as_str()), "duplicate tag name");
        }
        let mut policy_ids = std::collections::BTreeSet::new();
        for policy in &self.policies {
            policy.validate()?;
            ensure!(
                policy_ids.insert((policy.owner_id.as_str(), policy.policy_id.as_str())),
                "duplicate owner/policy id"
            );
        }
        let mut marker_keys = std::collections::BTreeSet::new();
        for marker in &self.protected_methods {
            marker.validate()?;
            ensure!(
                marker_keys.insert((marker.plugin_id.as_str(), marker.method_key.as_str())),
                "duplicate protected-method marker"
            );
        }
        let max_revision = self
            .tags
            .iter()
            .map(|tag| tag.revision)
            .chain(self.policies.iter().map(|policy| policy.revision))
            .chain(self.protected_methods.iter().map(|marker| marker.revision))
            .max()
            .unwrap_or(0);
        ensure!(
            self.revision >= max_revision,
            "registry revision is behind a contained record"
        );
        Ok(())
    }

    pub fn validate_for_owner(&self, owner_id: &str) -> Result<()> {
        validate_text(owner_id, "owner_id", MAX_ID_BYTES)?;
        self.validate()?;
        ensure!(
            self.policies
                .iter()
                .all(|policy| policy.owner_id == owner_id),
            "registry state contains a policy for another owner"
        );
        Ok(())
    }
}

#[derive(Debug, Clone, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct ListTagsInput {
    #[schemars(range(min = 1, max = 100))]
    pub limit: u16,
    pub cursor: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct TagIdInput {
    pub tag_id: u32,
}

impl TagIdInput {
    pub fn validate(&self) -> Result<()> {
        ensure!(self.tag_id > 0, "tag_id must be positive");
        Ok(())
    }
}

#[derive(Debug, Clone, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct ListTagsOutput {
    pub tags: Vec<TagDescriptor>,
    pub next_cursor: Option<String>,
}

impl ListTagsInput {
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
pub struct GetTagOutput {
    pub tag: Option<TagDescriptor>,
}

#[derive(Debug, Clone, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct RegisterTagInput {
    pub tag_id: u32,
    pub name: String,
    pub description: String,
    pub default_disposition: Option<TagDisposition>,
    pub associations: Vec<SchemaTagAssociationRequest>,
    pub expected_revision: u64,
    pub openflow_binding: Option<OpenFlowBindingRequest>,
}

#[derive(Debug, Clone, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct PolicyIdInput {
    pub policy_id: String,
}

impl PolicyIdInput {
    pub fn validate(&self) -> Result<()> {
        validate_text(&self.policy_id, "policy_id", MAX_ID_BYTES)
    }
}

#[derive(Debug, Clone, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct ListPoliciesInput {
    #[schemars(range(min = 1, max = 100))]
    pub limit: u16,
    pub cursor: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct ListPoliciesOutput {
    pub policies: Vec<PolicyRecord>,
    pub next_cursor: Option<String>,
}

impl ListPoliciesInput {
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
pub struct GetPolicyOutput {
    pub policy: Option<PolicyRecord>,
}

#[derive(Debug, Clone, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct AuthorPolicyInput {
    pub policy_id: String,
    pub expected_revision: u64,
    pub rule: PolicyRule,
    pub canonical_mappings: Vec<CanonicalMappingRequest>,
}

#[derive(Debug, Clone, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct UpdatePolicyInput {
    pub policy_id: String,
    pub expected_revision: u64,
    pub rule: PolicyRule,
    pub canonical_mappings: Vec<CanonicalMappingRequest>,
}

#[derive(Debug, Clone, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct RevokePolicyInput {
    pub policy_id: String,
    pub expected_revision: u64,
    pub reason: String,
}

#[derive(Debug, Clone, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct PolicyMutationOutput {
    pub policy: PolicyRecord,
    pub rule_revision: u64,
}

#[derive(Debug, Clone, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct RegisterTagOutput {
    pub tag: TagDescriptor,
    pub registry_revision: u64,
}

pub fn apply_tag_registration(
    tags: &mut Vec<TagDescriptor>,
    input: RegisterTagInput,
    resolved_associations: Vec<SchemaTagAssociation>,
    resolved_binding: Option<OpenFlowBindingRef>,
) -> Result<TagDescriptor> {
    ensure!(input.tag_id > 0, "tag_id must be positive");
    ensure!(
        input.associations.len() <= 256 && resolved_associations.len() <= 256,
        "too many schema-tag associations"
    );
    for association in &input.associations {
        association.validate()?;
    }
    for association in &resolved_associations {
        association.validate()?;
        ensure!(
            association.tag_id == input.tag_id,
            "association tag_id mismatch"
        );
    }
    ensure!(
        input.associations.len() == resolved_associations.len(),
        "resolved association count does not match request"
    );
    for request in &input.associations {
        ensure!(
            resolved_associations
                .iter()
                .any(|association| association.plugin_id == request.plugin_id
                    && association.method_key == request.method_key),
            "resolved association does not match sealed schema request"
        );
    }
    let existing_revision = tags
        .iter()
        .find(|tag| tag.tag_id == input.tag_id)
        .map(|tag| tag.revision);
    if let Some(current_revision) = existing_revision {
        ensure!(
            current_revision == input.expected_revision,
            "stale expected_revision"
        );
        ensure!(
            input.expected_revision > 0,
            "existing tag update requires a positive expected_revision"
        );
    } else {
        ensure!(
            input.expected_revision == 0,
            "new tag expected_revision must be zero"
        );
    }
    match (&input.openflow_binding, &resolved_binding) {
        (None, None) => {}
        (Some(request), Some(binding)) => {
            request.validate()?;
            binding.validate()?;
            ensure!(
                request.binding_id == binding.binding_id
                    && request.network_tag_id == binding.network_tag_id
                    && binding.network_tag_id == input.tag_id,
                "resolved OpenFlow binding does not match request/tag"
            );
        }
        _ => anyhow::bail!("OpenFlow binding resolver result does not match request"),
    }
    let proposed = TagDescriptor {
        tag_id: input.tag_id,
        name: input.name,
        description: input.description,
        default_disposition: input.default_disposition,
        revision: existing_revision
            .unwrap_or(0)
            .checked_add(1)
            .ok_or_else(|| anyhow::anyhow!("tag revision exhausted"))?,
        associations: resolved_associations,
        openflow_binding: resolved_binding,
    };
    proposed.validate()?;
    if let Some(current) = tags.iter_mut().find(|tag| tag.tag_id == proposed.tag_id) {
        *current = proposed.clone();
    } else {
        tags.push(proposed.clone());
    }
    Ok(proposed)
}

/// Pure expected-revision update helper for the plugin's owner-scoped store.
pub fn apply_policy_update(
    records: &mut [PolicyRecord],
    owner_id: &str,
    input: UpdatePolicyInput,
    resolved_mappings: Vec<CanonicalMappingRef>,
) -> Result<PolicyRecord> {
    validate_text(owner_id, "owner_id", MAX_ID_BYTES)?;
    validate_text(&input.policy_id, "policy_id", MAX_ID_BYTES)?;
    validate_mapping_resolution(&input.canonical_mappings, &resolved_mappings)?;
    let current = records
        .iter_mut()
        .find(|record| record.owner_id == owner_id && record.policy_id == input.policy_id)
        .ok_or_else(|| anyhow::anyhow!("policy not found for owner"))?;
    ensure!(current.active, "revoked policy cannot be updated");
    ensure!(
        current.revision == input.expected_revision,
        "stale expected_revision"
    );
    input.rule.validate()?;
    current.revision = current
        .revision
        .checked_add(1)
        .ok_or_else(|| anyhow::anyhow!("policy revision exhausted"))?;
    current.rule = input.rule;
    current.canonical_mappings = resolved_mappings;
    Ok(current.clone())
}

pub fn author_policy(
    records: &mut Vec<PolicyRecord>,
    owner_id: &str,
    input: AuthorPolicyInput,
    resolved_mappings: Vec<CanonicalMappingRef>,
) -> Result<PolicyRecord> {
    validate_text(owner_id, "owner_id", MAX_ID_BYTES)?;
    validate_text(&input.policy_id, "policy_id", MAX_ID_BYTES)?;
    ensure!(
        input.expected_revision == 0,
        "new policy expected_revision must be zero"
    );
    ensure!(
        !records
            .iter()
            .any(|record| record.owner_id == owner_id && record.policy_id == input.policy_id),
        "policy already exists for owner"
    );
    input.rule.validate()?;
    validate_mapping_resolution(&input.canonical_mappings, &resolved_mappings)?;
    let record = PolicyRecord {
        owner_id: owner_id.to_owned(),
        policy_id: input.policy_id,
        revision: 1,
        active: true,
        revocation_reason: None,
        rule: input.rule,
        canonical_mappings: resolved_mappings,
    };
    record.validate()?;
    records.push(record.clone());
    Ok(record)
}

fn validate_mapping_resolution(
    requests: &[CanonicalMappingRequest],
    resolved: &[CanonicalMappingRef],
) -> Result<()> {
    ensure!(
        requests.len() <= 64 && resolved.len() <= 64,
        "too many canonical mapping references"
    );
    for request in requests {
        request.validate()?;
    }
    for mapping in resolved {
        mapping.validate()?;
    }
    ensure!(
        requests.len() == resolved.len(),
        "resolved Qdrant mapping count does not match policy request"
    );
    for request in requests {
        ensure!(
            resolved
                .iter()
                .any(|mapping| mapping.mapping_id == request.mapping_id
                    && mapping.subid == request.subid
                    && mapping.direction == request.direction),
            "resolved Qdrant mapping does not match requested reference"
        );
    }
    ensure!(
        resolved.first().is_none_or(|first| resolved
            .iter()
            .all(|item| item.generation == first.generation)),
        "resolved Qdrant mappings mix generations"
    );
    Ok(())
}

pub fn revoke_policy(
    records: &mut [PolicyRecord],
    owner_id: &str,
    policy_id: &str,
    expected_revision: u64,
    reason: &str,
) -> Result<PolicyRecord> {
    validate_text(owner_id, "owner_id", MAX_ID_BYTES)?;
    validate_text(policy_id, "policy_id", MAX_ID_BYTES)?;
    validate_text(reason, "revocation reason", MAX_TEXT_BYTES)?;
    let current = records
        .iter_mut()
        .find(|record| record.owner_id == owner_id && record.policy_id == policy_id)
        .ok_or_else(|| anyhow::anyhow!("policy not found for owner"))?;
    ensure!(current.active, "policy is already revoked");
    ensure!(
        current.revision == expected_revision,
        "stale expected_revision"
    );
    current.revision = current
        .revision
        .checked_add(1)
        .ok_or_else(|| anyhow::anyhow!("policy revision exhausted"))?;
    current.active = false;
    current.revocation_reason = Some(reason.to_owned());
    Ok(current.clone())
}
