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
    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"software","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":540,"context":"code_schema","ip":[40,970],"pii":[30,980]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"identifier","source_fingerprint":"3a4e56079002370a192640f7e0b9648c3d6bda1699f1f7d15d63c55fda5657df","st":[57,780,3],"unstructured":"yes","semantic_type_hint":"resource_identifier"} */ pub binding_id: String,
    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"software","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":420,"context":"code_schema","ip":[10,990],"pii":[10,990]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"e91787572247140249d78aad9cd0c15f2cafd25196f42647e2a9d2a74bae07a9","st":[76,790,3],"unstructured":"no","semantic_type_hint":"version"} */ pub revision: u64,
    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"software","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":540,"context":"code_schema","ip":[30,970],"pii":[20,990]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"331609ec86344f48749d22fdf42bc6d162df4a8b080035b5bde862de67aa4d9f","st":[57,790,3],"unstructured":"yes","semantic_type_hint":"resource_identifier"} */ pub plugin_id: String,
    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"software","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":740,"context":"code_schema","ip":[30,970],"pii":[20,990]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"f08ed74db81835208c9021cc40cbed77194b8abe83d390ccfac02e07a7c03281","st":[57,680,3],"unstructured":"yes","semantic_type_hint":"resource_identifier"} */ pub method_key: String,
    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"software","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":690,"context":"code_schema","ip":[30,980],"pii":[10,990]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"evidence","source_fingerprint":"c190fbbcd0acce9be3944e381492db3d5ea98d63df89321b1cc0506ff4135b40","st":[26,1000,3],"unstructured":"yes","semantic_type_hint":"hash_digest"} */ pub schema_hash: String,
    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":570,"context":"infrastructure","ip":[10,990],"pii":[20,980]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"06e0569549904db9ed1725b70d77ed34f357af0666b85d40451392560c783e5d","st":[57,860,3],"unstructured":"unresolved","semantic_type_hint":"resource_identifier"} */ /// Numeric registry tag identity; interpretation belongs to OpenFlow.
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
    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"software","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":430,"context":"code_schema","ip":[40,970],"pii":[40,970]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"7b33e758d90676c438fb78cb6da59dcc7f9f0901baf21e6eafe462d805f3ff4b","st":[57,680,3],"unstructured":"yes","semantic_type_hint":"resource_identifier"} */ pub binding_id: String,
    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":330,"context":"code_schema","ip":[10,990],"pii":[40,970]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"8edb12939101a6b8ee319c38e621ce0de56d02a2fda674ff481318b19e7a4bbf","st":[57,740,3],"unstructured":"unresolved","semantic_type_hint":"resource_identifier"} */ pub network_tag_id: u32,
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
    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"software","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":760,"context":"code_schema","ip":[40,970],"pii":[20,990]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"2b3fb80f90c00642e88c16f461200e010661473d836fb0fe73afea33baa933f6","st":[57,790,3],"unstructured":"yes","semantic_type_hint":"resource_identifier"} */ pub plugin_id: String,
    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"software","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":830,"context":"code_schema","ip":[40,970],"pii":[20,990]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"3d043d7caeea33efa9b0ae089f2c6ea196a01418bf80ba3883e421b91747b261","st":[57,620,3],"unstructured":"yes","semantic_type_hint":"unknown"} */ pub method_key: String,
    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"software","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":790,"context":"code_schema","ip":[40,960],"pii":[10,990]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"evidence","source_fingerprint":"f9654fcdf88a138be4618fdeb9f44183776b42a285bf3e35973cc8cc029b63ff","st":[26,1000,3],"unstructured":"yes","semantic_type_hint":"hash_digest"} */ pub schema_hash: String,
    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"software","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":610,"context":"code_schema","ip":[10,990],"pii":[10,990]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"identifier","source_fingerprint":"e16e827f6ff50ad3b402268ded57366a6dda84f0cd09c64061879a05adfcda86","st":[57,850,3],"unstructured":"no","semantic_type_hint":"resource_identifier"} */ pub tag_id: u32,
}

#[derive(Debug, Clone, Serialize, Deserialize, JsonSchema, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct SchemaTagAssociationRequest {
    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"software","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":760,"context":"code_schema","ip":[40,970],"pii":[20,990]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"d0de2a1936a133d9e10a34202aa38872319bc57bcd32282de8af4c514f4e4252","st":[57,820,3],"unstructured":"yes","semantic_type_hint":"resource_identifier"} */ pub plugin_id: String,
    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"software","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":790,"context":"code_schema","ip":[30,980],"pii":[30,980]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"80e96d6d44196098b288181d16cfb96080f298978e6abffaa3f4642bc09eb3d9","st":[57,680,3],"unstructured":"yes","semantic_type_hint":"resource_identifier"} */ pub method_key: String,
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
    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"software","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":480,"context":"code_schema","ip":[10,990],"pii":[20,990]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"identifier","source_fingerprint":"ed30f066fa689de99dddde155c717766a023749dc8e4812a31abcf54cabc3e5b","st":[57,890,3],"unstructured":"no","semantic_type_hint":"resource_identifier"} */ pub tag_id: u32,
    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"software","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":630,"context":"code_schema","ip":[40,970],"pii":[60,940]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"8d8d8ad14e86c23b85a0603414ac82ae1660b12924b75562d425d7cbd482dfdf","st":[66,980,3],"unstructured":"yes","semantic_type_hint":"text"} */ pub name: String,
    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"software","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":720,"context":"code_schema","ip":[30,970],"pii":[130,870]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"content","source_fingerprint":"2fa51eaacde26597ff1fd4bd3bf6eb0500d1523139f193592f44280e5531359c","st":[14,960,1],"unstructured":"yes","semantic_type_hint":"description"} */ pub description: String,
    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"privacy_compliance","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":580,"context":"code_schema","ip":[30,980],"pii":[40,970]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"e3e309f5dde413b04a4dbce248bedd40c2b74689ecf5ae2a5b86a46333f3f5ca","st":[70,800,3],"unstructured":"yes","semantic_type_hint":"unknown"} */ pub default_disposition: Option<TagDisposition>,
    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"software","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":490,"context":"code_schema","ip":[10,990],"pii":[20,990]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"41922e6e931a5f5f2dd2dbbc9f3e1011c540900b5a3ce49865e2070b9fb05968","st":[76,900,3],"unstructured":"no","semantic_type_hint":"version"} */ pub revision: u64,
    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":770,"context":"code_schema","ip":[70,940],"pii":[470,550]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"relationship","source_fingerprint":"07b14b2be195172487daab6273ed205a19eefd61ca32ac91a40f30c306e3be37","st":[3,990,3],"unstructured":"yes","semantic_type_hint":"collection"} */ pub associations: Vec<SchemaTagAssociation>,
    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":520,"context":"code_schema","ip":[90,920],"pii":[90,920]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"0269606a85523696bf029347b2e093124dd5ff21410f3978445556160403c941","st":[65,750,3],"unstructured":"yes","semantic_type_hint":"structured_record"} */ pub openflow_binding: Option<OpenFlowBindingRef>,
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
    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"software","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":570,"context":"code_schema","ip":[70,940],"pii":[30,980]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"90ac81021894e59e02182a27ad57db4cbec2b8f2fed2ecbf83a25b8225aa37b5","st":[57,880,3],"unstructured":"yes","semantic_type_hint":"resource_identifier"} */ pub plugin_id: String,
    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"software","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":660,"context":"code_schema","ip":[60,950],"pii":[40,970]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"9054b8ee4e4ce8adc5a7e15257f88197ba235b97d5209e30e57f179cd8139868","st":[57,740,3],"unstructured":"yes","semantic_type_hint":"resource_identifier"} */ pub method_key: String,
    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"software","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":720,"context":"code_schema","ip":[40,970],"pii":[30,980]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"evidence","source_fingerprint":"2fb38ec69a68c7c3a9d23b1d01998c0ff810bbef2773c15b7fe3ae8c5ef4af82","st":[26,1000,3],"unstructured":"yes","semantic_type_hint":"hash_digest"} */ pub schema_hash: String,
    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":370,"context":"code_schema","ip":[10,990],"pii":[30,980]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"policy","source_fingerprint":"dfa3473596762c9f1b3ab5b27c366946b9606c12cb7ac6a4eafbb3bac3e953f4","st":[1,1000,3],"unstructured":"no","semantic_type_hint":"boolean_flag"} */ pub requires_policy: bool,
    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"software","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":410,"context":"structural_metadata","ip":[20,980],"pii":[20,980]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"8db845d5841b254502e7f63636b441ca11b9b4aa9fbfd2a727d217180b649030","st":[76,960,3],"unstructured":"no","semantic_type_hint":"version"} */ pub revision: u64,
}

#[derive(Debug, Clone, Serialize, Deserialize, JsonSchema, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct ProtectedMethodMarkerRequest {
    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"software","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":600,"context":"code_schema","ip":[60,950],"pii":[30,980]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"0353053ff6374212ac62b9d2b89d14111d4f0c34b9a3be397ab51872c98b301e","st":[57,850,3],"unstructured":"yes","semantic_type_hint":"resource_identifier"} */ pub plugin_id: String,
    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"software","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":680,"context":"code_schema","ip":[70,940],"pii":[50,960]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"4ac86ac3f6b17968bcad8c649dfec9acbe99ef3f932f29884551a48196ef81bf","st":[57,790,3],"unstructured":"yes","semantic_type_hint":"resource_identifier"} */ pub method_key: String,
    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"software","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":770,"context":"code_schema","ip":[40,970],"pii":[30,980]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"evidence","source_fingerprint":"b5bd19aca2b17a7d733eed6c116b298c4f8904690455d48c8a1c6da35ce13a3b","st":[26,1000,3],"unstructured":"yes","semantic_type_hint":"hash_digest"} */ pub schema_hash: String,
    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":410,"context":"compliance_audit","ip":[10,990],"pii":[20,980]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"policy","source_fingerprint":"384d68ad689c70b79329e9657291daf6c4b9b84e15af2fd4531fc968e0256c00","st":[1,1000,3],"unstructured":"no","semantic_type_hint":"boolean_flag"} */ pub requires_policy: bool,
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
    /* x-3tched-field-context: {"direct_pii":"no","domain":"software","evidence":[{"chunk_id":"chk_ver_8a7c1cd4af7964e33b9b6e46_structured-v3_27","chunk_sha256":"769b89b14721853ec038c8d4a51ddd79c072aece3013b7d59ed47857f3a4c32a","source_sha256":"5b8f6f9b8117bb42ad8466d11d1695f0be9cc31350c2a3aea770614d96d70d3f","source_uri":"https://raw.githubusercontent.com/oscal-compass/compliance-trestle/ebd4da3f4758b74f4536c2b6e176a2740c573cf1/release-schemas/oscal_mapping_schema.json","version_id":"ver_8a7c1cd4af7964e33b9b6e46"}],"evidence_sufficient":"yes","linkable_pii":"no","model":"jev-1.16.0","proprietary_ip":"no","restricted":"no","review_required":true,"routing":{"confidence":810,"context":"compliance_audit"},"rubric":"field-context-grounded-v3-shared","secret":"no","semantic_role":"unresolved","source_fingerprint":"4259d286f7c1d7dbc7134115fb4b6fc883cb83b8e9a3df13f36db58f9f30c397","st":[57,790,3],"unstructured":"yes","semantic_type_hint":"resource_identifier"} */ pub mapping_id: String,
    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"software","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":630,"context":"compliance_audit","ip":[30,980],"pii":[80,940]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"27b5db20f2d14b66c1aa1d2a38068b408303bf13e07ee3f14a1972c40908b179","st":[24,780,3],"unstructured":"yes","semantic_type_hint":"generic_identifier"} */ pub subid: String,
    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"software","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":690,"context":"compliance_audit","ip":[20,980],"pii":[40,980]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"1d48b1ec197ef2d194e424aef6c90daf77f897e0187af34b4b814860b9ef5cdd","st":[76,520,3],"unstructured":"yes","semantic_type_hint":"unknown"} */ pub generation: String,
    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":840,"context":"compliance_audit","ip":[20,980],"pii":[80,910]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"reference","source_fingerprint":"0608a258e790f7e8461e51c20c531de6315d8d438627529f70b5c5748e98c8dc","st":[24,380,3],"unstructured":"yes","semantic_type_hint":"unknown"} */ pub source: String,
    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":830,"context":"compliance_audit","ip":[30,970],"pii":[80,910]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"reference","source_fingerprint":"eaf31d7b3d4422d077c9cc317ed38d784742bf40c913b297fa0dec306d1a0bbd","st":[24,550,3],"unstructured":"yes","semantic_type_hint":"unknown"} */ pub source_ref: String,
    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":830,"context":"compliance_audit","ip":[20,990],"pii":[50,970]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"evidence","source_fingerprint":"3c3ca7845395c9b304cb56d5913e015a0821e481b41b14d3c509e4e9eca90e7d","st":[26,990,3],"unstructured":"yes","semantic_type_hint":"hash_digest"} */ pub source_sha256: String,
    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":820,"context":"compliance_audit","ip":[20,990],"pii":[40,960]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"relationship","source_fingerprint":"664a7f154138ea11b4a9cb522df8cd7af5407699ed327c231a8dbd90855afc5d","st":[70,540,3],"unstructured":"unresolved","semantic_type_hint":"unknown"} */ pub direction: String,
    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"software","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":840,"context":"compliance_audit","ip":[10,990],"pii":[30,960]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"cea8ffd3f2bbea06a6f078b6671bbd4729f3c33776435aa3df699c78476089ad","st":[1,1000,3],"unstructured":"no","semantic_type_hint":"boolean_flag"} */ pub resolved: bool,
}

/// Untrusted policy-author request. The admitted resolver must fetch this ID
/// and construct `CanonicalMappingRef`; clients cannot assert provenance or
/// resolution status.
#[derive(Debug, Clone, Serialize, Deserialize, JsonSchema, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct CanonicalMappingRequest {
    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"software","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":790,"context":"compliance_audit","ip":[20,990],"pii":[40,950]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"60b6ff59a1e33f79febd90366c133d4460d1a1b22e1da038b2fda40d733533e2","st":[57,810,3],"unstructured":"yes","semantic_type_hint":"resource_identifier"} */ pub mapping_id: String,
    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"software","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":700,"context":"compliance_audit","ip":[20,980],"pii":[50,960]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"38ca22045ebca0b1b41f4de649fe002137b95d702ead03c242e4a531bc9a12d6","st":[24,750,3],"unstructured":"yes","semantic_type_hint":"generic_identifier"} */ pub subid: String,
    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"software","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":740,"context":"compliance_audit","ip":[10,990],"pii":[30,990]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"bfd71eb7ee05f107cee0d76da0cd33f62cf2c8f3dcfef5e1a54f1bb8a5119ca1","st":[70,520,3],"unstructured":"unresolved","semantic_type_hint":"unknown"} */ pub direction: String,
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
    /// Policy against a field tag taken directly from the sealed schema.
    /// This does not create a registry association or grant a capability.
    FieldTagConstraint {
        selector: FieldTagSelector,
        disposition: TagDisposition,
    },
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

/// A tag is the exact schema field path; a selector may also match fields
/// carrying a particular reviewed sensitivity judgment.
#[derive(Debug, Clone, Serialize, Deserialize, JsonSchema, PartialEq, Eq)]
#[serde(rename_all = "snake_case", tag = "kind", deny_unknown_fields)]
pub enum FieldTagSelector {
    ExactField {
        plugin_id: String,
        field_path: String,
    },
    Classification {
        classification: FieldClassificationTag,
    },
}

#[derive(Debug, Clone, Copy, Serialize, Deserialize, JsonSchema, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum FieldClassificationTag {
    DirectPii,
    LinkablePii,
    ProprietaryIp,
    Secret,
    Restricted,
    Unresolved,
}

impl FieldTagSelector {
    pub fn validate(&self) -> Result<()> {
        if let Self::ExactField { plugin_id, field_path } = self {
            validate_text(plugin_id, "field tag plugin", MAX_ID_BYTES)?;
            validate_text(field_path, "field tag path", 8192)?;
            let (root, pointer) = field_path.split_once('#')
                .ok_or_else(|| anyhow::anyhow!("schema field tag needs root and JSON pointer"))?;
            ensure!(pointer.starts_with('/') &&
                (root == "state" || root.starts_with("method_input:") ||
                 root.starts_with("method_result:") || root.starts_with("signal:")),
                "invalid canonical field tag");
        }
        Ok(())
    }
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
            Self::FieldTagConstraint { selector, .. } => selector.validate(),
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
    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":640,"context":"compliance_audit","ip":[20,990],"pii":[270,730]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"identity","source_fingerprint":"714e305bed053828b402874f490803a6d70ae5749b3988a236789998d20d498f","st":[72,450,3],"unstructured":"yes","semantic_type_hint":"unknown"} */ pub owner_id: String,
    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":920,"context":"compliance_audit","ip":[20,990],"pii":[50,970]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"identifier","source_fingerprint":"b34582d0bc0255d4f0335253a0e3580f35f50802d23a102438b3f3280cb8c867","st":[57,890,3],"unstructured":"yes","semantic_type_hint":"resource_identifier"} */ pub policy_id: String,
    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"software","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":820,"context":"compliance_audit","ip":[10,990],"pii":[40,950]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"5e04f0e13c0e427c7cee129cc7f613f21e16eee198eb174b1daf41405cd26de8","st":[76,970,3],"unstructured":"no","semantic_type_hint":"version"} */ pub revision: u64,
    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":960,"context":"compliance_audit","ip":[10,990],"pii":[30,960]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"3c1d2ec57164a7c9f925b15c4466b0d1a9dce273a75795bac6146aa44a8b3958","st":[1,980,3],"unstructured":"no","semantic_type_hint":"boolean_flag"} */ pub active: bool,
    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":980,"context":"compliance_audit","ip":[20,980],"pii":[180,840]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"b32a804ca37cc3d5ab7332b7ce50aadfa45c643ad5c9defe294fa6662ead3e08","st":[14,790,3],"unstructured":"yes","semantic_type_hint":"description"} */ pub revocation_reason: Option<String>,
    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"privacy_compliance","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":960,"context":"compliance_audit","ip":[200,810],"pii":[40,970]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"reference","source_fingerprint":"d631bb038b7ddcc2009d15aa0898a8782ee32defdb38ddbdc030c4ebeade5bec","st":[59,770,3],"unstructured":"unresolved","semantic_type_hint":"schema_reference"} */ pub rule: PolicyRule,
    /* x-3tched-field-context: {"direct_pii":"no","domain":"privacy_compliance","evidence":[{"chunk_id":"chk_ver_8a7c1cd4af7964e33b9b6e46_structured-v3_2","chunk_sha256":"96ec0663f0b8bd98de753ec2b5fbbc1f22f0c1456a12283069fa9223d11c017a","source_sha256":"5b8f6f9b8117bb42ad8466d11d1695f0be9cc31350c2a3aea770614d96d70d3f","source_uri":"https://raw.githubusercontent.com/oscal-compass/compliance-trestle/ebd4da3f4758b74f4536c2b6e176a2740c573cf1/release-schemas/oscal_mapping_schema.json","version_id":"ver_8a7c1cd4af7964e33b9b6e46"}],"evidence_sufficient":"yes","linkable_pii":"no","model":"jev-1.16.0","proprietary_ip":"no","restricted":"no","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"no","semantic_role":"relationship","source_fingerprint":"b81db7c0c9276ef89dc45a1261fb67227a026a4cbea170a1852d75331998ace0","st":[3,990,3],"unstructured":"yes","semantic_type_hint":"collection"} */ pub canonical_mappings: Vec<CanonicalMappingRef>,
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
