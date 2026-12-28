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
    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"software","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":540,"context":"code_schema","ip":[40,970],"pii":[30,980]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"identifier","source_fingerprint":"4d062d5d29273be111c1d2ddb751ff21ef71155e463c2786a747f5e1e55f3880","st":[57,780,3],"unstructured":"yes","semantic_type_hint":"resource_identifier"} */ pub binding_id: String,
    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"software","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":420,"context":"code_schema","ip":[10,990],"pii":[10,990]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"581b49a8d29204e697cf423f9f2bb8d87849a9a2367a129db4665163dbe07f66","st":[76,790,3],"unstructured":"no","semantic_type_hint":"version"} */ pub revision: u64,
    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"software","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":540,"context":"code_schema","ip":[30,970],"pii":[20,990]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"ae5fa6ed14032dff40667e0e18e500a1332c732c4984efcf361d2db046a0b1ef","st":[57,790,3],"unstructured":"yes","semantic_type_hint":"resource_identifier"} */ pub plugin_id: String,
    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"software","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":740,"context":"code_schema","ip":[30,970],"pii":[20,990]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"c84a861ed21744648db8bf12067b7154e5698e6da1e1c4890dc5a7392baad05d","st":[57,680,3],"unstructured":"yes","semantic_type_hint":"resource_identifier"} */ pub method_key: String,
    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"software","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":690,"context":"code_schema","ip":[30,980],"pii":[10,990]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"evidence","source_fingerprint":"23b1ee081785a6c61d319512f408a5237715d4cd7787fe2db1eb7c4f4088beb9","st":[26,1000,3],"unstructured":"yes","semantic_type_hint":"hash_digest"} */ pub schema_hash: String,
    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"cheaper-inference/deepseek-v4.1-flash-1214","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"identifier","source_fingerprint":"f05daafed854fd682668fee1d34e698f8778692a2af3d96a06a67cbf29f7a553","st":[24,750,3],"unstructured":"no","semantic_type_hint":"generic_identifier"} */ /// Numeric registry tag identity; interpretation belongs to OpenFlow.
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
    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"software","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":430,"context":"code_schema","ip":[40,970],"pii":[40,970]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"2b2942648d8ff3bf923f33eb8119def5db4e009aea9b5918aa8b76fec376888c","st":[57,680,3],"unstructured":"yes","semantic_type_hint":"resource_identifier"} */ pub binding_id: String,
    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":330,"context":"code_schema","ip":[10,990],"pii":[40,970]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"f66d2e4fbc9526a0916615908dd124352f90e3b2793b72cfca1ccf2e349a66d7","st":[57,740,3],"unstructured":"unresolved","semantic_type_hint":"resource_identifier"} */ pub network_tag_id: u32,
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
    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"software","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":760,"context":"code_schema","ip":[40,970],"pii":[20,990]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"0ade64e291373784880cab8b0674128adaa3daf332c897fb98ff70aa870b75ca","st":[57,790,3],"unstructured":"yes","semantic_type_hint":"resource_identifier"} */ pub plugin_id: String,
    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"software","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":830,"context":"code_schema","ip":[40,970],"pii":[20,990]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"d662522340ef95587e7ab81b5cb71843a50da0cf5c3a7390f65a6bce7f0b751f","st":[57,620,3],"unstructured":"yes","semantic_type_hint":"unknown"} */ pub method_key: String,
    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"software","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":790,"context":"code_schema","ip":[40,960],"pii":[10,990]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"evidence","source_fingerprint":"0f101bd0882bf40cb66a0560b2d7f329b73def16d08f8b0e03eb031a1ac01de5","st":[26,1000,3],"unstructured":"yes","semantic_type_hint":"hash_digest"} */ pub schema_hash: String,
    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"software","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":610,"context":"code_schema","ip":[10,990],"pii":[10,990]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"identifier","source_fingerprint":"f6444e081086c25b4e6d574c8fefe013e5d402ccb9db80aa20b43d666216fb31","st":[57,850,3],"unstructured":"no","semantic_type_hint":"resource_identifier"} */ pub tag_id: u32,
}

#[derive(Debug, Clone, Serialize, Deserialize, JsonSchema, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct SchemaTagAssociationRequest {
    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"software","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":760,"context":"code_schema","ip":[40,970],"pii":[20,990]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"b5e5d40cf43294fe5d7ee49af3a40718098cbcda8a6cc91c1543c17d9cb5597d","st":[57,820,3],"unstructured":"yes","semantic_type_hint":"resource_identifier"} */ pub plugin_id: String,
    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"software","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":790,"context":"code_schema","ip":[30,980],"pii":[30,980]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"4cebfe9af528667012cf41d40902b262bf7f1d257b96f320b4f82077d6bc4630","st":[57,680,3],"unstructured":"yes","semantic_type_hint":"resource_identifier"} */ pub method_key: String,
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
    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"software","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":480,"context":"code_schema","ip":[10,990],"pii":[20,990]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"identifier","source_fingerprint":"c66033e1628ba6f4c85774c8d2109dba3178253c155befcf661dd40ba02d5bf8","st":[57,890,3],"unstructured":"no","semantic_type_hint":"resource_identifier"} */ pub tag_id: u32,
    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"software","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":630,"context":"code_schema","ip":[40,970],"pii":[60,940]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"99a3dc53539e9d353663fe5c0477d15e4b16b2c62500a5e652a61aa753159aad","st":[66,980,3],"unstructured":"yes","semantic_type_hint":"text"} */ pub name: String,
    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"software","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":720,"context":"code_schema","ip":[30,970],"pii":[130,870]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"content","source_fingerprint":"c0bd56d0c5fbbac58bc2a567b4e74f3f4890139dbfb39675bb90fbb1839d19fb","st":[14,960,1],"unstructured":"yes","semantic_type_hint":"description"} */ pub description: String,
    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"privacy_compliance","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":580,"context":"code_schema","ip":[30,980],"pii":[40,970]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"e7f807f8450b5e453249c76f080341db0f69d90425a7e100a7778b9ae983c618","st":[70,800,3],"unstructured":"yes","semantic_type_hint":"unknown"} */ pub default_disposition: Option<TagDisposition>,
    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"software","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":490,"context":"code_schema","ip":[10,990],"pii":[20,990]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"575e8c84a4767737e47a7011f6387093ba0db179c055d8a80df89360252d0ffb","st":[76,900,3],"unstructured":"no","semantic_type_hint":"version"} */ pub revision: u64,
    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":770,"context":"code_schema","ip":[70,940],"pii":[470,550]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"relationship","source_fingerprint":"2b9b342bd6e74c0600ded58ed34ffaf465318b58a0b1f571f18b45c6a039c393","st":[3,990,3],"unstructured":"yes","semantic_type_hint":"collection"} */ pub associations: Vec<SchemaTagAssociation>,
    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":520,"context":"code_schema","ip":[90,920],"pii":[90,920]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"97ea7970aadd4cbdc3f6ada2d7470f96fd1372e12de1de4ce98528d242a43e28","st":[65,750,3],"unstructured":"yes","semantic_type_hint":"structured_record"} */ pub openflow_binding: Option<OpenFlowBindingRef>,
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
    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"software","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":570,"context":"code_schema","ip":[70,940],"pii":[30,980]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"e226cd53f9c5963d9b53ed4ca5268f464f98bce7b2cd018d44d7006cedef4e08","st":[57,880,3],"unstructured":"yes","semantic_type_hint":"resource_identifier"} */ pub plugin_id: String,
    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"software","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":660,"context":"code_schema","ip":[60,950],"pii":[40,970]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"a4e579a5bbd5941c931652f46b63b72804d5b90a741dfa13504953faa9da900b","st":[57,740,3],"unstructured":"yes","semantic_type_hint":"resource_identifier"} */ pub method_key: String,
    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"software","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":720,"context":"code_schema","ip":[40,970],"pii":[30,980]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"evidence","source_fingerprint":"7edd5ec4af25f5144ab9f6daa9e044307c9ca4148640f6380e094736cdeea450","st":[26,1000,3],"unstructured":"yes","semantic_type_hint":"hash_digest"} */ pub schema_hash: String,
    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":370,"context":"code_schema","ip":[10,990],"pii":[30,980]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"policy","source_fingerprint":"b021cebb7d6f642ff4594752527a18c884e362f2ff5f8685e2d0242757029b14","st":[1,1000,3],"unstructured":"no","semantic_type_hint":"boolean_flag"} */ pub requires_policy: bool,
    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"software","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":410,"context":"structural_metadata","ip":[20,980],"pii":[20,980]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"0489fc827e398d9531a07d981f791a673e703c63b7168dc0994ba3eadf93cd8c","st":[76,960,3],"unstructured":"no","semantic_type_hint":"version"} */ pub revision: u64,
}

#[derive(Debug, Clone, Serialize, Deserialize, JsonSchema, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct ProtectedMethodMarkerRequest {
    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"software","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":600,"context":"code_schema","ip":[60,950],"pii":[30,980]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"34646618e26ca9114e47b10e2f20ac6f6801209a6e832d8eaa4ed30d3f8f61ca","st":[57,850,3],"unstructured":"yes","semantic_type_hint":"resource_identifier"} */ pub plugin_id: String,
    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"software","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":680,"context":"code_schema","ip":[70,940],"pii":[50,960]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"822df6ea746181bb5e80ef9269695876dc1e70e47aacb5dfff51c4f5f4ac4c41","st":[57,790,3],"unstructured":"yes","semantic_type_hint":"resource_identifier"} */ pub method_key: String,
    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"software","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":770,"context":"code_schema","ip":[40,970],"pii":[30,980]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"evidence","source_fingerprint":"e1995568719d66464e7bdc2c9bd6569878f8ce6cc7cf2a1ae43a9c044a969a53","st":[26,1000,3],"unstructured":"yes","semantic_type_hint":"hash_digest"} */ pub schema_hash: String,
    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":410,"context":"compliance_audit","ip":[10,990],"pii":[20,980]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"policy","source_fingerprint":"61691c07338c715577eab8cbab8cf144177000822faf71f1a804140183d0e4bc","st":[1,1000,3],"unstructured":"no","semantic_type_hint":"boolean_flag"} */ pub requires_policy: bool,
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
    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"software","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"cheaper-inference/deepseek-v4.1-flash-1214","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"identifier","source_fingerprint":"0a4a07b8c55f400e28478438e997063377bc258c3f4e74cccdf3b0676d6dc001","st":[24,850,3],"unstructured":"no","semantic_type_hint":"generic_identifier"} */ pub mapping_id: String,
    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"cheaper-inference/deepseek-v4.1-flash-1214","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"a7e328aab2f4d4815acf5f682fd133a33e1adb6a74748697bd52124cbed03ad7","st":[24,700,3],"unstructured":"unresolved","semantic_type_hint":"generic_identifier"} */ pub subid: String,
    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"cheaper-inference/deepseek-v4.1-flash-1214","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"5c515ce56340623243628fe5aa6ed54e07cf0f2108d6bf9da584fb6e3deaca1f","st":[76,700,3],"unstructured":"unresolved","semantic_type_hint":"version"} */ pub generation: String,
    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"cheaper-inference/deepseek-v4.1-flash-1214","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"reference","source_fingerprint":"698e1fbb101a0e2e43dadba4b0caa00a2e5812e5712fdf2b4b2c904bb3465668","st":[24,600,3],"unstructured":"unresolved","semantic_type_hint":"unknown"} */ pub source: String,
    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"cheaper-inference/deepseek-v4.1-flash-1214","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"reference","source_fingerprint":"8923cf78e9723bcf3400b8a9f12781bc06c18a51bbdcfab0925d7e2640ca179b","st":[24,750,3],"unstructured":"unresolved","semantic_type_hint":"generic_identifier"} */ pub source_ref: String,
    /* x-3tched-field-context: {"direct_pii":"no","domain":"audit","evidence":[{"chunk_id":"chk_ver_d5bab68ca342a45d64340ade_structured-v3_127","chunk_sha256":"da3e8e850c11045a6e1e81e67d064f9e4b0a5d7b7f70a6f09434c0d93107af3c","source_sha256":"d2d60c631913c95ec9f4520d419ae20af023a8296079a6b3258ad399dd0c94b5","source_uri":"https://raw.githubusercontent.com/usnistgov/oscal-tools/3bce753b76b5e200777697021a77f8dee42b2300/csx/validator/generators/oscal_complete_metaschema-COMPOSED.xml","version_id":"ver_d5bab68ca342a45d64340ade"}],"evidence_sufficient":"yes","linkable_pii":"no","model":"cheaper-inference/deepseek-v4.1-flash-1214","proprietary_ip":"no","restricted":"no","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"no","semantic_role":"evidence","source_fingerprint":"af41a7b485a3901e20fa22528854a4846d1591bf6a4daed93f65e236feeef1b0","st":[26,950,3],"unstructured":"no","semantic_type_hint":"hash_digest"} */ pub source_sha256: String,
    /* x-3tched-field-context: {"direct_pii":"no","domain":"software","evidence":[{"chunk_id":"chk_ver_d5bab68ca342a45d64340ade_structured-v3_127","chunk_sha256":"da3e8e850c11045a6e1e81e67d064f9e4b0a5d7b7f70a6f09434c0d93107af3c","source_sha256":"d2d60c631913c95ec9f4520d419ae20af023a8296079a6b3258ad399dd0c94b5","source_uri":"https://raw.githubusercontent.com/usnistgov/oscal-tools/3bce753b76b5e200777697021a77f8dee42b2300/csx/validator/generators/oscal_complete_metaschema-COMPOSED.xml","version_id":"ver_d5bab68ca342a45d64340ade"}],"evidence_sufficient":"yes","linkable_pii":"no","model":"cheaper-inference/deepseek-v4.1-flash-1214","proprietary_ip":"no","restricted":"no","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"no","semantic_role":"relationship","source_fingerprint":"16b576853d730a7eff32541dce892e0074748c5623e7b802a7b3be1ba1dfba37","st":[66,600,3],"unstructured":"no","semantic_type_hint":"unknown"} */ pub direction: String,
    /* x-3tched-field-context: {"direct_pii":"no","domain":"software","evidence":[{"chunk_id":"chk_ver_d5bab68ca342a45d64340ade_structured-v3_127","chunk_sha256":"da3e8e850c11045a6e1e81e67d064f9e4b0a5d7b7f70a6f09434c0d93107af3c","source_sha256":"d2d60c631913c95ec9f4520d419ae20af023a8296079a6b3258ad399dd0c94b5","source_uri":"https://raw.githubusercontent.com/usnistgov/oscal-tools/3bce753b76b5e200777697021a77f8dee42b2300/csx/validator/generators/oscal_complete_metaschema-COMPOSED.xml","version_id":"ver_d5bab68ca342a45d64340ade"}],"evidence_sufficient":"yes","linkable_pii":"no","model":"cheaper-inference/deepseek-v4.1-flash-1214","proprietary_ip":"no","restricted":"no","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"no","semantic_role":"outcome","source_fingerprint":"6db9c250843098226ae664ab1fa140f07342bd2148594586d42f7014caa873c5","st":[1,950,3],"unstructured":"no","semantic_type_hint":"boolean_flag"} */ pub resolved: bool,
}

/// Untrusted policy-author request. The admitted resolver must fetch this ID
/// and construct `CanonicalMappingRef`; clients cannot assert provenance or
/// resolution status.
#[derive(Debug, Clone, Serialize, Deserialize, JsonSchema, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct CanonicalMappingRequest {
    /* x-3tched-field-context: {"direct_pii":"no","domain":"software","evidence":[{"chunk_id":"chk_ver_8a7c1cd4af7964e33b9b6e46_structured-v3_8","chunk_sha256":"81a463ba7ea8c64773ad709cefad9457bc883742e5ad1a7857a349cdaf032321","source_sha256":"5b8f6f9b8117bb42ad8466d11d1695f0be9cc31350c2a3aea770614d96d70d3f","source_uri":"https://raw.githubusercontent.com/oscal-compass/compliance-trestle/ebd4da3f4758b74f4536c2b6e176a2740c573cf1/release-schemas/oscal_mapping_schema.json","version_id":"ver_8a7c1cd4af7964e33b9b6e46"}],"evidence_sufficient":"yes","linkable_pii":"no","model":"cheaper-inference/deepseek-v4.1-flash-1214","proprietary_ip":"no","restricted":"no","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"no","semantic_role":"identifier","source_fingerprint":"882f8fa75d9e2de6ccc5995a8a4a0a7f9a886df24ee20c6439d949c626fd22b7","st":[24,850,3],"unstructured":"no","semantic_type_hint":"generic_identifier"} */ pub mapping_id: String,
    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"cheaper-inference/deepseek-v4.1-flash-1214","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"ce7bf6b76d00d079b1882f2498f086d3fad96b8758109fe288337ca264e25ed3","st":[24,700,3],"unstructured":"no","semantic_type_hint":"generic_identifier"} */ pub subid: String,
    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"cheaper-inference/deepseek-v4.1-flash-1214","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"88d5ab51b46a593b41ebc1f3fc5d617054e192db97c6a9bd8272fa2b0051afe3","st":[66,600,3],"unstructured":"no","semantic_type_hint":"unknown"} */ pub direction: String,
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
    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"cheaper-inference/deepseek-v4.1-flash-1214","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"reference","source_fingerprint":"2b7f269db2fd1e30c5703229862517eb4c18d947b002bb947e7c0e2ac3dce813","st":[24,750,3],"unstructured":"no","semantic_type_hint":"generic_identifier"} */ pub owner_id: String,
    /* x-3tched-field-context: {"direct_pii":"no","domain":"unresolved","evidence":[{"chunk_id":"chk_ver_d5bab68ca342a45d64340ade_structured-v3_127","chunk_sha256":"da3e8e850c11045a6e1e81e67d064f9e4b0a5d7b7f70a6f09434c0d93107af3c","source_sha256":"d2d60c631913c95ec9f4520d419ae20af023a8296079a6b3258ad399dd0c94b5","source_uri":"https://raw.githubusercontent.com/usnistgov/oscal-tools/3bce753b76b5e200777697021a77f8dee42b2300/csx/validator/generators/oscal_complete_metaschema-COMPOSED.xml","version_id":"ver_d5bab68ca342a45d64340ade"}],"evidence_sufficient":"yes","linkable_pii":"no","model":"cheaper-inference/deepseek-v4.1-flash-1214","proprietary_ip":"no","restricted":"no","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"no","semantic_role":"identifier","source_fingerprint":"a0b47e9a3bbb720b219dc60660c8c6bfb6cc1396bb113c3dff248d55c06dde9d","st":[24,850,3],"unstructured":"no","semantic_type_hint":"generic_identifier"} */ pub policy_id: String,
    /* x-3tched-field-context: {"direct_pii":"no","domain":"unresolved","evidence":[{"chunk_id":"chk_ver_d5bab68ca342a45d64340ade_structured-v3_127","chunk_sha256":"da3e8e850c11045a6e1e81e67d064f9e4b0a5d7b7f70a6f09434c0d93107af3c","source_sha256":"d2d60c631913c95ec9f4520d419ae20af023a8296079a6b3258ad399dd0c94b5","source_uri":"https://raw.githubusercontent.com/usnistgov/oscal-tools/3bce753b76b5e200777697021a77f8dee42b2300/csx/validator/generators/oscal_complete_metaschema-COMPOSED.xml","version_id":"ver_d5bab68ca342a45d64340ade"}],"evidence_sufficient":"yes","linkable_pii":"no","model":"cheaper-inference/deepseek-v4.1-flash-1214","proprietary_ip":"no","restricted":"no","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"no","semantic_role":"unresolved","source_fingerprint":"642b4d493ad6054add6b368ec9c7b96218a5d008b1568032f1da2a8e42568999","st":[76,800,3],"unstructured":"no","semantic_type_hint":"version"} */ pub revision: u64,
    /* x-3tched-field-context: {"direct_pii":"no","domain":"unresolved","evidence":[{"chunk_id":"chk_ver_d5bab68ca342a45d64340ade_structured-v3_127","chunk_sha256":"da3e8e850c11045a6e1e81e67d064f9e4b0a5d7b7f70a6f09434c0d93107af3c","source_sha256":"d2d60c631913c95ec9f4520d419ae20af023a8296079a6b3258ad399dd0c94b5","source_uri":"https://raw.githubusercontent.com/usnistgov/oscal-tools/3bce753b76b5e200777697021a77f8dee42b2300/csx/validator/generators/oscal_complete_metaschema-COMPOSED.xml","version_id":"ver_d5bab68ca342a45d64340ade"}],"evidence_sufficient":"yes","linkable_pii":"no","model":"cheaper-inference/deepseek-v4.1-flash-1214","proprietary_ip":"no","restricted":"no","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"no","semantic_role":"policy","source_fingerprint":"7b0aee629972a2585c7899c4fe6a50b22f539714125eb4a141917741ba7e1354","st":[1,950,3],"unstructured":"no","semantic_type_hint":"boolean_flag"} */ pub active: bool,
    /* x-3tched-field-context: {"direct_pii":"no","domain":"unresolved","evidence":[{"chunk_id":"chk_ver_d5bab68ca342a45d64340ade_structured-v3_127","chunk_sha256":"da3e8e850c11045a6e1e81e67d064f9e4b0a5d7b7f70a6f09434c0d93107af3c","source_sha256":"d2d60c631913c95ec9f4520d419ae20af023a8296079a6b3258ad399dd0c94b5","source_uri":"https://raw.githubusercontent.com/usnistgov/oscal-tools/3bce753b76b5e200777697021a77f8dee42b2300/csx/validator/generators/oscal_complete_metaschema-COMPOSED.xml","version_id":"ver_d5bab68ca342a45d64340ade"}],"evidence_sufficient":"yes","linkable_pii":"no","model":"cheaper-inference/deepseek-v4.1-flash-1214","proprietary_ip":"no","restricted":"no","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"no","semantic_role":"unresolved","source_fingerprint":"d4a4487dc5b01f52d4e31b7e0fb86db46cec98f81e2effe38f4f7c7c61b7ae2e","st":[14,700,3],"unstructured":"yes","semantic_type_hint":"description"} */ pub revocation_reason: Option<String>,
    /* x-3tched-field-context: {"direct_pii":"no","domain":"unresolved","evidence":[{"chunk_id":"chk_ver_8a7c1cd4af7964e33b9b6e46_structured-v3_8","chunk_sha256":"81a463ba7ea8c64773ad709cefad9457bc883742e5ad1a7857a349cdaf032321","source_sha256":"5b8f6f9b8117bb42ad8466d11d1695f0be9cc31350c2a3aea770614d96d70d3f","source_uri":"https://raw.githubusercontent.com/oscal-compass/compliance-trestle/ebd4da3f4758b74f4536c2b6e176a2740c573cf1/release-schemas/oscal_mapping_schema.json","version_id":"ver_8a7c1cd4af7964e33b9b6e46"}],"evidence_sufficient":"yes","linkable_pii":"no","model":"cheaper-inference/deepseek-v4.1-flash-1214","proprietary_ip":"no","restricted":"no","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"no","semantic_role":"reference","source_fingerprint":"bfa56d56d39869f585b915aa7e937d107baca6047df86f17bfd55a4993d9477a","st":[59,950,3],"unstructured":"no","semantic_type_hint":"schema_reference"} */ pub rule: PolicyRule,
    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"cheaper-inference/deepseek-v4.1-flash-1214","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"27ed31dc0b604240c9716a67868bb88fb31554d516e30bd3bcdd6f0da0c8f9f7","st":[3,900,3],"unstructured":"no","semantic_type_hint":"collection"} */ pub canonical_mappings: Vec<CanonicalMappingRef>,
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
