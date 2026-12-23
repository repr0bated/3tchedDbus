//! Source-authored semantic field annotations. These describe candidate
//! classifications, never permissions, OSCAL control satisfaction, or floors.
use std::collections::BTreeMap;
use serde::{Deserialize, Serialize};
use serde_json::Value;

pub const FIELD_CONTEXT_EXTENSION: &str = "x-3tched-field-context";

#[derive(Debug, Clone, Copy, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all="snake_case")]
pub enum Judgment { Yes, No, Unresolved }

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct SourceEvidenceRef {
    pub source_uri: String,
    pub source_sha256: String,
    pub chunk_sha256: String,
    pub chunk_id: String,
    pub version_id: String,
}

/// First-stage Jev context choice, separate from data-sensitivity judgments.
#[derive(Debug, Clone, Copy, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all="snake_case")]
pub enum ReviewContext {
    IndustryRecord, WorkflowOperation, ApplicationComponent, CodeSchema,
    Infrastructure, IdentityAccess, ComplianceAudit, ArbitraryContent,
    StructuralMetadata, Unknown,
}

/// Likelihood routing and explicit semantic choice evidence. Scores are
/// thousandths: likelihood 0..=3000, confidence 0..=1000. This is not a grant
/// or a claim that regulatory evidence is sufficient.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct FieldRoutingReview {
    pub context: ReviewContext,
    pub confidence: u16,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub pii: Option<[u16; 2]>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub ip: Option<[u16; 2]>,
    /// Axis -> [Choice confidence, semantic support], both in thousandths.
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub decisions: BTreeMap<String, [u16; 2]>,
}
impl FieldRoutingReview {
    fn validate(&self)->Result<(),String>{
        if self.confidence>1000 || [self.pii,self.ip].into_iter().flatten().any(|[s,c]|s>3000||c>1000) ||
        self.decisions.iter().any(|(axis,[c,s])| !["direct_pii","linkable_pii","proprietary_ip","secret","restricted"].contains(&axis.as_str()) || *c>1000 || *s>3000) {
            return Err("invalid semantic routing scores".into())
        }
        Ok(())
    }
}

/// Stable compact codes for semantic value meaning. Append only; each
/// sealed schema containing codes includes the full versioned dictionary.
pub const FIELD_SUBTYPE_KINDS: &[&str] = &[
    "binary_data",
    "boolean_flag",
    "certificate",
    "collection",
    "command",
    "configuration_key",
    "content_payload",
    "coordinate",
    "count",
    "credential_reference",
    "credential_token",
    "currency_code",
    "date",
    "date_of_birth",
    "description",
    "document_content",
    "domain_name",
    "duration",
    "email_address",
    "enum_discriminator",
    "error_message",
    "file_name",
    "file_path",
    "financial_account",
    "generic_identifier",
    "government_identifier",
    "hash_digest",
    "health_information",
    "hostname",
    "index",
    "integer",
    "ip_address",
    "json_text",
    "log_message",
    "mac_address",
    "map",
    "measurement",
    "media_type",
    "monetary_amount",
    "network_prefix",
    "null_value",
    "number",
    "organization_identifier",
    "organization_name",
    "password",
    "payment_card",
    "percentage",
    "permission_role",
    "person_name",
    "phone_number",
    "port_number",
    "postal_code",
    "private_key",
    "property_address",
    "public_key",
    "query",
    "regular_expression",
    "resource_identifier",
    "schema_constraint",
    "schema_reference",
    "session_identifier",
    "signature",
    "size",
    "source_code",
    "status",
    "structured_record",
    "text",
    "time",
    "timestamp",
    "timezone",
    "unknown",
    "uri",
    "user_identifier",
    "username",
    "uuid",
    "variable_name",
    "version",
];
pub const FIELD_SUBTYPE_BASES: &[&str] = &["schema_format","explicit_schema_name","schema_type_or_structure","jev_choice"];
pub const FIELD_SUBTYPE_JEV_MIN_CONFIDENCE: u16 = 650;

#[derive(Debug, Clone, Copy, Serialize, Deserialize, PartialEq, Eq)]
pub struct FieldSemanticType(pub u8, pub u16, pub u8);
impl FieldSemanticType {
    pub fn validate(&self)->Result<(),String>{
        if usize::from(self.0)>=FIELD_SUBTYPE_KINDS.len() || self.1>1000 || usize::from(self.2)>=FIELD_SUBTYPE_BASES.len() {
            return Err("invalid semantic subtype code/confidence/basis".into())
        }
        Ok(())
    }
}
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct FieldSemanticTypeTaxonomy {
    pub version: u16,
    pub kinds: Vec<String>,
    pub bases: Vec<String>,
    pub jev_min_confidence: u16,
}
impl FieldSemanticTypeTaxonomy {
    pub fn canonical()->Self {
        Self {version:1, kinds:FIELD_SUBTYPE_KINDS.iter().map(|s|s.to_string()).collect(),
            bases:FIELD_SUBTYPE_BASES.iter().map(|s|s.to_string()).collect(),jev_min_confidence:FIELD_SUBTYPE_JEV_MIN_CONFIDENCE}
    }
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct FieldSemanticClassification {
    pub rubric: String,
    pub model: String,
    pub source_fingerprint: String,
    pub semantic_role: String,
    pub domain: String,
    pub direct_pii: Judgment,
    pub linkable_pii: Judgment,
    pub proprietary_ip: Judgment,
    pub secret: Judgment,
    pub restricted: Judgment,
    pub unstructured: Judgment,
    pub evidence_sufficient: Judgment,
    pub evidence: Vec<SourceEvidenceRef>,
    pub review_required: bool,
    /// Exact canonical sealed occurrence paths for a source-owned group.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub targets: Vec<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub routing: Option<FieldRoutingReview>,
    /// Compact [candidate subtype code, confidence in thousandths, basis code].
    /// The canonical schema root includes the dictionary; subthreshold Jev
    /// choices are unresolved, not asserted field types.
    #[serde(default, rename="st", skip_serializing_if = "Option::is_none")]
    pub subtype: Option<FieldSemanticType>,
}

fn sha(s: &str) -> bool { s.len()==64 && s.bytes().all(|b|b.is_ascii_hexdigit()) }
fn short(s: &str) -> bool { !s.trim().is_empty() && s.len()<=512 && !s.contains('\n') }
impl FieldSemanticClassification {
    pub fn validate(&self) -> Result<(),String> {
        if ![&self.rubric,&self.model,&self.semantic_role,&self.domain].into_iter().all(|s|short(s)) || !sha(&self.source_fingerprint) || self.evidence.len()>16 {
            return Err("invalid field classification identity".into());
        }
        for e in &self.evidence {
            if !(e.source_uri.starts_with("https://") || e.source_uri.starts_with("http://")) || e.source_uri.len()>2048 || !sha(&e.source_sha256) || !sha(&e.chunk_sha256) || !short(&e.chunk_id) || !short(&e.version_id) {
                return Err("invalid field classification evidence".into());
            }
        }
        if self.evidence_sufficient==Judgment::Yes && self.evidence.is_empty() {
            return Err("sufficient evidence requires a source reference".into());
        }
        if self.evidence_sufficient!=Judgment::Yes && !self.review_required {
            return Err("insufficient evidence requires review".into());
        }
        if let Some(routing)=&self.routing { routing.validate()?; }
        if let Some(subtype)=&self.subtype { subtype.validate()?; }
        if self.targets.len()>262_144 || self.targets.iter().any(|t| t.len()>8192 || !t.contains("#/")) {
            return Err("invalid field classification targets".into());
        }
        Ok(())
    }
}
fn escape(s:&str)->String { s.replace('~',"~0").replace('/',"~1") }

/// Extract only the explicitly named non-authorizing annotation from actual
/// schema nodes; never traverse instance data such as examples/defaults.
/// Source field attributes survive state adapter and method normalization as
/// entries in the same canonical PluginSchema document.
pub fn take_schema_classifications(
    node:&mut Value, root:&str, output:&mut BTreeMap<String,FieldSemanticClassification>,
) -> Result<(),String> {
    fn walk(node:&mut Value,path:&str,output:&mut BTreeMap<String,FieldSemanticClassification>,depth:usize,n:&mut usize)->Result<(),String>{
        *n+=1;if depth>128 || *n>262_144{return Err("classification schema traversal exceeds bounds".into())}
        let Some(obj)=node.as_object_mut() else{return Ok(())};
        if let Some(raw)=obj.remove(FIELD_CONTEXT_EXTENSION){
            let value:FieldSemanticClassification=serde_json::from_value(raw).map_err(|_|"invalid field classification annotation".to_string())?;
            value.validate()?;
            if output.insert(path.into(),value).is_some(){return Err("duplicate field classification path".into())}
        }
        for key in ["properties","patternProperties","$defs","definitions","dependentSchemas"]{
            if let Some(map)=obj.get_mut(key).and_then(Value::as_object_mut){
                for (name,child) in map {walk(child,&format!("{path}/{key}/{}",escape(name)),output,depth+1,n)?;}
            }
        }
        for key in ["items","additionalProperties","unevaluatedProperties","contains","propertyNames","if","then","else","not"]{
            if let Some(child)=obj.get_mut(key){if child.is_object(){walk(child,&format!("{path}/{key}"),output,depth+1,n)?;}}
        }
        for key in ["oneOf","anyOf","allOf","prefixItems"]{
            if let Some(arr)=obj.get_mut(key).and_then(Value::as_array_mut){for (i,child) in arr.iter_mut().enumerate(){walk(child,&format!("{path}/{key}/{i}"),output,depth+1,n)?;}}
        }
        Ok(())
    }
    walk(node,root,output,0,&mut 0)
}
