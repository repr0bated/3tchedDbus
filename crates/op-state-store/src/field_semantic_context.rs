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
