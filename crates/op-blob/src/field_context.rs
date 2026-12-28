//! Plugin-owned semantic classifications at exact canonical schema paths.
//! They are not policy, authorization, or validation rules.
use std::collections::{BTreeMap,BTreeSet};
use op_state_store::{PluginSchema,field_labels::FieldLabels,field_semantic_context::FieldSemanticClassification};
use serde_json::Value;

/// Each plugin declares its own generated/expanded field context inline in
/// its source module. No independent runtime schema or external lookup.
pub struct PluginFieldContexts {
    pub plugin_id: &'static str,
    pub contract_sha256: &'static str,
    /// A version 2 `FieldLabels` document, or the version 1 map of labels.
    pub annotations_json: &'static str,
}
inventory::collect!(PluginFieldContexts);

fn escape(s:&str)->String {s.replace('~',"~0").replace('/',"~1")}

fn valid_target(value:&Value, target:&str)->bool {
    let Some((root,ptr))=target.split_once('#') else{return false};
    let scope=if root=="state" { ptr.starts_with("/fields/") }
    else if let Some(name)=root.strip_prefix("method_input:") {
        let p=format!("/methods/{}/args",escape(name));ptr==p || ptr.starts_with(&(p+"/"))
    } else if let Some(name)=root.strip_prefix("method_result:") {
        let p=format!("/methods/{}/returns",escape(name));ptr==p || ptr.starts_with(&(p+"/"))
    } else if let Some(name)=root.strip_prefix("signal:") {
        let parts:Vec<_>=ptr.split('/').collect();
        if parts.len()<4 || parts[1]!="signals" || parts[3]!="payload" {false}
        else {parts[2].parse::<usize>().ok().and_then(|i|value.get("signals")?.get(i)?.get("name")?.as_str())==Some(name)}
    } else {false};
    if !scope{return false}
    if value.pointer(ptr).is_some(){return true}
    // A state-store map's synthetic key is explicitly represented in the
    // inventory, while the serialized map type contains only its value type.
    root=="state" && ptr.strip_suffix("/map/@key").is_some_and(|p|
        value.pointer(&format!("{p}/map")).is_some())
}

pub fn apply_registered_contexts(schema:&mut PluginSchema)->Result<(),String>{
    let mut registrations=inventory::iter::<PluginFieldContexts>.into_iter().filter(|r|r.plugin_id==schema.name);
    let Some(reg)=registrations.next() else{return Ok(())};
    if registrations.next().is_some(){return Err(format!("duplicate field-context registration for {}",schema.name))}
    apply_contexts(schema,reg)
}

fn apply_contexts(schema:&mut PluginSchema,reg:&PluginFieldContexts)->Result<(),String>{
    let value=serde_json::to_value(&*schema).map_err(|e|e.to_string())?;
    let original=serde_json::to_string(&value).map_err(|e|e.to_string())?;
    let contract=crate::blob::state_contract_hash(&original)?;
    if contract!=reg.contract_sha256 {
        return Err(format!("{}: field classifications stale; regenerate against current schema contract {contract} (registered {})",schema.name,reg.contract_sha256))
    }
    let document:BTreeMap<String,Value>=serde_json::from_str(reg.annotations_json)
        .map_err(|e|format!("{}: invalid field-context table: {e}",schema.name))?;
    // Version 1 keys all start with "group#", so "version" tells them apart.
    if document.contains_key("version") {
        let labels:FieldLabels=serde_json::from_str(reg.annotations_json)
            .map_err(|e|format!("{}: invalid field labels: {e}",schema.name))?;
        labels.validate().map_err(|e|format!("{}: {e}",schema.name))?;
        let mut seen=BTreeSet::new();
        for target in labels.labels.iter().flat_map(|l|&l.targets) {
            if !valid_target(&value,target){return Err(format!("{}: unknown label target {target}",schema.name))}
            if !seen.insert(target){return Err(format!("{}: duplicate label target {target}",schema.name))}
        }
        schema.field_classifications.clear();
        schema.semantic_subtype_taxonomy=None;
        schema.field_labels=Some(labels);
        return Ok(())
    }
    let labels:BTreeMap<String,FieldSemanticClassification>=serde_json::from_str(reg.annotations_json)
        .map_err(|e|format!("{}: invalid field-context table: {e}",schema.name))?;
    let mut paths=BTreeSet::new();
    for (key,label) in &labels {
        if key!=&format!("group#{}",label.source_fingerprint) || label.targets.is_empty(){return Err("invalid group identity/empty targets".into())}
        label.validate()?;
        for target in &label.targets {
            if !valid_target(&value,target){return Err(format!("{}: unknown classification target {target}",schema.name))}
            if !paths.insert(target){return Err(format!("{}: duplicate classification target {target}",schema.name))}
        }
    }
    if paths.is_empty(){return Err("empty field context registration".into())}
    // The exact occurrence table supersedes lifted producer annotations:
    // shared definitions can otherwise attach the same label at unrelated
    // call sites, and emit duplicate evidence for each expansion.
    schema.field_classifications=labels;
    Ok(())
}

#[cfg(test)]
mod tests{
 use super::*;
 #[test]
 fn version_2_labels_replace_version_1_without_changing_the_contract(){
  let mut s=PluginSchema::builder("fixture").string_field("name",true,"Name").build();
  let hash=|s:&PluginSchema|crate::blob::state_contract_hash(&serde_json::to_string(s).unwrap()).unwrap();
  let pin=hash(&s);
  let table=|targets:&str|{
   let text=format!(r#"{{"version":2,"runs":[{{"model":"jev-1.16.0","questions_sha256":"{}","date":"2026-12-28"}}],"categories":[],"types":[],"restricted_reasons":[],"labels":[{{"run":0,"secret":["no",10,"model"],"personal":["no",10,"model"],"restricted":"no","targets":{targets}}}]}}"#,"a".repeat(64));
   PluginFieldContexts{plugin_id:"fixture",contract_sha256:Box::leak(pin.clone().into_boxed_str()),annotations_json:Box::leak(text.into_boxed_str())}
  };
  apply_contexts(&mut s,&table(r##"["state#/fields/name"]"##)).unwrap();
  assert_eq!(s.field_labels.as_ref().unwrap().labels.len(),1);
  assert_eq!(hash(&s),pin);
  assert!(apply_contexts(&mut s,&table(r##"["state#/fields/missing"]"##)).is_err());
  assert!(apply_contexts(&mut s,&table(r##"["state#/fields/name","state#/fields/name"]"##)).is_err());
 }
 #[test]
 fn validates_exact_canonical_scope_and_synthetic_map_key(){
  let v=serde_json::json!({"fields":{"x":{"field_type":{"map":"string"}}},"methods":{"m":{"args":{"type":"string"},"returns":{"type":"string"}}},"signals":[{"name":"s","payload":{"type":"boolean"}}]});
  assert!(valid_target(&v,"state#/fields/x/field_type/map/@key"));
  assert!(valid_target(&v,"method_input:m#/methods/m/args"));
  assert!(valid_target(&v,"signal:s#/signals/0/payload"));
  assert!(!valid_target(&v,"method_result:m#/methods/m/args"));
  assert!(!valid_target(&v,"state#/fields/missing"));
  assert!(!valid_target(&v,"signal:other#/signals/0/payload"));
 }
 #[test]
 fn source_table_pins_shape_and_rejects_duplicate_or_foreign_targets(){
  use op_state_store::field_semantic_context::Judgment;
  let mut s=PluginSchema::builder("fixture").string_field("name",true,"Name").build();
  let pin=crate::blob::state_contract_hash(&serde_json::to_string(&s).unwrap()).unwrap();
  let label=FieldSemanticClassification{rubric:"v3".into(),model:"jev-1.16.0".into(),source_fingerprint:"a".repeat(64),semantic_role:"identifier".into(),domain:"application".into(),direct_pii:Judgment::Unresolved,linkable_pii:Judgment::Unresolved,proprietary_ip:Judgment::Unresolved,secret:Judgment::Unresolved,restricted:Judgment::Unresolved,unstructured:Judgment::No,evidence_sufficient:Judgment::Unresolved,evidence:vec![],review_required:true,targets:vec!["state#/fields/name".into()],routing:None,subtype:None};
  let make=|label:FieldSemanticClassification, hash:String| {
   let table=BTreeMap::from([(format!("group#{}",label.source_fingerprint),label)]);
   PluginFieldContexts{plugin_id:"fixture",contract_sha256:Box::leak(hash.into_boxed_str()),annotations_json:Box::leak(serde_json::to_string(&table).unwrap().into_boxed_str())}
  };
  let good=make(label.clone(),pin.clone());apply_contexts(&mut s,&good).unwrap();
  assert_eq!(s.field_classifications.len(),1);
  let same=crate::blob::state_contract_hash(&serde_json::to_string(&s).unwrap()).unwrap();
  assert_eq!(same,pin);
  assert!(apply_contexts(&mut s,&make(label.clone(),"b".repeat(64))).is_err());
  let mut bad=label.clone();bad.targets.push("state#/fields/not-real".into());
  assert!(apply_contexts(&mut s,&make(bad,pin.clone())).is_err());
  let mut duplicate=label.clone();duplicate.targets.push(duplicate.targets[0].clone());
  assert!(apply_contexts(&mut s,&make(duplicate,pin)).is_err());
 }

}
