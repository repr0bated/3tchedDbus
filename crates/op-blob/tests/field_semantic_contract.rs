use op_state_store::{MethodDecl,PluginSchema,SideEffect};
use op_state_store::field_semantic_context::{FieldSemanticClassification,Judgment,FIELD_CONTEXT_EXTENSION};

fn label()->FieldSemanticClassification {
 FieldSemanticClassification{rubric:"fixture-v2".into(),model:"jev-1.16.0".into(),source_fingerprint:"a".repeat(64),semantic_role:"identifier".into(),domain:"identity".into(),direct_pii:Judgment::Unresolved,linkable_pii:Judgment::Unresolved,proprietary_ip:Judgment::No,secret:Judgment::No,restricted:Judgment::Unresolved,unstructured:Judgment::No,evidence_sufficient:Judgment::Unresolved,evidence:vec![],review_required:true,targets:vec![],routing:None,subtype:None}
}
fn schema(annotated:bool)->PluginSchema{
 let mut field=serde_json::json!({"type":"string"});
 if annotated {field[FIELD_CONTEXT_EXTENSION]=serde_json::to_value(label()).unwrap();}
 let args=serde_json::json!({"type":"object","properties":{"uuid":field}});
 let mut schema=PluginSchema::builder("context_fixture").string_field("status",true,"State").method(MethodDecl{
  name:"inspect".into(),args:simd_json::serde::to_owned_value(&args).unwrap(),
  returns:Some(simd_json::json!({"type":"object","properties":{"value":{"type":"string"}}})),
  side_effect:SideEffect::Read,idempotent:true,required_capability:Some("fixture.read".into()),subid:"obs.service.fixture.inspect@v1".into()
 }).build();
 if annotated {schema.field_classifications.insert("state#/properties/status".into(),label());}
 schema
}
#[test]
fn semantic_annotations_are_sealed_without_changing_existing_state_contract(){
 let old=op_blob::try_blobify_plugin_schema("context_fixture",schema(false)).unwrap();
 let new=op_blob::try_blobify_plugin_schema("context_fixture",schema(true)).unwrap();
 assert_ne!(old.manifest.schema_hash,new.manifest.schema_hash);
 assert_eq!(op_blob::blob::state_contract_hash(&old.schema_json).unwrap(),op_blob::blob::state_contract_hash(&new.schema_json).unwrap());
 let bytes=new.seal();
 let decoded:PluginSchema=serde_json::from_str(op_blob::BlobRef::new(&bytes).unwrap().schema_json()).unwrap();
 assert_eq!(decoded.field_classifications["state#/properties/status"],label());
 assert_eq!(decoded.field_classifications["method_input:inspect#/properties/uuid"],label());
 assert_eq!(decoded.methods["inspect"].args,schema(false).methods["inspect"].args);
 let mut changed=schema(true);
 changed.methods.get_mut("inspect").unwrap().args=simd_json::json!({"type":"object","properties":{"uuid":{"type":"integer"}}});
 let changed=op_blob::try_blobify_plugin_schema("context_fixture",changed).unwrap();
 assert_ne!(op_blob::blob::state_contract_hash(&changed.schema_json).unwrap(),op_blob::blob::state_contract_hash(&old.schema_json).unwrap());
}

#[test]
fn routing_context_and_likelihood_scores_survive_seal_without_changing_contract() {
 use op_state_store::field_semantic_context::{FieldRoutingReview,ReviewContext};
 let base=op_blob::try_blobify_plugin_schema("context_fixture",schema(false)).unwrap();
 let mut candidate=schema(false);
 let mut classification=label();
 classification.routing=Some(FieldRoutingReview{context:ReviewContext::IdentityAccess,confidence:915,pii:Some([2200,840]),ip:Some([100,921]),decisions:Default::default()});
 candidate.field_classifications.insert("state#/properties/status".into(),classification.clone());
 let blob=op_blob::try_blobify_plugin_schema("context_fixture",candidate.clone()).unwrap();
 assert_eq!(op_blob::blob::state_contract_hash(&base.schema_json).unwrap(),op_blob::blob::state_contract_hash(&blob.schema_json).unwrap());
 let bytes=blob.seal();
 let decoded:PluginSchema=serde_json::from_str(op_blob::BlobRef::new(&bytes).unwrap().schema_json()).unwrap();
 assert_eq!(decoded.field_classifications["state#/properties/status"],classification);
 candidate.field_classifications.get_mut("state#/properties/status").unwrap().routing.as_mut().unwrap().pii=Some([3001,1000]);
 assert!(op_blob::try_blobify_plugin_schema("context_fixture",candidate).is_err());
}

#[test]
fn compact_subtype_dictionary_is_self_contained_and_preserves_state_contract() {
 use op_state_store::field_semantic_context::{FieldSemanticType,FieldSemanticTypeTaxonomy,FIELD_SUBTYPE_KINDS};
 let base=op_blob::try_blobify_plugin_schema("context_fixture",schema(false)).unwrap();
 let mut candidate=schema(false);
 let mut classification=label();
 let code=FIELD_SUBTYPE_KINDS.iter().position(|k|*k=="email_address").unwrap() as u8;
 classification.subtype=Some(FieldSemanticType(code,980,0));
 candidate.field_classifications.insert("state#/properties/status".into(),classification.clone());
 let blob=op_blob::try_blobify_plugin_schema("context_fixture",candidate.clone()).unwrap();
 assert_eq!(op_blob::blob::state_contract_hash(&base.schema_json).unwrap(),op_blob::blob::state_contract_hash(&blob.schema_json).unwrap());
 let bytes=blob.seal();
 let decoded:PluginSchema=serde_json::from_str(op_blob::BlobRef::new(&bytes).unwrap().schema_json()).unwrap();
 assert_eq!(decoded.field_classifications["state#/properties/status"],classification);
 assert_eq!(decoded.semantic_subtype_taxonomy,Some(FieldSemanticTypeTaxonomy::canonical()));
 candidate.field_classifications.get_mut("state#/properties/status").unwrap().subtype=Some(FieldSemanticType(255,1000,0));
 assert!(op_blob::try_blobify_plugin_schema("context_fixture",candidate).is_err());
}
