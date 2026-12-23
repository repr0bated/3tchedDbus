//! Caller-scoped runtime session metadata.
//!
//! This plugin never creates an identity or credential. The bridge supplies an
//! already verified principal and identity-authored session ID; declarations
//! only attach a display label to that exact pair in the shared Cozo runtime
//! document store.

use std::sync::Arc;

use anyhow::{Context, Result, bail, ensure};
use async_trait::async_trait;
use op_state::{ApplyResult, Checkpoint, DiffMetadata, PluginCapabilities, StateDiff, StatePlugin};
use op_state_store::{CapabilityDecl, PluginSchema};
use serde::{Deserialize, Serialize};
use serde_json::Value as JsonValue;
use sha2::{Digest, Sha256};
use simd_json::OwnedValue as Value;

use super::runtime_documents::RuntimeDocuments;

#[derive(Debug, Clone, Serialize, Deserialize, schemars::JsonSchema)]
#[serde(deny_unknown_fields)]
#[schemars(extend("x-oscal-subid" = "sch.software.plugin.sessdecl.schema@v2"))]
#[schemars(extend("x-oscal-category" = "software"))]
pub struct SessDeclState {
    #[serde(default)]
    #[schemars(
        description = "Caller-scoped display metadata for verified identity sessions",
        extend("default" = serde_json::json!([]), "x-oscal-subid" = "obs.software.plugin.sessdecl.sessions@v2")
    )]
    pub sessions: Vec<SessionDeclaration>,
}

/// Non-authoritative display metadata for an identity-authored session.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, schemars::JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct SessionDeclaration {
    /* x-3tched-field-context: {"direct_pii":"no","domain":"identity_access","evidence":[{"chunk_id":"chk_ver_a4bf287e6c75ef47a792e631_structured-v2_8265","chunk_sha256":"f5102e27eebef58b56bd21165ab7b53f4a58e82362a4b426e1e875bcad208392","source_sha256":"9324021d5d88aeb4ba8f52dd225321bbc64ccc52af0270f9c1b26f1be18ed8ea","source_uri":"https://raw.githubusercontent.com/usnistgov/oscal-content/refs/tags/v1.6.0/nist.gov/SP800-53/rev4/json/NIST_SP-800-53_rev4_catalog.json","version_id":"ver_a4bf287e6c75ef47a792e631"}],"evidence_sufficient":"yes","linkable_pii":"no","model":"jev-1.16.0","proprietary_ip":"no","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"no","semantic_role":"identifier","source_fingerprint":"0eeaa5e5453e262a8a2b7c38a7b110f3a22e07bb1eea3670c449b67a5108c540","unstructured":"yes"} */ /// Exact session ID supplied by the verified invocation context.
    pub id: String,
    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"identity_access","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"yes","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"identity","source_fingerprint":"42a1e33180466f217b0a34a19bdfdb5a609ac3ce2d0af5c1e35b16a3235bf052","unstructured":"yes"} */ /// Exact stable principal ID supplied by the verified invocation context.
    pub user: String,
    /* x-3tched-field-context: {"direct_pii":"no","domain":"unresolved","evidence":[{"chunk_id":"chk_ver_f6780474c73e60d4cb3c9aa6_structured-v3_358","chunk_sha256":"e0fb9c02a5b92688e325f054e50b0c8a251f22c15cdb62e00d56e8abb80fc65a","source_sha256":"6bc872788f9237e3687e3434353a233b71ed54d7092ab4502f2dab56d1855ad6","source_uri":"https://pages.nist.gov/OSCAL-Reference/models/v1.2.3/mapping/json-reference/","version_id":"ver_f6780474c73e60d4cb3c9aa6"}],"evidence_sufficient":"yes","linkable_pii":"no","model":"jev-1.16.0","proprietary_ip":"no","restricted":"no","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"no","semantic_role":"unresolved","source_fingerprint":"5ded24dae9bd3ecead9c8a3a7bdd42075a11b18ce4849d0f10f310ba44e0c90d","unstructured":"yes"} */ /// Caller-selected display label. It has no authentication meaning.
    pub label: String,
    pub declared_at: String,
}

#[derive(Debug, Clone, Serialize, Deserialize, schemars::JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct DeclareSessionInput {
    #[schemars(length(min = 1, max = 128))]
    pub label: String,
}

#[derive(Debug, Clone, Serialize, Deserialize, schemars::JsonSchema)]
#[serde(rename_all = "snake_case")]
pub enum SessionListScope {
    CurrentSession,
}

#[derive(Debug, Clone, Serialize, Deserialize, schemars::JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct DeclareSessionOutput {
    pub declaration: SessionDeclaration,
    /// Whether this call created the metadata record. Repeating the same label
    /// for the same verified session is idempotent.
    pub created: bool,
    pub revision: u64,
}

#[derive(Debug, Clone, Serialize, Deserialize, schemars::JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct ListSessionsOutput {
    pub scope: SessionListScope,
    pub sessions: Vec<SessionDeclaration>,
    pub revision: u64,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SessDeclAccessContext {
    pub principal_id: String,
    pub session_id: String,
}

impl SessDeclAccessContext {
    fn validate(&self) -> Result<()> {
        validate_identity_component("principal_id", &self.principal_id)?;
        validate_identity_component("session_id", &self.session_id)
    }
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct SessionDocument {
    declaration: Option<SessionDeclaration>,
}

/// Long-lived adapter over the bridge's shared runtime-document handle.
pub struct SessDeclMethods {
    documents: Arc<RuntimeDocuments>,
}

impl SessDeclMethods {
    pub fn new(documents: Arc<RuntimeDocuments>) -> Self {
        Self { documents }
    }

    pub async fn dispatch(
        &self,
        context: &SessDeclAccessContext,
        method: &str,
        args: &JsonValue,
    ) -> Result<JsonValue> {
        context.validate()?;
        match method {
            "declare_session" => {
                let input: DeclareSessionInput = serde_json::from_value(args.clone())
                    .context("invalid declare_session arguments")?;
                self.declare_session(context, input).await
            }
            "list_sessions" => {
                validate_empty_input(args)?;
                self.list_sessions(context).await
            }
            _ => bail!("unsupported sess_decl method"),
        }
    }

    async fn declare_session(
        &self,
        context: &SessDeclAccessContext,
        input: DeclareSessionInput,
    ) -> Result<JsonValue> {
        validate_label(&input.label)?;
        let owner = owner_document_key(context);
        let principal_id = context.principal_id.clone();
        let session_id = context.session_id.clone();
        let label = input.label;
        let declared_at = chrono::Utc::now().to_rfc3339();
        let (row, (declaration, created)) = self
            .documents
            .update_with_result(&owner, move |old| {
                let mut document = parse_optional_document(old)?;
                if let Some(existing) = &document.declaration {
                    validate_stored_owner(existing, &principal_id, &session_id)?;
                    ensure!(
                        existing.label == label,
                        "session metadata is already declared with a different label"
                    );
                    return Ok((serde_json::to_value(&document)?, (existing.clone(), false)));
                }
                let declaration = SessionDeclaration {
                    id: session_id,
                    user: principal_id,
                    label,
                    declared_at,
                };
                document.declaration = Some(declaration.clone());
                Ok((serde_json::to_value(document)?, (declaration, true)))
            })
            .await?;
        Ok(serde_json::to_value(DeclareSessionOutput {
            declaration,
            created,
            revision: row.revision,
        })?)
    }

    async fn list_sessions(&self, context: &SessDeclAccessContext) -> Result<JsonValue> {
        let owner = owner_document_key(context);
        let Some(row) = self.documents.read(&owner).await? else {
            return Ok(serde_json::to_value(ListSessionsOutput {
                scope: SessionListScope::CurrentSession,
                sessions: Vec::new(),
                revision: 0,
            })?);
        };
        let document = parse_document(row.document)?;
        let sessions = match document.declaration {
            Some(declaration) => {
                validate_stored_owner(&declaration, &context.principal_id, &context.session_id)?;
                vec![declaration]
            }
            None => Vec::new(),
        };
        Ok(serde_json::to_value(ListSessionsOutput {
            scope: SessionListScope::CurrentSession,
            sessions,
            revision: row.revision,
        })?)
    }
}

fn parse_optional_document(value: Option<JsonValue>) -> Result<SessionDocument> {
    value
        .map(parse_document)
        .transpose()
        .map(Option::unwrap_or_default)
}

fn parse_document(value: JsonValue) -> Result<SessionDocument> {
    serde_json::from_value(value).context("invalid stored sess_decl document")
}

fn validate_identity_component(field: &str, value: &str) -> Result<()> {
    ensure!(!value.is_empty(), "verified {field} is required");
    ensure!(value.len() <= 512, "verified {field} is too long");
    ensure!(
        !value.chars().any(char::is_control),
        "verified {field} contains control characters"
    );
    Ok(())
}

fn validate_label(value: &str) -> Result<()> {
    ensure!(!value.trim().is_empty(), "session label is required");
    ensure!(value.len() <= 128, "session label is too long");
    ensure!(
        !value.chars().any(char::is_control),
        "session label contains control characters"
    );
    Ok(())
}

fn validate_stored_owner(
    declaration: &SessionDeclaration,
    principal_id: &str,
    session_id: &str,
) -> Result<()> {
    ensure!(
        declaration.user == principal_id && declaration.id == session_id,
        "stored session metadata owner binding is invalid"
    );
    Ok(())
}

fn validate_empty_input(value: &JsonValue) -> Result<()> {
    let object = value
        .as_object()
        .context("method input must be an object")?;
    ensure!(object.is_empty(), "method does not accept input fields");
    Ok(())
}

fn owner_document_key(context: &SessDeclAccessContext) -> String {
    let mut hash = Sha256::new();
    hash.update(b"op-dbus.sess-decl.owner.v2\0");
    hash.update(
        u64::try_from(context.principal_id.len())
            .expect("validated identity length fits u64")
            .to_be_bytes(),
    );
    hash.update(context.principal_id.as_bytes());
    hash.update(
        u64::try_from(context.session_id.len())
            .expect("validated identity length fits u64")
            .to_be_bytes(),
    );
    hash.update(context.session_id.as_bytes());
    format!("sess_decl:{:x}", hash.finalize())
}

pub struct SessDeclPlugin;

impl Default for SessDeclPlugin {
    fn default() -> Self {
        Self
    }
}

impl SessDeclPlugin {
    pub fn new() -> Self {
        Self
    }
}

#[async_trait]
impl StatePlugin for SessDeclPlugin {
    fn name(&self) -> &str {
        "sess_decl"
    }

    fn version(&self) -> &str {
        "2.0.0"
    }

    fn schema(&self) -> Option<PluginSchema> {
        Some(
            sess_decl_schema().subsidiary(|capability| {
                matches!(capability, "sess_decl.read" | "sess_decl.write")
            }),
        )
    }

    async fn calculate_diff(&self, _current: &Value, _desired: &Value) -> Result<StateDiff> {
        Ok(StateDiff {
            plugin: self.name().to_string(),
            actions: vec![],
            metadata: DiffMetadata {
                timestamp: chrono::Utc::now().timestamp(),
                current_hash: "unknown".to_string(),
                desired_hash: "unknown".to_string(),
            },
        })
    }

    async fn apply_state(&self, _diff: &StateDiff) -> Result<ApplyResult> {
        Ok(ApplyResult {
            success: true,
            changes_applied: vec![],
            errors: vec![],
            checkpoint: None,
        })
    }

    async fn verify_state(&self, _desired: &Value) -> Result<bool> {
        Ok(true)
    }

    async fn create_checkpoint(&self) -> Result<Checkpoint> {
        Ok(Checkpoint {
            id: uuid::Uuid::new_v4().to_string(),
            plugin: self.name().to_string(),
            timestamp: chrono::Utc::now().timestamp(),
            state_snapshot: simd_json::json!(null),
            backend_checkpoint: None,
        })
    }

    async fn rollback(&self, _checkpoint: &Checkpoint) -> Result<()> {
        Ok(())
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

pub(crate) fn sess_decl_schema() -> PluginSchema {
    let root = serde_json::to_value(schemars::schema_for!(SessDeclState))
        .expect("schemars schema serializes to JSON");
    let mut schema = super::schemars_adapter::plugin_schema_from_json(
        "sess_decl",
        "2.0.0",
        "Display metadata bound to an already verified identity session; this plugin does not mint identity or grant authentication",
        &root,
    );

    use super::plugin_scaffold_helpers::{EmptyInput, method_decl_from_schemars_with_output};
    use op_state_store::SideEffect;

    schema.methods.insert(
        "list_sessions".to_string(),
        method_decl_from_schemars_with_output::<EmptyInput, ListSessionsOutput>(
            "list_sessions",
            SideEffect::Read,
            true,
            "sess_decl.read",
            "obs.software.plugin.sessdecl.sessions.list@v2",
        ),
    );
    schema.methods.insert(
        "declare_session".to_string(),
        method_decl_from_schemars_with_output::<DeclareSessionInput, DeclareSessionOutput>(
            "declare_session",
            SideEffect::Mutation,
            false,
            "sess_decl.write",
            "mut.software.plugin.sessdecl.session.declare@v2",
        ),
    );

    schema.capabilities.insert(
        "sess_decl.read".to_string(),
        CapabilityDecl {
            id: "sess_decl.read".to_string(),
            description: "Grants: list metadata for the caller's exact verified session."
                .to_string(),
        },
    );
    schema.capabilities.insert(
        "sess_decl.write".to_string(),
        CapabilityDecl {
            id: "sess_decl.write".to_string(),
            description: "Grants: attach display metadata to the caller's exact verified session. Does not create identity or authentication.".to_string(),
        },
    );
    schema.example = Some(simd_json::json!({"scope":"current_session","sessions":[]}));
    schema
}

#[cfg(test)]
mod tests {
    use super::*;
    use op_cozo_store::CozoGraphShuttle;
    use serde_json::json;

    fn context(principal: &str, session: &str) -> SessDeclAccessContext {
        SessDeclAccessContext {
            principal_id: principal.to_string(),
            session_id: session.to_string(),
        }
    }

    #[tokio::test]
    async fn declaration_uses_verified_owner_and_is_idempotent() {
        let service = SessDeclMethods::new(Arc::new(RuntimeDocuments::new(
            CozoGraphShuttle::new_in_memory().unwrap(),
        )));
        let owner = context("principal-a", "session-a");
        let first = service
            .dispatch(&owner, "declare_session", &json!({"label":"terminal"}))
            .await
            .unwrap();
        assert_eq!(first["declaration"]["id"], "session-a");
        assert_eq!(first["declaration"]["user"], "principal-a");
        assert_eq!(first["created"], true);
        assert!(first.get("sealed_id").is_none());

        let repeated = service
            .dispatch(&owner, "declare_session", &json!({"label":"terminal"}))
            .await
            .unwrap();
        assert_eq!(repeated["created"], false);
        assert!(
            service
                .dispatch(&owner, "declare_session", &json!({"label":"other"}))
                .await
                .is_err()
        );
    }

    #[tokio::test]
    async fn listing_isolated_by_exact_principal_and_session() {
        let service = SessDeclMethods::new(Arc::new(RuntimeDocuments::new(
            CozoGraphShuttle::new_in_memory().unwrap(),
        )));
        let owner = context("principal-a", "session-a");
        service
            .dispatch(&owner, "declare_session", &json!({"label":"private"}))
            .await
            .unwrap();
        let own = service
            .dispatch(&owner, "list_sessions", &json!({}))
            .await
            .unwrap();
        assert_eq!(own["scope"], "current_session");
        assert_eq!(own["sessions"].as_array().unwrap().len(), 1);

        for other in [
            context("principal-a", "session-b"),
            context("principal-b", "session-a"),
        ] {
            let hidden = service
                .dispatch(&other, "list_sessions", &json!({}))
                .await
                .unwrap();
            assert!(hidden["sessions"].as_array().unwrap().is_empty());
        }
        assert_ne!(
            owner_document_key(&context("ab", "c")),
            owner_document_key(&context("a", "bc"))
        );
    }

    #[tokio::test]
    async fn declarations_survive_store_reopen() {
        let directory = tempfile::tempdir().unwrap();
        let path = directory.path().join("session-metadata");
        let owner = context("principal", "session");
        {
            let service = SessDeclMethods::new(Arc::new(RuntimeDocuments::new(
                CozoGraphShuttle::new_persistent(path.clone()).unwrap(),
            )));
            service
                .dispatch(&owner, "declare_session", &json!({"label":"durable"}))
                .await
                .unwrap();
        }
        let service = SessDeclMethods::new(Arc::new(RuntimeDocuments::new(
            CozoGraphShuttle::new_persistent(path).unwrap(),
        )));
        let listed = service
            .dispatch(&owner, "list_sessions", &json!({}))
            .await
            .unwrap();
        assert_eq!(listed["sessions"][0]["label"], "durable");
        assert_eq!(listed["sessions"][0]["id"], "session");
    }

    #[tokio::test]
    async fn invalid_or_caller_asserted_identity_inputs_are_rejected() {
        let service = SessDeclMethods::new(Arc::new(RuntimeDocuments::new(
            CozoGraphShuttle::new_in_memory().unwrap(),
        )));
        let owner = context("principal", "session");
        for args in [
            json!({"label":""}),
            json!({"label":"bad\nlabel"}),
            json!({"label":"x".repeat(129)}),
            json!({"label":"ok","id":"forged"}),
            json!({"label":"ok","user":"forged"}),
        ] {
            assert!(
                service
                    .dispatch(&owner, "declare_session", &args)
                    .await
                    .is_err()
            );
        }
        assert!(
            service
                .dispatch(&context("", "session"), "list_sessions", &json!({}))
                .await
                .is_err()
        );
        assert!(
            service
                .dispatch(&owner, "list_sessions", &json!({"principal":"forged"}))
                .await
                .is_err()
        );
    }

    #[test]
    fn schema_declares_only_the_two_backed_methods() {
        let schema = sess_decl_schema();
        assert_eq!(schema.methods.len(), 2);
        assert!(schema.methods.contains_key("declare_session"));
        assert!(schema.methods.contains_key("list_sessions"));
        assert_eq!(schema.version, "2.0.0");
    }

    #[test]
    fn all_state_subids_are_valid() {
        fn collect(value: &JsonValue, output: &mut Vec<String>) {
            if let Some(object) = value.as_object() {
                if let Some(subid) = object.get("x-oscal-subid").and_then(JsonValue::as_str) {
                    output.push(subid.to_string());
                }
                for nested in object.values() {
                    collect(nested, output);
                }
            }
            if let Some(array) = value.as_array() {
                for nested in array {
                    collect(nested, output);
                }
            }
        }
        let schema = serde_json::to_value(schemars::schema_for!(SessDeclState)).unwrap();
        let mut subids = Vec::new();
        collect(&schema, &mut subids);
        assert!(!subids.is_empty());
        for subid in subids {
            assert!(crate::state_plugins::common::oscal::validate_subid(&subid).is_ok());
        }
    }
}

inventory::submit! {
    crate::default_registry::PluginReg::new("sess_decl", |_ctx| Arc::new(SessDeclPlugin::new()))
}

// Source-owned Jev field context. Candidate classifications require review.
inventory::submit! {
    op_blob::field_context::PluginFieldContexts {
        plugin_id: "sess_decl",
        contract_sha256: "cfec5ad4e5ad44e164597c8444a89b7d521db928be32e59c8f374017c3e39daf",
        annotations_json: r####"{
"group#0eeaa5e5453e262a8a2b7c38a7b110f3a22e07bb1eea3670c449b67a5108c540":{"direct_pii":"no","domain":"identity_access","evidence":[{"chunk_id":"chk_ver_a4bf287e6c75ef47a792e631_structured-v2_8265","chunk_sha256":"f5102e27eebef58b56bd21165ab7b53f4a58e82362a4b426e1e875bcad208392","source_sha256":"9324021d5d88aeb4ba8f52dd225321bbc64ccc52af0270f9c1b26f1be18ed8ea","source_uri":"https://raw.githubusercontent.com/usnistgov/oscal-content/refs/tags/v1.6.0/nist.gov/SP800-53/rev4/json/NIST_SP-800-53_rev4_catalog.json","version_id":"ver_a4bf287e6c75ef47a792e631"}],"evidence_sufficient":"yes","linkable_pii":"no","model":"jev-1.16.0","proprietary_ip":"no","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"no","semantic_role":"identifier","source_fingerprint":"0eeaa5e5453e262a8a2b7c38a7b110f3a22e07bb1eea3670c449b67a5108c540","unstructured":"yes","targets":["method_result:declare_session#/methods/declare_session/returns/$defs/SessionDeclaration/properties/id","method_result:list_sessions#/methods/list_sessions/returns/$defs/SessionDeclaration/properties/id"]},
"group#42a1e33180466f217b0a34a19bdfdb5a609ac3ce2d0af5c1e35b16a3235bf052":{"direct_pii":"unresolved","domain":"identity_access","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"yes","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"identity","source_fingerprint":"42a1e33180466f217b0a34a19bdfdb5a609ac3ce2d0af5c1e35b16a3235bf052","unstructured":"yes","targets":["method_result:declare_session#/methods/declare_session/returns/$defs/SessionDeclaration/properties/user","method_result:list_sessions#/methods/list_sessions/returns/$defs/SessionDeclaration/properties/user"]},
"group#5ded24dae9bd3ecead9c8a3a7bdd42075a11b18ce4849d0f10f310ba44e0c90d":{"direct_pii":"no","domain":"unresolved","evidence":[{"chunk_id":"chk_ver_f6780474c73e60d4cb3c9aa6_structured-v3_358","chunk_sha256":"e0fb9c02a5b92688e325f054e50b0c8a251f22c15cdb62e00d56e8abb80fc65a","source_sha256":"6bc872788f9237e3687e3434353a233b71ed54d7092ab4502f2dab56d1855ad6","source_uri":"https://pages.nist.gov/OSCAL-Reference/models/v1.2.3/mapping/json-reference/","version_id":"ver_f6780474c73e60d4cb3c9aa6"}],"evidence_sufficient":"yes","linkable_pii":"no","model":"jev-1.16.0","proprietary_ip":"no","restricted":"no","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"no","semantic_role":"unresolved","source_fingerprint":"5ded24dae9bd3ecead9c8a3a7bdd42075a11b18ce4849d0f10f310ba44e0c90d","unstructured":"yes","targets":["method_result:declare_session#/methods/declare_session/returns/$defs/SessionDeclaration/properties/label","method_result:list_sessions#/methods/list_sessions/returns/$defs/SessionDeclaration/properties/label"]},
"group#7c88bf8720027d4b5c1332f78a39dfe03ab431cc848b7bfe938456c8696ef5b2":{"direct_pii":"unresolved","domain":"identity_access","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"container","source_fingerprint":"7c88bf8720027d4b5c1332f78a39dfe03ab431cc848b7bfe938456c8696ef5b2","unstructured":"yes","targets":["state#/fields/sessions"]},
"group#0bcb7b8d64fcec26c0c0341f7233c67adfc5c4966c732e64e81d1c8903b07803":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"container","source_fingerprint":"0bcb7b8d64fcec26c0c0341f7233c67adfc5c4966c732e64e81d1c8903b07803","unstructured":"yes","targets":["state#/fields/sessions/field_type/array"]},
"group#8193b14e8c532db14a4d608e804f5e011b49a28429004b5f6078eb76304e396b":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"time","source_fingerprint":"8193b14e8c532db14a4d608e804f5e011b49a28429004b5f6078eb76304e396b","unstructured":"yes","targets":["state#/fields/sessions/field_type/array/object/declared_at"]},
"group#0ec66789b913599161fd9651449307023ca43e6eaebb4be238eb2a5232e5d23c":{"direct_pii":"unresolved","domain":"identity_access","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"identifier","source_fingerprint":"0ec66789b913599161fd9651449307023ca43e6eaebb4be238eb2a5232e5d23c","unstructured":"yes","targets":["state#/fields/sessions/field_type/array/object/id"]},
"group#b64a2d2c754bd66e2554e7f10aef6c1e15ddd55e8f87647dcaee04b583fb1754":{"direct_pii":"unresolved","domain":"identity_access","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"b64a2d2c754bd66e2554e7f10aef6c1e15ddd55e8f87647dcaee04b583fb1754","unstructured":"yes","targets":["state#/fields/sessions/field_type/array/object/label"]},
"group#e8ef7c47c630c5fec7142e4ebd5612fe038d800a970e1753f32392b65a8db475":{"direct_pii":"yes","domain":"identity_access","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"yes","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"identity","source_fingerprint":"e8ef7c47c630c5fec7142e4ebd5612fe038d800a970e1753f32392b65a8db475","unstructured":"yes","targets":["state#/fields/sessions/field_type/array/object/user"]},
"group#1ae97ce3dee61af49adbd4159cd6d50913a1090e9e58c923f35c6ccef58f5d4a":{"direct_pii":"unresolved","domain":"identity_access","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"container","source_fingerprint":"1ae97ce3dee61af49adbd4159cd6d50913a1090e9e58c923f35c6ccef58f5d4a","unstructured":"no","targets":["method_input:declare_session#/methods/declare_session/args"]},
"group#40ffb61d826900a2e86f6b5cc9b9cad712b937c38abd170ef826272884758604":{"direct_pii":"unresolved","domain":"software","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"40ffb61d826900a2e86f6b5cc9b9cad712b937c38abd170ef826272884758604","unstructured":"no","targets":["method_input:declare_session#/methods/declare_session/args/additionalProperties"]},
"group#9b9bd22b8d22683bd6d0c4761b3cca432e813462b8195bf95636a6536353685f":{"direct_pii":"unresolved","domain":"identity_access","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"9b9bd22b8d22683bd6d0c4761b3cca432e813462b8195bf95636a6536353685f","unstructured":"yes","targets":["method_input:declare_session#/methods/declare_session/args/properties/label"]},
"group#5401dfe46469901a5d8683a74981ec55395151f654192da1ffea932af7ffbe3c":{"direct_pii":"unresolved","domain":"identity_access","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"container","source_fingerprint":"5401dfe46469901a5d8683a74981ec55395151f654192da1ffea932af7ffbe3c","unstructured":"unresolved","targets":["method_result:declare_session#/methods/declare_session/returns"]},
"group#52a71ae3dfbc3ee120c50b5f4704bf498636e0e1ce8220e875e1b1f1a040cef4":{"direct_pii":"unresolved","domain":"identity_access","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"yes","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"container","source_fingerprint":"52a71ae3dfbc3ee120c50b5f4704bf498636e0e1ce8220e875e1b1f1a040cef4","unstructured":"yes","targets":["method_result:declare_session#/methods/declare_session/returns/$defs/SessionDeclaration","method_result:list_sessions#/methods/list_sessions/returns/$defs/SessionDeclaration"]},
"group#e305c1616763b01fce2e488a636d7c313d5ee9f2d74149e8a5138d30a8a75a3e":{"direct_pii":"unresolved","domain":"software","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"container","source_fingerprint":"e305c1616763b01fce2e488a636d7c313d5ee9f2d74149e8a5138d30a8a75a3e","unstructured":"no","targets":["method_result:declare_session#/methods/declare_session/returns/$defs/SessionDeclaration/additionalProperties","method_result:list_sessions#/methods/list_sessions/returns/$defs/SessionDeclaration/additionalProperties"]},
"group#b4b1b59cbacb3b7a781cd0d303e58780f2cfbe3d6b89bd2207849be752bf3fa5":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"time","source_fingerprint":"b4b1b59cbacb3b7a781cd0d303e58780f2cfbe3d6b89bd2207849be752bf3fa5","unstructured":"yes","targets":["method_result:declare_session#/methods/declare_session/returns/$defs/SessionDeclaration/properties/declared_at","method_result:list_sessions#/methods/list_sessions/returns/$defs/SessionDeclaration/properties/declared_at"]},
"group#b2bfc5641387118efcb04e8c15459a4a3e43b52dd0369a04e851f13d2578c08b":{"direct_pii":"unresolved","domain":"software","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"container","source_fingerprint":"b2bfc5641387118efcb04e8c15459a4a3e43b52dd0369a04e851f13d2578c08b","unstructured":"no","targets":["method_result:declare_session#/methods/declare_session/returns/additionalProperties"]},
"group#02076a1b1f9c64df34c997502d5ef48032df9f8f22ff69385352e2c165a1da8f":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"outcome","source_fingerprint":"02076a1b1f9c64df34c997502d5ef48032df9f8f22ff69385352e2c165a1da8f","unstructured":"no","targets":["method_result:declare_session#/methods/declare_session/returns/properties/created"]},
"group#9aa9be566f4a302a0437331b7f8bb8088d235088bc72365965ca21eb2c7d44cc":{"direct_pii":"unresolved","domain":"software","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"9aa9be566f4a302a0437331b7f8bb8088d235088bc72365965ca21eb2c7d44cc","unstructured":"unresolved","targets":["method_result:declare_session#/methods/declare_session/returns/properties/declaration"]},
"group#207f7ca40729746d46120b0e2633dcd0ad6e654990b08a866a4a6436ac46fb18":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"207f7ca40729746d46120b0e2633dcd0ad6e654990b08a866a4a6436ac46fb18","unstructured":"no","targets":["method_result:declare_session#/methods/declare_session/returns/properties/revision"]},
"group#dc61f5edae565a83abfdf80af18baecda1ef57efceda8fc9d1e77c9f237a7e7d":{"direct_pii":"unresolved","domain":"software","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"container","source_fingerprint":"dc61f5edae565a83abfdf80af18baecda1ef57efceda8fc9d1e77c9f237a7e7d","unstructured":"unresolved","targets":["method_input:list_sessions#/methods/list_sessions/args"]},
"group#85eab23b60f9f94ab1a44de42afc6c5fc1b09f9cb2866e4138be699fd8ba2ee7":{"direct_pii":"unresolved","domain":"software","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"container","source_fingerprint":"85eab23b60f9f94ab1a44de42afc6c5fc1b09f9cb2866e4138be699fd8ba2ee7","unstructured":"unresolved","targets":["method_result:list_sessions#/methods/list_sessions/returns"]},
"group#8b2b6a63aa027998dcd44b77618a79c92975af885a5e902c2fec947e6ae92ea6":{"direct_pii":"unresolved","domain":"software","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"8b2b6a63aa027998dcd44b77618a79c92975af885a5e902c2fec947e6ae92ea6","unstructured":"yes","targets":["method_result:list_sessions#/methods/list_sessions/returns/$defs/SessionListScope"]},
"group#f1373ddce9df87b738e8bf04bb5560ccb560e754b0034adb62dc9902c1c96c5a":{"direct_pii":"unresolved","domain":"software","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"container","source_fingerprint":"f1373ddce9df87b738e8bf04bb5560ccb560e754b0034adb62dc9902c1c96c5a","unstructured":"no","targets":["method_result:list_sessions#/methods/list_sessions/returns/additionalProperties"]},
"group#90e8eca9c43d83790d548d02818af4bcbbbe7f41e8cfd9b9e3d3e281b26db9d3":{"direct_pii":"unresolved","domain":"software","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"90e8eca9c43d83790d548d02818af4bcbbbe7f41e8cfd9b9e3d3e281b26db9d3","unstructured":"no","targets":["method_result:list_sessions#/methods/list_sessions/returns/properties/revision"]},
"group#2627134d9749a323ae6e2f8c26ae700a575113ce7036772a4fbe1c8e5c6e88f4":{"direct_pii":"unresolved","domain":"software","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"2627134d9749a323ae6e2f8c26ae700a575113ce7036772a4fbe1c8e5c6e88f4","unstructured":"unresolved","targets":["method_result:list_sessions#/methods/list_sessions/returns/properties/scope"]},
"group#5b4a3d6f1d87c417065db59d99f227529931baa3c8e3ed2a34fe7a23c14e54ec":{"direct_pii":"unresolved","domain":"identity_access","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"container","source_fingerprint":"5b4a3d6f1d87c417065db59d99f227529931baa3c8e3ed2a34fe7a23c14e54ec","unstructured":"yes","targets":["method_result:list_sessions#/methods/list_sessions/returns/properties/sessions"]},
"group#da93810eb75d27b907ab63aab15413f6d54360fba1ce4b3b7ec47a21661606f5":{"direct_pii":"unresolved","domain":"identity_access","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"da93810eb75d27b907ab63aab15413f6d54360fba1ce4b3b7ec47a21661606f5","unstructured":"yes","targets":["method_result:list_sessions#/methods/list_sessions/returns/properties/sessions/items"]}
}"####,
    }
}
// End source-owned Jev field context.
