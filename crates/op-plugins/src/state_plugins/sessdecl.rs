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
    /* x-3tched-field-context: {"direct_pii":"no","domain":"identity_access","evidence":[{"chunk_id":"chk_ver_a4bf287e6c75ef47a792e631_structured-v2_8265","chunk_sha256":"f5102e27eebef58b56bd21165ab7b53f4a58e82362a4b426e1e875bcad208392","source_sha256":"9324021d5d88aeb4ba8f52dd225321bbc64ccc52af0270f9c1b26f1be18ed8ea","source_uri":"https://raw.githubusercontent.com/usnistgov/oscal-content/refs/tags/v1.6.0/nist.gov/SP800-53/rev4/json/NIST_SP-800-53_rev4_catalog.json","version_id":"ver_a4bf287e6c75ef47a792e631"}],"evidence_sufficient":"yes","linkable_pii":"no","model":"jev-1.16.0","proprietary_ip":"no","restricted":"unresolved","review_required":true,"routing":{"confidence":820,"context":"identity_access"},"rubric":"field-context-grounded-v3-shared","secret":"no","semantic_role":"identifier","source_fingerprint":"51a53e0406672cd4522c09b20e4f45738c366e39b7558e60c3e23c48c1563e03","st":[60,1000,3],"unstructured":"yes","semantic_type_hint":"session_identifier"} */ /// Exact session ID supplied by the verified invocation context.
    pub id: String,
    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"identity_access","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"yes","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":1000,"context":"identity_access","ip":[10,1000],"pii":[1540,150]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"identity","source_fingerprint":"767f0d08059795384b8dc16512a23af2b92ad030c12d6521b10d2307dd41c328","st":[72,1000,3],"unstructured":"yes","semantic_type_hint":"user_identifier"} */ /// Exact stable principal ID supplied by the verified invocation context.
    pub user: String,
    /* x-3tched-field-context: {"direct_pii":"no","domain":"unresolved","evidence":[{"chunk_id":"chk_ver_f6780474c73e60d4cb3c9aa6_structured-v3_358","chunk_sha256":"e0fb9c02a5b92688e325f054e50b0c8a251f22c15cdb62e00d56e8abb80fc65a","source_sha256":"6bc872788f9237e3687e3434353a233b71ed54d7092ab4502f2dab56d1855ad6","source_uri":"https://pages.nist.gov/OSCAL-Reference/models/v1.2.3/mapping/json-reference/","version_id":"ver_f6780474c73e60d4cb3c9aa6"}],"evidence_sufficient":"yes","linkable_pii":"no","model":"jev-1.16.0","proprietary_ip":"no","restricted":"no","review_required":true,"routing":{"confidence":510,"context":"identity_access"},"rubric":"field-context-grounded-v3-shared","secret":"no","semantic_role":"unresolved","source_fingerprint":"8161ff0c50adaf0c2daec657a6f76068fc0f58cb670e87fef70c87e7a964e620","st":[66,740,3],"unstructured":"yes","semantic_type_hint":"text"} */ /// Caller-selected display label. It has no authentication meaning.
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
"group#51a53e0406672cd4522c09b20e4f45738c366e39b7558e60c3e23c48c1563e03":{"direct_pii":"no","domain":"identity_access","evidence":[{"chunk_id":"chk_ver_a4bf287e6c75ef47a792e631_structured-v2_8265","chunk_sha256":"f5102e27eebef58b56bd21165ab7b53f4a58e82362a4b426e1e875bcad208392","source_sha256":"9324021d5d88aeb4ba8f52dd225321bbc64ccc52af0270f9c1b26f1be18ed8ea","source_uri":"https://raw.githubusercontent.com/usnistgov/oscal-content/refs/tags/v1.6.0/nist.gov/SP800-53/rev4/json/NIST_SP-800-53_rev4_catalog.json","version_id":"ver_a4bf287e6c75ef47a792e631"}],"evidence_sufficient":"yes","linkable_pii":"no","model":"jev-1.16.0","proprietary_ip":"no","restricted":"unresolved","review_required":true,"routing":{"confidence":820,"context":"identity_access"},"rubric":"field-context-grounded-v3-shared","secret":"no","semantic_role":"identifier","source_fingerprint":"51a53e0406672cd4522c09b20e4f45738c366e39b7558e60c3e23c48c1563e03","st":[60,1000,3],"unstructured":"yes","targets":["method_result:declare_session#/methods/declare_session/returns/$defs/SessionDeclaration/properties/id","method_result:list_sessions#/methods/list_sessions/returns/$defs/SessionDeclaration/properties/id"]},
"group#767f0d08059795384b8dc16512a23af2b92ad030c12d6521b10d2307dd41c328":{"direct_pii":"unresolved","domain":"identity_access","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"yes","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":1000,"context":"identity_access","ip":[10,1000],"pii":[1540,150]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"identity","source_fingerprint":"767f0d08059795384b8dc16512a23af2b92ad030c12d6521b10d2307dd41c328","st":[72,1000,3],"unstructured":"yes","targets":["method_result:declare_session#/methods/declare_session/returns/$defs/SessionDeclaration/properties/user","method_result:list_sessions#/methods/list_sessions/returns/$defs/SessionDeclaration/properties/user"]},
"group#8161ff0c50adaf0c2daec657a6f76068fc0f58cb670e87fef70c87e7a964e620":{"direct_pii":"no","domain":"unresolved","evidence":[{"chunk_id":"chk_ver_f6780474c73e60d4cb3c9aa6_structured-v3_358","chunk_sha256":"e0fb9c02a5b92688e325f054e50b0c8a251f22c15cdb62e00d56e8abb80fc65a","source_sha256":"6bc872788f9237e3687e3434353a233b71ed54d7092ab4502f2dab56d1855ad6","source_uri":"https://pages.nist.gov/OSCAL-Reference/models/v1.2.3/mapping/json-reference/","version_id":"ver_f6780474c73e60d4cb3c9aa6"}],"evidence_sufficient":"yes","linkable_pii":"no","model":"jev-1.16.0","proprietary_ip":"no","restricted":"no","review_required":true,"routing":{"confidence":510,"context":"identity_access"},"rubric":"field-context-grounded-v3-shared","secret":"no","semantic_role":"unresolved","source_fingerprint":"8161ff0c50adaf0c2daec657a6f76068fc0f58cb670e87fef70c87e7a964e620","st":[66,740,3],"unstructured":"yes","targets":["method_result:declare_session#/methods/declare_session/returns/$defs/SessionDeclaration/properties/label","method_result:list_sessions#/methods/list_sessions/returns/$defs/SessionDeclaration/properties/label"]},
"group#507d9a941e2123e9b283c51e408f782fbba02ee91836b769342b16295799170d":{"direct_pii":"unresolved","domain":"identity_access","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":790,"context":"identity_access","ip":[10,990],"pii":[1760,80]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"container","source_fingerprint":"507d9a941e2123e9b283c51e408f782fbba02ee91836b769342b16295799170d","st":[3,950,3],"unstructured":"yes","targets":["state#/fields/sessions"]},
"group#4f52e7c20b876c4df6d55cd8a222f2249624a6d60d7ee93235d8ced9b0780d1f":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":460,"context":"identity_access","ip":[20,980],"pii":[1170,550]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"container","source_fingerprint":"4f52e7c20b876c4df6d55cd8a222f2249624a6d60d7ee93235d8ced9b0780d1f","st":[65,980,3],"unstructured":"yes","targets":["state#/fields/sessions/field_type/array"]},
"group#9e4b3abcd4f39c909239cc65026cdf4cfc3701128fd8e83a10bdd109707b818e":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":440,"context":"structural_metadata","ip":[0,1000],"pii":[410,590]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"time","source_fingerprint":"9e4b3abcd4f39c909239cc65026cdf4cfc3701128fd8e83a10bdd109707b818e","st":[68,730,3],"unstructured":"yes","targets":["state#/fields/sessions/field_type/array/object/declared_at"]},
"group#b1f6fa0668b81ba217644cd817ce96d8a11d4818cda9980a0f05695c2ed66d5e":{"direct_pii":"unresolved","domain":"identity_access","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":830,"context":"identity_access","ip":[0,1000],"pii":[440,560]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"identifier","source_fingerprint":"b1f6fa0668b81ba217644cd817ce96d8a11d4818cda9980a0f05695c2ed66d5e","st":[60,1000,3],"unstructured":"yes","targets":["state#/fields/sessions/field_type/array/object/id"]},
"group#96e70ddecdb45d93b0d0dc31a00baa7fbe7317a58d9730e3d891470e90be0cfa":{"direct_pii":"unresolved","domain":"identity_access","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":580,"context":"identity_access","ip":[30,970],"pii":[900,740]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"96e70ddecdb45d93b0d0dc31a00baa7fbe7317a58d9730e3d891470e90be0cfa","st":[66,870,3],"unstructured":"yes","targets":["state#/fields/sessions/field_type/array/object/label"]},
"group#278a2f94472c86b3823d526ff79566c4d314367490d9824ba10727716e9895a3":{"direct_pii":"yes","domain":"identity_access","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"yes","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":960,"context":"identity_access","ip":[0,1000]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"identity","source_fingerprint":"278a2f94472c86b3823d526ff79566c4d314367490d9824ba10727716e9895a3","st":[72,1000,3],"unstructured":"yes","targets":["state#/fields/sessions/field_type/array/object/user"]},
"group#dcebc601a0d9d6fa625483ab95cc928353308b4d79f63b637b481dc60535c71b":{"direct_pii":"unresolved","domain":"identity_access","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":420,"context":"code_schema","ip":[30,980],"pii":[980,630]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"container","source_fingerprint":"dcebc601a0d9d6fa625483ab95cc928353308b4d79f63b637b481dc60535c71b","st":[65,1000,2],"unstructured":"no","targets":["method_input:declare_session#/methods/declare_session/args"]},
"group#aec729400c6241e7b8e13329c053638de41810cfc9af2d4c66728d8c5b6824f3":{"direct_pii":"unresolved","domain":"software","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":660,"context":"code_schema","ip":[20,980],"pii":[150,870]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"aec729400c6241e7b8e13329c053638de41810cfc9af2d4c66728d8c5b6824f3","st":[58,1000,2],"unstructured":"no","targets":["method_input:declare_session#/methods/declare_session/args/additionalProperties"]},
"group#1c28daa50b46ca705ab8c664023fb8726a9d4d4a6cd09dfe24cd63f552403e04":{"direct_pii":"unresolved","domain":"identity_access","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":300,"context":"identity_access","ip":[30,970],"pii":[820,730]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"1c28daa50b46ca705ab8c664023fb8726a9d4d4a6cd09dfe24cd63f552403e04","st":[66,920,3],"unstructured":"yes","targets":["method_input:declare_session#/methods/declare_session/args/properties/label"]},
"group#61d58981499aabe45a2a8ac4d524e073e22f0f39e780330bfd976a3385ac8e4c":{"direct_pii":"unresolved","domain":"identity_access","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":460,"context":"code_schema","ip":[30,970],"pii":[950,390]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"container","source_fingerprint":"61d58981499aabe45a2a8ac4d524e073e22f0f39e780330bfd976a3385ac8e4c","st":[65,1000,2],"unstructured":"unresolved","targets":["method_result:declare_session#/methods/declare_session/returns"]},
"group#bb51e0e279d1729aad08cefbb4513981d7a613e034664304e2da54cb2889341c":{"direct_pii":"unresolved","domain":"identity_access","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"yes","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":440,"context":"code_schema","ip":[20,980],"pii":[1020,500]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"container","source_fingerprint":"bb51e0e279d1729aad08cefbb4513981d7a613e034664304e2da54cb2889341c","st":[65,990,3],"unstructured":"yes","targets":["method_result:declare_session#/methods/declare_session/returns/$defs/SessionDeclaration","method_result:list_sessions#/methods/list_sessions/returns/$defs/SessionDeclaration"]},
"group#f109a4401a3c7014cd4acf05fb5c3a5d04e5e5f66a8f53e093646dd89082ed2e":{"direct_pii":"unresolved","domain":"software","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":640,"context":"code_schema","ip":[30,970],"pii":[170,840]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"container","source_fingerprint":"f109a4401a3c7014cd4acf05fb5c3a5d04e5e5f66a8f53e093646dd89082ed2e","st":[58,1000,2],"unstructured":"no","targets":["method_result:declare_session#/methods/declare_session/returns/$defs/SessionDeclaration/additionalProperties","method_result:list_sessions#/methods/list_sessions/returns/$defs/SessionDeclaration/additionalProperties"]},
"group#fb6545012ad8838a2451869ab5aa0b0324880a73b99db3ba697b75090f88a272":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":340,"context":"structural_metadata","ip":[0,1000],"pii":[350,650]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"time","source_fingerprint":"fb6545012ad8838a2451869ab5aa0b0324880a73b99db3ba697b75090f88a272","st":[68,920,3],"unstructured":"yes","targets":["method_result:declare_session#/methods/declare_session/returns/$defs/SessionDeclaration/properties/declared_at","method_result:list_sessions#/methods/list_sessions/returns/$defs/SessionDeclaration/properties/declared_at"]},
"group#3fc376a5cefbde121f235f427cdeafff9a8ae22c560f25c5cdb79d16dc7e8761":{"direct_pii":"unresolved","domain":"software","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":580,"context":"code_schema","ip":[20,990],"pii":[110,910]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"container","source_fingerprint":"3fc376a5cefbde121f235f427cdeafff9a8ae22c560f25c5cdb79d16dc7e8761","st":[58,1000,2],"unstructured":"no","targets":["method_result:declare_session#/methods/declare_session/returns/additionalProperties"]},
"group#7b95c44a81785222e60cfc01fed3ed45fb0398f7971e9b0b602a8dba557af28e":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":430,"context":"structural_metadata","ip":[0,1000],"pii":[40,970]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"outcome","source_fingerprint":"7b95c44a81785222e60cfc01fed3ed45fb0398f7971e9b0b602a8dba557af28e","st":[1,1000,3],"unstructured":"no","targets":["method_result:declare_session#/methods/declare_session/returns/properties/created"]},
"group#16b1026daca75da7110ff7e97e6d2d09d4d643f10d15ccc8a7f4e7a1a92632eb":{"direct_pii":"unresolved","domain":"software","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":580,"context":"identity_access","ip":[20,980],"pii":[1280,430]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"16b1026daca75da7110ff7e97e6d2d09d4d643f10d15ccc8a7f4e7a1a92632eb","st":[65,500,3],"unstructured":"unresolved","targets":["method_result:declare_session#/methods/declare_session/returns/properties/declaration"]},
"group#fec5019a9f7c02796c2499357627bbc20ddb60fcb7a438568e68c8c0448944a2":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":700,"context":"structural_metadata","ip":[10,1000],"pii":[30,980]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"fec5019a9f7c02796c2499357627bbc20ddb60fcb7a438568e68c8c0448944a2","st":[30,670,3],"unstructured":"no","targets":["method_result:declare_session#/methods/declare_session/returns/properties/revision"]},
"group#4fe8bd8819a99eeac0c8814daae3df3224b6527b99cfae271c2061a76332ed2c":{"direct_pii":"unresolved","domain":"software","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":570,"context":"code_schema","ip":[20,980],"pii":[160,850]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"container","source_fingerprint":"4fe8bd8819a99eeac0c8814daae3df3224b6527b99cfae271c2061a76332ed2c","st":[65,1000,2],"unstructured":"unresolved","targets":["method_input:list_sessions#/methods/list_sessions/args"]},
"group#2d98c9b6edadfff621d9eb752474ecf520a12fd18a0c6aa78192ef1ede2e8611":{"direct_pii":"unresolved","domain":"software","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":640,"context":"code_schema","ip":[30,980],"pii":[1290,440]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"container","source_fingerprint":"2d98c9b6edadfff621d9eb752474ecf520a12fd18a0c6aa78192ef1ede2e8611","st":[65,1000,2],"unstructured":"unresolved","targets":["method_result:list_sessions#/methods/list_sessions/returns"]},
"group#c818880b4422c31f73012defc13cb4b13f5c78b24576af19d569bae1a2f7247c":{"direct_pii":"unresolved","domain":"software","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":500,"context":"code_schema","ip":[10,990],"pii":[180,830]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"c818880b4422c31f73012defc13cb4b13f5c78b24576af19d569bae1a2f7247c","st":[59,270,3],"unstructured":"yes","targets":["method_result:list_sessions#/methods/list_sessions/returns/$defs/SessionListScope"]},
"group#974b02ce9268e6ebafa863b3343ad5907097d84e5a17f1969bc4da28406dec3c":{"direct_pii":"unresolved","domain":"software","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":730,"context":"code_schema","ip":[10,990],"pii":[90,920]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"container","source_fingerprint":"974b02ce9268e6ebafa863b3343ad5907097d84e5a17f1969bc4da28406dec3c","st":[58,1000,2],"unstructured":"no","targets":["method_result:list_sessions#/methods/list_sessions/returns/additionalProperties"]},
"group#9766e8aec886058f8bc7e652e859e18c15d89d4f527b16a5dab38364da7a0383":{"direct_pii":"unresolved","domain":"software","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":690,"context":"structural_metadata","ip":[10,1000],"pii":[20,990]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"9766e8aec886058f8bc7e652e859e18c15d89d4f527b16a5dab38364da7a0383","st":[76,500,3],"unstructured":"no","targets":["method_result:list_sessions#/methods/list_sessions/returns/properties/revision"]},
"group#5b8cdf48d0e01780cd8f44ff848259315526bff54342d61ac949376c4c9aa40e":{"direct_pii":"unresolved","domain":"software","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":380,"context":"structural_metadata","ip":[10,990],"pii":[160,850]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"5b8cdf48d0e01780cd8f44ff848259315526bff54342d61ac949376c4c9aa40e","st":[59,890,3],"unstructured":"unresolved","targets":["method_result:list_sessions#/methods/list_sessions/returns/properties/scope"]},
"group#32a0f80a2344e7259fe46830c6145076419355dde72a26bdb3c5d31bf8179bc9":{"direct_pii":"unresolved","domain":"identity_access","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":510,"context":"identity_access","ip":[20,990],"pii":[1300,430]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"container","source_fingerprint":"32a0f80a2344e7259fe46830c6145076419355dde72a26bdb3c5d31bf8179bc9","st":[3,930,3],"unstructured":"yes","targets":["method_result:list_sessions#/methods/list_sessions/returns/properties/sessions"]},
"group#fd994f7a2e98ad391abbaead6bd89c1b1384ad1657ce6d138c500e3e0198582f":{"direct_pii":"unresolved","domain":"identity_access","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":410,"context":"code_schema","ip":[20,990],"pii":[1140,400]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"fd994f7a2e98ad391abbaead6bd89c1b1384ad1657ce6d138c500e3e0198582f","st":[59,1000,2],"unstructured":"yes","targets":["method_result:list_sessions#/methods/list_sessions/returns/properties/sessions/items"]}
}"####,
    }
}
// End source-owned Jev field context.
