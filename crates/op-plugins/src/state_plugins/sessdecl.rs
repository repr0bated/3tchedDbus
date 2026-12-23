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
    /* x-3tched-field-context: {"direct_pii":"no","domain":"identity_access","evidence":[{"chunk_id":"chk_ver_a4bf287e6c75ef47a792e631_structured-v2_8265","chunk_sha256":"f5102e27eebef58b56bd21165ab7b53f4a58e82362a4b426e1e875bcad208392","source_sha256":"9324021d5d88aeb4ba8f52dd225321bbc64ccc52af0270f9c1b26f1be18ed8ea","source_uri":"https://raw.githubusercontent.com/usnistgov/oscal-content/refs/tags/v1.6.0/nist.gov/SP800-53/rev4/json/NIST_SP-800-53_rev4_catalog.json","version_id":"ver_a4bf287e6c75ef47a792e631"}],"evidence_sufficient":"yes","linkable_pii":"no","model":"jev-1.16.0","proprietary_ip":"no","restricted":"unresolved","review_required":true,"routing":{"confidence":820,"context":"identity_access"},"rubric":"field-context-grounded-v3-shared","secret":"no","semantic_role":"identifier","source_fingerprint":"c156c7e1ed6bf25f288af1c0c42899fd57d94ee9ff471430f547cbab8595181e","unstructured":"yes"} */ /// Exact session ID supplied by the verified invocation context.
    pub id: String,
    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"identity_access","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"yes","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":1000,"context":"identity_access","ip":[10,1000],"pii":[1540,150]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"identity","source_fingerprint":"00245dd57c37191a42d58a39f101c416b47b774ad2be15425f8c2e4153a04614","unstructured":"yes"} */ /// Exact stable principal ID supplied by the verified invocation context.
    pub user: String,
    /* x-3tched-field-context: {"direct_pii":"no","domain":"unresolved","evidence":[{"chunk_id":"chk_ver_f6780474c73e60d4cb3c9aa6_structured-v3_358","chunk_sha256":"e0fb9c02a5b92688e325f054e50b0c8a251f22c15cdb62e00d56e8abb80fc65a","source_sha256":"6bc872788f9237e3687e3434353a233b71ed54d7092ab4502f2dab56d1855ad6","source_uri":"https://pages.nist.gov/OSCAL-Reference/models/v1.2.3/mapping/json-reference/","version_id":"ver_f6780474c73e60d4cb3c9aa6"}],"evidence_sufficient":"yes","linkable_pii":"no","model":"jev-1.16.0","proprietary_ip":"no","restricted":"no","review_required":true,"routing":{"confidence":510,"context":"identity_access"},"rubric":"field-context-grounded-v3-shared","secret":"no","semantic_role":"unresolved","source_fingerprint":"d460d4892097d4534dc6012cb99f6e7380ea636bd2b3738207df3bc854ec00bc","unstructured":"yes"} */ /// Caller-selected display label. It has no authentication meaning.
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
"group#c156c7e1ed6bf25f288af1c0c42899fd57d94ee9ff471430f547cbab8595181e":{"direct_pii":"no","domain":"identity_access","evidence":[{"chunk_id":"chk_ver_a4bf287e6c75ef47a792e631_structured-v2_8265","chunk_sha256":"f5102e27eebef58b56bd21165ab7b53f4a58e82362a4b426e1e875bcad208392","source_sha256":"9324021d5d88aeb4ba8f52dd225321bbc64ccc52af0270f9c1b26f1be18ed8ea","source_uri":"https://raw.githubusercontent.com/usnistgov/oscal-content/refs/tags/v1.6.0/nist.gov/SP800-53/rev4/json/NIST_SP-800-53_rev4_catalog.json","version_id":"ver_a4bf287e6c75ef47a792e631"}],"evidence_sufficient":"yes","linkable_pii":"no","model":"jev-1.16.0","proprietary_ip":"no","restricted":"unresolved","review_required":true,"routing":{"confidence":820,"context":"identity_access"},"rubric":"field-context-grounded-v3-shared","secret":"no","semantic_role":"identifier","source_fingerprint":"c156c7e1ed6bf25f288af1c0c42899fd57d94ee9ff471430f547cbab8595181e","unstructured":"yes","targets":["method_result:declare_session#/methods/declare_session/returns/$defs/SessionDeclaration/properties/id","method_result:list_sessions#/methods/list_sessions/returns/$defs/SessionDeclaration/properties/id"]},
"group#00245dd57c37191a42d58a39f101c416b47b774ad2be15425f8c2e4153a04614":{"direct_pii":"unresolved","domain":"identity_access","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"yes","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":1000,"context":"identity_access","ip":[10,1000],"pii":[1540,150]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"identity","source_fingerprint":"00245dd57c37191a42d58a39f101c416b47b774ad2be15425f8c2e4153a04614","unstructured":"yes","targets":["method_result:declare_session#/methods/declare_session/returns/$defs/SessionDeclaration/properties/user","method_result:list_sessions#/methods/list_sessions/returns/$defs/SessionDeclaration/properties/user"]},
"group#d460d4892097d4534dc6012cb99f6e7380ea636bd2b3738207df3bc854ec00bc":{"direct_pii":"no","domain":"unresolved","evidence":[{"chunk_id":"chk_ver_f6780474c73e60d4cb3c9aa6_structured-v3_358","chunk_sha256":"e0fb9c02a5b92688e325f054e50b0c8a251f22c15cdb62e00d56e8abb80fc65a","source_sha256":"6bc872788f9237e3687e3434353a233b71ed54d7092ab4502f2dab56d1855ad6","source_uri":"https://pages.nist.gov/OSCAL-Reference/models/v1.2.3/mapping/json-reference/","version_id":"ver_f6780474c73e60d4cb3c9aa6"}],"evidence_sufficient":"yes","linkable_pii":"no","model":"jev-1.16.0","proprietary_ip":"no","restricted":"no","review_required":true,"routing":{"confidence":510,"context":"identity_access"},"rubric":"field-context-grounded-v3-shared","secret":"no","semantic_role":"unresolved","source_fingerprint":"d460d4892097d4534dc6012cb99f6e7380ea636bd2b3738207df3bc854ec00bc","unstructured":"yes","targets":["method_result:declare_session#/methods/declare_session/returns/$defs/SessionDeclaration/properties/label","method_result:list_sessions#/methods/list_sessions/returns/$defs/SessionDeclaration/properties/label"]},
"group#bee7a746c506c1f0ba549ed09164c797b7c0bd183504187f61b6e2751367af3a":{"direct_pii":"unresolved","domain":"identity_access","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":790,"context":"identity_access","ip":[10,990],"pii":[1760,80]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"container","source_fingerprint":"bee7a746c506c1f0ba549ed09164c797b7c0bd183504187f61b6e2751367af3a","unstructured":"yes","targets":["state#/fields/sessions"]},
"group#6f2b3ef312e3b599635a6a015fda6e2e84de7fb057ea8b9f2a36ffde36d3a60b":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":460,"context":"identity_access","ip":[20,980],"pii":[1170,550]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"container","source_fingerprint":"6f2b3ef312e3b599635a6a015fda6e2e84de7fb057ea8b9f2a36ffde36d3a60b","unstructured":"yes","targets":["state#/fields/sessions/field_type/array"]},
"group#9067d3b5c5bcb548d84461f4db160fdca1ec677f8d373410ea5b858bf62e2546":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":440,"context":"structural_metadata","ip":[0,1000],"pii":[410,590]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"time","source_fingerprint":"9067d3b5c5bcb548d84461f4db160fdca1ec677f8d373410ea5b858bf62e2546","unstructured":"yes","targets":["state#/fields/sessions/field_type/array/object/declared_at"]},
"group#a03e491dfcae0c16fe2206ef75a24411f7eb2cb1d5d3fc0f270553177b55cb38":{"direct_pii":"unresolved","domain":"identity_access","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":830,"context":"identity_access","ip":[0,1000],"pii":[440,560]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"identifier","source_fingerprint":"a03e491dfcae0c16fe2206ef75a24411f7eb2cb1d5d3fc0f270553177b55cb38","unstructured":"yes","targets":["state#/fields/sessions/field_type/array/object/id"]},
"group#c1dcec8427fea14545a8a920b1eeee261e6d3657e37e2336d9f2685dec286e6b":{"direct_pii":"unresolved","domain":"identity_access","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":580,"context":"identity_access","ip":[30,970],"pii":[900,740]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"c1dcec8427fea14545a8a920b1eeee261e6d3657e37e2336d9f2685dec286e6b","unstructured":"yes","targets":["state#/fields/sessions/field_type/array/object/label"]},
"group#9a7c0edf4840d9c6225882fa889c88847932a1844d7a528c1a143a9a5e497a16":{"direct_pii":"yes","domain":"identity_access","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"yes","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":960,"context":"identity_access","ip":[0,1000]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"identity","source_fingerprint":"9a7c0edf4840d9c6225882fa889c88847932a1844d7a528c1a143a9a5e497a16","unstructured":"yes","targets":["state#/fields/sessions/field_type/array/object/user"]},
"group#33f450b8047fab6807ba50dc74782ec3054baf09a25b8f31efe74c2780413fa8":{"direct_pii":"unresolved","domain":"identity_access","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":420,"context":"code_schema","ip":[30,980],"pii":[980,630]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"container","source_fingerprint":"33f450b8047fab6807ba50dc74782ec3054baf09a25b8f31efe74c2780413fa8","unstructured":"no","targets":["method_input:declare_session#/methods/declare_session/args"]},
"group#2f2960a060759bb38e9daffabebb901d1cabb066d4e47e842325e60ae6940c25":{"direct_pii":"unresolved","domain":"software","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":660,"context":"code_schema","ip":[20,980],"pii":[150,870]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"2f2960a060759bb38e9daffabebb901d1cabb066d4e47e842325e60ae6940c25","unstructured":"no","targets":["method_input:declare_session#/methods/declare_session/args/additionalProperties"]},
"group#13741ca9d078324ae437a1666f41a835d2c0f113009783252df2a287312a1ddd":{"direct_pii":"unresolved","domain":"identity_access","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":300,"context":"identity_access","ip":[30,970],"pii":[820,730]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"13741ca9d078324ae437a1666f41a835d2c0f113009783252df2a287312a1ddd","unstructured":"yes","targets":["method_input:declare_session#/methods/declare_session/args/properties/label"]},
"group#1f75fcb255c8cb9f167fdf0478fc14d021148692fca42e70724a505a8dfdd0a3":{"direct_pii":"unresolved","domain":"identity_access","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":460,"context":"code_schema","ip":[30,970],"pii":[950,390]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"container","source_fingerprint":"1f75fcb255c8cb9f167fdf0478fc14d021148692fca42e70724a505a8dfdd0a3","unstructured":"unresolved","targets":["method_result:declare_session#/methods/declare_session/returns"]},
"group#a65ddf51243e96b9bc20e124612794e4e21de866dad6fdba447297d8d7902894":{"direct_pii":"unresolved","domain":"identity_access","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"yes","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":440,"context":"code_schema","ip":[20,980],"pii":[1020,500]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"container","source_fingerprint":"a65ddf51243e96b9bc20e124612794e4e21de866dad6fdba447297d8d7902894","unstructured":"yes","targets":["method_result:declare_session#/methods/declare_session/returns/$defs/SessionDeclaration","method_result:list_sessions#/methods/list_sessions/returns/$defs/SessionDeclaration"]},
"group#a959ea294c5ebdc4190617f38b15d9da813447308e77d3506838fe81a3f520f5":{"direct_pii":"unresolved","domain":"software","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":640,"context":"code_schema","ip":[30,970],"pii":[170,840]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"container","source_fingerprint":"a959ea294c5ebdc4190617f38b15d9da813447308e77d3506838fe81a3f520f5","unstructured":"no","targets":["method_result:declare_session#/methods/declare_session/returns/$defs/SessionDeclaration/additionalProperties","method_result:list_sessions#/methods/list_sessions/returns/$defs/SessionDeclaration/additionalProperties"]},
"group#6242d3d47d0568831079dce20402734f29df53482a9be4f85ceccc69b603a387":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":340,"context":"structural_metadata","ip":[0,1000],"pii":[350,650]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"time","source_fingerprint":"6242d3d47d0568831079dce20402734f29df53482a9be4f85ceccc69b603a387","unstructured":"yes","targets":["method_result:declare_session#/methods/declare_session/returns/$defs/SessionDeclaration/properties/declared_at","method_result:list_sessions#/methods/list_sessions/returns/$defs/SessionDeclaration/properties/declared_at"]},
"group#a8c1c29552eabf1fc8fab4554c803c5ee29582723c2dab23f7609ace087945f0":{"direct_pii":"unresolved","domain":"software","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":580,"context":"code_schema","ip":[20,990],"pii":[110,910]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"container","source_fingerprint":"a8c1c29552eabf1fc8fab4554c803c5ee29582723c2dab23f7609ace087945f0","unstructured":"no","targets":["method_result:declare_session#/methods/declare_session/returns/additionalProperties"]},
"group#d18da7bd84694ab68e2a65427fa5e01c1496105cf347bef9793c52f6d11c6351":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":430,"context":"structural_metadata","ip":[0,1000],"pii":[40,970]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"outcome","source_fingerprint":"d18da7bd84694ab68e2a65427fa5e01c1496105cf347bef9793c52f6d11c6351","unstructured":"no","targets":["method_result:declare_session#/methods/declare_session/returns/properties/created"]},
"group#2b47e1dce4747f0b59190fe7a4b28be04f8ec27af49797ab2a930da52cdea817":{"direct_pii":"unresolved","domain":"software","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":580,"context":"identity_access","ip":[20,980],"pii":[1280,430]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"2b47e1dce4747f0b59190fe7a4b28be04f8ec27af49797ab2a930da52cdea817","unstructured":"unresolved","targets":["method_result:declare_session#/methods/declare_session/returns/properties/declaration"]},
"group#fa818e380c6bf85d5d0cc829a18c37a3773e0eb32e4d4bec9e5fe4c44de7f213":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":700,"context":"structural_metadata","ip":[10,1000],"pii":[30,980]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"fa818e380c6bf85d5d0cc829a18c37a3773e0eb32e4d4bec9e5fe4c44de7f213","unstructured":"no","targets":["method_result:declare_session#/methods/declare_session/returns/properties/revision"]},
"group#b3092c849e2dd5828313b4ea4fde581adcee66151823f4b754380fe0da7e2937":{"direct_pii":"unresolved","domain":"software","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":570,"context":"code_schema","ip":[20,980],"pii":[160,850]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"container","source_fingerprint":"b3092c849e2dd5828313b4ea4fde581adcee66151823f4b754380fe0da7e2937","unstructured":"unresolved","targets":["method_input:list_sessions#/methods/list_sessions/args"]},
"group#b1f5b6b0b1b6e33c79047cc41e95941946d470db8c06b44dd72c7eb605dcd752":{"direct_pii":"unresolved","domain":"software","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":640,"context":"code_schema","ip":[30,980],"pii":[1290,440]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"container","source_fingerprint":"b1f5b6b0b1b6e33c79047cc41e95941946d470db8c06b44dd72c7eb605dcd752","unstructured":"unresolved","targets":["method_result:list_sessions#/methods/list_sessions/returns"]},
"group#f38f39d149c9fb28dec83ab822ad8ab377a8a08db9ca15de86b9d35464d7ad9c":{"direct_pii":"unresolved","domain":"software","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":500,"context":"code_schema","ip":[10,990],"pii":[180,830]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"f38f39d149c9fb28dec83ab822ad8ab377a8a08db9ca15de86b9d35464d7ad9c","unstructured":"yes","targets":["method_result:list_sessions#/methods/list_sessions/returns/$defs/SessionListScope"]},
"group#e0852a217bcb6914a5d1b003119dae2068561e775a5618bb5228b74d44e404ed":{"direct_pii":"unresolved","domain":"software","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":730,"context":"code_schema","ip":[10,990],"pii":[90,920]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"container","source_fingerprint":"e0852a217bcb6914a5d1b003119dae2068561e775a5618bb5228b74d44e404ed","unstructured":"no","targets":["method_result:list_sessions#/methods/list_sessions/returns/additionalProperties"]},
"group#5eed9f2b84b0945e5defd7c1b91c85cdd153ded4fc1aae60a9bdff563354051a":{"direct_pii":"unresolved","domain":"software","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":690,"context":"structural_metadata","ip":[10,1000],"pii":[20,990]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"5eed9f2b84b0945e5defd7c1b91c85cdd153ded4fc1aae60a9bdff563354051a","unstructured":"no","targets":["method_result:list_sessions#/methods/list_sessions/returns/properties/revision"]},
"group#c9b90780f204cee65c9f85c02de66a5a4e8ddcd0c29763614f4b3169d78b1c42":{"direct_pii":"unresolved","domain":"software","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":380,"context":"structural_metadata","ip":[10,990],"pii":[160,850]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"c9b90780f204cee65c9f85c02de66a5a4e8ddcd0c29763614f4b3169d78b1c42","unstructured":"unresolved","targets":["method_result:list_sessions#/methods/list_sessions/returns/properties/scope"]},
"group#b8cb8846b0c5da76ac4016f0ad0d6f603b32a540385fe0de8328025c8a9ac763":{"direct_pii":"unresolved","domain":"identity_access","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":510,"context":"identity_access","ip":[20,990],"pii":[1300,430]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"container","source_fingerprint":"b8cb8846b0c5da76ac4016f0ad0d6f603b32a540385fe0de8328025c8a9ac763","unstructured":"yes","targets":["method_result:list_sessions#/methods/list_sessions/returns/properties/sessions"]},
"group#3bcc414c6d9eb6ceb6e6e81c3c5d5d3d1e6ec406994fa1a3d85fa878bda097bd":{"direct_pii":"unresolved","domain":"identity_access","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":410,"context":"code_schema","ip":[20,990],"pii":[1140,400]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"3bcc414c6d9eb6ceb6e6e81c3c5d5d3d1e6ec406994fa1a3d85fa878bda097bd","unstructured":"yes","targets":["method_result:list_sessions#/methods/list_sessions/returns/properties/sessions/items"]}
}"####,
    }
}
// End source-owned Jev field context.
