//! NotebookLM plugin — projects NotebookLM (knowledge notebooks) state into the
//! D-Bus tree at `/org/opdbus/v1/plugins/notebooklm`.
//!
//! Upstream binary is jacob-bd `nlm` at `/usr/local/lib/opdbus-notebooklm/bin/nlm`. The plugin id stays
//! `notebooklm`. Catalog and auth come from CLI JSON, not a local library.json.

use anyhow::Result;
use async_trait::async_trait;
use op_state::{ApplyResult, Checkpoint, DiffMetadata, PluginCapabilities, StateDiff, StatePlugin};
use op_state_store::SideEffect;
use op_state_store::{CapabilityDecl, PluginSchema};
use serde::{Deserialize, Serialize};
use simd_json::OwnedValue as Value;
use simd_json::prelude::*;
use std::path::Path;

use super::plugin_scaffold_helpers::method_decl_from_schemars_with_output;

pub mod outputs;
pub mod provider_outputs;

use outputs::*;
use provider_outputs::*;

/// Manifest of the designated knowledge corpus.
const MANIFEST_PATH: &str = "knowledge/notebooks.manifest.json";
const PROFILE_ROOT: &str = "/home/jeremy/.notebooklm-mcp-cli";
const DEFAULT_NLM_BIN: &str = "/usr/local/lib/opdbus-notebooklm/bin/nlm";

/// NotebookLM authentication/profile state.
#[derive(Debug, Clone, Default, Serialize, Deserialize, schemars::JsonSchema)]
#[schemars(extend("x-oscal-subid" = "sch.software.notebooklm.auth.schema@v1"))]
pub struct NotebookLmAuth {
    /// Whether the NotebookLM CLI profile is present.
    #[schemars(extend("x-oscal-subid" = "obs.service.notebooklm.profile.configured@v1"))]
    pub profile_configured: bool,
    /// Path to the default CLI profile.
    #[schemars(extend("x-oscal-subid" = "obs.service.notebooklm.profile.path@v1"))]
    pub profile_path: String,
    /// Note about session lifetime.
    #[schemars(extend("x-oscal-subid" = "obs.service.notebooklm.profile.note@v1"))]
    pub note: String,
}

/// NotebookLM master notebook reference.
#[derive(Debug, Clone, Default, Serialize, Deserialize, schemars::JsonSchema)]
#[schemars(extend("x-oscal-subid" = "sch.software.notebooklm.master.schema@v1"))]
pub struct NotebookLmMaster {
    /// Master notebook identifier.
    #[schemars(extend("x-oscal-subid" = "obs.service.notebooklm.master.id@v1"))]
    pub id: String,
    /// Human-readable notebook title.
    #[serde(default)]
    #[schemars(extend("x-oscal-subid" = "obs.service.notebooklm.master.title@v1"))]
    pub title: Option<String>,
}

/// NotebookLM designated knowledge corpus.
#[derive(Debug, Clone, Default, Serialize, Deserialize, schemars::JsonSchema)]
#[schemars(extend("x-oscal-subid" = "sch.software.notebooklm.corpus.schema@v1"))]
pub struct NotebookLmCorpus {
    /// Path to the corpus manifest file.
    #[schemars(extend("x-oscal-subid" = "obs.service.notebooklm.corpus.manifest@v1"))]
    pub manifest: String,
    /// Number of notebooks designated in the manifest.
    #[schemars(extend("x-oscal-subid" = "obs.service.notebooklm.corpus.designated-count@v1"))]
    pub designated_notebooks: usize,
    /// Maximum source count allowed by the corpus.
    #[schemars(extend("x-oscal-subid" = "obs.service.notebooklm.corpus.source-cap@v1"))]
    pub source_cap: usize,
    /// Destination sinks for the corpus.
    #[serde(default)]
    #[schemars(extend("x-oscal-subid" = "obs.service.notebooklm.corpus.sinks@v1"))]
    pub sinks: Option<Vec<String>>,
}

/// NotebookLM transport/ingest configuration.
#[derive(Debug, Clone, Default, Serialize, Deserialize, schemars::JsonSchema)]
#[schemars(extend("x-oscal-subid" = "sch.software.notebooklm.config.schema@v1"))]
pub struct NotebookLmConfig {
    /// CLI tool name.
    #[schemars(extend("x-oscal-subid" = "obs.service.notebooklm.config.cli@v1"))]
    pub cli: String,
    /// Transport mechanism.
    #[schemars(extend("x-oscal-subid" = "obs.service.notebooklm.config.transport@v1"))]
    pub transport: String,
    /// Ingest pipeline identifier.
    #[schemars(extend("x-oscal-subid" = "obs.service.notebooklm.config.ingest-pipeline@v1"))]
    pub ingest_pipeline: String,
}

/// Runtime state of the NotebookLM plugin.
#[derive(Debug, Clone, Serialize, Deserialize, schemars::JsonSchema)]
#[schemars(extend("x-oscal-subid" = "sch.software.plugin.notebooklm.schema@v1"))]
#[schemars(extend("x-oscal-category" = "service"))]
pub struct NotebookLmState {
    /// NotebookLM configuration status.
    #[schemars(extend("x-oscal-subid" = "obs.service.notebooklm.status.query@v1"))]
    pub status: String,
    /// Authentication/profile state.
    #[schemars(extend("x-oscal-subid" = "obs.service.notebooklm.auth.query@v1"))]
    pub auth: NotebookLmAuth,
    /// Designated master notebook.
    #[schemars(extend("x-oscal-subid" = "obs.service.notebooklm.master.query@v1"))]
    pub master_notebook: NotebookLmMaster,
    /// Designated knowledge corpus.
    #[schemars(extend("x-oscal-subid" = "obs.service.notebooklm.corpus.query@v1"))]
    pub corpus: NotebookLmCorpus,
    /// Ingest/transport configuration.
    #[schemars(extend("x-oscal-subid" = "obs.service.notebooklm.config.query@v1"))]
    pub config: NotebookLmConfig,
    /// Last notebook id chosen via `select_notebook`.
    #[serde(default)]
    #[schemars(extend("x-oscal-subid" = "obs.service.notebooklm.selected-notebook.query@v1"))]
    pub selected_notebook_id: Option<String>,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize, schemars::JsonSchema)]
pub struct EmptyInput {}

#[derive(Debug, Clone, Default, Serialize, Deserialize, schemars::JsonSchema)]
pub struct NotebookIdInput {
    #[serde(default)]
    pub id: Option<String>,
    #[serde(default)]
    pub notebook_id: Option<String>,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize, schemars::JsonSchema)]
pub struct NotebookCreateInput {
    pub title: String,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize, schemars::JsonSchema)]
pub struct NotebookRenameInput {
    #[serde(default)]
    pub id: Option<String>,
    #[serde(default)]
    pub notebook_id: Option<String>,
    #[serde(default)]
    pub title: Option<String>,
    #[serde(default)]
    pub new_title: Option<String>,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize, schemars::JsonSchema)]
pub struct ConfirmNotebookInput {
    #[serde(default)]
    pub id: Option<String>,
    #[serde(default)]
    pub notebook_id: Option<String>,
    #[serde(default)]
    pub confirm: Option<bool>,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize, schemars::JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct NotebookQueryInput {
    pub question: String,
    #[serde(default)]
    pub notebook_id: Option<String>,
    #[serde(default)]
    pub timeout: Option<u64>,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize, schemars::JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct QueryStatusInput {
    pub query_id: String,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize, schemars::JsonSchema)]
pub struct SourceAddInput {
    pub source_type: String,
    #[serde(default)]
    pub notebook_id: Option<String>,
    #[serde(default)]
    pub url: Option<String>,
    #[serde(default)]
    pub urls: Option<Vec<String>>,
    #[serde(default)]
    pub text: Option<String>,
    #[serde(default)]
    pub title: Option<String>,
    #[serde(default)]
    pub file_path: Option<String>,
    #[serde(default)]
    pub document_id: Option<String>,
    #[serde(default)]
    pub doc_type: Option<String>,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize, schemars::JsonSchema)]
pub struct SourceIdInput {
    #[serde(default)]
    pub source_id: Option<String>,
    #[serde(default)]
    pub notebook_id: Option<String>,
    #[serde(default)]
    pub output_path: Option<String>,
    #[serde(default)]
    pub confirm: Option<bool>,
    #[serde(default)]
    pub source_ids: Option<Vec<String>>,
    #[serde(default)]
    pub new_title: Option<String>,
    #[serde(default)]
    pub skip_freshness: Option<bool>,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize, schemars::JsonSchema)]
pub struct ChatConfigureInput {
    #[serde(default)]
    pub notebook_id: Option<String>,
    #[serde(default)]
    pub goal: Option<String>,
    #[serde(default)]
    pub prompt: Option<String>,
    #[serde(default)]
    pub response_length: Option<String>,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize, schemars::JsonSchema)]
pub struct ChatGetInput {
    #[serde(default)]
    pub notebook_id: Option<String>,
    #[serde(default)]
    pub chat_id: Option<String>,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize, schemars::JsonSchema)]
pub struct ChatExportInput {
    #[serde(default)]
    pub notebook_id: Option<String>,
    #[serde(default)]
    pub chat_id: Option<String>,
    #[serde(default)]
    pub format: Option<String>,
    #[serde(default)]
    pub output_path: Option<String>,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize, schemars::JsonSchema)]
pub struct StudioCreateInput {
    pub artifact_type: String,
    #[serde(default)]
    pub notebook_id: Option<String>,
    #[serde(default)]
    pub confirm: Option<bool>,
    #[serde(default)]
    pub format: Option<String>,
    #[serde(default)]
    pub length: Option<String>,
    #[serde(default)]
    pub focus: Option<String>,
    #[serde(default)]
    pub prompt: Option<String>,
    #[serde(default)]
    pub description: Option<String>,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize, schemars::JsonSchema)]
pub struct StudioStatusInput {
    #[serde(default)]
    pub notebook_id: Option<String>,
    #[serde(default)]
    pub artifact_id: Option<String>,
    #[serde(default)]
    pub full: Option<bool>,
    #[serde(default)]
    pub include_details: Option<bool>,
    #[serde(default)]
    pub action: Option<String>,
    #[serde(default)]
    pub new_title: Option<String>,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize, schemars::JsonSchema)]
pub struct StudioArtifactInput {
    #[serde(default)]
    pub notebook_id: Option<String>,
    pub artifact_id: String,
    #[serde(default)]
    pub confirm: Option<bool>,
    #[serde(default)]
    pub instruction: Option<String>,
    #[serde(default)]
    pub export_type: Option<String>,
    #[serde(default)]
    pub title: Option<String>,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize, schemars::JsonSchema)]
pub struct DownloadArtifactInput {
    pub artifact_type: String,
    pub output_path: String,
    #[serde(default)]
    pub notebook_id: Option<String>,
    #[serde(default)]
    pub format: Option<String>,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize, schemars::JsonSchema)]
pub struct DownloadAllInput {
    #[serde(default)]
    pub notebook_id: Option<String>,
    #[serde(default)]
    pub output_dir: Option<String>,
    #[serde(default)]
    pub all_notebooks: Option<bool>,
    #[serde(default)]
    pub skip_existing: Option<bool>,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize, schemars::JsonSchema)]
pub struct ResearchStartInput {
    pub query: String,
    #[serde(default)]
    pub notebook_id: Option<String>,
    #[serde(default)]
    pub title: Option<String>,
    #[serde(default)]
    pub mode: Option<String>,
    #[serde(default)]
    pub source: Option<String>,
    #[serde(default)]
    pub auto_import: Option<bool>,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize, schemars::JsonSchema)]
pub struct ResearchStatusInput {
    #[serde(default)]
    pub notebook_id: Option<String>,
    #[serde(default)]
    pub task_id: Option<String>,
    #[serde(default)]
    pub full: Option<bool>,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize, schemars::JsonSchema)]
pub struct ResearchImportInput {
    pub task_id: String,
    #[serde(default)]
    pub notebook_id: Option<String>,
    #[serde(default)]
    pub indices: Option<String>,
    #[serde(default)]
    pub cited_only: Option<bool>,
    #[serde(default)]
    pub timeout: Option<u64>,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize, schemars::JsonSchema)]
pub struct ActionInput {
    pub action: String,
    #[serde(default)]
    pub notebook_id: Option<String>,
    #[serde(default)]
    pub confirm: Option<bool>,
    #[serde(default)]
    pub content: Option<String>,
    #[serde(default)]
    pub title: Option<String>,
    #[serde(default)]
    pub note_id: Option<String>,
    #[serde(default)]
    pub label_id: Option<String>,
    #[serde(default)]
    pub source_id: Option<String>,
    #[serde(default)]
    pub name: Option<String>,
    #[serde(default)]
    pub new_name: Option<String>,
    #[serde(default)]
    pub emoji: Option<String>,
    #[serde(default)]
    pub unlabeled_only: Option<bool>,
    #[serde(default)]
    pub tags: Option<String>,
    #[serde(default)]
    pub query: Option<String>,
    #[serde(default)]
    pub pipeline_name: Option<String>,
    #[serde(default)]
    pub input_url: Option<String>,
    #[serde(default)]
    pub file_path: Option<String>,
    #[serde(default)]
    pub notebook_names: Option<String>,
    #[serde(default)]
    pub all: Option<bool>,
    #[serde(default)]
    pub source_url: Option<String>,
    #[serde(default)]
    pub titles: Option<String>,
    #[serde(default)]
    pub artifact_type: Option<String>,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize, schemars::JsonSchema)]
pub struct ShareInviteInput {
    pub email: String,
    #[serde(default)]
    pub notebook_id: Option<String>,
    #[serde(default)]
    pub role: Option<String>,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize, schemars::JsonSchema)]
pub struct ShareBatchInput {
    #[serde(default)]
    pub notebook_id: Option<String>,
    #[serde(default)]
    pub confirm: Option<bool>,
    #[serde(default)]
    pub recipients: Option<serde_json::Value>,
    #[serde(default)]
    pub emails: Option<String>,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize, schemars::JsonSchema)]
pub struct SharePublicInput {
    #[serde(default)]
    pub notebook_id: Option<String>,
    #[serde(default)]
    pub off: Option<bool>,
    #[serde(default)]
    pub disable: Option<bool>,
    #[serde(default)]
    pub action: Option<String>,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize, schemars::JsonSchema)]
pub struct SaveAuthInput {
    #[serde(default)]
    pub file_path: Option<String>,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize, schemars::JsonSchema)]
pub struct SetupAuthInput {
    #[serde(default)]
    pub show_browser: Option<bool>,
}

pub struct NotebookLmPlugin;

impl Default for NotebookLmPlugin {
    fn default() -> Self {
        Self
    }
}

impl NotebookLmPlugin {
    pub fn new() -> Self {
        Self
    }

    fn nlm_bin() -> std::path::PathBuf {
        std::env::var("OP_NLM_BIN")
            .map(std::path::PathBuf::from)
            .unwrap_or_else(|_| std::path::PathBuf::from(DEFAULT_NLM_BIN))
    }

    fn profile_configured() -> bool {
        let root = Path::new(PROFILE_ROOT);
        root.join("metadata.json").exists() || root.is_dir()
    }

    /// Read the designated-corpus manifest if present (best-effort).
    fn read_manifest() -> Option<Value> {
        let mut buf = std::fs::read(MANIFEST_PATH).ok()?;
        simd_json::to_owned_value(&mut buf).ok()
    }

    pub fn current_state() -> NotebookLmState {
        let configured = Self::profile_configured();
        let nlm_present = Self::nlm_bin().is_file();

        let (master, corpus) = match Self::read_manifest() {
            Some(m) => {
                let obj = m.as_object();
                let master_id = obj
                    .and_then(|o| o.get("master_notebook"))
                    .and_then(|v| v.as_str())
                    .map(String::from)
                    .unwrap_or_else(|| "unknown".to_string());
                let designated_count = obj
                    .and_then(|o| o.get("designated"))
                    .and_then(|d| d.as_array())
                    .map(|a| a.len())
                    .unwrap_or(0);
                (
                    NotebookLmMaster {
                        id: master_id,
                        title: Some("Ghostbridge Live!".to_string()),
                    },
                    NotebookLmCorpus {
                        manifest: MANIFEST_PATH.to_string(),
                        designated_notebooks: designated_count,
                        source_cap: 300,
                        sinks: Some(vec![
                            "semantic:qdrant".to_string(),
                            "graph:cozo".to_string(),
                        ]),
                    },
                )
            }
            None => (
                NotebookLmMaster {
                    id: "unknown".to_string(),
                    title: None,
                },
                NotebookLmCorpus {
                    manifest: MANIFEST_PATH.to_string(),
                    designated_notebooks: 0,
                    source_cap: 300,
                    sinks: None,
                },
            ),
        };

        NotebookLmState {
            status: if nlm_present {
                if configured {
                    "ready"
                } else {
                    "authentication_required"
                }
            } else {
                "unavailable"
            }
            .to_string(),
            auth: NotebookLmAuth {
                profile_configured: configured,
                profile_path: PROFILE_ROOT.to_string(),
                note: "jacob-bd nlm login writes cookies under ~/.notebooklm-mcp-cli; live auth_status comes from an authenticated notebook-list probe, not file presence"
                    .to_string(),
            },
            master_notebook: master,
            corpus,
            config: NotebookLmConfig {
                cli: "nlm (notebooklm-mcp-cli@0.11.2)".to_string(),
                transport: DEFAULT_NLM_BIN.to_string(),
                ingest_pipeline: "OD-23 (embedding_model->Qdrant + Cozo graph)".to_string(),
            },
            selected_notebook_id: None,
        }
    }
}

#[async_trait]
impl StatePlugin for NotebookLmPlugin {
    fn name(&self) -> &str {
        "notebooklm"
    }
    fn version(&self) -> &str {
        "5.0.0"
    }
    fn schema(&self) -> Option<PluginSchema> {
        Some(notebooklm_schema().subsidiary(|_| false))
    }
    async fn calculate_diff(&self, _current: &Value, _desired: &Value) -> Result<StateDiff> {
        Ok(StateDiff {
            plugin: self.name().to_string(),
            actions: vec![],
            metadata: DiffMetadata {
                timestamp: chrono::Utc::now().timestamp(),
                current_hash: String::new(),
                desired_hash: String::new(),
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
            state_snapshot: simd_json::serde::to_owned_value(Self::current_state())?,
            backend_checkpoint: None,
        })
    }
    async fn rollback(&self, _checkpoint: &Checkpoint) -> Result<()> {
        Ok(())
    }
    fn capabilities(&self) -> PluginCapabilities {
        PluginCapabilities {
            supports_rollback: false,
            supports_checkpoints: true,
            supports_verification: true,
            atomic_operations: false,
        }
    }
}

fn insert_nlm<I: schemars::JsonSchema, O: schemars::JsonSchema>(
    schema: &mut PluginSchema,
    name: &str,
    side_effect: SideEffect,
    idempotent: bool,
    cap: &str,
    subid: &str,
) {
    schema.methods.insert(
        name.to_string(),
        method_decl_from_schemars_with_output::<I, O>(name, side_effect, idempotent, cap, subid),
    );
}

/// NotebookLM schema derived from the typed [`NotebookLmState`] struct via schemars.
pub(crate) fn notebooklm_schema() -> PluginSchema {
    let root = serde_json::to_value(schemars::schema_for!(NotebookLmState))
        .expect("schemars schema serializes to JSON");
    let mut schema = super::schemars_adapter::plugin_schema_from_json(
        "notebooklm",
        "5.0.0",
        "NotebookLM knowledge notebooks via jacob-bd nlm CLI",
        &root,
    );

    insert_nlm::<EmptyInput, NotebookListOutput>(
        &mut schema,
        "notebook_list",
        SideEffect::Read,
        true,
        "notebooklm.read",
        "obs.service.plugin.notebooklm.notebook.list@v1",
    );
    insert_nlm::<NotebookCreateInput, NotebookCreateOutput>(
        &mut schema,
        "notebook_create",
        SideEffect::Mutation,
        false,
        "notebooklm.invoke",
        "mut.service.plugin.notebooklm.notebook.create@v1",
    );
    insert_nlm::<NotebookIdInput, NotebookGetOutput>(
        &mut schema,
        "notebook_get",
        SideEffect::Read,
        true,
        "notebooklm.read",
        "obs.service.plugin.notebooklm.notebook.get@v1",
    );
    insert_nlm::<NotebookIdInput, NotebookDescribeOutput>(
        &mut schema,
        "notebook_describe",
        SideEffect::Read,
        true,
        "notebooklm.read",
        "obs.service.plugin.notebooklm.notebook.describe@v1",
    );
    insert_nlm::<NotebookRenameInput, NotebookRenameOutput>(
        &mut schema,
        "notebook_rename",
        SideEffect::Mutation,
        false,
        "notebooklm.invoke",
        "mut.service.plugin.notebooklm.notebook.rename@v1",
    );
    insert_nlm::<ConfirmNotebookInput, NotebookDeleteOutput>(
        &mut schema,
        "notebook_delete",
        SideEffect::Mutation,
        false,
        "notebooklm.invoke",
        "mut.service.plugin.notebooklm.notebook.delete@v1",
    );
    insert_nlm::<NotebookIdInput, SelectNotebookOutput>(
        &mut schema,
        "select_notebook",
        SideEffect::Mutation,
        false,
        "notebooklm.invoke",
        "mut.service.plugin.notebooklm.notebook.select@v1",
    );
    insert_nlm::<NotebookQueryInput, NotebookQueryOutput>(
        &mut schema,
        "notebook_query",
        SideEffect::Read,
        true,
        "notebooklm.read",
        "obs.service.plugin.notebooklm.notebook.query@v1",
    );
    insert_nlm::<NotebookQueryInput, NotebookQueryStartOutput>(
        &mut schema,
        "notebook_query_start",
        SideEffect::Read,
        false,
        "notebooklm.read",
        "obs.service.plugin.notebooklm.query.start@v1",
    );
    insert_nlm::<QueryStatusInput, NotebookQueryStatusOutput>(
        &mut schema,
        "notebook_query_status",
        SideEffect::Read,
        true,
        "notebooklm.read",
        "obs.service.plugin.notebooklm.query.status@v1",
    );
    insert_nlm::<SourceAddInput, SourceAddOutput>(
        &mut schema,
        "source_add",
        SideEffect::Mutation,
        false,
        "notebooklm.invoke",
        "mut.service.plugin.notebooklm.source.add@v1",
    );
    insert_nlm::<SourceIdInput, SourceListDriveOutput>(
        &mut schema,
        "source_list_drive",
        SideEffect::Read,
        true,
        "notebooklm.read",
        "obs.service.plugin.notebooklm.source.list@v1",
    );
    insert_nlm::<SourceIdInput, SourceSyncDriveOutput>(
        &mut schema,
        "source_sync_drive",
        SideEffect::Mutation,
        false,
        "notebooklm.invoke",
        "mut.service.plugin.notebooklm.source.sync-drive@v1",
    );
    insert_nlm::<SourceIdInput, SourceDeleteOutput>(
        &mut schema,
        "source_delete",
        SideEffect::Mutation,
        false,
        "notebooklm.invoke",
        "mut.service.plugin.notebooklm.source.delete@v1",
    );
    insert_nlm::<SourceIdInput, SourceDescribeOutput>(
        &mut schema,
        "source_describe",
        SideEffect::Read,
        true,
        "notebooklm.read",
        "obs.service.plugin.notebooklm.source.describe@v1",
    );
    insert_nlm::<SourceIdInput, SourceGetContentOutput>(
        &mut schema,
        "source_get_content",
        SideEffect::Read,
        true,
        "notebooklm.read",
        "obs.service.plugin.notebooklm.source.content@v1",
    );
    insert_nlm::<SourceIdInput, SourceRenameOutput>(
        &mut schema,
        "source_rename",
        SideEffect::Mutation,
        false,
        "notebooklm.invoke",
        "mut.service.plugin.notebooklm.source.rename@v1",
    );
    insert_nlm::<ChatConfigureInput, ChatConfigureOutput>(
        &mut schema,
        "chat_configure",
        SideEffect::Mutation,
        false,
        "notebooklm.invoke",
        "mut.service.plugin.notebooklm.chat.configure@v1",
    );
    insert_nlm::<NotebookIdInput, ChatListOutput>(
        &mut schema,
        "chat_list",
        SideEffect::Read,
        true,
        "notebooklm.read",
        "obs.service.plugin.notebooklm.chat.list@v1",
    );
    insert_nlm::<ChatGetInput, ChatGetOutput>(
        &mut schema,
        "chat_get",
        SideEffect::Read,
        true,
        "notebooklm.read",
        "obs.service.plugin.notebooklm.chat.get@v1",
    );
    insert_nlm::<ChatExportInput, ChatExportOutput>(
        &mut schema,
        "chat_export",
        SideEffect::Read,
        true,
        "notebooklm.read",
        "obs.service.plugin.notebooklm.chat.export@v1",
    );
    insert_nlm::<StudioCreateInput, StudioCreateOutput>(
        &mut schema,
        "studio_create",
        SideEffect::Mutation,
        false,
        "notebooklm.invoke",
        "mut.service.plugin.notebooklm.studio.create@v1",
    );
    insert_nlm::<StudioStatusInput, StudioStatusOutput>(
        &mut schema,
        "studio_status",
        SideEffect::Read,
        true,
        "notebooklm.read",
        "obs.service.plugin.notebooklm.studio.status@v1",
    );
    insert_nlm::<StudioArtifactInput, StudioDeleteOutput>(
        &mut schema,
        "studio_delete",
        SideEffect::Mutation,
        false,
        "notebooklm.invoke",
        "mut.service.plugin.notebooklm.studio.delete@v1",
    );
    insert_nlm::<StudioArtifactInput, StudioReviseOutput>(
        &mut schema,
        "studio_revise",
        SideEffect::Mutation,
        false,
        "notebooklm.invoke",
        "mut.service.plugin.notebooklm.studio.revise@v1",
    );
    insert_nlm::<DownloadArtifactInput, DownloadArtifactOutput>(
        &mut schema,
        "download_artifact",
        SideEffect::Read,
        true,
        "notebooklm.read",
        "obs.service.plugin.notebooklm.studio.download@v1",
    );
    insert_nlm::<DownloadAllInput, DownloadAllArtifactsOutput>(
        &mut schema,
        "download_all_artifacts",
        SideEffect::Read,
        true,
        "notebooklm.read",
        "obs.service.plugin.notebooklm.studio.download-all@v1",
    );
    insert_nlm::<StudioArtifactInput, ExportArtifactOutput>(
        &mut schema,
        "export_artifact",
        SideEffect::Mutation,
        false,
        "notebooklm.invoke",
        "mut.service.plugin.notebooklm.studio.export@v1",
    );
    insert_nlm::<ResearchStartInput, ResearchStartOutput>(
        &mut schema,
        "research_start",
        SideEffect::Mutation,
        false,
        "notebooklm.invoke",
        "mut.service.plugin.notebooklm.research.start@v1",
    );
    insert_nlm::<ResearchStatusInput, ResearchStatusOutput>(
        &mut schema,
        "research_status",
        SideEffect::Read,
        true,
        "notebooklm.read",
        "obs.service.plugin.notebooklm.research.status@v1",
    );
    insert_nlm::<ResearchImportInput, ResearchImportOutput>(
        &mut schema,
        "research_import",
        SideEffect::Mutation,
        false,
        "notebooklm.invoke",
        "mut.service.plugin.notebooklm.research.import@v1",
    );
    insert_nlm::<ActionInput, NoteOutput>(
        &mut schema,
        "note",
        SideEffect::Mutation,
        false,
        "notebooklm.invoke",
        "mut.service.plugin.notebooklm.note.dispatch@v1",
    );
    insert_nlm::<ActionInput, LabelOutput>(
        &mut schema,
        "label",
        SideEffect::Mutation,
        false,
        "notebooklm.invoke",
        "mut.service.plugin.notebooklm.label.dispatch@v1",
    );
    insert_nlm::<NotebookIdInput, NotebookShareStatusOutput>(
        &mut schema,
        "notebook_share_status",
        SideEffect::Read,
        true,
        "notebooklm.read",
        "obs.service.plugin.notebooklm.share.settings@v1",
    );
    insert_nlm::<SharePublicInput, NotebookSharePublicOutput>(
        &mut schema,
        "notebook_share_public",
        SideEffect::Mutation,
        false,
        "notebooklm.invoke",
        "mut.service.plugin.notebooklm.share.public@v1",
    );
    insert_nlm::<ShareInviteInput, NotebookShareInviteOutput>(
        &mut schema,
        "notebook_share_invite",
        SideEffect::Mutation,
        false,
        "notebooklm.invoke",
        "mut.service.plugin.notebooklm.share.invite@v1",
    );
    insert_nlm::<ShareBatchInput, NotebookShareBatchOutput>(
        &mut schema,
        "notebook_share_batch",
        SideEffect::Mutation,
        false,
        "notebooklm.invoke",
        "mut.service.plugin.notebooklm.share.batch@v1",
    );
    insert_nlm::<EmptyInput, RefreshAuthOutput>(
        &mut schema,
        "refresh_auth",
        SideEffect::Mutation,
        false,
        "notebooklm.invoke",
        "mut.service.plugin.notebooklm.auth.refresh@v1",
    );
    insert_nlm::<SaveAuthInput, SaveAuthTokensOutput>(
        &mut schema,
        "save_auth_tokens",
        SideEffect::Mutation,
        false,
        "notebooklm.admin",
        "mut.service.plugin.notebooklm.auth.save-tokens@v1",
    );
    insert_nlm::<EmptyInput, ServerInfoOutput>(
        &mut schema,
        "server_info",
        SideEffect::Read,
        true,
        "notebooklm.read",
        "obs.service.plugin.notebooklm.server.info@v1",
    );
    insert_nlm::<ActionInput, BatchOutput>(
        &mut schema,
        "batch",
        SideEffect::Mutation,
        false,
        "notebooklm.invoke",
        "mut.service.plugin.notebooklm.batch.run@v1",
    );
    insert_nlm::<ActionInput, CrossNotebookQueryOutput>(
        &mut schema,
        "cross_notebook_query",
        SideEffect::Read,
        true,
        "notebooklm.read",
        "obs.service.plugin.notebooklm.cross.query@v1",
    );
    insert_nlm::<ActionInput, PipelineOutput>(
        &mut schema,
        "pipeline",
        SideEffect::Mutation,
        false,
        "notebooklm.invoke",
        "mut.service.plugin.notebooklm.pipeline.run@v1",
    );
    insert_nlm::<ActionInput, TagOutput>(
        &mut schema,
        "tag",
        SideEffect::Mutation,
        false,
        "notebooklm.invoke",
        "mut.service.plugin.notebooklm.tag.dispatch@v1",
    );
    insert_nlm::<EmptyInput, GetHealthOutput>(
        &mut schema,
        "get_health",
        SideEffect::Read,
        true,
        "notebooklm.read",
        "obs.service.plugin.notebooklm.health@v1",
    );
    insert_nlm::<SetupAuthInput, SetupAuthOutput>(
        &mut schema,
        "setup_auth",
        SideEffect::Mutation,
        false,
        "notebooklm.admin",
        "mut.service.plugin.notebooklm.auth.setup@v1",
    );
    insert_nlm::<EmptyInput, ReauthOutput>(
        &mut schema,
        "reauth",
        SideEffect::Mutation,
        false,
        "notebooklm.admin",
        "mut.service.plugin.notebooklm.auth.reauth@v1",
    );

    schema.capabilities.insert(
        "notebooklm.read".to_string(),
        CapabilityDecl {
            id: "notebooklm.read".to_string(),
            description: "Grants: notebook_list, notebook_get, notebook_describe, notebook_query, notebook_query_start, notebook_query_status, source_list_drive, source_describe, source_get_content, chat_list, chat_get, chat_export, studio_status, download_artifact, download_all_artifacts, research_status, notebook_share_status, cross_notebook_query, server_info, get_health.".to_string(),
        },
    );
    schema.capabilities.insert(
        "notebooklm.invoke".to_string(),
        CapabilityDecl {
            id: "notebooklm.invoke".to_string(),
            description: "Grants: select_notebook, notebook_create, notebook_rename, notebook_delete, source_add, source_sync_drive, source_delete, source_rename, chat_configure, studio_create, studio_delete, studio_revise, export_artifact, research_start, research_import, note, label, notebook_share_public, notebook_share_invite, notebook_share_batch, refresh_auth, batch, pipeline, tag.".to_string(),
        },
    );
    schema.capabilities.insert(
        "notebooklm.admin".to_string(),
        CapabilityDecl {
            id: "notebooklm.admin".to_string(),
            description: "Interactive nlm login (setup_auth, reauth) and save_auth_tokens."
                .to_string(),
        },
    );

    schema
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::state_plugins::common::oscal::validate_subid;
    use serde_json::Value as JVal;

    fn collect_subids(value: &JVal, out: &mut Vec<String>) {
        if let Some(obj) = value.as_object() {
            if let Some(JVal::String(subid)) = obj.get("x-oscal-subid") {
                out.push(subid.clone());
            }
            for v in obj.values() {
                collect_subids(v, out);
            }
        }
        if let Some(arr) = value.as_array() {
            for v in arr {
                collect_subids(v, out);
            }
        }
    }

    #[test]
    fn all_subids_are_valid() {
        let root = serde_json::to_value(schemars::schema_for!(NotebookLmState))
            .expect("schemars schema serializes to JSON");
        let mut subids = Vec::new();
        collect_subids(&root, &mut subids);
        assert!(!subids.is_empty(), "expected at least one subid");
        for subid in subids {
            assert!(validate_subid(&subid).is_ok(), "invalid subid: {subid}");
        }
    }

    #[test]
    fn schema_uses_jacob_method_names() {
        let schema = notebooklm_schema();
        assert!(schema.methods.contains_key("notebook_list"));
        assert!(schema.methods.contains_key("notebook_query"));
        assert!(schema.methods.contains_key("get_health"));
        assert!(schema.methods.contains_key("setup_auth"));
        assert!(!schema.methods.contains_key("list_notebooks"));
        assert!(!schema.methods.contains_key("query_notebook"));
        for method in schema.methods.values() {
            assert!(
                validate_subid(&method.subid).is_ok(),
                "invalid method subid {}",
                method.subid
            );
        }
    }
}

inventory::submit! {
    crate::default_registry::PluginReg::new("notebooklm", |_ctx| std::sync::Arc::new(NotebookLmPlugin::new()))
}

// Source-owned Jev field context. Candidate classifications require review.
inventory::submit! {
    op_blob::field_context::PluginFieldContexts {
        plugin_id: "notebooklm",
        contract_sha256: "96ff688d41be787484925a46900b6911bc851693d01d7dfa2bc1023c78c453b4",
        annotations_json: r####"{"version":2,"runs":[{"model":"jev-1.16.0","questions_sha256":"ccbfe5b0f3852cf895b03e49d8f616019e7b471535a6ecde2ba77def254c27a3","date":"2026-12-28"}],"categories":["enumerations_sets_choice","compliance_privacy_grc","text_markup_structured_content","networking_infrastructure_systems","identifiers_references","ui_presentation_expressions","ai_search_analytics","devops_cloud_sre","temporal_date_time","contact_identity","quantities","security_operations_secops_appsec","coding_vcs_software_architecture","security_secrets_cryptography"],"types":["enum","display_text","file_path","uri","name","record_ref","query","tag_list","prompt","session_ref","approval","duration","email","explanation","count","timestamp","state","mime_type","limit"],"restricted_reasons":["recorded_content","personal"],"labels":[
{"run":0,"secret":["no",80,"contents"],"personal":["no",90,"contents"],"restricted":"yes","reasons":[0],"targets":["method_input:batch#/methods/batch/args"]},
{"run":0,"category":0,"type":[0,760],"secret":["no",10,"model"],"personal":["no",10,"model"],"restricted":"no","targets":["method_input:batch#/methods/batch/args/properties/action"]},
{"run":0,"category":0,"secret":["no",0,"schema"],"personal":["no",0,"schema"],"restricted":"no","targets":["method_input:batch#/methods/batch/args/properties/all"]},
{"run":0,"category":0,"type":[0,1000],"secret":["no",0,"model"],"personal":["no",10,"model"],"restricted":"no","targets":["method_input:batch#/methods/batch/args/properties/artifact_type"]},
{"run":0,"category":1,"secret":["no",0,"schema"],"personal":["no",0,"schema"],"restricted":"no","targets":["method_input:batch#/methods/batch/args/properties/confirm"]},
{"run":0,"category":2,"secret":["no",40,"model"],"personal":["no",70,"model"],"restricted":"no","targets":["method_input:batch#/methods/batch/args/properties/content"]},
{"run":0,"category":2,"type":[1,840],"secret":["no",0,"model"],"personal":["no",10,"model"],"restricted":"no","targets":["method_input:batch#/methods/batch/args/properties/emoji"]},
{"run":0,"category":3,"type":[2,990],"secret":["no",10,"model"],"personal":["no",10,"model"],"restricted":"no","targets":["method_input:batch#/methods/batch/args/properties/file_path"]},
{"run":0,"category":4,"type":[3,1000],"secret":["no",40,"model"],"personal":["no",20,"model"],"restricted":"no","targets":["method_input:batch#/methods/batch/args/properties/input_url"]},
{"run":0,"category":4,"secret":["no",10,"model"],"personal":["no",10,"model"],"restricted":"no","targets":["method_input:batch#/methods/batch/args/properties/label_id"]},
{"run":0,"category":4,"type":[4,890],"secret":["no",10,"model"],"personal":["no",130,"model"],"restricted":"no","targets":["method_input:batch#/methods/batch/args/properties/name"]},
{"run":0,"category":4,"type":[4,930],"secret":["no",0,"model"],"personal":["no",50,"model"],"restricted":"no","targets":["method_input:batch#/methods/batch/args/properties/new_name"]},
{"run":0,"category":4,"type":[5,930],"secret":["no",10,"model"],"personal":["no",10,"model"],"restricted":"no","targets":["method_input:batch#/methods/batch/args/properties/note_id"]},
{"run":0,"category":4,"type":[5,910],"secret":["no",10,"model"],"personal":["no",10,"model"],"restricted":"no","targets":["method_input:batch#/methods/batch/args/properties/notebook_id"]},
{"run":0,"category":4,"type":[4,850],"secret":["no",0,"model"],"personal":["no",20,"model"],"restricted":"no","targets":["method_input:batch#/methods/batch/args/properties/notebook_names"]},
{"run":0,"category":4,"type":[4,910],"secret":["no",10,"model"],"personal":["no",10,"model"],"restricted":"no","targets":["method_input:batch#/methods/batch/args/properties/pipeline_name"]},
{"run":0,"category":5,"type":[6,990],"secret":["no",10,"model"],"personal":["no",50,"model"],"restricted":"yes","reasons":[0],"targets":["method_input:batch#/methods/batch/args/properties/query"]},
{"run":0,"category":4,"type":[5,800],"secret":["no",10,"model"],"personal":["no",20,"model"],"restricted":"no","targets":["method_input:batch#/methods/batch/args/properties/source_id"]},
{"run":0,"category":4,"type":[3,1000],"secret":["no",40,"model"],"personal":["no",20,"model"],"restricted":"no","targets":["method_input:batch#/methods/batch/args/properties/source_url"]},
{"run":0,"category":0,"type":[7,970],"secret":["no",0,"model"],"personal":["no",20,"model"],"restricted":"no","targets":["method_input:batch#/methods/batch/args/properties/tags"]},
{"run":0,"category":2,"type":[1,990],"secret":["no",0,"model"],"personal":["no",40,"model"],"restricted":"no","targets":["method_input:batch#/methods/batch/args/properties/title"]},
{"run":0,"category":2,"type":[1,960],"secret":["no",10,"model"],"personal":["no",20,"model"],"restricted":"no","targets":["method_input:batch#/methods/batch/args/properties/titles"]},
{"run":0,"category":0,"secret":["no",0,"schema"],"personal":["no",0,"schema"],"restricted":"no","targets":["method_input:batch#/methods/batch/args/properties/unlabeled_only"]},
{"run":0,"secret":["no",80,"contents"],"personal":["no",160,"contents"],"restricted":"yes","reasons":[0],"targets":["method_input:chat_configure#/methods/chat_configure/args"]},
{"run":0,"category":2,"secret":["no",10,"model"],"personal":["no",40,"model"],"restricted":"unresolved","targets":["method_input:chat_configure#/methods/chat_configure/args/properties/goal"]},
{"run":0,"category":4,"type":[5,930],"secret":["no",30,"model"],"personal":["no",10,"model"],"restricted":"no","targets":["method_input:chat_configure#/methods/chat_configure/args/properties/notebook_id"]},
{"run":0,"category":6,"type":[8,1000],"secret":["no",10,"model"],"personal":["no",90,"model"],"restricted":"yes","reasons":[0],"targets":["method_input:chat_configure#/methods/chat_configure/args/properties/prompt"]},
{"run":0,"category":0,"secret":["no",0,"model"],"personal":["no",10,"model"],"restricted":"no","targets":["method_input:chat_configure#/methods/chat_configure/args/properties/response_length"]},
{"run":0,"secret":["no",140,"contents"],"personal":["no",150,"contents"],"restricted":"no","targets":["method_input:chat_export#/methods/chat_export/args"]},
{"run":0,"category":4,"type":[9,910],"secret":["no",20,"model"],"personal":["no",30,"model"],"restricted":"no","targets":["method_input:chat_export#/methods/chat_export/args/properties/chat_id"]},
{"run":0,"category":0,"type":[0,930],"secret":["no",0,"model"],"personal":["no",10,"model"],"restricted":"no","targets":["method_input:chat_export#/methods/chat_export/args/properties/format"]},
{"run":0,"category":4,"type":[5,930],"secret":["no",20,"model"],"personal":["no",20,"model"],"restricted":"no","targets":["method_input:chat_export#/methods/chat_export/args/properties/notebook_id"]},
{"run":0,"category":3,"type":[2,980],"secret":["no",10,"model"],"personal":["no",10,"model"],"restricted":"no","targets":["method_input:chat_export#/methods/chat_export/args/properties/output_path"]},
{"run":0,"secret":["no",70,"contents"],"personal":["no",80,"contents"],"restricted":"no","targets":["method_input:chat_get#/methods/chat_get/args"]},
{"run":0,"category":4,"type":[9,840],"secret":["no",30,"model"],"personal":["no",20,"model"],"restricted":"no","targets":["method_input:chat_get#/methods/chat_get/args/properties/chat_id"]},
{"run":0,"category":4,"type":[5,940],"secret":["no",20,"model"],"personal":["no",20,"model"],"restricted":"no","targets":["method_input:chat_get#/methods/chat_get/args/properties/notebook_id"]},
{"run":0,"secret":["no",40,"contents"],"personal":["no",90,"contents"],"restricted":"no","targets":["method_input:chat_list#/methods/chat_list/args"]},
{"run":0,"category":4,"secret":["no",20,"model"],"personal":["no",30,"model"],"restricted":"no","targets":["method_input:chat_list#/methods/chat_list/args/properties/id"]},
{"run":0,"category":4,"type":[5,940],"secret":["no",10,"model"],"personal":["no",10,"model"],"restricted":"no","targets":["method_input:chat_list#/methods/chat_list/args/properties/notebook_id"]},
{"run":0,"secret":["no",30,"contents"],"personal":["no",60,"contents"],"restricted":"yes","reasons":[0],"targets":["method_input:cross_notebook_query#/methods/cross_notebook_query/args"]},
{"run":0,"category":0,"type":[0,870],"secret":["no",10,"model"],"personal":["no",10,"model"],"restricted":"no","targets":["method_input:cross_notebook_query#/methods/cross_notebook_query/args/properties/action"]},
{"run":0,"category":0,"secret":["no",0,"schema"],"personal":["no",0,"schema"],"restricted":"no","targets":["method_input:cross_notebook_query#/methods/cross_notebook_query/args/properties/all"]},
{"run":0,"category":0,"type":[0,990],"secret":["no",0,"model"],"personal":["no",10,"model"],"restricted":"no","targets":["method_input:cross_notebook_query#/methods/cross_notebook_query/args/properties/artifact_type"]},
{"run":0,"category":1,"secret":["no",0,"schema"],"personal":["no",0,"schema"],"restricted":"no","targets":["method_input:cross_notebook_query#/methods/cross_notebook_query/args/properties/confirm"]},
{"run":0,"category":2,"secret":["no",70,"model"],"personal":["no",80,"model"],"restricted":"no","targets":["method_input:cross_notebook_query#/methods/cross_notebook_query/args/properties/content"]},
{"run":0,"category":2,"type":[1,810],"secret":["no",0,"model"],"personal":["no",10,"model"],"restricted":"no","targets":["method_input:cross_notebook_query#/methods/cross_notebook_query/args/properties/emoji"]},
{"run":0,"category":3,"type":[2,990],"secret":["no",10,"model"],"personal":["no",20,"model"],"restricted":"no","targets":["method_input:cross_notebook_query#/methods/cross_notebook_query/args/properties/file_path"]},
{"run":0,"category":4,"type":[3,1000],"secret":["no",50,"model"],"personal":["no",20,"model"],"restricted":"no","targets":["method_input:cross_notebook_query#/methods/cross_notebook_query/args/properties/input_url"]},
{"run":0,"category":4,"type":[5,790],"secret":["no",10,"model"],"personal":["no",10,"model"],"restricted":"no","targets":["method_input:cross_notebook_query#/methods/cross_notebook_query/args/properties/label_id"]},
{"run":0,"category":4,"type":[4,940],"secret":["no",10,"model"],"personal":["no",90,"model"],"restricted":"no","targets":["method_input:cross_notebook_query#/methods/cross_notebook_query/args/properties/name"]},
{"run":0,"category":4,"type":[4,940],"secret":["no",0,"model"],"personal":["no",30,"model"],"restricted":"no","targets":["method_input:cross_notebook_query#/methods/cross_notebook_query/args/properties/new_name"]},
{"run":0,"category":4,"type":[5,940],"secret":["no",10,"model"],"personal":["no",10,"model"],"restricted":"no","targets":["method_input:cross_notebook_query#/methods/cross_notebook_query/args/properties/note_id"]},
{"run":0,"category":4,"type":[5,940],"secret":["no",10,"model"],"personal":["no",10,"model"],"restricted":"no","targets":["method_input:cross_notebook_query#/methods/cross_notebook_query/args/properties/notebook_id"]},
{"run":0,"category":4,"type":[4,820],"secret":["no",10,"model"],"personal":["no",10,"model"],"restricted":"no","targets":["method_input:cross_notebook_query#/methods/cross_notebook_query/args/properties/notebook_names"]},
{"run":0,"category":4,"type":[4,920],"secret":["no",10,"model"],"personal":["no",10,"model"],"restricted":"no","targets":["method_input:cross_notebook_query#/methods/cross_notebook_query/args/properties/pipeline_name"]},
{"run":0,"category":5,"type":[6,880],"secret":["no",10,"model"],"personal":["no",60,"model"],"restricted":"yes","reasons":[0],"targets":["method_input:cross_notebook_query#/methods/cross_notebook_query/args/properties/query"]},
{"run":0,"category":4,"type":[5,910],"secret":["no",10,"model"],"personal":["no",10,"model"],"restricted":"no","targets":["method_input:cross_notebook_query#/methods/cross_notebook_query/args/properties/source_id"]},
{"run":0,"category":4,"type":[3,1000],"secret":["no",40,"model"],"personal":["no",20,"model"],"restricted":"no","targets":["method_input:cross_notebook_query#/methods/cross_notebook_query/args/properties/source_url"]},
{"run":0,"category":0,"type":[7,990],"secret":["no",10,"model"],"personal":["no",30,"model"],"restricted":"no","targets":["method_input:cross_notebook_query#/methods/cross_notebook_query/args/properties/tags"]},
{"run":0,"category":2,"type":[1,980],"secret":["no",10,"model"],"personal":["no",30,"model"],"restricted":"no","targets":["method_input:cross_notebook_query#/methods/cross_notebook_query/args/properties/title"]},
{"run":0,"category":2,"type":[1,950],"secret":["no",10,"model"],"personal":["no",30,"model"],"restricted":"no","targets":["method_input:cross_notebook_query#/methods/cross_notebook_query/args/properties/titles"]},
{"run":0,"category":0,"secret":["no",0,"schema"],"personal":["no",0,"schema"],"restricted":"no","targets":["method_input:cross_notebook_query#/methods/cross_notebook_query/args/properties/unlabeled_only"]},
{"run":0,"secret":["no",80,"contents"],"personal":["no",50,"contents"],"restricted":"no","targets":["method_input:download_all_artifacts#/methods/download_all_artifacts/args"]},
{"run":0,"category":0,"secret":["no",0,"schema"],"personal":["no",0,"schema"],"restricted":"no","targets":["method_input:download_all_artifacts#/methods/download_all_artifacts/args/properties/all_notebooks"]},
{"run":0,"category":4,"type":[5,940],"secret":["no",20,"model"],"personal":["no",10,"model"],"restricted":"no","targets":["method_input:download_all_artifacts#/methods/download_all_artifacts/args/properties/notebook_id"]},
{"run":0,"category":3,"type":[2,990],"secret":["no",10,"model"],"personal":["no",10,"model"],"restricted":"no","targets":["method_input:download_all_artifacts#/methods/download_all_artifacts/args/properties/output_dir"]},
{"run":0,"category":0,"secret":["no",0,"schema"],"personal":["no",0,"schema"],"restricted":"no","targets":["method_input:download_all_artifacts#/methods/download_all_artifacts/args/properties/skip_existing"]},
{"run":0,"secret":["no",80,"contents"],"personal":["no",40,"contents"],"restricted":"no","targets":["method_input:download_artifact#/methods/download_artifact/args"]},
{"run":0,"category":0,"type":[0,1000],"secret":["no",0,"model"],"personal":["no",10,"model"],"restricted":"no","targets":["method_input:download_artifact#/methods/download_artifact/args/properties/artifact_type"]},
{"run":0,"category":0,"type":[0,880],"secret":["no",0,"model"],"personal":["no",0,"model"],"restricted":"no","targets":["method_input:download_artifact#/methods/download_artifact/args/properties/format"]},
{"run":0,"category":4,"type":[5,910],"secret":["no",20,"model"],"personal":["no",10,"model"],"restricted":"no","targets":["method_input:download_artifact#/methods/download_artifact/args/properties/notebook_id"]},
{"run":0,"category":3,"type":[2,990],"secret":["no",10,"model"],"personal":["no",10,"model"],"restricted":"no","targets":["method_input:download_artifact#/methods/download_artifact/args/properties/output_path"]},
{"run":0,"secret":["no",60,"contents"],"personal":["no",70,"contents"],"restricted":"yes","reasons":[0],"targets":["method_input:export_artifact#/methods/export_artifact/args"]},
{"run":0,"category":4,"secret":["no",10,"model"],"personal":["no",10,"model"],"restricted":"no","targets":["method_input:export_artifact#/methods/export_artifact/args/properties/artifact_id"]},
{"run":0,"category":1,"type":[10,800],"secret":["no",0,"schema"],"personal":["no",0,"schema"],"restricted":"no","targets":["method_input:export_artifact#/methods/export_artifact/args/properties/confirm"]},
{"run":0,"category":0,"type":[0,1000],"secret":["no",0,"model"],"personal":["no",10,"model"],"restricted":"no","targets":["method_input:export_artifact#/methods/export_artifact/args/properties/export_type"]},
{"run":0,"category":6,"type":[8,760],"secret":["no",10,"model"],"personal":["no",30,"model"],"restricted":"yes","reasons":[0],"targets":["method_input:export_artifact#/methods/export_artifact/args/properties/instruction"]},
{"run":0,"category":4,"type":[5,920],"secret":["no",10,"model"],"personal":["no",10,"model"],"restricted":"no","targets":["method_input:export_artifact#/methods/export_artifact/args/properties/notebook_id"]},
{"run":0,"category":2,"type":[1,990],"secret":["no",10,"model"],"personal":["no",30,"model"],"restricted":"no","targets":["method_input:export_artifact#/methods/export_artifact/args/properties/title"]},
{"run":0,"secret":["no",40,"model"],"personal":["no",30,"model"],"restricted":"unresolved","targets":["method_input:get_health#/methods/get_health/args"]},
{"run":0,"secret":["no",50,"contents"],"personal":["no",90,"contents"],"restricted":"yes","reasons":[0],"targets":["method_input:label#/methods/label/args"]},
{"run":0,"category":0,"type":[0,910],"secret":["no",0,"model"],"personal":["no",10,"model"],"restricted":"no","targets":["method_input:label#/methods/label/args/properties/action"]},
{"run":0,"category":7,"secret":["no",0,"schema"],"personal":["no",0,"schema"],"restricted":"no","targets":["method_input:label#/methods/label/args/properties/all"]},
{"run":0,"category":0,"type":[0,1000],"secret":["no",0,"model"],"personal":["no",10,"model"],"restricted":"no","targets":["method_input:label#/methods/label/args/properties/artifact_type"]},
{"run":0,"category":1,"type":[10,720],"secret":["no",0,"schema"],"personal":["no",0,"schema"],"restricted":"no","targets":["method_input:label#/methods/label/args/properties/confirm"]},
{"run":0,"category":2,"type":[1,740],"secret":["no",20,"model"],"personal":["no",60,"model"],"restricted":"no","targets":["method_input:label#/methods/label/args/properties/content"]},
{"run":0,"category":2,"type":[1,810],"secret":["no",0,"model"],"personal":["no",10,"model"],"restricted":"no","targets":["method_input:label#/methods/label/args/properties/emoji"]},
{"run":0,"category":3,"type":[2,1000],"secret":["no",10,"model"],"personal":["no",10,"model"],"restricted":"no","targets":["method_input:label#/methods/label/args/properties/file_path"]},
{"run":0,"category":4,"type":[3,1000],"secret":["no",50,"model"],"personal":["no",20,"model"],"restricted":"no","targets":["method_input:label#/methods/label/args/properties/input_url"]},
{"run":0,"category":4,"type":[5,750],"secret":["no",10,"model"],"personal":["no",10,"model"],"restricted":"no","targets":["method_input:label#/methods/label/args/properties/label_id"]},
{"run":0,"category":4,"secret":["no",10,"model"],"personal":["no",40,"model"],"restricted":"no","targets":["method_input:label#/methods/label/args/properties/name"]},
{"run":0,"category":4,"type":[4,700],"secret":["no",0,"model"],"personal":["no",30,"model"],"restricted":"no","targets":["method_input:label#/methods/label/args/properties/new_name"]},
{"run":0,"category":4,"type":[5,930],"secret":["no",10,"model"],"personal":["no",10,"model"],"restricted":"no","targets":["method_input:label#/methods/label/args/properties/note_id"]},
{"run":0,"category":4,"type":[5,920],"secret":["no",20,"model"],"personal":["no",10,"model"],"restricted":"no","targets":["method_input:label#/methods/label/args/properties/notebook_id"]},
{"run":0,"category":4,"type":[4,900],"secret":["no",10,"model"],"personal":["no",20,"model"],"restricted":"no","targets":["method_input:label#/methods/label/args/properties/notebook_names"]},
{"run":0,"category":4,"type":[4,860],"secret":["no",10,"model"],"personal":["no",10,"model"],"restricted":"no","targets":["method_input:label#/methods/label/args/properties/pipeline_name"]},
{"run":0,"category":5,"type":[6,910],"secret":["no",10,"model"],"personal":["no",70,"model"],"restricted":"yes","reasons":[0],"targets":["method_input:label#/methods/label/args/properties/query"]},
{"run":0,"category":4,"type":[5,860],"secret":["no",10,"model"],"personal":["no",20,"model"],"restricted":"no","targets":["method_input:label#/methods/label/args/properties/source_id"]},
{"run":0,"category":4,"type":[3,1000],"secret":["no",30,"model"],"personal":["no",20,"model"],"restricted":"no","targets":["method_input:label#/methods/label/args/properties/source_url"]},
{"run":0,"category":0,"type":[7,970],"secret":["no",10,"model"],"personal":["no",40,"model"],"restricted":"no","targets":["method_input:label#/methods/label/args/properties/tags"]},
{"run":0,"category":2,"type":[1,980],"secret":["no",0,"model"],"personal":["no",30,"model"],"restricted":"no","targets":["method_input:label#/methods/label/args/properties/title"]},
{"run":0,"category":2,"type":[1,960],"secret":["no",10,"model"],"personal":["no",30,"model"],"restricted":"no","targets":["method_input:label#/methods/label/args/properties/titles"]},
{"run":0,"category":0,"secret":["no",0,"schema"],"personal":["no",0,"schema"],"restricted":"no","targets":["method_input:label#/methods/label/args/properties/unlabeled_only"]},
{"run":0,"secret":["no",60,"contents"],"personal":["no",110,"contents"],"restricted":"yes","reasons":[0],"targets":["method_input:note#/methods/note/args"]},
{"run":0,"category":0,"type":[0,890],"secret":["no",0,"model"],"personal":["no",10,"model"],"restricted":"no","targets":["method_input:note#/methods/note/args/properties/action"]},
{"run":0,"category":0,"secret":["no",0,"schema"],"personal":["no",0,"schema"],"restricted":"no","targets":["method_input:note#/methods/note/args/properties/all"]},
{"run":0,"category":0,"type":[0,1000],"secret":["no",0,"model"],"personal":["no",10,"model"],"restricted":"no","targets":["method_input:note#/methods/note/args/properties/artifact_type"]},
{"run":0,"category":1,"type":[10,740],"secret":["no",0,"schema"],"personal":["no",0,"schema"],"restricted":"no","targets":["method_input:note#/methods/note/args/properties/confirm"]},
{"run":0,"category":2,"secret":["no",90,"model"],"personal":["no",100,"model"],"restricted":"no","targets":["method_input:note#/methods/note/args/properties/content"]},
{"run":0,"category":2,"type":[1,740],"secret":["no",0,"model"],"personal":["no",10,"model"],"restricted":"no","targets":["method_input:note#/methods/note/args/properties/emoji"]},
{"run":0,"category":3,"type":[2,990],"secret":["no",10,"model"],"personal":["no",10,"model"],"restricted":"no","targets":["method_input:note#/methods/note/args/properties/file_path"]},
{"run":0,"category":4,"type":[3,1000],"secret":["no",80,"model"],"personal":["no",20,"model"],"restricted":"no","targets":["method_input:note#/methods/note/args/properties/input_url"]},
{"run":0,"category":4,"secret":["no",10,"model"],"personal":["no",20,"model"],"restricted":"no","targets":["method_input:note#/methods/note/args/properties/label_id"]},
{"run":0,"category":4,"type":[4,840],"secret":["no",10,"model"],"personal":["no",90,"model"],"restricted":"no","targets":["method_input:note#/methods/note/args/properties/name"]},
{"run":0,"category":4,"type":[4,870],"secret":["no",0,"model"],"personal":["no",30,"model"],"restricted":"no","targets":["method_input:note#/methods/note/args/properties/new_name"]},
{"run":0,"category":4,"type":[5,940],"secret":["no",10,"model"],"personal":["no",10,"model"],"restricted":"no","targets":["method_input:note#/methods/note/args/properties/note_id"]},
{"run":0,"category":4,"type":[5,890],"secret":["no",10,"model"],"personal":["no",10,"model"],"restricted":"no","targets":["method_input:note#/methods/note/args/properties/notebook_id"]},
{"run":0,"category":4,"type":[4,910],"secret":["no",0,"model"],"personal":["no",20,"model"],"restricted":"no","targets":["method_input:note#/methods/note/args/properties/notebook_names"]},
{"run":0,"category":4,"type":[4,900],"secret":["no",0,"model"],"personal":["no",10,"model"],"restricted":"no","targets":["method_input:note#/methods/note/args/properties/pipeline_name"]},
{"run":0,"category":5,"type":[6,940],"secret":["no",10,"model"],"personal":["no",80,"model"],"restricted":"yes","reasons":[0],"targets":["method_input:note#/methods/note/args/properties/query"]},
{"run":0,"category":4,"type":[5,930],"secret":["no",10,"model"],"personal":["no",20,"model"],"restricted":"no","targets":["method_input:note#/methods/note/args/properties/source_id"]},
{"run":0,"category":4,"type":[3,1000],"secret":["no",40,"model"],"personal":["no",20,"model"],"restricted":"no","targets":["method_input:note#/methods/note/args/properties/source_url"]},
{"run":0,"category":0,"type":[7,1000],"secret":["no",10,"model"],"personal":["no",40,"model"],"restricted":"no","targets":["method_input:note#/methods/note/args/properties/tags"]},
{"run":0,"category":2,"type":[1,990],"secret":["no",10,"model"],"personal":["no",40,"model"],"restricted":"no","targets":["method_input:note#/methods/note/args/properties/title"]},
{"run":0,"category":2,"type":[1,980],"secret":["no",10,"model"],"personal":["no",40,"model"],"restricted":"no","targets":["method_input:note#/methods/note/args/properties/titles"]},
{"run":0,"category":0,"secret":["no",0,"schema"],"personal":["no",0,"schema"],"restricted":"no","targets":["method_input:note#/methods/note/args/properties/unlabeled_only"]},
{"run":0,"secret":["no",50,"contents"],"personal":["no",100,"contents"],"restricted":"no","targets":["method_input:notebook_create#/methods/notebook_create/args"]},
{"run":0,"category":2,"type":[1,950],"secret":["no",0,"model"],"personal":["no",30,"model"],"restricted":"no","targets":["method_input:notebook_create#/methods/notebook_create/args/properties/title"]},
{"run":0,"secret":["no",90,"contents"],"personal":["no",30,"contents"],"restricted":"no","targets":["method_input:notebook_delete#/methods/notebook_delete/args"]},
{"run":0,"category":1,"type":[10,740],"secret":["no",0,"schema"],"personal":["no",0,"schema"],"restricted":"no","targets":["method_input:notebook_delete#/methods/notebook_delete/args/properties/confirm"]},
{"run":0,"category":4,"type":[5,840],"secret":["no",10,"model"],"personal":["no",20,"model"],"restricted":"no","targets":["method_input:notebook_delete#/methods/notebook_delete/args/properties/id"]},
{"run":0,"category":4,"type":[5,890],"secret":["no",20,"model"],"personal":["no",10,"model"],"restricted":"no","targets":["method_input:notebook_delete#/methods/notebook_delete/args/properties/notebook_id"]},
{"run":0,"secret":["no",40,"contents"],"personal":["no",40,"contents"],"restricted":"no","targets":["method_input:notebook_describe#/methods/notebook_describe/args"]},
{"run":0,"category":4,"type":[5,870],"secret":["no",10,"model"],"personal":["no",10,"model"],"restricted":"no","targets":["method_input:notebook_describe#/methods/notebook_describe/args/properties/id"]},
{"run":0,"category":4,"type":[5,920],"secret":["no",10,"model"],"personal":["no",10,"model"],"restricted":"no","targets":["method_input:notebook_describe#/methods/notebook_describe/args/properties/notebook_id"]},
{"run":0,"secret":["no",40,"contents"],"personal":["no",40,"contents"],"restricted":"no","targets":["method_input:notebook_get#/methods/notebook_get/args"]},
{"run":0,"category":4,"type":[5,870],"secret":["no",10,"model"],"personal":["no",10,"model"],"restricted":"no","targets":["method_input:notebook_get#/methods/notebook_get/args/properties/id"]},
{"run":0,"category":4,"type":[5,930],"secret":["no",20,"model"],"personal":["no",10,"model"],"restricted":"no","targets":["method_input:notebook_get#/methods/notebook_get/args/properties/notebook_id"]},
{"run":0,"secret":["no",60,"model"],"personal":["no",80,"model"],"restricted":"unresolved","targets":["method_input:notebook_list#/methods/notebook_list/args"]},
{"run":0,"secret":["no",40,"contents"],"personal":["no",80,"contents"],"restricted":"yes","reasons":[0],"targets":["method_input:notebook_query#/methods/notebook_query/args"]},
{"run":0,"secret":["no",20,"schema"],"personal":["no",40,"schema"],"restricted":"no","targets":["method_input:notebook_query#/methods/notebook_query/args/additionalProperties"]},
{"run":0,"category":4,"type":[5,920],"secret":["no",20,"model"],"personal":["no",10,"model"],"restricted":"no","targets":["method_input:notebook_query#/methods/notebook_query/args/properties/notebook_id"]},
{"run":0,"category":6,"type":[8,700],"secret":["no",10,"model"],"personal":["no",80,"model"],"restricted":"yes","reasons":[0],"targets":["method_input:notebook_query#/methods/notebook_query/args/properties/question"]},
{"run":0,"category":8,"type":[11,1000],"secret":["no",0,"model"],"personal":["no",0,"model"],"restricted":"no","targets":["method_input:notebook_query#/methods/notebook_query/args/properties/timeout"]},
{"run":0,"secret":["no",50,"contents"],"personal":["no",100,"contents"],"restricted":"yes","reasons":[0],"targets":["method_input:notebook_query_start#/methods/notebook_query_start/args"]},
{"run":0,"secret":["no",20,"schema"],"personal":["no",50,"schema"],"restricted":"no","targets":["method_input:notebook_query_start#/methods/notebook_query_start/args/additionalProperties"]},
{"run":0,"category":4,"type":[5,930],"secret":["no",30,"model"],"personal":["no",10,"model"],"restricted":"no","targets":["method_input:notebook_query_start#/methods/notebook_query_start/args/properties/notebook_id"]},
{"run":0,"category":6,"type":[8,800],"secret":["no",10,"model"],"personal":["no",90,"model"],"restricted":"yes","reasons":[0],"targets":["method_input:notebook_query_start#/methods/notebook_query_start/args/properties/question"]},
{"run":0,"category":8,"type":[11,1000],"secret":["no",0,"model"],"personal":["no",0,"model"],"restricted":"no","targets":["method_input:notebook_query_start#/methods/notebook_query_start/args/properties/timeout"]},
{"run":0,"secret":["no",40,"contents"],"personal":["no",50,"contents"],"restricted":"no","targets":["method_input:notebook_query_status#/methods/notebook_query_status/args"]},
{"run":0,"secret":["no",20,"schema"],"personal":["no",30,"schema"],"restricted":"no","targets":["method_input:notebook_query_status#/methods/notebook_query_status/args/additionalProperties"]},
{"run":0,"category":4,"secret":["no",10,"model"],"personal":["no",10,"model"],"restricted":"no","targets":["method_input:notebook_query_status#/methods/notebook_query_status/args/properties/query_id"]},
{"run":0,"secret":["no",30,"contents"],"personal":["no",30,"contents"],"restricted":"no","targets":["method_input:notebook_rename#/methods/notebook_rename/args"]},
{"run":0,"category":4,"type":[5,810],"secret":["no",20,"model"],"personal":["no",10,"model"],"restricted":"no","targets":["method_input:notebook_rename#/methods/notebook_rename/args/properties/id"]},
{"run":0,"category":2,"type":[1,900],"secret":["no",0,"model"],"personal":["no",10,"model"],"restricted":"no","targets":["method_input:notebook_rename#/methods/notebook_rename/args/properties/new_title"]},
{"run":0,"category":4,"type":[5,940],"secret":["no",20,"model"],"personal":["no",10,"model"],"restricted":"no","targets":["method_input:notebook_rename#/methods/notebook_rename/args/properties/notebook_id"]},
{"run":0,"category":2,"type":[1,960],"secret":["no",10,"model"],"personal":["no",20,"model"],"restricted":"no","targets":["method_input:notebook_rename#/methods/notebook_rename/args/properties/title"]},
{"run":0,"secret":["no",130,"contents"],"personal":["yes",490,"contents"],"restricted":"yes","reasons":[1],"targets":["method_input:notebook_share_batch#/methods/notebook_share_batch/args"]},
{"run":0,"category":1,"type":[10,750],"secret":["no",0,"schema"],"personal":["no",0,"schema"],"restricted":"no","targets":["method_input:notebook_share_batch#/methods/notebook_share_batch/args/properties/confirm"]},
{"run":0,"category":9,"type":[12,1000],"secret":["no",20,"panel"],"personal":["yes",930,"panel"],"restricted":"yes","reasons":[1],"targets":["method_input:notebook_share_batch#/methods/notebook_share_batch/args/properties/emails"]},
{"run":0,"category":4,"type":[5,910],"secret":["no",20,"model"],"personal":["no",10,"model"],"restricted":"no","targets":["method_input:notebook_share_batch#/methods/notebook_share_batch/args/properties/notebook_id"]},
{"run":0,"secret":["no",20,"panel"],"personal":["yes",940,"panel"],"restricted":"yes","reasons":[1],"targets":["method_input:notebook_share_batch#/methods/notebook_share_batch/args/properties/recipients"]},
{"run":0,"secret":["no",120,"contents"],"personal":["yes",800,"contents"],"restricted":"yes","reasons":[1],"targets":["method_input:notebook_share_invite#/methods/notebook_share_invite/args"]},
{"run":0,"category":9,"type":[12,1000],"secret":["no",10,"panel"],"personal":["yes",990,"panel"],"restricted":"yes","reasons":[1],"targets":["method_input:notebook_share_invite#/methods/notebook_share_invite/args/properties/email"]},
{"run":0,"category":4,"type":[5,900],"secret":["no",10,"model"],"personal":["no",10,"model"],"restricted":"no","targets":["method_input:notebook_share_invite#/methods/notebook_share_invite/args/properties/notebook_id"]},
{"run":0,"category":0,"secret":["no",10,"model"],"personal":["no",240,"model"],"restricted":"unresolved","targets":["method_input:notebook_share_invite#/methods/notebook_share_invite/args/properties/role"]},
{"run":0,"secret":["no",70,"contents"],"personal":["no",120,"contents"],"restricted":"no","targets":["method_input:notebook_share_public#/methods/notebook_share_public/args"]},
{"run":0,"category":0,"type":[0,970],"secret":["no",10,"model"],"personal":["no",10,"model"],"restricted":"no","targets":["method_input:notebook_share_public#/methods/notebook_share_public/args/properties/action"]},
{"run":0,"category":7,"secret":["no",0,"schema"],"personal":["no",0,"schema"],"restricted":"no","targets":["method_input:notebook_share_public#/methods/notebook_share_public/args/properties/disable"]},
{"run":0,"category":4,"type":[5,890],"secret":["no",20,"model"],"personal":["no",10,"model"],"restricted":"no","targets":["method_input:notebook_share_public#/methods/notebook_share_public/args/properties/notebook_id"]},
{"run":0,"category":7,"secret":["no",0,"schema"],"personal":["no",0,"schema"],"restricted":"no","targets":["method_input:notebook_share_public#/methods/notebook_share_public/args/properties/off"]},
{"run":0,"secret":["no",80,"contents"],"personal":["no",200,"contents"],"restricted":"no","targets":["method_input:notebook_share_status#/methods/notebook_share_status/args"]},
{"run":0,"category":4,"type":[5,790],"secret":["no",20,"model"],"personal":["no",70,"model"],"restricted":"no","targets":["method_input:notebook_share_status#/methods/notebook_share_status/args/properties/id"]},
{"run":0,"category":4,"type":[5,920],"secret":["no",10,"model"],"personal":["no",10,"model"],"restricted":"no","targets":["method_input:notebook_share_status#/methods/notebook_share_status/args/properties/notebook_id"]},
{"run":0,"secret":["no",90,"contents"],"personal":["no",80,"contents"],"restricted":"yes","reasons":[0],"targets":["method_input:pipeline#/methods/pipeline/args"]},
{"run":0,"category":0,"type":[0,910],"secret":["no",10,"model"],"personal":["no",10,"model"],"restricted":"no","targets":["method_input:pipeline#/methods/pipeline/args/properties/action"]},
{"run":0,"category":7,"secret":["no",0,"schema"],"personal":["no",0,"schema"],"restricted":"no","targets":["method_input:pipeline#/methods/pipeline/args/properties/all"]},
{"run":0,"category":0,"type":[0,980],"secret":["no",0,"model"],"personal":["no",10,"model"],"restricted":"no","targets":["method_input:pipeline#/methods/pipeline/args/properties/artifact_type"]},
{"run":0,"category":1,"type":[10,750],"secret":["no",0,"schema"],"personal":["no",0,"schema"],"restricted":"no","targets":["method_input:pipeline#/methods/pipeline/args/properties/confirm"]},
{"run":0,"category":2,"secret":["no",50,"model"],"personal":["no",100,"model"],"restricted":"unresolved","targets":["method_input:pipeline#/methods/pipeline/args/properties/content"]},
{"run":0,"category":2,"type":[1,770],"secret":["no",0,"model"],"personal":["no",10,"model"],"restricted":"no","targets":["method_input:pipeline#/methods/pipeline/args/properties/emoji"]},
{"run":0,"category":3,"type":[2,990],"secret":["no",20,"model"],"personal":["no",20,"model"],"restricted":"no","targets":["method_input:pipeline#/methods/pipeline/args/properties/file_path"]},
{"run":0,"category":4,"type":[3,1000],"secret":["no",40,"model"],"personal":["no",20,"model"],"restricted":"no","targets":["method_input:pipeline#/methods/pipeline/args/properties/input_url"]},
{"run":0,"category":4,"secret":["no",10,"model"],"personal":["no",20,"model"],"restricted":"no","targets":["method_input:pipeline#/methods/pipeline/args/properties/label_id"]},
{"run":0,"category":4,"type":[4,980],"secret":["no",10,"model"],"personal":["no",70,"model"],"restricted":"no","targets":["method_input:pipeline#/methods/pipeline/args/properties/name"]},
{"run":0,"category":4,"type":[4,980],"secret":["no",0,"model"],"personal":["no",20,"model"],"restricted":"no","targets":["method_input:pipeline#/methods/pipeline/args/properties/new_name"]},
{"run":0,"category":4,"type":[5,920],"secret":["no",10,"model"],"personal":["no",10,"model"],"restricted":"no","targets":["method_input:pipeline#/methods/pipeline/args/properties/note_id"]},
{"run":0,"category":4,"type":[5,910],"secret":["no",20,"model"],"personal":["no",20,"model"],"restricted":"no","targets":["method_input:pipeline#/methods/pipeline/args/properties/notebook_id"]},
{"run":0,"category":4,"type":[4,900],"secret":["no",0,"model"],"personal":["no",20,"model"],"restricted":"no","targets":["method_input:pipeline#/methods/pipeline/args/properties/notebook_names"]},
{"run":0,"category":4,"type":[4,930],"secret":["no",0,"model"],"personal":["no",10,"model"],"restricted":"no","targets":["method_input:pipeline#/methods/pipeline/args/properties/pipeline_name"]},
{"run":0,"category":5,"type":[6,900],"secret":["no",10,"model"],"personal":["no",80,"model"],"restricted":"yes","reasons":[0],"targets":["method_input:pipeline#/methods/pipeline/args/properties/query"]},
{"run":0,"category":4,"type":[5,900],"secret":["no",10,"model"],"personal":["no",10,"model"],"restricted":"no","targets":["method_input:pipeline#/methods/pipeline/args/properties/source_id"]},
{"run":0,"category":4,"type":[3,1000],"secret":["no",40,"model"],"personal":["no",30,"model"],"restricted":"no","targets":["method_input:pipeline#/methods/pipeline/args/properties/source_url"]},
{"run":0,"category":0,"type":[7,1000],"secret":["no",10,"model"],"personal":["no",30,"model"],"restricted":"no","targets":["method_input:pipeline#/methods/pipeline/args/properties/tags"]},
{"run":0,"category":2,"type":[1,980],"secret":["no",0,"model"],"personal":["no",30,"model"],"restricted":"no","targets":["method_input:pipeline#/methods/pipeline/args/properties/title"]},
{"run":0,"category":2,"type":[1,980],"secret":["no",10,"model"],"personal":["no",40,"model"],"restricted":"no","targets":["method_input:pipeline#/methods/pipeline/args/properties/titles"]},
{"run":0,"category":7,"secret":["no",0,"schema"],"personal":["no",0,"schema"],"restricted":"no","targets":["method_input:pipeline#/methods/pipeline/args/properties/unlabeled_only"]},
{"run":0,"secret":["no",430,"panel"],"personal":["no",390,"panel"],"restricted":"unresolved","targets":["method_input:reauth#/methods/reauth/args"]},
{"run":0,"secret":["no",550,"panel"],"personal":["no",330,"panel"],"restricted":"unresolved","targets":["method_input:refresh_auth#/methods/refresh_auth/args"]},
{"run":0,"secret":["no",50,"contents"],"personal":["no",100,"contents"],"restricted":"no","targets":["method_input:research_import#/methods/research_import/args"]},
{"run":0,"category":7,"secret":["no",0,"schema"],"personal":["no",0,"schema"],"restricted":"no","targets":["method_input:research_import#/methods/research_import/args/properties/cited_only"]},
{"run":0,"category":4,"secret":["no",10,"model"],"personal":["no",10,"model"],"restricted":"no","targets":["method_input:research_import#/methods/research_import/args/properties/indices"]},
{"run":0,"category":4,"type":[5,910],"secret":["no",20,"model"],"personal":["no",10,"model"],"restricted":"no","targets":["method_input:research_import#/methods/research_import/args/properties/notebook_id"]},
{"run":0,"category":4,"secret":["no",20,"model"],"personal":["no",10,"model"],"restricted":"no","targets":["method_input:research_import#/methods/research_import/args/properties/task_id"]},
{"run":0,"category":8,"type":[11,990],"secret":["no",0,"model"],"personal":["no",0,"model"],"restricted":"no","targets":["method_input:research_import#/methods/research_import/args/properties/timeout"]},
{"run":0,"secret":["unresolved",40,"contents"],"personal":["unresolved",110,"contents"],"restricted":"unresolved","targets":["method_input:research_start#/methods/research_start/args"]},
{"run":0,"category":7,"secret":["no",0,"schema"],"personal":["no",0,"schema"],"restricted":"no","targets":["method_input:research_start#/methods/research_start/args/properties/auto_import"]},
{"run":0,"category":0,"type":[0,1000],"secret":["no",0,"model"],"personal":["no",10,"model"],"restricted":"no","targets":["method_input:research_start#/methods/research_start/args/properties/mode"]},
{"run":0,"category":4,"type":[5,920],"secret":["no",20,"model"],"personal":["no",10,"model"],"restricted":"no","targets":["method_input:research_start#/methods/research_start/args/properties/notebook_id"]},
{"run":0,"category":5,"secret":["no",10,"model"],"personal":["no",90,"model"],"restricted":"unresolved","targets":["method_input:research_start#/methods/research_start/args/properties/query"]},
{"run":0,"category":4,"type":[3,760],"secret":["no",40,"model"],"personal":["no",50,"model"],"restricted":"no","targets":["method_input:research_start#/methods/research_start/args/properties/source"]},
{"run":0,"category":2,"type":[1,980],"secret":["no",10,"model"],"personal":["no",30,"model"],"restricted":"no","targets":["method_input:research_start#/methods/research_start/args/properties/title"]},
{"run":0,"secret":["no",50,"contents"],"personal":["no",60,"contents"],"restricted":"no","targets":["method_input:research_status#/methods/research_status/args"]},
{"run":0,"category":7,"secret":["no",0,"schema"],"personal":["no",0,"schema"],"restricted":"no","targets":["method_input:research_status#/methods/research_status/args/properties/full"]},
{"run":0,"category":4,"type":[5,900],"secret":["no",10,"model"],"personal":["no",10,"model"],"restricted":"no","targets":["method_input:research_status#/methods/research_status/args/properties/notebook_id"]},
{"run":0,"category":4,"secret":["no",10,"model"],"personal":["no",10,"model"],"restricted":"no","targets":["method_input:research_status#/methods/research_status/args/properties/task_id"]},
{"run":0,"secret":["unresolved",940,"contents"],"personal":["unresolved",810,"contents"],"restricted":"unresolved","targets":["method_input:save_auth_tokens#/methods/save_auth_tokens/args"]},
{"run":0,"category":3,"type":[2,1000],"secret":["no",30,"model"],"personal":["no",30,"model"],"restricted":"no","targets":["method_input:save_auth_tokens#/methods/save_auth_tokens/args/properties/file_path"]},
{"run":0,"secret":["no",50,"contents"],"personal":["no",50,"contents"],"restricted":"no","targets":["method_input:select_notebook#/methods/select_notebook/args"]},
{"run":0,"category":4,"type":[5,910],"secret":["no",20,"model"],"personal":["no",10,"model"],"restricted":"no","targets":["method_input:select_notebook#/methods/select_notebook/args/properties/id"]},
{"run":0,"category":4,"type":[5,940],"secret":["no",10,"model"],"personal":["no",10,"model"],"restricted":"no","targets":["method_input:select_notebook#/methods/select_notebook/args/properties/notebook_id"]},
{"run":0,"secret":["no",80,"model"],"personal":["no",60,"model"],"restricted":"unresolved","targets":["method_input:server_info#/methods/server_info/args"]},
{"run":0,"secret":["unresolved",510,"contents"],"personal":["unresolved",300,"contents"],"restricted":"unresolved","targets":["method_input:setup_auth#/methods/setup_auth/args"]},
{"run":0,"category":0,"secret":["no",10,"schema"],"personal":["no",0,"schema"],"restricted":"no","targets":["method_input:setup_auth#/methods/setup_auth/args/properties/show_browser"]},
{"run":0,"secret":["no",110,"contents"],"personal":["no",70,"contents"],"restricted":"no","targets":["method_input:source_add#/methods/source_add/args"]},
{"run":0,"category":0,"type":[0,970],"secret":["no",0,"model"],"personal":["no",10,"model"],"restricted":"no","targets":["method_input:source_add#/methods/source_add/args/properties/doc_type"]},
{"run":0,"category":4,"type":[5,870],"secret":["no",10,"model"],"personal":["no",10,"model"],"restricted":"no","targets":["method_input:source_add#/methods/source_add/args/properties/document_id"]},
{"run":0,"category":3,"type":[2,980],"secret":["no",10,"model"],"personal":["no",10,"model"],"restricted":"no","targets":["method_input:source_add#/methods/source_add/args/properties/file_path"]},
{"run":0,"category":4,"type":[5,950],"secret":["no",10,"model"],"personal":["no",10,"model"],"restricted":"no","targets":["method_input:source_add#/methods/source_add/args/properties/notebook_id"]},
{"run":0,"category":0,"type":[0,1000],"secret":["no",0,"model"],"personal":["no",10,"model"],"restricted":"no","targets":["method_input:source_add#/methods/source_add/args/properties/source_type"]},
{"run":0,"category":2,"secret":["no",40,"model"],"personal":["no",60,"model"],"restricted":"no","targets":["method_input:source_add#/methods/source_add/args/properties/text"]},
{"run":0,"category":2,"type":[1,980],"secret":["no",10,"model"],"personal":["no",40,"model"],"restricted":"no","targets":["method_input:source_add#/methods/source_add/args/properties/title"]},
{"run":0,"category":4,"type":[3,1000],"secret":["no",40,"model"],"personal":["no",20,"model"],"restricted":"no","targets":["method_input:source_add#/methods/source_add/args/properties/url"]},
{"run":0,"category":4,"type":[3,1000],"secret":["no",50,"contents"],"personal":["no",30,"contents"],"restricted":"no","targets":["method_input:source_add#/methods/source_add/args/properties/urls"]},
{"run":0,"category":4,"type":[3,1000],"secret":["no",20,"model"],"personal":["no",20,"model"],"restricted":"no","targets":["method_input:source_add#/methods/source_add/args/properties/urls/items"]},
{"run":0,"secret":["no",60,"contents"],"personal":["no",40,"contents"],"restricted":"no","targets":["method_input:source_delete#/methods/source_delete/args"]},
{"run":0,"category":1,"type":[10,770],"secret":["no",0,"schema"],"personal":["no",0,"schema"],"restricted":"no","targets":["method_input:source_delete#/methods/source_delete/args/properties/confirm"]},
{"run":0,"category":2,"type":[1,950],"secret":["no",0,"model"],"personal":["no",20,"model"],"restricted":"no","targets":["method_input:source_delete#/methods/source_delete/args/properties/new_title"]},
{"run":0,"category":4,"type":[5,920],"secret":["no",10,"model"],"personal":["no",10,"model"],"restricted":"no","targets":["method_input:source_delete#/methods/source_delete/args/properties/notebook_id"]},
{"run":0,"category":3,"type":[2,970],"secret":["no",10,"model"],"personal":["no",10,"model"],"restricted":"no","targets":["method_input:source_delete#/methods/source_delete/args/properties/output_path"]},
{"run":0,"category":7,"secret":["no",0,"schema"],"personal":["no",0,"schema"],"restricted":"no","targets":["method_input:source_delete#/methods/source_delete/args/properties/skip_freshness"]},
{"run":0,"category":4,"type":[5,910],"secret":["no",10,"model"],"personal":["no",10,"model"],"restricted":"no","targets":["method_input:source_delete#/methods/source_delete/args/properties/source_id"]},
{"run":0,"category":4,"type":[5,890],"secret":["no",10,"contents"],"personal":["no",10,"contents"],"restricted":"no","targets":["method_input:source_delete#/methods/source_delete/args/properties/source_ids"]},
{"run":0,"category":4,"type":[5,820],"secret":["no",10,"model"],"personal":["no",10,"model"],"restricted":"no","targets":["method_input:source_delete#/methods/source_delete/args/properties/source_ids/items"]},
{"run":0,"secret":["no",70,"contents"],"personal":["no",40,"contents"],"restricted":"no","targets":["method_input:source_describe#/methods/source_describe/args"]},
{"run":0,"category":1,"secret":["no",0,"schema"],"personal":["no",0,"schema"],"restricted":"no","targets":["method_input:source_describe#/methods/source_describe/args/properties/confirm"]},
{"run":0,"category":2,"type":[1,950],"secret":["no",0,"model"],"personal":["no",20,"model"],"restricted":"no","targets":["method_input:source_describe#/methods/source_describe/args/properties/new_title"]},
{"run":0,"category":4,"type":[5,900],"secret":["no",20,"model"],"personal":["no",10,"model"],"restricted":"no","targets":["method_input:source_describe#/methods/source_describe/args/properties/notebook_id"]},
{"run":0,"category":3,"type":[2,950],"secret":["no",10,"model"],"personal":["no",10,"model"],"restricted":"no","targets":["method_input:source_describe#/methods/source_describe/args/properties/output_path"]},
{"run":0,"category":0,"secret":["no",0,"schema"],"personal":["no",0,"schema"],"restricted":"no","targets":["method_input:source_describe#/methods/source_describe/args/properties/skip_freshness"]},
{"run":0,"category":4,"type":[5,910],"secret":["no",10,"model"],"personal":["no",10,"model"],"restricted":"no","targets":["method_input:source_describe#/methods/source_describe/args/properties/source_id"]},
{"run":0,"category":4,"type":[5,900],"secret":["no",10,"contents"],"personal":["no",10,"contents"],"restricted":"no","targets":["method_input:source_describe#/methods/source_describe/args/properties/source_ids"]},
{"run":0,"category":4,"type":[5,860],"secret":["no",10,"model"],"personal":["no",10,"model"],"restricted":"no","targets":["method_input:source_describe#/methods/source_describe/args/properties/source_ids/items"]},
{"run":0,"secret":["no",40,"contents"],"personal":["no",40,"contents"],"restricted":"no","targets":["method_input:source_get_content#/methods/source_get_content/args"]},
{"run":0,"category":1,"secret":["no",0,"schema"],"personal":["no",0,"schema"],"restricted":"no","targets":["method_input:source_get_content#/methods/source_get_content/args/properties/confirm"]},
{"run":0,"category":2,"type":[1,950],"secret":["no",0,"model"],"personal":["no",20,"model"],"restricted":"no","targets":["method_input:source_get_content#/methods/source_get_content/args/properties/new_title"]},
{"run":0,"category":4,"type":[5,860],"secret":["no",20,"model"],"personal":["no",10,"model"],"restricted":"no","targets":["method_input:source_get_content#/methods/source_get_content/args/properties/notebook_id"]},
{"run":0,"category":3,"type":[2,980],"secret":["no",10,"model"],"personal":["no",10,"model"],"restricted":"no","targets":["method_input:source_get_content#/methods/source_get_content/args/properties/output_path"]},
{"run":0,"category":7,"secret":["no",0,"schema"],"personal":["no",0,"schema"],"restricted":"no","targets":["method_input:source_get_content#/methods/source_get_content/args/properties/skip_freshness"]},
{"run":0,"category":4,"type":[5,940],"secret":["no",10,"model"],"personal":["no",10,"model"],"restricted":"no","targets":["method_input:source_get_content#/methods/source_get_content/args/properties/source_id"]},
{"run":0,"secret":["no",10,"contents"],"personal":["no",10,"contents"],"restricted":"no","targets":["method_input:source_get_content#/methods/source_get_content/args/properties/source_ids"]},
{"run":0,"category":4,"type":[5,850],"secret":["no",10,"model"],"personal":["no",10,"model"],"restricted":"no","targets":["method_input:source_get_content#/methods/source_get_content/args/properties/source_ids/items"]},
{"run":0,"secret":["no",70,"contents"],"personal":["no",110,"contents"],"restricted":"no","targets":["method_input:source_list_drive#/methods/source_list_drive/args"]},
{"run":0,"category":1,"secret":["no",0,"schema"],"personal":["no",0,"schema"],"restricted":"no","targets":["method_input:source_list_drive#/methods/source_list_drive/args/properties/confirm"]},
{"run":0,"category":2,"type":[1,910],"secret":["no",0,"model"],"personal":["no",20,"model"],"restricted":"no","targets":["method_input:source_list_drive#/methods/source_list_drive/args/properties/new_title"]},
{"run":0,"category":4,"type":[5,890],"secret":["no",10,"model"],"personal":["no",10,"model"],"restricted":"no","targets":["method_input:source_list_drive#/methods/source_list_drive/args/properties/notebook_id"]},
{"run":0,"category":3,"type":[2,970],"secret":["no",10,"model"],"personal":["no",10,"model"],"restricted":"no","targets":["method_input:source_list_drive#/methods/source_list_drive/args/properties/output_path"]},
{"run":0,"category":7,"secret":["no",0,"schema"],"personal":["no",0,"schema"],"restricted":"no","targets":["method_input:source_list_drive#/methods/source_list_drive/args/properties/skip_freshness"]},
{"run":0,"category":4,"type":[5,870],"secret":["no",10,"model"],"personal":["no",10,"model"],"restricted":"no","targets":["method_input:source_list_drive#/methods/source_list_drive/args/properties/source_id"]},
{"run":0,"category":4,"type":[5,920],"secret":["no",10,"contents"],"personal":["no",10,"contents"],"restricted":"no","targets":["method_input:source_list_drive#/methods/source_list_drive/args/properties/source_ids"]},
{"run":0,"category":4,"type":[5,770],"secret":["no",10,"model"],"personal":["no",10,"model"],"restricted":"no","targets":["method_input:source_list_drive#/methods/source_list_drive/args/properties/source_ids/items"]},
{"run":0,"secret":["no",40,"contents"],"personal":["no",30,"contents"],"restricted":"no","targets":["method_input:source_rename#/methods/source_rename/args"]},
{"run":0,"category":1,"secret":["no",0,"schema"],"personal":["no",0,"schema"],"restricted":"no","targets":["method_input:source_rename#/methods/source_rename/args/properties/confirm"]},
{"run":0,"category":2,"type":[1,900],"secret":["no",0,"model"],"personal":["no",30,"model"],"restricted":"no","targets":["method_input:source_rename#/methods/source_rename/args/properties/new_title"]},
{"run":0,"category":4,"type":[5,900],"secret":["no",10,"model"],"personal":["no",10,"model"],"restricted":"no","targets":["method_input:source_rename#/methods/source_rename/args/properties/notebook_id"]},
{"run":0,"category":3,"type":[2,950],"secret":["no",10,"model"],"personal":["no",10,"model"],"restricted":"no","targets":["method_input:source_rename#/methods/source_rename/args/properties/output_path"]},
{"run":0,"category":0,"secret":["no",0,"schema"],"personal":["no",0,"schema"],"restricted":"no","targets":["method_input:source_rename#/methods/source_rename/args/properties/skip_freshness"]},
{"run":0,"category":4,"type":[5,880],"secret":["no",10,"model"],"personal":["no",10,"model"],"restricted":"no","targets":["method_input:source_rename#/methods/source_rename/args/properties/source_id"]},
{"run":0,"category":4,"type":[5,940],"secret":["no",10,"contents"],"personal":["no",10,"contents"],"restricted":"no","targets":["method_input:source_rename#/methods/source_rename/args/properties/source_ids"]},
{"run":0,"category":4,"type":[5,880],"secret":["no",10,"model"],"personal":["no",10,"model"],"restricted":"no","targets":["method_input:source_rename#/methods/source_rename/args/properties/source_ids/items"]},
{"run":0,"secret":["no",160,"contents"],"personal":["no",120,"contents"],"restricted":"no","targets":["method_input:source_sync_drive#/methods/source_sync_drive/args"]},
{"run":0,"category":1,"type":[10,790],"secret":["no",0,"schema"],"personal":["no",0,"schema"],"restricted":"no","targets":["method_input:source_sync_drive#/methods/source_sync_drive/args/properties/confirm"]},
{"run":0,"category":2,"type":[1,900],"secret":["no",0,"model"],"personal":["no",20,"model"],"restricted":"no","targets":["method_input:source_sync_drive#/methods/source_sync_drive/args/properties/new_title"]},
{"run":0,"category":4,"type":[5,910],"secret":["no",10,"model"],"personal":["no",10,"model"],"restricted":"no","targets":["method_input:source_sync_drive#/methods/source_sync_drive/args/properties/notebook_id"]},
{"run":0,"category":3,"type":[2,960],"secret":["no",10,"model"],"personal":["no",10,"model"],"restricted":"no","targets":["method_input:source_sync_drive#/methods/source_sync_drive/args/properties/output_path"]},
{"run":0,"category":7,"secret":["no",0,"schema"],"personal":["no",0,"schema"],"restricted":"no","targets":["method_input:source_sync_drive#/methods/source_sync_drive/args/properties/skip_freshness"]},
{"run":0,"category":4,"type":[5,920],"secret":["no",10,"model"],"personal":["no",10,"model"],"restricted":"no","targets":["method_input:source_sync_drive#/methods/source_sync_drive/args/properties/source_id"]},
{"run":0,"category":4,"type":[5,920],"secret":["no",10,"contents"],"personal":["no",10,"contents"],"restricted":"no","targets":["method_input:source_sync_drive#/methods/source_sync_drive/args/properties/source_ids"]},
{"run":0,"category":4,"type":[5,790],"secret":["no",10,"model"],"personal":["no",10,"model"],"restricted":"no","targets":["method_input:source_sync_drive#/methods/source_sync_drive/args/properties/source_ids/items"]},
{"run":0,"secret":["no",50,"contents"],"personal":["no",100,"contents"],"restricted":"yes","reasons":[0],"targets":["method_input:studio_create#/methods/studio_create/args"]},
{"run":0,"category":0,"type":[0,1000],"secret":["no",0,"model"],"personal":["no",10,"model"],"restricted":"no","targets":["method_input:studio_create#/methods/studio_create/args/properties/artifact_type"]},
{"run":0,"category":1,"type":[10,820],"secret":["no",0,"schema"],"personal":["no",0,"schema"],"restricted":"no","targets":["method_input:studio_create#/methods/studio_create/args/properties/confirm"]},
{"run":0,"category":2,"type":[13,970],"secret":["no",10,"model"],"personal":["no",50,"model"],"restricted":"no","targets":["method_input:studio_create#/methods/studio_create/args/properties/description"]},
{"run":0,"category":2,"secret":["no",10,"model"],"personal":["no",80,"model"],"restricted":"unresolved","targets":["method_input:studio_create#/methods/studio_create/args/properties/focus"]},
{"run":0,"category":0,"type":[0,920],"secret":["no",0,"model"],"personal":["no",10,"model"],"restricted":"no","targets":["method_input:studio_create#/methods/studio_create/args/properties/format"]},
{"run":0,"category":0,"secret":["no",0,"model"],"personal":["no",10,"model"],"restricted":"no","targets":["method_input:studio_create#/methods/studio_create/args/properties/length"]},
{"run":0,"category":4,"type":[5,930],"secret":["no",20,"model"],"personal":["no",10,"model"],"restricted":"no","targets":["method_input:studio_create#/methods/studio_create/args/properties/notebook_id"]},
{"run":0,"category":6,"type":[8,980],"secret":["no",30,"model"],"personal":["no",130,"model"],"restricted":"yes","reasons":[0],"targets":["method_input:studio_create#/methods/studio_create/args/properties/prompt"]},
{"run":0,"secret":["unresolved",80,"contents"],"personal":["unresolved",50,"contents"],"restricted":"unresolved","targets":["method_input:studio_delete#/methods/studio_delete/args"]},
{"run":0,"category":4,"secret":["no",20,"model"],"personal":["no",10,"model"],"restricted":"no","targets":["method_input:studio_delete#/methods/studio_delete/args/properties/artifact_id"]},
{"run":0,"category":1,"type":[10,830],"secret":["no",0,"schema"],"personal":["no",0,"schema"],"restricted":"no","targets":["method_input:studio_delete#/methods/studio_delete/args/properties/confirm"]},
{"run":0,"category":0,"type":[0,1000],"secret":["no",0,"model"],"personal":["no",10,"model"],"restricted":"no","targets":["method_input:studio_delete#/methods/studio_delete/args/properties/export_type"]},
{"run":0,"category":6,"secret":["no",10,"model"],"personal":["no",20,"model"],"restricted":"unresolved","targets":["method_input:studio_delete#/methods/studio_delete/args/properties/instruction"]},
{"run":0,"category":4,"type":[5,910],"secret":["no",20,"model"],"personal":["no",10,"model"],"restricted":"no","targets":["method_input:studio_delete#/methods/studio_delete/args/properties/notebook_id"]},
{"run":0,"category":2,"type":[1,980],"secret":["no",10,"model"],"personal":["no",30,"model"],"restricted":"no","targets":["method_input:studio_delete#/methods/studio_delete/args/properties/title"]},
{"run":0,"secret":["no",50,"contents"],"personal":["no",70,"contents"],"restricted":"yes","reasons":[0],"targets":["method_input:studio_revise#/methods/studio_revise/args"]},
{"run":0,"category":4,"secret":["no",10,"model"],"personal":["no",10,"model"],"restricted":"no","targets":["method_input:studio_revise#/methods/studio_revise/args/properties/artifact_id"]},
{"run":0,"category":1,"type":[10,820],"secret":["no",0,"schema"],"personal":["no",0,"schema"],"restricted":"no","targets":["method_input:studio_revise#/methods/studio_revise/args/properties/confirm"]},
{"run":0,"category":0,"type":[0,1000],"secret":["no",0,"model"],"personal":["no",0,"model"],"restricted":"no","targets":["method_input:studio_revise#/methods/studio_revise/args/properties/export_type"]},
{"run":0,"category":6,"type":[8,810],"secret":["no",10,"model"],"personal":["no",40,"model"],"restricted":"yes","reasons":[0],"targets":["method_input:studio_revise#/methods/studio_revise/args/properties/instruction"]},
{"run":0,"category":4,"type":[5,930],"secret":["no",10,"model"],"personal":["no",10,"model"],"restricted":"no","targets":["method_input:studio_revise#/methods/studio_revise/args/properties/notebook_id"]},
{"run":0,"category":2,"type":[1,970],"secret":["no",0,"model"],"personal":["no",20,"model"],"restricted":"no","targets":["method_input:studio_revise#/methods/studio_revise/args/properties/title"]},
{"run":0,"secret":["no",70,"contents"],"personal":["no",80,"contents"],"restricted":"no","targets":["method_input:studio_status#/methods/studio_status/args"]},
{"run":0,"category":0,"type":[0,850],"secret":["no",10,"model"],"personal":["no",10,"model"],"restricted":"no","targets":["method_input:studio_status#/methods/studio_status/args/properties/action"]},
{"run":0,"category":4,"secret":["no",10,"model"],"personal":["no",10,"model"],"restricted":"no","targets":["method_input:studio_status#/methods/studio_status/args/properties/artifact_id"]},
{"run":0,"category":7,"secret":["no",0,"schema"],"personal":["no",0,"schema"],"restricted":"no","targets":["method_input:studio_status#/methods/studio_status/args/properties/full"]},
{"run":0,"category":0,"secret":["no",0,"schema"],"personal":["no",0,"schema"],"restricted":"no","targets":["method_input:studio_status#/methods/studio_status/args/properties/include_details"]},
{"run":0,"category":2,"type":[1,940],"secret":["no",0,"model"],"personal":["no",10,"model"],"restricted":"no","targets":["method_input:studio_status#/methods/studio_status/args/properties/new_title"]},
{"run":0,"category":4,"type":[5,920],"secret":["no",10,"model"],"personal":["no",10,"model"],"restricted":"no","targets":["method_input:studio_status#/methods/studio_status/args/properties/notebook_id"]},
{"run":0,"secret":["no",30,"contents"],"personal":["no",80,"contents"],"restricted":"yes","reasons":[0],"targets":["method_input:tag#/methods/tag/args"]},
{"run":0,"category":0,"type":[0,940],"secret":["no",0,"model"],"personal":["no",10,"model"],"restricted":"no","targets":["method_input:tag#/methods/tag/args/properties/action"]},
{"run":0,"category":0,"secret":["no",0,"schema"],"personal":["no",0,"schema"],"restricted":"no","targets":["method_input:tag#/methods/tag/args/properties/all"]},
{"run":0,"category":0,"type":[0,990],"secret":["no",0,"model"],"personal":["no",0,"model"],"restricted":"no","targets":["method_input:tag#/methods/tag/args/properties/artifact_type"]},
{"run":0,"category":1,"secret":["no",0,"schema"],"personal":["no",0,"schema"],"restricted":"no","targets":["method_input:tag#/methods/tag/args/properties/confirm"]},
{"run":0,"category":2,"secret":["no",20,"model"],"personal":["no",70,"model"],"restricted":"no","targets":["method_input:tag#/methods/tag/args/properties/content"]},
{"run":0,"category":2,"secret":["no",0,"model"],"personal":["no",10,"model"],"restricted":"no","targets":["method_input:tag#/methods/tag/args/properties/emoji"]},
{"run":0,"category":3,"type":[2,990],"secret":["no",10,"model"],"personal":["no",10,"model"],"restricted":"no","targets":["method_input:tag#/methods/tag/args/properties/file_path"]},
{"run":0,"category":4,"type":[3,1000],"secret":["no",40,"model"],"personal":["no",20,"model"],"restricted":"no","targets":["method_input:tag#/methods/tag/args/properties/input_url"]},
{"run":0,"category":4,"secret":["no",10,"model"],"personal":["no",10,"model"],"restricted":"no","targets":["method_input:tag#/methods/tag/args/properties/label_id"]},
{"run":0,"category":4,"type":[4,810],"secret":["no",10,"model"],"personal":["no",50,"model"],"restricted":"no","targets":["method_input:tag#/methods/tag/args/properties/name"]},
{"run":0,"category":4,"type":[4,850],"secret":["no",0,"model"],"personal":["no",40,"model"],"restricted":"no","targets":["method_input:tag#/methods/tag/args/properties/new_name"]},
{"run":0,"category":4,"type":[5,910],"secret":["no",10,"model"],"personal":["no",10,"model"],"restricted":"no","targets":["method_input:tag#/methods/tag/args/properties/note_id"]},
{"run":0,"category":4,"type":[5,900],"secret":["no",20,"model"],"personal":["no",10,"model"],"restricted":"no","targets":["method_input:tag#/methods/tag/args/properties/notebook_id"]},
{"run":0,"category":4,"type":[4,820],"secret":["no",10,"model"],"personal":["no",20,"model"],"restricted":"no","targets":["method_input:tag#/methods/tag/args/properties/notebook_names"]},
{"run":0,"category":4,"type":[4,860],"secret":["no",10,"model"],"personal":["no",10,"model"],"restricted":"no","targets":["method_input:tag#/methods/tag/args/properties/pipeline_name"]},
{"run":0,"category":5,"type":[6,940],"secret":["no",10,"model"],"personal":["no",100,"model"],"restricted":"yes","reasons":[0],"targets":["method_input:tag#/methods/tag/args/properties/query"]},
{"run":0,"category":4,"type":[5,830],"secret":["no",10,"model"],"personal":["no",20,"model"],"restricted":"no","targets":["method_input:tag#/methods/tag/args/properties/source_id"]},
{"run":0,"category":4,"type":[3,1000],"secret":["no",20,"model"],"personal":["no",30,"model"],"restricted":"no","targets":["method_input:tag#/methods/tag/args/properties/source_url"]},
{"run":0,"category":0,"type":[7,980],"secret":["no",0,"model"],"personal":["no",40,"model"],"restricted":"no","targets":["method_input:tag#/methods/tag/args/properties/tags"]},
{"run":0,"category":2,"type":[1,970],"secret":["no",0,"model"],"personal":["no",50,"model"],"restricted":"no","targets":["method_input:tag#/methods/tag/args/properties/title"]},
{"run":0,"category":2,"type":[1,780],"secret":["no",0,"model"],"personal":["no",20,"model"],"restricted":"no","targets":["method_input:tag#/methods/tag/args/properties/titles"]},
{"run":0,"category":0,"secret":["no",0,"schema"],"personal":["no",0,"schema"],"restricted":"no","targets":["method_input:tag#/methods/tag/args/properties/unlabeled_only"]},
{"run":0,"secret":["no",60,"contents"],"personal":["no",40,"contents"],"restricted":"no","targets":["method_result:batch#/methods/batch/returns"]},
{"run":0,"secret":["no",20,"schema"],"personal":["no",30,"schema"],"restricted":"no","targets":["method_result:batch#/methods/batch/returns/additionalProperties"]},
{"run":0,"category":2,"type":[13,770],"secret":["no",20,"model"],"personal":["no",30,"model"],"restricted":"no","targets":["method_result:batch#/methods/batch/returns/properties/diagnostic"]},
{"run":0,"category":2,"secret":["no",30,"model"],"personal":["no",30,"model"],"restricted":"no","targets":["method_result:batch#/methods/batch/returns/properties/message"]},
{"run":0,"category":0,"type":[0,920],"secret":["no",0,"model"],"personal":["no",10,"model"],"restricted":"no","targets":["method_result:batch#/methods/batch/returns/properties/output_format"]},
{"run":0,"category":0,"secret":["no",0,"model"],"personal":["no",10,"model"],"restricted":"no","targets":["method_result:batch#/methods/batch/returns/properties/status"]},
{"run":0,"secret":["no",40,"contents"],"personal":["no",50,"contents"],"restricted":"no","targets":["method_result:chat_configure#/methods/chat_configure/returns"]},
{"run":0,"secret":["no",30,"schema"],"personal":["no",40,"schema"],"restricted":"no","targets":["method_result:chat_configure#/methods/chat_configure/returns/additionalProperties"]},
{"run":0,"category":2,"secret":["no",30,"model"],"personal":["no",30,"model"],"restricted":"no","targets":["method_result:chat_configure#/methods/chat_configure/returns/properties/diagnostic"]},
{"run":0,"category":2,"type":[1,810],"secret":["no",40,"model"],"personal":["no",30,"model"],"restricted":"no","targets":["method_result:chat_configure#/methods/chat_configure/returns/properties/message"]},
{"run":0,"category":0,"type":[0,900],"secret":["no",0,"model"],"personal":["no",10,"model"],"restricted":"no","targets":["method_result:chat_configure#/methods/chat_configure/returns/properties/output_format"]},
{"run":0,"category":0,"secret":["no",0,"model"],"personal":["no",10,"model"],"restricted":"no","targets":["method_result:chat_configure#/methods/chat_configure/returns/properties/status"]},
{"run":0,"secret":["no",70,"contents"],"personal":["no",80,"contents"],"restricted":"no","targets":["method_result:chat_export#/methods/chat_export/returns"]},
{"run":0,"secret":["no",30,"schema"],"personal":["no",80,"schema"],"restricted":"no","targets":["method_result:chat_export#/methods/chat_export/returns/additionalProperties"]},
{"run":0,"category":2,"type":[13,750],"secret":["no",20,"model"],"personal":["no",40,"model"],"restricted":"no","targets":["method_result:chat_export#/methods/chat_export/returns/properties/diagnostic"]},
{"run":0,"category":2,"type":[1,730],"secret":["no",50,"model"],"personal":["no",80,"model"],"restricted":"no","targets":["method_result:chat_export#/methods/chat_export/returns/properties/message"]},
{"run":0,"category":0,"type":[0,910],"secret":["no",0,"model"],"personal":["no",10,"model"],"restricted":"no","targets":["method_result:chat_export#/methods/chat_export/returns/properties/output_format"]},
{"run":0,"category":0,"secret":["no",0,"model"],"personal":["no",10,"model"],"restricted":"no","targets":["method_result:chat_export#/methods/chat_export/returns/properties/status"]},
{"run":0,"secret":["unresolved",60,"contents"],"personal":["unresolved",130,"contents"],"restricted":"unresolved","targets":["method_result:chat_get#/methods/chat_get/returns"]},
{"run":0,"category":4,"type":[9,820],"secret":["no",30,"model"],"personal":["no",30,"model"],"restricted":"no","targets":["method_result:chat_get#/methods/chat_get/returns/properties/conversation_id"]},
{"run":0,"category":4,"type":[5,940],"secret":["no",20,"model"],"personal":["no",10,"model"],"restricted":"no","targets":["method_result:chat_get#/methods/chat_get/returns/properties/notebook_id"]},
{"run":0,"category":2,"type":[1,940],"secret":["no",0,"model"],"personal":["no",20,"model"],"restricted":"no","targets":["method_result:chat_get#/methods/chat_get/returns/properties/notebook_title"]},
{"run":0,"secret":["unresolved",50,"contents"],"personal":["unresolved",340,"contents"],"restricted":"unresolved","targets":["method_result:chat_get#/methods/chat_get/returns/properties/transcript"]},
{"run":0,"secret":["no",70,"model"],"personal":["no",220,"model"],"restricted":"unresolved","targets":["method_result:chat_get#/methods/chat_get/returns/properties/transcript/items"]},
{"run":0,"category":10,"type":[14,1000],"secret":["no",0,"model"],"personal":["no",0,"model"],"restricted":"no","targets":["method_result:chat_get#/methods/chat_get/returns/properties/turn_count"]},
{"run":0,"secret":["no",40,"contents"],"personal":["no",110,"contents"],"restricted":"no","targets":["method_result:chat_list#/methods/chat_list/returns"]},
{"run":0,"secret":["no",60,"contents"],"personal":["no",70,"contents"],"restricted":"no","targets":["method_result:chat_list#/methods/chat_list/returns/$defs/ChatSession"]},
{"run":0,"category":4,"type":[9,830],"secret":["no",40,"model"],"personal":["no",20,"model"],"restricted":"no","targets":["method_result:chat_list#/methods/chat_list/returns/$defs/ChatSession/properties/conversation_id"]},
{"run":0,"category":0,"secret":["no",0,"schema"],"personal":["no",10,"schema"],"restricted":"no","targets":["method_result:chat_list#/methods/chat_list/returns/$defs/ChatSession/properties/is_active"]},
{"run":0,"category":2,"secret":["no",10,"model"],"personal":["no",80,"model"],"restricted":"no","targets":["method_result:chat_list#/methods/chat_list/returns/$defs/ChatSession/properties/preview"]},
{"run":0,"category":10,"type":[14,1000],"secret":["no",0,"model"],"personal":["no",10,"model"],"restricted":"no","targets":["method_result:chat_list#/methods/chat_list/returns/$defs/ChatSession/properties/turn_count"]},
{"run":0,"category":4,"type":[5,920],"secret":["no",10,"model"],"personal":["no",20,"model"],"restricted":"no","targets":["method_result:chat_list#/methods/chat_list/returns/properties/notebook_id"]},
{"run":0,"category":2,"type":[1,910],"secret":["no",0,"model"],"personal":["no",30,"model"],"restricted":"no","targets":["method_result:chat_list#/methods/chat_list/returns/properties/notebook_title"]},
{"run":0,"secret":["no",120,"contents"],"personal":["no",110,"contents"],"restricted":"no","targets":["method_result:chat_list#/methods/chat_list/returns/properties/sessions"]},
{"run":0,"secret":["no",50,"contents"],"personal":["no",100,"contents"],"restricted":"no","targets":["method_result:chat_list#/methods/chat_list/returns/properties/sessions/items"]},
{"run":0,"secret":["no",40,"contents"],"personal":["no",40,"contents"],"restricted":"no","targets":["method_result:cross_notebook_query#/methods/cross_notebook_query/returns"]},
{"run":0,"secret":["no",10,"schema"],"personal":["no",40,"schema"],"restricted":"no","targets":["method_result:cross_notebook_query#/methods/cross_notebook_query/returns/additionalProperties"]},
{"run":0,"category":2,"type":[13,780],"secret":["no",30,"model"],"personal":["no",40,"model"],"restricted":"no","targets":["method_result:cross_notebook_query#/methods/cross_notebook_query/returns/properties/diagnostic"]},
{"run":0,"category":2,"secret":["no",20,"model"],"personal":["no",20,"model"],"restricted":"no","targets":["method_result:cross_notebook_query#/methods/cross_notebook_query/returns/properties/message"]},
{"run":0,"category":0,"type":[0,880],"secret":["no",0,"model"],"personal":["no",10,"model"],"restricted":"no","targets":["method_result:cross_notebook_query#/methods/cross_notebook_query/returns/properties/output_format"]},
{"run":0,"category":0,"secret":["no",0,"model"],"personal":["no",0,"model"],"restricted":"no","targets":["method_result:cross_notebook_query#/methods/cross_notebook_query/returns/properties/status"]},
{"run":0,"secret":["no",100,"contents"],"personal":["no",50,"contents"],"restricted":"no","targets":["method_result:download_all_artifacts#/methods/download_all_artifacts/returns"]},
{"run":0,"secret":["no",40,"contents"],"personal":["no",10,"contents"],"restricted":"no","targets":["method_result:download_all_artifacts#/methods/download_all_artifacts/returns/$defs/DownloadItem"]},
{"run":0,"category":4,"secret":["no",10,"model"],"personal":["no",10,"model"],"restricted":"no","targets":["method_result:download_all_artifacts#/methods/download_all_artifacts/returns/$defs/DownloadItem/properties/artifact_id"]},
{"run":0,"category":0,"type":[0,1000],"secret":["no",0,"model"],"personal":["no",10,"model"],"restricted":"no","targets":["method_result:download_all_artifacts#/methods/download_all_artifacts/returns/$defs/DownloadItem/properties/artifact_type"]},
{"run":0,"category":2,"type":[13,820],"secret":["no",10,"model"],"personal":["no",10,"model"],"restricted":"no","targets":["method_result:download_all_artifacts#/methods/download_all_artifacts/returns/$defs/DownloadItem/properties/error"]},
{"run":0,"category":3,"type":[2,880],"secret":["no",10,"model"],"personal":["no",10,"model"],"restricted":"no","targets":["method_result:download_all_artifacts#/methods/download_all_artifacts/returns/$defs/DownloadItem/properties/path"]},
{"run":0,"category":0,"secret":["no",0,"schema"],"personal":["no",0,"schema"],"restricted":"no","targets":["method_result:download_all_artifacts#/methods/download_all_artifacts/returns/$defs/DownloadItem/properties/success"]},
{"run":0,"category":2,"type":[1,990],"secret":["no",0,"model"],"personal":["no",20,"model"],"restricted":"no","targets":["method_result:download_all_artifacts#/methods/download_all_artifacts/returns/$defs/DownloadItem/properties/title"]},
{"run":0,"secret":["no",30,"contents"],"personal":["no",20,"contents"],"restricted":"no","targets":["method_result:download_all_artifacts#/methods/download_all_artifacts/returns/$defs/NotebookSweepItem"]},
{"run":0,"category":10,"type":[14,1000],"secret":["no",0,"model"],"personal":["no",0,"model"],"restricted":"no","targets":["method_result:download_all_artifacts#/methods/download_all_artifacts/returns/$defs/NotebookSweepItem/properties/downloaded"]},
{"run":0,"category":2,"type":[13,870],"secret":["no",40,"model"],"personal":["no",10,"model"],"restricted":"no","targets":["method_result:download_all_artifacts#/methods/download_all_artifacts/returns/$defs/NotebookSweepItem/properties/error"]},
{"run":0,"category":10,"type":[14,1000],"secret":["no",0,"model"],"personal":["no",0,"model"],"restricted":"no","targets":["method_result:download_all_artifacts#/methods/download_all_artifacts/returns/$defs/NotebookSweepItem/properties/failed"]},
{"run":0,"category":4,"type":[5,880],"secret":["no",10,"model"],"personal":["no",10,"model"],"restricted":"no","targets":["method_result:download_all_artifacts#/methods/download_all_artifacts/returns/$defs/NotebookSweepItem/properties/notebook_id"]},
{"run":0,"category":2,"type":[1,930],"secret":["no",0,"model"],"personal":["no",30,"model"],"restricted":"no","targets":["method_result:download_all_artifacts#/methods/download_all_artifacts/returns/$defs/NotebookSweepItem/properties/notebook_title"]},
{"run":0,"category":3,"type":[2,990],"secret":["no",10,"model"],"personal":["no",10,"model"],"restricted":"no","targets":["method_result:download_all_artifacts#/methods/download_all_artifacts/returns/$defs/NotebookSweepItem/properties/output_dir"]},
{"run":0,"category":10,"type":[14,1000],"secret":["no",0,"model"],"personal":["no",0,"model"],"restricted":"no","targets":["method_result:download_all_artifacts#/methods/download_all_artifacts/returns/$defs/NotebookSweepItem/properties/skipped"]},
{"run":0,"secret":["no",20,"contents"],"personal":["no",10,"contents"],"restricted":"no","targets":["method_result:download_all_artifacts#/methods/download_all_artifacts/returns/$defs/SkippedArtifact"]},
{"run":0,"category":4,"secret":["no",10,"model"],"personal":["no",0,"model"],"restricted":"no","targets":["method_result:download_all_artifacts#/methods/download_all_artifacts/returns/$defs/SkippedArtifact/properties/artifact_id"]},
{"run":0,"category":0,"type":[0,1000],"secret":["no",0,"model"],"personal":["no",0,"model"],"restricted":"no","targets":["method_result:download_all_artifacts#/methods/download_all_artifacts/returns/$defs/SkippedArtifact/properties/artifact_type"]},
{"run":0,"category":2,"type":[13,1000],"secret":["no",10,"model"],"personal":["no",20,"model"],"restricted":"no","targets":["method_result:download_all_artifacts#/methods/download_all_artifacts/returns/$defs/SkippedArtifact/properties/reason"]},
{"run":0,"category":2,"type":[1,990],"secret":["no",0,"model"],"personal":["no",30,"model"],"restricted":"no","targets":["method_result:download_all_artifacts#/methods/download_all_artifacts/returns/$defs/SkippedArtifact/properties/title"]},
{"run":0,"category":10,"type":[14,1000],"secret":["no",0,"model"],"personal":["no",0,"model"],"restricted":"no","targets":["method_result:download_all_artifacts#/methods/download_all_artifacts/returns/properties/downloaded"]},
{"run":0,"category":10,"type":[14,1000],"secret":["no",0,"model"],"personal":["no",0,"model"],"restricted":"no","targets":["method_result:download_all_artifacts#/methods/download_all_artifacts/returns/properties/errored_notebooks"]},
{"run":0,"category":10,"type":[14,1000],"secret":["no",0,"model"],"personal":["no",0,"model"],"restricted":"no","targets":["method_result:download_all_artifacts#/methods/download_all_artifacts/returns/properties/failed"]},
{"run":0,"secret":["no",70,"contents"],"personal":["no",20,"contents"],"restricted":"no","targets":["method_result:download_all_artifacts#/methods/download_all_artifacts/returns/properties/items"]},
{"run":0,"secret":["no",100,"contents"],"personal":["no",20,"contents"],"restricted":"no","targets":["method_result:download_all_artifacts#/methods/download_all_artifacts/returns/properties/items/items"]},
{"run":0,"category":4,"type":[5,880],"secret":["no",10,"model"],"personal":["no",10,"model"],"restricted":"no","targets":["method_result:download_all_artifacts#/methods/download_all_artifacts/returns/properties/notebook_id"]},
{"run":0,"category":2,"type":[1,900],"secret":["no",0,"model"],"personal":["no",10,"model"],"restricted":"no","targets":["method_result:download_all_artifacts#/methods/download_all_artifacts/returns/properties/notebook_title"]},
{"run":0,"secret":["no",30,"contents"],"personal":["no",60,"contents"],"restricted":"no","targets":["method_result:download_all_artifacts#/methods/download_all_artifacts/returns/properties/notebooks"]},
{"run":0,"secret":["no",50,"contents"],"personal":["no",50,"contents"],"restricted":"no","targets":["method_result:download_all_artifacts#/methods/download_all_artifacts/returns/properties/notebooks/items"]},
{"run":0,"category":3,"type":[2,990],"secret":["no",10,"model"],"personal":["no",10,"model"],"restricted":"no","targets":["method_result:download_all_artifacts#/methods/download_all_artifacts/returns/properties/output_dir"]},
{"run":0,"secret":["no",10,"contents"],"personal":["no",10,"contents"],"restricted":"no","targets":["method_result:download_all_artifacts#/methods/download_all_artifacts/returns/properties/skipped"]},
{"run":0,"secret":["no",20,"contents"],"personal":["no",10,"contents"],"restricted":"no","targets":["method_result:download_all_artifacts#/methods/download_all_artifacts/returns/properties/skipped/items"]},
{"run":0,"category":10,"type":[14,1000],"secret":["no",0,"model"],"personal":["no",0,"model"],"restricted":"no","targets":["method_result:download_all_artifacts#/methods/download_all_artifacts/returns/properties/total_artifacts"]},
{"run":0,"category":10,"type":[14,1000],"secret":["no",0,"model"],"personal":["no",10,"model"],"restricted":"no","targets":["method_result:download_all_artifacts#/methods/download_all_artifacts/returns/properties/total_notebooks"]},
{"run":0,"secret":["no",80,"contents"],"personal":["no",30,"contents"],"restricted":"no","targets":["method_result:download_artifact#/methods/download_artifact/returns"]},
{"run":0,"secret":["no",30,"schema"],"personal":["no",30,"schema"],"restricted":"no","targets":["method_result:download_artifact#/methods/download_artifact/returns/additionalProperties"]},
{"run":0,"category":2,"type":[13,740],"secret":["no",30,"model"],"personal":["no",20,"model"],"restricted":"no","targets":["method_result:download_artifact#/methods/download_artifact/returns/properties/diagnostic"]},
{"run":0,"category":2,"secret":["no",30,"model"],"personal":["no",20,"model"],"restricted":"no","targets":["method_result:download_artifact#/methods/download_artifact/returns/properties/message"]},
{"run":0,"category":0,"type":[0,880],"secret":["no",0,"model"],"personal":["no",0,"model"],"restricted":"no","targets":["method_result:download_artifact#/methods/download_artifact/returns/properties/output_format"]},
{"run":0,"category":0,"secret":["no",0,"model"],"personal":["no",0,"model"],"restricted":"no","targets":["method_result:download_artifact#/methods/download_artifact/returns/properties/status"]},
{"run":0,"secret":["no",120,"contents"],"personal":["no",50,"contents"],"restricted":"no","targets":["method_result:export_artifact#/methods/export_artifact/returns"]},
{"run":0,"category":4,"secret":["no",20,"model"],"personal":["no",10,"model"],"restricted":"no","targets":["method_result:export_artifact#/methods/export_artifact/returns/properties/artifact_id"]},
{"run":0,"category":0,"type":[0,1000],"secret":["no",0,"model"],"personal":["no",10,"model"],"restricted":"no","targets":["method_result:export_artifact#/methods/export_artifact/returns/properties/export_type"]},
{"run":0,"category":2,"secret":["no",20,"model"],"personal":["no",20,"model"],"restricted":"no","targets":["method_result:export_artifact#/methods/export_artifact/returns/properties/message"]},
{"run":0,"category":4,"type":[5,910],"secret":["no",10,"model"],"personal":["no",20,"model"],"restricted":"no","targets":["method_result:export_artifact#/methods/export_artifact/returns/properties/notebook_id"]},
{"run":0,"category":0,"secret":["no",0,"model"],"personal":["no",0,"model"],"restricted":"no","targets":["method_result:export_artifact#/methods/export_artifact/returns/properties/status"]},
{"run":0,"category":4,"type":[3,950],"secret":["no",320,"panel"],"personal":["no",10,"panel"],"restricted":"no","targets":["method_result:export_artifact#/methods/export_artifact/returns/properties/url"]},
{"run":0,"secret":["no",40,"contents"],"personal":["no",50,"contents"],"restricted":"no","targets":["method_result:get_health#/methods/get_health/returns"]},
{"run":0,"secret":["no",10,"schema"],"personal":["no",10,"schema"],"restricted":"no","targets":["method_result:get_health#/methods/get_health/returns/additionalProperties"]},
{"run":0,"category":0,"type":[0,800],"secret":["no",10,"model"],"personal":["no",30,"model"],"restricted":"no","targets":["method_result:get_health#/methods/get_health/returns/properties/auth_status"]},
{"run":0,"category":11,"secret":["no",10,"schema"],"personal":["no",120,"schema"],"restricted":"no","targets":["method_result:get_health#/methods/get_health/returns/properties/authenticated"]},
{"run":0,"category":2,"type":[13,880],"secret":["no",40,"model"],"personal":["no",40,"model"],"restricted":"no","targets":["method_result:get_health#/methods/get_health/returns/properties/diagnostic"]},
{"run":0,"category":2,"secret":["no",20,"model"],"personal":["no",30,"model"],"restricted":"no","targets":["method_result:get_health#/methods/get_health/returns/properties/hint"]},
{"run":0,"category":10,"type":[14,1000],"secret":["no",0,"model"],"personal":["no",30,"model"],"restricted":"no","targets":["method_result:get_health#/methods/get_health/returns/properties/notebook_count"]},
{"run":0,"category":4,"secret":["no",10,"model"],"personal":["no",10,"model"],"restricted":"no","targets":["method_result:get_health#/methods/get_health/returns/properties/provider"]},
{"run":0,"secret":["no",20,"contents"],"personal":["no",20,"contents"],"restricted":"no","targets":["method_result:label#/methods/label/returns"]},
{"run":0,"secret":["no",10,"contents"],"personal":["no",50,"contents"],"restricted":"no","targets":["method_result:label#/methods/label/returns/$defs/Label"]},
{"run":0,"category":2,"type":[1,790],"secret":["no",0,"model"],"personal":["no",10,"model"],"restricted":"no","targets":["method_result:label#/methods/label/returns/$defs/Label/properties/emoji"]},
{"run":0,"category":4,"secret":["no",10,"model"],"personal":["no",10,"model"],"restricted":"no","targets":["method_result:label#/methods/label/returns/$defs/Label/properties/id"]},
{"run":0,"category":2,"secret":["no",0,"model"],"personal":["no",30,"model"],"restricted":"no","targets":["method_result:label#/methods/label/returns/$defs/Label/properties/name"]},
{"run":0,"category":4,"type":[5,850],"secret":["no",10,"contents"],"personal":["no",20,"contents"],"restricted":"no","targets":["method_result:label#/methods/label/returns/$defs/Label/properties/source_ids"]},
{"run":0,"category":4,"type":[5,790],"secret":["no",10,"model"],"personal":["no",10,"model"],"restricted":"no","targets":["method_result:label#/methods/label/returns/$defs/Label/properties/source_ids/items"]},
{"run":0,"category":10,"type":[14,1000],"secret":["no",0,"model"],"personal":["no",0,"model"],"restricted":"no","targets":["method_result:label#/methods/label/returns/properties/count"]},
{"run":0,"category":4,"type":[5,850],"secret":["no",10,"contents"],"personal":["no",10,"contents"],"restricted":"no","targets":["method_result:label#/methods/label/returns/properties/deleted_label_ids"]},
{"run":0,"category":4,"type":[5,700],"secret":["no",10,"model"],"personal":["no",10,"model"],"restricted":"no","targets":["method_result:label#/methods/label/returns/properties/deleted_label_ids/items"]},
{"run":0,"category":4,"type":[5,870],"secret":["no",10,"model"],"personal":["no",10,"model"],"restricted":"no","targets":["method_result:label#/methods/label/returns/properties/label_id"]},
{"run":0,"secret":["no",10,"contents"],"personal":["no",30,"contents"],"restricted":"no","targets":["method_result:label#/methods/label/returns/properties/labels"]},
{"run":0,"secret":["no",10,"contents"],"personal":["no",30,"contents"],"restricted":"no","targets":["method_result:label#/methods/label/returns/properties/labels/items"]},
{"run":0,"category":2,"secret":["no",10,"model"],"personal":["no",10,"model"],"restricted":"no","targets":["method_result:label#/methods/label/returns/properties/message"]},
{"run":0,"category":4,"type":[5,880],"secret":["no",10,"model"],"personal":["no",10,"model"],"restricted":"no","targets":["method_result:label#/methods/label/returns/properties/notebook_id"]},
{"run":0,"category":0,"secret":["no",0,"model"],"personal":["no",10,"model"],"restricted":"no","targets":["method_result:label#/methods/label/returns/properties/status"]},
{"run":0,"secret":["no",40,"contents"],"personal":["no",50,"contents"],"restricted":"no","targets":["method_result:note#/methods/note/returns"]},
{"run":0,"secret":["no",30,"contents"],"personal":["no",40,"contents"],"restricted":"no","targets":["method_result:note#/methods/note/returns/$defs/Note"]},
{"run":0,"category":4,"secret":["no",10,"model"],"personal":["no",10,"model"],"restricted":"no","targets":["method_result:note#/methods/note/returns/$defs/Note/properties/id"]},
{"run":0,"category":2,"secret":["no",10,"model"],"personal":["no",30,"model"],"restricted":"no","targets":["method_result:note#/methods/note/returns/$defs/Note/properties/preview"]},
{"run":0,"category":2,"type":[1,990],"secret":["no",0,"model"],"personal":["no",30,"model"],"restricted":"no","targets":["method_result:note#/methods/note/returns/$defs/Note/properties/title"]},
{"run":0,"category":10,"type":[14,1000],"secret":["no",0,"model"],"personal":["no",0,"model"],"restricted":"no","targets":["method_result:note#/methods/note/returns/properties/count"]},
{"run":0,"category":2,"type":[13,720],"secret":["no",20,"model"],"personal":["no",20,"model"],"restricted":"no","targets":["method_result:note#/methods/note/returns/properties/diagnostic"]},
{"run":0,"category":2,"secret":["no",20,"model"],"personal":["no",30,"model"],"restricted":"no","targets":["method_result:note#/methods/note/returns/properties/message"]},
{"run":0,"category":4,"type":[5,930],"secret":["no",10,"model"],"personal":["no",10,"model"],"restricted":"no","targets":["method_result:note#/methods/note/returns/properties/notebook_id"]},
{"run":0,"secret":["no",30,"contents"],"personal":["no",80,"contents"],"restricted":"no","targets":["method_result:note#/methods/note/returns/properties/notes"]},
{"run":0,"secret":["no",30,"contents"],"personal":["no",50,"contents"],"restricted":"no","targets":["method_result:note#/methods/note/returns/properties/notes/items"]},
{"run":0,"category":0,"type":[0,900],"secret":["no",0,"model"],"personal":["no",10,"model"],"restricted":"no","targets":["method_result:note#/methods/note/returns/properties/output_format"]},
{"run":0,"category":0,"secret":["no",0,"model"],"personal":["no",10,"model"],"restricted":"no","targets":["method_result:note#/methods/note/returns/properties/status"]},
{"run":0,"secret":["no",70,"contents"],"personal":["no",40,"contents"],"restricted":"no","targets":["method_result:notebook_create#/methods/notebook_create/returns"]},
{"run":0,"category":2,"type":[1,750],"secret":["no",10,"model"],"personal":["no",10,"model"],"restricted":"no","targets":["method_result:notebook_create#/methods/notebook_create/returns/properties/message"]},
{"run":0,"category":4,"type":[5,920],"secret":["no",10,"model"],"personal":["no",10,"model"],"restricted":"no","targets":["method_result:notebook_create#/methods/notebook_create/returns/properties/notebook_id"]},
{"run":0,"category":2,"type":[1,970],"secret":["no",0,"model"],"personal":["no",10,"model"],"restricted":"no","targets":["method_result:notebook_create#/methods/notebook_create/returns/properties/title"]},
{"run":0,"category":4,"type":[3,1000],"secret":["no",60,"model"],"personal":["no",10,"model"],"restricted":"no","targets":["method_result:notebook_create#/methods/notebook_create/returns/properties/url"]},
{"run":0,"secret":["no",30,"contents"],"personal":["no",50,"contents"],"restricted":"no","targets":["method_result:notebook_delete#/methods/notebook_delete/returns"]},
{"run":0,"category":2,"type":[1,800],"secret":["no",10,"model"],"personal":["no",10,"model"],"restricted":"no","targets":["method_result:notebook_delete#/methods/notebook_delete/returns/properties/message"]},
{"run":0,"secret":["no",50,"contents"],"personal":["no",50,"contents"],"restricted":"yes","reasons":[0],"targets":["method_result:notebook_describe#/methods/notebook_describe/returns"]},
{"run":0,"secret":["no",0,"contents"],"personal":["no",20,"contents"],"restricted":"yes","reasons":[0],"targets":["method_result:notebook_describe#/methods/notebook_describe/returns/$defs/SuggestedTopic"]},
{"run":0,"category":6,"type":[8,950],"secret":["no",10,"model"],"personal":["no",40,"model"],"restricted":"yes","reasons":[0],"targets":["method_result:notebook_describe#/methods/notebook_describe/returns/$defs/SuggestedTopic/properties/prompt"]},
{"run":0,"category":2,"type":[1,830],"secret":["no",0,"model"],"personal":["no",40,"model"],"restricted":"no","targets":["method_result:notebook_describe#/methods/notebook_describe/returns/$defs/SuggestedTopic/properties/question"]},
{"run":0,"category":0,"type":[7,800],"secret":["no",0,"contents"],"personal":["no",20,"contents"],"restricted":"yes","reasons":[0],"targets":["method_result:notebook_describe#/methods/notebook_describe/returns/properties/suggested_topics"]},
{"run":0,"secret":["no",0,"contents"],"personal":["no",20,"contents"],"restricted":"yes","reasons":[0],"targets":["method_result:notebook_describe#/methods/notebook_describe/returns/properties/suggested_topics/items"]},
{"run":0,"category":2,"type":[13,990],"secret":["no",0,"model"],"personal":["no",20,"model"],"restricted":"no","targets":["method_result:notebook_describe#/methods/notebook_describe/returns/properties/summary"]},
{"run":0,"secret":["no",50,"contents"],"personal":["no",80,"contents"],"restricted":"no","targets":["method_result:notebook_get#/methods/notebook_get/returns"]},
{"run":0,"secret":["no",30,"contents"],"personal":["no",60,"contents"],"restricted":"no","targets":["method_result:notebook_get#/methods/notebook_get/returns/$defs/NotebookSource"]},
{"run":0,"category":4,"type":[5,770],"secret":["no",10,"model"],"personal":["no",10,"model"],"restricted":"no","targets":["method_result:notebook_get#/methods/notebook_get/returns/$defs/NotebookSource/properties/id"]},
{"run":0,"category":2,"type":[1,980],"secret":["no",0,"model"],"personal":["no",30,"model"],"restricted":"no","targets":["method_result:notebook_get#/methods/notebook_get/returns/$defs/NotebookSource/properties/title"]},
{"run":0,"category":2,"type":[1,860],"secret":["no",0,"model"],"personal":["no",10,"model"],"restricted":"no","targets":["method_result:notebook_get#/methods/notebook_get/returns/properties/emoji"]},
{"run":0,"category":4,"type":[5,860],"secret":["no",10,"model"],"personal":["no",10,"model"],"restricted":"no","targets":["method_result:notebook_get#/methods/notebook_get/returns/properties/notebook_id"]},
{"run":0,"category":10,"type":[14,1000],"secret":["no",0,"model"],"personal":["no",0,"model"],"restricted":"no","targets":["method_result:notebook_get#/methods/notebook_get/returns/properties/source_count"]},
{"run":0,"secret":["no",10,"contents"],"personal":["no",30,"contents"],"restricted":"no","targets":["method_result:notebook_get#/methods/notebook_get/returns/properties/sources"]},
{"run":0,"secret":["no",30,"contents"],"personal":["no",50,"contents"],"restricted":"no","targets":["method_result:notebook_get#/methods/notebook_get/returns/properties/sources/items"]},
{"run":0,"category":2,"type":[1,980],"secret":["no",0,"model"],"personal":["no",10,"model"],"restricted":"no","targets":["method_result:notebook_get#/methods/notebook_get/returns/properties/title"]},
{"run":0,"category":4,"type":[3,1000],"secret":["no",50,"model"],"personal":["no",10,"model"],"restricted":"no","targets":["method_result:notebook_get#/methods/notebook_get/returns/properties/url"]},
{"run":0,"secret":["no",30,"contents"],"personal":["no",100,"contents"],"restricted":"no","targets":["method_result:notebook_list#/methods/notebook_list/returns"]},
{"run":0,"secret":["no",10,"contents"],"personal":["no",40,"contents"],"restricted":"no","targets":["method_result:notebook_list#/methods/notebook_list/returns/$defs/NotebookSummary"]},
{"run":0,"category":8,"type":[15,990],"secret":["no",0,"model"],"personal":["no",0,"model"],"restricted":"no","targets":["method_result:notebook_list#/methods/notebook_list/returns/$defs/NotebookSummary/properties/created_at"]},
{"run":0,"category":4,"type":[5,770],"secret":["no",10,"model"],"personal":["no",0,"model"],"restricted":"no","targets":["method_result:notebook_list#/methods/notebook_list/returns/$defs/NotebookSummary/properties/id"]},
{"run":0,"category":10,"type":[14,1000],"secret":["no",0,"model"],"personal":["no",0,"model"],"restricted":"no","targets":["method_result:notebook_list#/methods/notebook_list/returns/$defs/NotebookSummary/properties/source_count"]},
{"run":0,"category":2,"type":[1,970],"secret":["no",0,"model"],"personal":["no",20,"model"],"restricted":"no","targets":["method_result:notebook_list#/methods/notebook_list/returns/$defs/NotebookSummary/properties/title"]},
{"run":0,"category":8,"type":[15,1000],"secret":["no",0,"model"],"personal":["no",0,"model"],"restricted":"no","targets":["method_result:notebook_list#/methods/notebook_list/returns/$defs/NotebookSummary/properties/updated_at"]},
{"run":0,"secret":["no",20,"contents"],"personal":["no",40,"contents"],"restricted":"no","targets":["method_result:notebook_list#/methods/notebook_list/returns/properties/notebooks"]},
{"run":0,"secret":["no",10,"contents"],"personal":["no",20,"contents"],"restricted":"no","targets":["method_result:notebook_list#/methods/notebook_list/returns/properties/notebooks/items"]},
{"run":0,"secret":["unresolved",30,"contents"],"personal":["unresolved",70,"contents"],"restricted":"unresolved","targets":["method_result:notebook_query#/methods/notebook_query/returns"]},
{"run":0,"category":2,"secret":["no",20,"model"],"personal":["no",50,"model"],"restricted":"no","targets":["method_result:notebook_query#/methods/notebook_query/returns/properties/answer"]},
{"run":0,"secret":["unresolved",10,"contents"],"personal":["unresolved",70,"contents"],"restricted":"unresolved","targets":["method_result:notebook_query#/methods/notebook_query/returns/properties/citations"]},
{"run":0,"secret":["no",20,"model"],"personal":["no",110,"model"],"restricted":"unresolved","targets":["method_result:notebook_query#/methods/notebook_query/returns/properties/citations/additionalProperties"]},
{"run":0,"category":4,"type":[9,770],"secret":["no",30,"model"],"personal":["no",20,"model"],"restricted":"no","targets":["method_result:notebook_query#/methods/notebook_query/returns/properties/conversation_id"]},
{"run":0,"category":6,"secret":["no",10,"model"],"personal":["no",40,"model"],"restricted":"unresolved","targets":["method_result:notebook_query#/methods/notebook_query/returns/properties/question"]},
{"run":0,"secret":["unresolved",10,"contents"],"personal":["unresolved",40,"contents"],"restricted":"unresolved","targets":["method_result:notebook_query#/methods/notebook_query/returns/properties/references"]},
{"run":0,"secret":["no",30,"model"],"personal":["no",50,"model"],"restricted":"unresolved","targets":["method_result:notebook_query#/methods/notebook_query/returns/properties/references/items"]},
{"run":0,"secret":["unresolved",10,"contents"],"personal":["unresolved",30,"contents"],"restricted":"unresolved","targets":["method_result:notebook_query#/methods/notebook_query/returns/properties/sources_used"]},
{"run":0,"secret":["no",20,"model"],"personal":["no",60,"model"],"restricted":"unresolved","targets":["method_result:notebook_query#/methods/notebook_query/returns/properties/sources_used/items"]},
{"run":0,"secret":["unresolved",150,"contents"],"personal":["unresolved",230,"contents"],"restricted":"unresolved","targets":["method_result:notebook_query_start#/methods/notebook_query_start/returns"]},
{"run":0,"category":8,"type":[15,1000],"secret":["no",0,"model"],"personal":["no",0,"model"],"restricted":"no","targets":["method_result:notebook_query_start#/methods/notebook_query_start/returns/properties/expires_at"]},
{"run":0,"category":4,"type":[5,880],"secret":["no",20,"model"],"personal":["no",10,"model"],"restricted":"no","targets":["method_result:notebook_query_start#/methods/notebook_query_start/returns/properties/notebook_id"]},
{"run":0,"category":4,"secret":["no",30,"model"],"personal":["no",10,"model"],"restricted":"no","targets":["method_result:notebook_query_start#/methods/notebook_query_start/returns/properties/query_id"]},
{"run":0,"secret":["unresolved",40,"contents"],"personal":["unresolved",60,"contents"],"restricted":"unresolved","targets":["method_result:notebook_query_status#/methods/notebook_query_status/returns"]},
{"run":0,"category":2,"type":[13,920],"secret":["no",10,"model"],"personal":["no",10,"model"],"restricted":"no","targets":["method_result:notebook_query_status#/methods/notebook_query_status/returns/$defs/NotebookQueryFailure"]},
{"run":0,"secret":["unresolved",20,"contents"],"personal":["unresolved",20,"contents"],"restricted":"unresolved","targets":["method_result:notebook_query_status#/methods/notebook_query_status/returns/$defs/NotebookQueryOutput"]},
{"run":0,"category":2,"secret":["no",10,"model"],"personal":["no",60,"model"],"restricted":"no","targets":["method_result:notebook_query_status#/methods/notebook_query_status/returns/$defs/NotebookQueryOutput/properties/answer"]},
{"run":0,"secret":["unresolved",10,"contents"],"personal":["unresolved",60,"contents"],"restricted":"unresolved","targets":["method_result:notebook_query_status#/methods/notebook_query_status/returns/$defs/NotebookQueryOutput/properties/citations"]},
{"run":0,"secret":["no",30,"model"],"personal":["no",110,"model"],"restricted":"unresolved","targets":["method_result:notebook_query_status#/methods/notebook_query_status/returns/$defs/NotebookQueryOutput/properties/citations/additionalProperties"]},
{"run":0,"category":4,"type":[9,820],"secret":["no",30,"model"],"personal":["no",10,"model"],"restricted":"no","targets":["method_result:notebook_query_status#/methods/notebook_query_status/returns/$defs/NotebookQueryOutput/properties/conversation_id"]},
{"run":0,"category":6,"secret":["no",10,"model"],"personal":["no",40,"model"],"restricted":"unresolved","targets":["method_result:notebook_query_status#/methods/notebook_query_status/returns/$defs/NotebookQueryOutput/properties/question"]},
{"run":0,"secret":["unresolved",10,"contents"],"personal":["unresolved",50,"contents"],"restricted":"unresolved","targets":["method_result:notebook_query_status#/methods/notebook_query_status/returns/$defs/NotebookQueryOutput/properties/references"]},
{"run":0,"secret":["no",30,"model"],"personal":["no",80,"model"],"restricted":"unresolved","targets":["method_result:notebook_query_status#/methods/notebook_query_status/returns/$defs/NotebookQueryOutput/properties/references/items"]},
{"run":0,"secret":["unresolved",10,"contents"],"personal":["unresolved",30,"contents"],"restricted":"unresolved","targets":["method_result:notebook_query_status#/methods/notebook_query_status/returns/$defs/NotebookQueryOutput/properties/sources_used"]},
{"run":0,"secret":["no",20,"model"],"personal":["no",60,"model"],"restricted":"unresolved","targets":["method_result:notebook_query_status#/methods/notebook_query_status/returns/$defs/NotebookQueryOutput/properties/sources_used/items"]},
{"run":0,"category":0,"secret":["no",0,"model"],"personal":["no",10,"model"],"restricted":"no","targets":["method_result:notebook_query_status#/methods/notebook_query_status/returns/$defs/NotebookQueryState"]},
{"run":0,"category":8,"type":[15,1000],"secret":["no",0,"model"],"personal":["no",0,"model"],"restricted":"no","targets":["method_result:notebook_query_status#/methods/notebook_query_status/returns/properties/expires_at"]},
{"run":0,"secret":["no",10,"contents"],"personal":["no",10,"contents"],"restricted":"no","targets":["method_result:notebook_query_status#/methods/notebook_query_status/returns/properties/failure"]},
{"run":0,"secret":["no",20,"contents"],"personal":["no",30,"contents"],"restricted":"no","targets":["method_result:notebook_query_status#/methods/notebook_query_status/returns/properties/failure/anyOf/0"]},
{"run":0,"category":12,"secret":["no",10,"schema"],"personal":["no",10,"schema"],"restricted":"no","targets":["method_result:notebook_query_status#/methods/notebook_query_status/returns/properties/failure/anyOf/1"]},
{"run":0,"category":4,"type":[5,870],"secret":["no",10,"model"],"personal":["no",10,"model"],"restricted":"no","targets":["method_result:notebook_query_status#/methods/notebook_query_status/returns/properties/notebook_id"]},
{"run":0,"category":4,"secret":["no",30,"model"],"personal":["no",10,"model"],"restricted":"no","targets":["method_result:notebook_query_status#/methods/notebook_query_status/returns/properties/query_id"]},
{"run":0,"secret":["unresolved",20,"contents"],"personal":["unresolved",40,"contents"],"restricted":"unresolved","targets":["method_result:notebook_query_status#/methods/notebook_query_status/returns/properties/result"]},
{"run":0,"secret":["unresolved",20,"contents"],"personal":["unresolved",40,"contents"],"restricted":"unresolved","targets":["method_result:notebook_query_status#/methods/notebook_query_status/returns/properties/result/anyOf/0"]},
{"run":0,"category":12,"secret":["no",10,"schema"],"personal":["no",10,"schema"],"restricted":"no","targets":["method_result:notebook_query_status#/methods/notebook_query_status/returns/properties/result/anyOf/1"]},
{"run":0,"category":0,"secret":["no",10,"contents"],"personal":["no",10,"contents"],"restricted":"no","targets":["method_result:notebook_query_status#/methods/notebook_query_status/returns/properties/state"]},
{"run":0,"secret":["no",30,"contents"],"personal":["no",30,"contents"],"restricted":"no","targets":["method_result:notebook_rename#/methods/notebook_rename/returns"]},
{"run":0,"secret":["no",20,"schema"],"personal":["no",30,"schema"],"restricted":"no","targets":["method_result:notebook_rename#/methods/notebook_rename/returns/additionalProperties"]},
{"run":0,"category":2,"type":[13,740],"secret":["no",20,"model"],"personal":["no",30,"model"],"restricted":"no","targets":["method_result:notebook_rename#/methods/notebook_rename/returns/properties/diagnostic"]},
{"run":0,"category":2,"type":[1,730],"secret":["no",10,"model"],"personal":["no",20,"model"],"restricted":"no","targets":["method_result:notebook_rename#/methods/notebook_rename/returns/properties/message"]},
{"run":0,"category":0,"type":[0,850],"secret":["no",0,"model"],"personal":["no",10,"model"],"restricted":"no","targets":["method_result:notebook_rename#/methods/notebook_rename/returns/properties/output_format"]},
{"run":0,"category":0,"secret":["no",0,"model"],"personal":["no",10,"model"],"restricted":"no","targets":["method_result:notebook_rename#/methods/notebook_rename/returns/properties/status"]},
{"run":0,"secret":["no",80,"contents"],"personal":["no",170,"contents"],"restricted":"no","targets":["method_result:notebook_share_batch#/methods/notebook_share_batch/returns"]},
{"run":0,"secret":["no",50,"schema"],"personal":["no",240,"schema"],"restricted":"no","targets":["method_result:notebook_share_batch#/methods/notebook_share_batch/returns/additionalProperties"]},
{"run":0,"category":2,"type":[13,790],"secret":["no",40,"model"],"personal":["no",80,"model"],"restricted":"no","targets":["method_result:notebook_share_batch#/methods/notebook_share_batch/returns/properties/diagnostic"]},
{"run":0,"category":2,"secret":["no",20,"model"],"personal":["no",60,"model"],"restricted":"no","targets":["method_result:notebook_share_batch#/methods/notebook_share_batch/returns/properties/message"]},
{"run":0,"category":0,"type":[0,900],"secret":["no",0,"model"],"personal":["no",10,"model"],"restricted":"no","targets":["method_result:notebook_share_batch#/methods/notebook_share_batch/returns/properties/output_format"]},
{"run":0,"category":0,"secret":["no",0,"model"],"personal":["no",10,"model"],"restricted":"no","targets":["method_result:notebook_share_batch#/methods/notebook_share_batch/returns/properties/status"]},
{"run":0,"secret":["unresolved",90,"contents"],"personal":["unresolved",360,"contents"],"restricted":"unresolved","targets":["method_result:notebook_share_invite#/methods/notebook_share_invite/returns"]},
{"run":0,"secret":["no",90,"schema"],"personal":["no",220,"schema"],"restricted":"no","targets":["method_result:notebook_share_invite#/methods/notebook_share_invite/returns/additionalProperties"]},
{"run":0,"category":2,"type":[13,700],"secret":["no",50,"model"],"personal":["no",130,"model"],"restricted":"no","targets":["method_result:notebook_share_invite#/methods/notebook_share_invite/returns/properties/diagnostic"]},
{"run":0,"category":2,"type":[1,890],"secret":["no",50,"model"],"personal":["no",110,"model"],"restricted":"no","targets":["method_result:notebook_share_invite#/methods/notebook_share_invite/returns/properties/message"]},
{"run":0,"category":0,"type":[0,870],"secret":["no",0,"model"],"personal":["no",10,"model"],"restricted":"no","targets":["method_result:notebook_share_invite#/methods/notebook_share_invite/returns/properties/output_format"]},
{"run":0,"category":0,"secret":["no",0,"model"],"personal":["no",10,"model"],"restricted":"no","targets":["method_result:notebook_share_invite#/methods/notebook_share_invite/returns/properties/status"]},
{"run":0,"secret":["no",110,"contents"],"personal":["no",80,"contents"],"restricted":"no","targets":["method_result:notebook_share_public#/methods/notebook_share_public/returns"]},
{"run":0,"secret":["no",40,"schema"],"personal":["no",60,"schema"],"restricted":"no","targets":["method_result:notebook_share_public#/methods/notebook_share_public/returns/additionalProperties"]},
{"run":0,"category":2,"type":[13,710],"secret":["no",30,"model"],"personal":["no",50,"model"],"restricted":"no","targets":["method_result:notebook_share_public#/methods/notebook_share_public/returns/properties/diagnostic"]},
{"run":0,"category":2,"type":[1,720],"secret":["no",40,"model"],"personal":["no",30,"model"],"restricted":"no","targets":["method_result:notebook_share_public#/methods/notebook_share_public/returns/properties/message"]},
{"run":0,"category":0,"type":[0,940],"secret":["no",0,"model"],"personal":["no",10,"model"],"restricted":"no","targets":["method_result:notebook_share_public#/methods/notebook_share_public/returns/properties/output_format"]},
{"run":0,"category":0,"type":[0,720],"secret":["no",10,"model"],"personal":["no",10,"model"],"restricted":"no","targets":["method_result:notebook_share_public#/methods/notebook_share_public/returns/properties/status"]},
{"run":0,"secret":["no",40,"contents"],"personal":["yes",340,"contents"],"restricted":"yes","reasons":[1],"targets":["method_result:notebook_share_status#/methods/notebook_share_status/returns"]},
{"run":0,"secret":["no",20,"contents"],"personal":["yes",960,"contents"],"restricted":"yes","reasons":[1],"targets":["method_result:notebook_share_status#/methods/notebook_share_status/returns/$defs/Collaborator"]},
{"run":0,"category":9,"secret":["no",0,"panel"],"personal":["yes",990,"panel"],"restricted":"yes","reasons":[1],"targets":["method_result:notebook_share_status#/methods/notebook_share_status/returns/$defs/Collaborator/properties/display_name"]},
{"run":0,"category":9,"type":[12,1000],"secret":["no",20,"panel"],"personal":["yes",990,"panel"],"restricted":"yes","reasons":[1],"targets":["method_result:notebook_share_status#/methods/notebook_share_status/returns/$defs/Collaborator/properties/email"]},
{"run":0,"category":0,"secret":["no",0,"schema"],"personal":["no",590,"schema"],"restricted":"no","targets":["method_result:notebook_share_status#/methods/notebook_share_status/returns/$defs/Collaborator/properties/is_pending"]},
{"run":0,"category":0,"secret":["no",0,"panel"],"personal":["unresolved",420,"panel"],"restricted":"unresolved","targets":["method_result:notebook_share_status#/methods/notebook_share_status/returns/$defs/Collaborator/properties/role"]},
{"run":0,"category":13,"secret":["no",10,"model"],"personal":["no",40,"model"],"restricted":"no","targets":["method_result:notebook_share_status#/methods/notebook_share_status/returns/properties/access_level"]},
{"run":0,"category":10,"type":[14,1000],"secret":["no",0,"model"],"personal":["no",10,"model"],"restricted":"no","targets":["method_result:notebook_share_status#/methods/notebook_share_status/returns/properties/collaborator_count"]},
{"run":0,"secret":["no",20,"contents"],"personal":["yes",940,"contents"],"restricted":"yes","reasons":[1],"targets":["method_result:notebook_share_status#/methods/notebook_share_status/returns/properties/collaborators"]},
{"run":0,"secret":["no",20,"contents"],"personal":["yes",980,"contents"],"restricted":"yes","reasons":[1],"targets":["method_result:notebook_share_status#/methods/notebook_share_status/returns/properties/collaborators/items"]},
{"run":0,"category":0,"secret":["no",10,"schema"],"personal":["no",0,"schema"],"restricted":"no","targets":["method_result:notebook_share_status#/methods/notebook_share_status/returns/properties/is_public"]},
{"run":0,"category":4,"type":[5,910],"secret":["no",10,"model"],"personal":["no",10,"model"],"restricted":"no","targets":["method_result:notebook_share_status#/methods/notebook_share_status/returns/properties/notebook_id"]},
{"run":0,"category":4,"type":[3,1000],"secret":["no",240,"panel"],"personal":["no",10,"panel"],"restricted":"no","targets":["method_result:notebook_share_status#/methods/notebook_share_status/returns/properties/public_link"]},
{"run":0,"secret":["no",50,"contents"],"personal":["no",50,"contents"],"restricted":"no","targets":["method_result:pipeline#/methods/pipeline/returns"]},
{"run":0,"secret":["no",20,"schema"],"personal":["no",30,"schema"],"restricted":"no","targets":["method_result:pipeline#/methods/pipeline/returns/additionalProperties"]},
{"run":0,"category":2,"secret":["no",30,"model"],"personal":["no",20,"model"],"restricted":"no","targets":["method_result:pipeline#/methods/pipeline/returns/properties/diagnostic"]},
{"run":0,"category":2,"secret":["no",40,"model"],"personal":["no",30,"model"],"restricted":"no","targets":["method_result:pipeline#/methods/pipeline/returns/properties/message"]},
{"run":0,"category":0,"type":[0,910],"secret":["no",0,"model"],"personal":["no",10,"model"],"restricted":"no","targets":["method_result:pipeline#/methods/pipeline/returns/properties/output_format"]},
{"run":0,"category":0,"secret":["no",0,"model"],"personal":["no",0,"model"],"restricted":"no","targets":["method_result:pipeline#/methods/pipeline/returns/properties/status"]},
{"run":0,"secret":["unresolved",240,"contents"],"personal":["unresolved",540,"contents"],"restricted":"unresolved","targets":["method_result:reauth#/methods/reauth/returns"]},
{"run":0,"secret":["no",90,"schema"],"personal":["no",90,"schema"],"restricted":"no","targets":["method_result:reauth#/methods/reauth/returns/additionalProperties"]},
{"run":0,"category":0,"type":[0,790],"secret":["no",10,"model"],"personal":["no",70,"model"],"restricted":"no","targets":["method_result:reauth#/methods/reauth/returns/properties/auth_status"]},
{"run":0,"category":11,"secret":["no",10,"schema"],"personal":["no",170,"schema"],"restricted":"no","targets":["method_result:reauth#/methods/reauth/returns/properties/authenticated"]},
{"run":0,"category":2,"type":[13,820],"secret":["no",50,"model"],"personal":["no",170,"model"],"restricted":"no","targets":["method_result:reauth#/methods/reauth/returns/properties/diagnostic"]},
{"run":0,"category":2,"secret":["no",30,"model"],"personal":["no",110,"model"],"restricted":"no","targets":["method_result:reauth#/methods/reauth/returns/properties/hint"]},
{"run":0,"category":10,"type":[14,1000],"secret":["no",0,"model"],"personal":["no",210,"model"],"restricted":"unresolved","targets":["method_result:reauth#/methods/reauth/returns/properties/notebook_count"]},
{"run":0,"category":0,"secret":["no",10,"model"],"personal":["no",40,"model"],"restricted":"no","targets":["method_result:reauth#/methods/reauth/returns/properties/provider"]},
{"run":0,"secret":["unresolved",360,"contents"],"personal":["unresolved",520,"contents"],"restricted":"unresolved","targets":["method_result:refresh_auth#/methods/refresh_auth/returns"]},
{"run":0,"secret":["no",90,"schema"],"personal":["no",60,"schema"],"restricted":"no","targets":["method_result:refresh_auth#/methods/refresh_auth/returns/additionalProperties"]},
{"run":0,"category":0,"type":[0,790],"secret":["no",10,"model"],"personal":["no",50,"model"],"restricted":"no","targets":["method_result:refresh_auth#/methods/refresh_auth/returns/properties/auth_status"]},
{"run":0,"category":0,"secret":["no",10,"schema"],"personal":["no",120,"schema"],"restricted":"no","targets":["method_result:refresh_auth#/methods/refresh_auth/returns/properties/authenticated"]},
{"run":0,"category":2,"type":[13,840],"secret":["no",60,"model"],"personal":["no",80,"model"],"restricted":"no","targets":["method_result:refresh_auth#/methods/refresh_auth/returns/properties/diagnostic"]},
{"run":0,"category":2,"secret":["no",30,"model"],"personal":["no",60,"model"],"restricted":"no","targets":["method_result:refresh_auth#/methods/refresh_auth/returns/properties/hint"]},
{"run":0,"category":10,"type":[14,1000],"secret":["no",0,"model"],"personal":["no",100,"model"],"restricted":"no","targets":["method_result:refresh_auth#/methods/refresh_auth/returns/properties/notebook_count"]},
{"run":0,"category":4,"secret":["no",10,"model"],"personal":["no",30,"model"],"restricted":"no","targets":["method_result:refresh_auth#/methods/refresh_auth/returns/properties/provider"]},
{"run":0,"secret":["no",50,"contents"],"personal":["no",50,"contents"],"restricted":"no","targets":["method_result:research_import#/methods/research_import/returns"]},
{"run":0,"secret":["no",10,"schema"],"personal":["no",30,"schema"],"restricted":"no","targets":["method_result:research_import#/methods/research_import/returns/additionalProperties"]},
{"run":0,"category":2,"type":[13,760],"secret":["no",20,"model"],"personal":["no",20,"model"],"restricted":"no","targets":["method_result:research_import#/methods/research_import/returns/properties/diagnostic"]},
{"run":0,"category":2,"secret":["no",20,"model"],"personal":["no",30,"model"],"restricted":"no","targets":["method_result:research_import#/methods/research_import/returns/properties/message"]},
{"run":0,"category":0,"type":[0,890],"secret":["no",0,"model"],"personal":["no",10,"model"],"restricted":"no","targets":["method_result:research_import#/methods/research_import/returns/properties/output_format"]},
{"run":0,"category":0,"secret":["no",0,"model"],"personal":["no",10,"model"],"restricted":"no","targets":["method_result:research_import#/methods/research_import/returns/properties/status"]},
{"run":0,"secret":["no",80,"contents"],"personal":["no",40,"contents"],"restricted":"no","targets":["method_result:research_start#/methods/research_start/returns"]},
{"run":0,"secret":["no",20,"schema"],"personal":["no",30,"schema"],"restricted":"no","targets":["method_result:research_start#/methods/research_start/returns/additionalProperties"]},
{"run":0,"category":2,"type":[13,740],"secret":["no",30,"model"],"personal":["no",30,"model"],"restricted":"no","targets":["method_result:research_start#/methods/research_start/returns/properties/diagnostic"]},
{"run":0,"category":2,"type":[1,750],"secret":["no",30,"model"],"personal":["no",30,"model"],"restricted":"no","targets":["method_result:research_start#/methods/research_start/returns/properties/message"]},
{"run":0,"category":0,"type":[0,920],"secret":["no",0,"model"],"personal":["no",10,"model"],"restricted":"no","targets":["method_result:research_start#/methods/research_start/returns/properties/output_format"]},
{"run":0,"category":0,"secret":["no",0,"model"],"personal":["no",10,"model"],"restricted":"no","targets":["method_result:research_start#/methods/research_start/returns/properties/status"]},
{"run":0,"secret":["no",40,"contents"],"personal":["no",50,"contents"],"restricted":"no","targets":["method_result:research_status#/methods/research_status/returns"]},
{"run":0,"secret":["no",10,"schema"],"personal":["no",30,"schema"],"restricted":"no","targets":["method_result:research_status#/methods/research_status/returns/additionalProperties"]},
{"run":0,"category":2,"type":[13,830],"secret":["no",20,"model"],"personal":["no",30,"model"],"restricted":"no","targets":["method_result:research_status#/methods/research_status/returns/properties/diagnostic"]},
{"run":0,"category":2,"secret":["no",20,"model"],"personal":["no",20,"model"],"restricted":"no","targets":["method_result:research_status#/methods/research_status/returns/properties/message"]},
{"run":0,"category":0,"type":[0,840],"secret":["no",0,"model"],"personal":["no",10,"model"],"restricted":"no","targets":["method_result:research_status#/methods/research_status/returns/properties/output_format"]},
{"run":0,"category":0,"secret":["no",0,"model"],"personal":["no",0,"model"],"restricted":"no","targets":["method_result:research_status#/methods/research_status/returns/properties/status"]},
{"run":0,"secret":["no",690,"contents"],"personal":["no",640,"contents"],"restricted":"no","targets":["method_result:save_auth_tokens#/methods/save_auth_tokens/returns"]},
{"run":0,"secret":["no",330,"schema"],"personal":["no",140,"schema"],"restricted":"no","targets":["method_result:save_auth_tokens#/methods/save_auth_tokens/returns/additionalProperties"]},
{"run":0,"category":0,"type":[0,810],"secret":["no",10,"model"],"personal":["no",70,"model"],"restricted":"no","targets":["method_result:save_auth_tokens#/methods/save_auth_tokens/returns/properties/auth_status"]},
{"run":0,"category":11,"secret":["no",10,"schema"],"personal":["no",110,"schema"],"restricted":"no","targets":["method_result:save_auth_tokens#/methods/save_auth_tokens/returns/properties/authenticated"]},
{"run":0,"category":2,"type":[13,850],"secret":["no",100,"panel"],"personal":["no",100,"panel"],"restricted":"no","targets":["method_result:save_auth_tokens#/methods/save_auth_tokens/returns/properties/diagnostic"]},
{"run":0,"category":2,"secret":["no",30,"model"],"personal":["no",160,"model"],"restricted":"no","targets":["method_result:save_auth_tokens#/methods/save_auth_tokens/returns/properties/hint"]},
{"run":0,"category":10,"type":[14,1000],"secret":["no",0,"model"],"personal":["no",110,"model"],"restricted":"no","targets":["method_result:save_auth_tokens#/methods/save_auth_tokens/returns/properties/notebook_count"]},
{"run":0,"category":0,"secret":["no",10,"model"],"personal":["no",30,"model"],"restricted":"no","targets":["method_result:save_auth_tokens#/methods/save_auth_tokens/returns/properties/provider"]},
{"run":0,"secret":["no",80,"contents"],"personal":["no",40,"contents"],"restricted":"no","targets":["method_result:select_notebook#/methods/select_notebook/returns"]},
{"run":0,"secret":["no",20,"schema"],"personal":["no",40,"schema"],"restricted":"no","targets":["method_result:select_notebook#/methods/select_notebook/returns/additionalProperties"]},
{"run":0,"category":4,"type":[5,960],"secret":["no",20,"model"],"personal":["no",10,"model"],"restricted":"no","targets":["method_result:select_notebook#/methods/select_notebook/returns/properties/selected_notebook_id"]},
{"run":0,"category":4,"type":[9,990],"secret":["no",370,"panel"],"personal":["no",140,"panel"],"restricted":"no","targets":["method_result:select_notebook#/methods/select_notebook/returns/properties/session_id"]},
{"run":0,"secret":["no",50,"contents"],"personal":["no",100,"contents"],"restricted":"no","targets":["method_result:server_info#/methods/server_info/returns"]},
{"run":0,"secret":["no",20,"schema"],"personal":["no",20,"schema"],"restricted":"no","targets":["method_result:server_info#/methods/server_info/returns/additionalProperties"]},
{"run":0,"category":0,"type":[0,850],"secret":["no",10,"model"],"personal":["no",60,"model"],"restricted":"no","targets":["method_result:server_info#/methods/server_info/returns/properties/auth_status"]},
{"run":0,"category":0,"secret":["no",10,"schema"],"personal":["no",90,"schema"],"restricted":"no","targets":["method_result:server_info#/methods/server_info/returns/properties/authenticated"]},
{"run":0,"category":2,"type":[13,770],"secret":["no",40,"model"],"personal":["no",50,"model"],"restricted":"no","targets":["method_result:server_info#/methods/server_info/returns/properties/diagnostic"]},
{"run":0,"category":2,"secret":["no",20,"model"],"personal":["no",50,"model"],"restricted":"no","targets":["method_result:server_info#/methods/server_info/returns/properties/hint"]},
{"run":0,"category":10,"type":[14,1000],"secret":["no",0,"model"],"personal":["no",60,"model"],"restricted":"no","targets":["method_result:server_info#/methods/server_info/returns/properties/notebook_count"]},
{"run":0,"category":4,"secret":["no",10,"model"],"personal":["no",20,"model"],"restricted":"no","targets":["method_result:server_info#/methods/server_info/returns/properties/provider"]},
{"run":0,"secret":["no",330,"contents"],"personal":["no",550,"contents"],"restricted":"no","targets":["method_result:setup_auth#/methods/setup_auth/returns"]},
{"run":0,"secret":["no",100,"schema"],"personal":["no",60,"schema"],"restricted":"no","targets":["method_result:setup_auth#/methods/setup_auth/returns/additionalProperties"]},
{"run":0,"category":0,"type":[0,710],"secret":["no",10,"model"],"personal":["no",60,"model"],"restricted":"no","targets":["method_result:setup_auth#/methods/setup_auth/returns/properties/auth_status"]},
{"run":0,"category":0,"secret":["no",10,"schema"],"personal":["no",180,"schema"],"restricted":"no","targets":["method_result:setup_auth#/methods/setup_auth/returns/properties/authenticated"]},
{"run":0,"category":2,"type":[13,820],"secret":["no",70,"model"],"personal":["no",80,"model"],"restricted":"no","targets":["method_result:setup_auth#/methods/setup_auth/returns/properties/diagnostic"]},
{"run":0,"category":2,"secret":["no",40,"model"],"personal":["no",80,"model"],"restricted":"no","targets":["method_result:setup_auth#/methods/setup_auth/returns/properties/hint"]},
{"run":0,"category":10,"type":[14,1000],"secret":["no",0,"model"],"personal":["no",110,"model"],"restricted":"no","targets":["method_result:setup_auth#/methods/setup_auth/returns/properties/notebook_count"]},
{"run":0,"category":0,"secret":["no",10,"model"],"personal":["no",20,"model"],"restricted":"no","targets":["method_result:setup_auth#/methods/setup_auth/returns/properties/provider"]},
{"run":0,"secret":["no",40,"contents"],"personal":["no",30,"contents"],"restricted":"no","targets":["method_result:source_add#/methods/source_add/returns"]},
{"run":0,"secret":["no",20,"contents"],"personal":["no",30,"contents"],"restricted":"no","targets":["method_result:source_add#/methods/source_add/returns/$defs/SourceAddItem"]},
{"run":0,"category":4,"type":[5,920],"secret":["no",10,"model"],"personal":["no",10,"model"],"restricted":"no","targets":["method_result:source_add#/methods/source_add/returns/$defs/SourceAddItem/properties/source_id"]},
{"run":0,"category":0,"type":[0,1000],"secret":["no",0,"model"],"personal":["no",10,"model"],"restricted":"no","targets":["method_result:source_add#/methods/source_add/returns/$defs/SourceAddItem/properties/source_type"]},
{"run":0,"category":2,"type":[1,990],"secret":["no",0,"model"],"personal":["no",40,"model"],"restricted":"no","targets":["method_result:source_add#/methods/source_add/returns/$defs/SourceAddItem/properties/title"]},
{"run":0,"category":10,"type":[14,1000],"secret":["no",0,"model"],"personal":["no",0,"model"],"restricted":"no","targets":["method_result:source_add#/methods/source_add/returns/properties/added_count"]},
{"run":0,"secret":["no",10,"contents"],"personal":["no",30,"contents"],"restricted":"no","targets":["method_result:source_add#/methods/source_add/returns/properties/results"]},
{"run":0,"secret":["no",20,"contents"],"personal":["no",20,"contents"],"restricted":"no","targets":["method_result:source_add#/methods/source_add/returns/properties/results/items"]},
{"run":0,"category":4,"type":[5,910],"secret":["no",10,"model"],"personal":["no",10,"model"],"restricted":"no","targets":["method_result:source_add#/methods/source_add/returns/properties/source_id"]},
{"run":0,"category":0,"type":[0,1000],"secret":["no",0,"model"],"personal":["no",10,"model"],"restricted":"no","targets":["method_result:source_add#/methods/source_add/returns/properties/source_type"]},
{"run":0,"category":2,"type":[1,990],"secret":["no",0,"model"],"personal":["no",30,"model"],"restricted":"no","targets":["method_result:source_add#/methods/source_add/returns/properties/title"]},
{"run":0,"secret":["no",30,"contents"],"personal":["no",30,"contents"],"restricted":"no","targets":["method_result:source_delete#/methods/source_delete/returns"]},
{"run":0,"category":10,"type":[14,1000],"secret":["no",0,"model"],"personal":["no",0,"model"],"restricted":"no","targets":["method_result:source_delete#/methods/source_delete/returns/properties/deleted_count"]},
{"run":0,"category":4,"type":[5,830],"secret":["no",10,"contents"],"personal":["no",10,"contents"],"restricted":"no","targets":["method_result:source_delete#/methods/source_delete/returns/properties/deleted_source_ids"]},
{"run":0,"category":4,"type":[5,780],"secret":["no",10,"model"],"personal":["no",10,"model"],"restricted":"no","targets":["method_result:source_delete#/methods/source_delete/returns/properties/deleted_source_ids/items"]},
{"run":0,"category":0,"secret":["no",0,"model"],"personal":["no",0,"model"],"restricted":"no","targets":["method_result:source_delete#/methods/source_delete/returns/properties/status"]},
{"run":0,"secret":["no",50,"contents"],"personal":["no",50,"contents"],"restricted":"no","targets":["method_result:source_describe#/methods/source_describe/returns"]},
{"run":0,"category":0,"type":[7,1000],"secret":["no",0,"contents"],"personal":["no",30,"contents"],"restricted":"no","targets":["method_result:source_describe#/methods/source_describe/returns/properties/keywords"]},
{"run":0,"category":0,"type":[7,710],"secret":["no",0,"model"],"personal":["no",20,"model"],"restricted":"no","targets":["method_result:source_describe#/methods/source_describe/returns/properties/keywords/items"]},
{"run":0,"category":2,"type":[13,990],"secret":["no",10,"model"],"personal":["no",30,"model"],"restricted":"no","targets":["method_result:source_describe#/methods/source_describe/returns/properties/summary"]},
{"run":0,"secret":["no",30,"contents"],"personal":["no",70,"contents"],"restricted":"no","targets":["method_result:source_get_content#/methods/source_get_content/returns"]},
{"run":0,"category":10,"type":[14,1000],"secret":["no",0,"model"],"personal":["no",0,"model"],"restricted":"no","targets":["method_result:source_get_content#/methods/source_get_content/returns/properties/char_count"]},
{"run":0,"category":2,"secret":["no",70,"model"],"personal":["no",120,"model"],"restricted":"no","targets":["method_result:source_get_content#/methods/source_get_content/returns/properties/content"]},
{"run":0,"category":2,"type":[13,790],"secret":["no",20,"model"],"personal":["no",30,"model"],"restricted":"no","targets":["method_result:source_get_content#/methods/source_get_content/returns/properties/diagnostic"]},
{"run":0,"category":2,"secret":["no",10,"model"],"personal":["no",30,"model"],"restricted":"no","targets":["method_result:source_get_content#/methods/source_get_content/returns/properties/message"]},
{"run":0,"category":0,"type":[0,820],"secret":["no",0,"model"],"personal":["no",0,"model"],"restricted":"no","targets":["method_result:source_get_content#/methods/source_get_content/returns/properties/output_format"]},
{"run":0,"category":0,"type":[0,1000],"secret":["no",0,"model"],"personal":["no",10,"model"],"restricted":"no","targets":["method_result:source_get_content#/methods/source_get_content/returns/properties/source_type"]},
{"run":0,"category":0,"secret":["no",0,"model"],"personal":["no",10,"model"],"restricted":"no","targets":["method_result:source_get_content#/methods/source_get_content/returns/properties/status"]},
{"run":0,"category":2,"type":[1,990],"secret":["no",0,"model"],"personal":["no",40,"model"],"restricted":"no","targets":["method_result:source_get_content#/methods/source_get_content/returns/properties/title"]},
{"run":0,"secret":["no",50,"contents"],"personal":["no",100,"contents"],"restricted":"no","targets":["method_result:source_list_drive#/methods/source_list_drive/returns"]},
{"run":0,"secret":["no",30,"contents"],"personal":["no",40,"contents"],"restricted":"no","targets":["method_result:source_list_drive#/methods/source_list_drive/returns/$defs/DriveSource"]},
{"run":0,"category":4,"type":[5,890],"secret":["no",10,"model"],"personal":["no",0,"model"],"restricted":"no","targets":["method_result:source_list_drive#/methods/source_list_drive/returns/$defs/DriveSource/properties/drive_doc_id"]},
{"run":0,"category":4,"type":[5,830],"secret":["no",10,"model"],"personal":["no",10,"model"],"restricted":"no","targets":["method_result:source_list_drive#/methods/source_list_drive/returns/$defs/DriveSource/properties/id"]},
{"run":0,"category":0,"secret":["no",0,"schema"],"personal":["no",0,"schema"],"restricted":"no","targets":["method_result:source_list_drive#/methods/source_list_drive/returns/$defs/DriveSource/properties/is_stale"]},
{"run":0,"category":0,"type":[16,700],"secret":["no",0,"model"],"personal":["no",0,"model"],"restricted":"no","targets":["method_result:source_list_drive#/methods/source_list_drive/returns/$defs/DriveSource/properties/status"]},
{"run":0,"category":2,"type":[1,970],"secret":["no",0,"model"],"personal":["no",20,"model"],"restricted":"no","targets":["method_result:source_list_drive#/methods/source_list_drive/returns/$defs/DriveSource/properties/title"]},
{"run":0,"category":0,"type":[0,1000],"secret":["no",0,"model"],"personal":["no",0,"model"],"restricted":"no","targets":["method_result:source_list_drive#/methods/source_list_drive/returns/$defs/DriveSource/properties/type"]},
{"run":0,"category":4,"type":[3,1000],"secret":["no",70,"model"],"personal":["no",10,"model"],"restricted":"no","targets":["method_result:source_list_drive#/methods/source_list_drive/returns/$defs/DriveSource/properties/url"]},
{"run":0,"secret":["no",20,"contents"],"personal":["no",30,"contents"],"restricted":"no","targets":["method_result:source_list_drive#/methods/source_list_drive/returns/properties/sources"]},
{"run":0,"secret":["no",40,"contents"],"personal":["no",40,"contents"],"restricted":"no","targets":["method_result:source_list_drive#/methods/source_list_drive/returns/properties/sources/items"]},
{"run":0,"secret":["no",30,"contents"],"personal":["no",40,"contents"],"restricted":"no","targets":["method_result:source_rename#/methods/source_rename/returns"]},
{"run":0,"secret":["no",20,"schema"],"personal":["no",20,"schema"],"restricted":"no","targets":["method_result:source_rename#/methods/source_rename/returns/additionalProperties"]},
{"run":0,"category":2,"secret":["no",20,"model"],"personal":["no",20,"model"],"restricted":"no","targets":["method_result:source_rename#/methods/source_rename/returns/properties/diagnostic"]},
{"run":0,"category":2,"type":[1,700],"secret":["no",10,"model"],"personal":["no",20,"model"],"restricted":"no","targets":["method_result:source_rename#/methods/source_rename/returns/properties/message"]},
{"run":0,"category":0,"type":[0,870],"secret":["no",0,"model"],"personal":["no",10,"model"],"restricted":"no","targets":["method_result:source_rename#/methods/source_rename/returns/properties/output_format"]},
{"run":0,"category":0,"secret":["no",0,"model"],"personal":["no",10,"model"],"restricted":"no","targets":["method_result:source_rename#/methods/source_rename/returns/properties/status"]},
{"run":0,"secret":["no",40,"contents"],"personal":["no",50,"contents"],"restricted":"no","targets":["method_result:source_sync_drive#/methods/source_sync_drive/returns"]},
{"run":0,"secret":["no",20,"schema"],"personal":["no",30,"schema"],"restricted":"no","targets":["method_result:source_sync_drive#/methods/source_sync_drive/returns/additionalProperties"]},
{"run":0,"category":2,"type":[13,820],"secret":["no",40,"model"],"personal":["no",30,"model"],"restricted":"no","targets":["method_result:source_sync_drive#/methods/source_sync_drive/returns/properties/diagnostic"]},
{"run":0,"category":2,"secret":["no",30,"model"],"personal":["no",20,"model"],"restricted":"no","targets":["method_result:source_sync_drive#/methods/source_sync_drive/returns/properties/message"]},
{"run":0,"category":0,"type":[0,900],"secret":["no",0,"model"],"personal":["no",10,"model"],"restricted":"no","targets":["method_result:source_sync_drive#/methods/source_sync_drive/returns/properties/output_format"]},
{"run":0,"category":0,"secret":["no",0,"model"],"personal":["no",10,"model"],"restricted":"no","targets":["method_result:source_sync_drive#/methods/source_sync_drive/returns/properties/status"]},
{"run":0,"secret":["unresolved",20,"contents"],"personal":["unresolved",30,"contents"],"restricted":"unresolved","targets":["method_result:studio_create#/methods/studio_create/returns"]},
{"run":0,"category":4,"secret":["no",10,"model"],"personal":["no",0,"model"],"restricted":"no","targets":["method_result:studio_create#/methods/studio_create/returns/properties/artifact_id"]},
{"run":0,"category":0,"type":[0,1000],"secret":["no",0,"model"],"personal":["no",10,"model"],"restricted":"no","targets":["method_result:studio_create#/methods/studio_create/returns/properties/artifact_type"]},
{"run":0,"category":10,"type":[14,1000],"secret":["no",0,"model"],"personal":["no",0,"model"],"restricted":"no","targets":["method_result:studio_create#/methods/studio_create/returns/properties/children_count"]},
{"run":0,"category":2,"type":[1,790],"secret":["no",20,"model"],"personal":["no",20,"model"],"restricted":"no","targets":["method_result:studio_create#/methods/studio_create/returns/properties/message"]},
{"run":0,"secret":["no",10,"model"],"personal":["no",30,"model"],"restricted":"unresolved","targets":["method_result:studio_create#/methods/studio_create/returns/properties/mind_map"]},
{"run":0,"category":4,"type":[4,750],"secret":["no",10,"model"],"personal":["no",20,"model"],"restricted":"no","targets":["method_result:studio_create#/methods/studio_create/returns/properties/root_name"]},
{"run":0,"category":0,"secret":["no",0,"model"],"personal":["no",10,"model"],"restricted":"no","targets":["method_result:studio_create#/methods/studio_create/returns/properties/status"]},
{"run":0,"category":2,"type":[1,990],"secret":["no",0,"model"],"personal":["no",20,"model"],"restricted":"no","targets":["method_result:studio_create#/methods/studio_create/returns/properties/title"]},
{"run":0,"secret":["no",40,"contents"],"personal":["no",30,"contents"],"restricted":"no","targets":["method_result:studio_delete#/methods/studio_delete/returns"]},
{"run":0,"secret":["no",20,"schema"],"personal":["no",30,"schema"],"restricted":"no","targets":["method_result:studio_delete#/methods/studio_delete/returns/additionalProperties"]},
{"run":0,"category":2,"secret":["no",30,"model"],"personal":["no",20,"model"],"restricted":"no","targets":["method_result:studio_delete#/methods/studio_delete/returns/properties/diagnostic"]},
{"run":0,"category":2,"type":[1,700],"secret":["no",10,"model"],"personal":["no",20,"model"],"restricted":"no","targets":["method_result:studio_delete#/methods/studio_delete/returns/properties/message"]},
{"run":0,"category":0,"type":[0,880],"secret":["no",0,"model"],"personal":["no",10,"model"],"restricted":"no","targets":["method_result:studio_delete#/methods/studio_delete/returns/properties/output_format"]},
{"run":0,"category":0,"secret":["no",0,"model"],"personal":["no",10,"model"],"restricted":"no","targets":["method_result:studio_delete#/methods/studio_delete/returns/properties/status"]},
{"run":0,"secret":["no",40,"contents"],"personal":["no",30,"contents"],"restricted":"no","targets":["method_result:studio_revise#/methods/studio_revise/returns"]},
{"run":0,"secret":["no",20,"schema"],"personal":["no",30,"schema"],"restricted":"no","targets":["method_result:studio_revise#/methods/studio_revise/returns/additionalProperties"]},
{"run":0,"category":2,"type":[13,740],"secret":["no",10,"model"],"personal":["no",20,"model"],"restricted":"no","targets":["method_result:studio_revise#/methods/studio_revise/returns/properties/diagnostic"]},
{"run":0,"category":2,"secret":["no",10,"model"],"personal":["no",20,"model"],"restricted":"no","targets":["method_result:studio_revise#/methods/studio_revise/returns/properties/message"]},
{"run":0,"category":0,"type":[0,890],"secret":["no",0,"model"],"personal":["no",10,"model"],"restricted":"no","targets":["method_result:studio_revise#/methods/studio_revise/returns/properties/output_format"]},
{"run":0,"category":0,"secret":["no",0,"model"],"personal":["no",10,"model"],"restricted":"no","targets":["method_result:studio_revise#/methods/studio_revise/returns/properties/status"]},
{"run":0,"secret":["no",50,"contents"],"personal":["no",50,"contents"],"restricted":"yes","reasons":[0],"targets":["method_result:studio_status#/methods/studio_status/returns"]},
{"run":0,"secret":["no",30,"contents"],"personal":["no",30,"contents"],"restricted":"yes","reasons":[0],"targets":["method_result:studio_status#/methods/studio_status/returns/$defs/Artifact"]},
{"run":0,"category":4,"secret":["no",10,"model"],"personal":["no",10,"model"],"restricted":"no","targets":["method_result:studio_status#/methods/studio_status/returns/$defs/Artifact/properties/artifact_id"]},
{"run":0,"category":4,"type":[3,970],"secret":["no",80,"model"],"personal":["no",10,"model"],"restricted":"no","targets":["method_result:studio_status#/methods/studio_status/returns/$defs/Artifact/properties/audio_url"]},
{"run":0,"category":8,"type":[15,1000],"secret":["no",0,"model"],"personal":["no",0,"model"],"restricted":"no","targets":["method_result:studio_status#/methods/studio_status/returns/$defs/Artifact/properties/created_at"]},
{"run":0,"category":6,"type":[8,900],"secret":["no",20,"model"],"personal":["no",30,"model"],"restricted":"yes","reasons":[0],"targets":["method_result:studio_status#/methods/studio_status/returns/$defs/Artifact/properties/custom_instructions"]},
{"run":0,"category":4,"type":[4,880],"secret":["no",0,"model"],"personal":["no",20,"model"],"restricted":"no","targets":["method_result:studio_status#/methods/studio_status/returns/$defs/Artifact/properties/download_filename"]},
{"run":0,"category":8,"type":[11,1000],"secret":["no",0,"model"],"personal":["no",0,"model"],"restricted":"no","targets":["method_result:studio_status#/methods/studio_status/returns/$defs/Artifact/properties/duration_seconds"]},
{"run":0,"category":2,"type":[13,990],"secret":["no",10,"model"],"personal":["no",10,"model"],"restricted":"no","targets":["method_result:studio_status#/methods/studio_status/returns/$defs/Artifact/properties/error_reason"]},
{"run":0,"category":10,"type":[14,1000],"secret":["no",0,"model"],"personal":["no",0,"model"],"restricted":"no","targets":["method_result:studio_status#/methods/studio_status/returns/$defs/Artifact/properties/flashcard_count"]},
{"run":0,"category":4,"secret":["no",10,"model"],"personal":["no",10,"model"],"restricted":"no","targets":["method_result:studio_status#/methods/studio_status/returns/$defs/Artifact/properties/id"]},
{"run":0,"category":4,"type":[3,980],"secret":["no",50,"model"],"personal":["no",10,"model"],"restricted":"no","targets":["method_result:studio_status#/methods/studio_status/returns/$defs/Artifact/properties/infographic_url"]},
{"run":0,"category":3,"type":[17,1000],"secret":["no",0,"model"],"personal":["no",0,"model"],"restricted":"no","targets":["method_result:studio_status#/methods/studio_status/returns/$defs/Artifact/properties/mime_type"]},
{"run":0,"category":2,"secret":["no",20,"model"],"personal":["no",80,"model"],"restricted":"no","targets":["method_result:studio_status#/methods/studio_status/returns/$defs/Artifact/properties/report_content"]},
{"run":0,"category":4,"type":[3,970],"secret":["no",100,"panel"],"personal":["no",10,"panel"],"restricted":"no","targets":["method_result:studio_status#/methods/studio_status/returns/$defs/Artifact/properties/slide_deck_url"]},
{"run":0,"category":4,"type":[5,850],"secret":["no",10,"contents"],"personal":["no",10,"contents"],"restricted":"no","targets":["method_result:studio_status#/methods/studio_status/returns/$defs/Artifact/properties/source_ids"]},
{"run":0,"category":4,"secret":["no",10,"model"],"personal":["no",10,"model"],"restricted":"no","targets":["method_result:studio_status#/methods/studio_status/returns/$defs/Artifact/properties/source_ids/items"]},
{"run":0,"category":0,"secret":["no",0,"model"],"personal":["no",10,"model"],"restricted":"no","targets":["method_result:studio_status#/methods/studio_status/returns/$defs/Artifact/properties/status"]},
{"run":0,"category":2,"type":[1,990],"secret":["no",0,"model"],"personal":["no",20,"model"],"restricted":"no","targets":["method_result:studio_status#/methods/studio_status/returns/$defs/Artifact/properties/title"]},
{"run":0,"category":0,"type":[0,1000],"secret":["no",0,"model"],"personal":["no",10,"model"],"restricted":"no","targets":["method_result:studio_status#/methods/studio_status/returns/$defs/Artifact/properties/type"]},
{"run":0,"category":4,"type":[3,990],"secret":["no",80,"model"],"personal":["no",10,"model"],"restricted":"no","targets":["method_result:studio_status#/methods/studio_status/returns/$defs/Artifact/properties/url"]},
{"run":0,"category":4,"type":[3,980],"secret":["no",50,"model"],"personal":["no",10,"model"],"restricted":"no","targets":["method_result:studio_status#/methods/studio_status/returns/$defs/Artifact/properties/video_url"]},
{"run":0,"category":6,"type":[8,980],"secret":["no",0,"model"],"personal":["no",30,"model"],"restricted":"yes","reasons":[0],"targets":["method_result:studio_status#/methods/studio_status/returns/$defs/Artifact/properties/visual_style_prompt"]},
{"run":0,"secret":["no",50,"contents"],"personal":["no",30,"contents"],"restricted":"yes","reasons":[0],"targets":["method_result:studio_status#/methods/studio_status/returns/properties/artifacts"]},
{"run":0,"secret":["no",30,"contents"],"personal":["no",30,"contents"],"restricted":"yes","reasons":[0],"targets":["method_result:studio_status#/methods/studio_status/returns/properties/artifacts/items"]},
{"run":0,"category":2,"type":[13,830],"secret":["no",40,"model"],"personal":["no",30,"model"],"restricted":"no","targets":["method_result:studio_status#/methods/studio_status/returns/properties/diagnostic"]},
{"run":0,"category":2,"secret":["no",20,"model"],"personal":["no",30,"model"],"restricted":"no","targets":["method_result:studio_status#/methods/studio_status/returns/properties/message"]},
{"run":0,"category":0,"type":[0,880],"secret":["no",0,"model"],"personal":["no",10,"model"],"restricted":"no","targets":["method_result:studio_status#/methods/studio_status/returns/properties/output_format"]},
{"run":0,"category":0,"secret":["no",10,"model"],"personal":["no",10,"model"],"restricted":"no","targets":["method_result:studio_status#/methods/studio_status/returns/properties/status"]},
{"run":0,"secret":["no",40,"contents"],"personal":["no",30,"contents"],"restricted":"no","targets":["method_result:tag#/methods/tag/returns"]},
{"run":0,"secret":["no",10,"schema"],"personal":["no",30,"schema"],"restricted":"no","targets":["method_result:tag#/methods/tag/returns/additionalProperties"]},
{"run":0,"category":2,"type":[13,700],"secret":["no",20,"model"],"personal":["no",20,"model"],"restricted":"no","targets":["method_result:tag#/methods/tag/returns/properties/diagnostic"]},
{"run":0,"category":2,"type":[1,720],"secret":["no",20,"model"],"personal":["no",30,"model"],"restricted":"no","targets":["method_result:tag#/methods/tag/returns/properties/message"]},
{"run":0,"category":0,"type":[0,840],"secret":["no",0,"model"],"personal":["no",10,"model"],"restricted":"no","targets":["method_result:tag#/methods/tag/returns/properties/output_format"]},
{"run":0,"category":0,"secret":["no",0,"model"],"personal":["no",10,"model"],"restricted":"no","targets":["method_result:tag#/methods/tag/returns/properties/status"]},
{"run":0,"secret":["unresolved",620,"contents"],"personal":["unresolved",960,"contents"],"restricted":"unresolved","targets":["state#/fields/auth"]},
{"run":0,"category":2,"type":[13,980],"secret":["no",10,"model"],"personal":["no",20,"model"],"restricted":"no","targets":["state#/fields/auth/field_type/object/note"]},
{"run":0,"category":0,"secret":["no",0,"schema"],"personal":["no",10,"schema"],"restricted":"no","targets":["state#/fields/auth/field_type/object/profile_configured"]},
{"run":0,"category":3,"type":[2,1000],"secret":["no",20,"model"],"personal":["no",110,"model"],"restricted":"no","targets":["state#/fields/auth/field_type/object/profile_path"]},
{"run":0,"secret":["no",110,"contents"],"personal":["no",40,"contents"],"restricted":"no","targets":["state#/fields/config"]},
{"run":0,"category":3,"secret":["no",10,"model"],"personal":["no",0,"model"],"restricted":"no","targets":["state#/fields/config/field_type/object/cli"]},
{"run":0,"category":4,"secret":["no",10,"model"],"personal":["no",10,"model"],"restricted":"no","targets":["state#/fields/config/field_type/object/ingest_pipeline"]},
{"run":0,"category":0,"type":[0,970],"secret":["no",10,"model"],"personal":["no",0,"model"],"restricted":"no","targets":["state#/fields/config/field_type/object/transport"]},
{"run":0,"secret":["no",30,"contents"],"personal":["no",30,"contents"],"restricted":"no","targets":["state#/fields/corpus"]},
{"run":0,"category":10,"type":[14,1000],"secret":["no",0,"model"],"personal":["no",0,"model"],"restricted":"no","targets":["state#/fields/corpus/field_type/object/designated_notebooks"]},
{"run":0,"category":3,"type":[2,960],"secret":["no",10,"model"],"personal":["no",10,"model"],"restricted":"no","targets":["state#/fields/corpus/field_type/object/manifest"]},
{"run":0,"secret":["no",40,"contents"],"personal":["no",20,"contents"],"restricted":"no","targets":["state#/fields/corpus/field_type/object/sinks"]},
{"run":0,"category":2,"secret":["no",20,"model"],"personal":["no",40,"model"],"restricted":"no","targets":["state#/fields/corpus/field_type/object/sinks/field_type/array"]},
{"run":0,"category":10,"type":[18,960],"secret":["no",0,"model"],"personal":["no",0,"model"],"restricted":"no","targets":["state#/fields/corpus/field_type/object/source_cap"]},
{"run":0,"secret":["no",30,"contents"],"personal":["no",20,"contents"],"restricted":"no","targets":["state#/fields/master_notebook"]},
{"run":0,"category":4,"type":[5,810],"secret":["no",20,"model"],"personal":["no",10,"model"],"restricted":"no","targets":["state#/fields/master_notebook/field_type/object/id"]},
{"run":0,"category":2,"type":[1,980],"secret":["no",0,"model"],"personal":["no",20,"model"],"restricted":"no","targets":["state#/fields/master_notebook/field_type/object/title"]},
{"run":0,"category":4,"type":[5,890],"secret":["no",10,"model"],"personal":["no",10,"model"],"restricted":"no","targets":["state#/fields/selected_notebook_id"]},
{"run":0,"category":0,"secret":["no",10,"model"],"personal":["no",10,"model"],"restricted":"no","targets":["state#/fields/status"]}
]}"####,
    }
}
// End source-owned Jev field context.
