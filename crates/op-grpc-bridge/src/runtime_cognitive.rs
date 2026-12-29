//! Native cognitive, private memory/session metadata, and NotebookLM adapters.
//!
//! The historical tool-registry crate is an internal implementation library,
//! never a transport. Every delegated operation returns through Runtime admission.
use std::{
    collections::{BTreeSet, HashMap},
    os::unix::fs::DirBuilderExt,
    path::PathBuf,
    sync::Arc,
    time::Duration,
};

use anyhow::{Context, anyhow, bail, ensure};
use op_agents::dynamic::{ContextBudget, TaskContext, assemble};
use op_cognitive::{
    CognitiveServer,
    cognitive_tools::MemoryTool,
    memory_store::{CognitiveMemoryStore, EntryQuery},
};
use op_cozo_store::CozoGraphShuttle;
use op_mcp::tool_registry::Tool as _;
use op_plugins::state_plugins::{
    cognitive::{SpecialistInput, SpecialistOutput, SpecialistPersona},
    cognitive_agents::{self, CatalogAgentMethod},
    memory_methods::{MemoryAccessContext, MemoryMethods},
    notebooklm::{NotebookLmPlugin, NotebookQueryInput, QueryStatusInput},
    project::{
        ChatMode, ResolvedChatContext, namespace_prefix_for_session, validate_personal_namespace,
    },
    runtime_documents::{RuntimeDocumentRejected, RuntimeDocumentUncertain, RuntimeDocuments},
    sessdecl::{SessDeclAccessContext, SessDeclMethods},
};
use op_state_store::SideEffect;
use serde_json::{Value, json};
use tokio::sync::OnceCell;

use crate::{
    core::{BackendStateUpdate, StateScope},
    runtime::{BackendContext, BackendOutcome, RuntimeError},
};

/// The domain of the retired designer persona; its knowledge is still a seed piece.
const DESIGN_SPECIALTY: &str = "ui-ux-designer";

const MEMORY_METHODS: &[&str] = &[
    "create_namespace",
    "delete_namespace",
    "query_namespace",
    "insert_entry",
    "update_entry",
    "get_entry",
    "delete_entry",
    "clear_namespace",
    "get_stats",
    "compact",
];
const COGNITIVE_METHODS: &[&str] = &[
    "get_health",
    "list_tools",
    "memory_store",
    "memory_recall",
    "memory_retrieve",
    "memory_query",
    "memory_delete",
    "memory_list_namespaces",
    "memory_semantic_query",
    "code_search",
    "code_index",
    "code_context",
    "rust_pro",
    "python_pro",
    "typescript_pro",
    "sequential_thinking",
    "context_manager",
    "code_review_orchestrator",
    "specialist",
    "workflow_query",
    "workflow_run",
    "schema_read",
    "oscal_subids",
    "gemini_query",
    "invoke_tool",
    "memory_stats",
    "search",
    "search_outcome",
    "search_blob_vectors",
    "refresh_blob_vectors",
    "doctor",
];
const NOTEBOOK_METHODS: &[&str] = &[
    "notebook_list",
    "notebook_create",
    "notebook_get",
    "notebook_describe",
    "notebook_rename",
    "notebook_delete",
    "select_notebook",
    "notebook_query",
    "notebook_query_start",
    "notebook_query_status",
    "source_add",
    "source_list_drive",
    "source_sync_drive",
    "source_delete",
    "source_describe",
    "source_get_content",
    "source_rename",
    "chat_configure",
    "chat_list",
    "chat_get",
    "chat_export",
    "studio_create",
    "studio_status",
    "studio_delete",
    "studio_revise",
    "download_artifact",
    "download_all_artifacts",
    "export_artifact",
    "research_start",
    "research_status",
    "research_import",
    "note",
    "label",
    "notebook_share_status",
    "notebook_share_public",
    "notebook_share_invite",
    "notebook_share_batch",
    "refresh_auth",
    "save_auth_tokens",
    "server_info",
    "batch",
    "cross_notebook_query",
    "pipeline",
    "tag",
    "get_health",
    "setup_auth",
    "reauth",
];

pub(crate) fn supports(plugin: &str, method: &str) -> bool {
    match plugin {
        "memory" => MEMORY_METHODS.contains(&method),
        "sess_decl" => matches!(method, "declare_session" | "list_sessions"),
        "notebooklm" => NOTEBOOK_METHODS.contains(&method),
        "cognitive" => {
            COGNITIVE_METHODS.contains(&method)
                || cognitive_agents::method_by_name(method).is_some()
        }
        _ => false,
    }
}

pub(crate) struct CognitiveBackend {
    memory: MemoryMethods,
    sessions: SessDeclMethods,
    cognitive: OnceCell<Arc<CognitiveServer>>,
    awareness: Arc<op_cognitive::ContextAwarenessEngine>,
    identity_store: Arc<CozoGraphShuttle>,
    queries: crate::notebooklm_queries::NotebookQueries,
    /// Personal memory per identity session, in that identity's own pool
    /// volume (`identity-<session>/memory/cozo`, cognitive-memory-rocksdb).
    personal: tokio::sync::Mutex<HashMap<String, Arc<PersonalMemory>>>,
    recent_searches: std::sync::Mutex<std::collections::VecDeque<RecentSearch>>,
}

/// One identity's personal memory store. Never paired with Qdrant: personal
/// memory reaches no shared store or vector index (owner rule 2026-11-22).
struct PersonalMemory {
    shuttle: Arc<CozoGraphShuttle>,
    store: Arc<CognitiveMemoryStore>,
    tool: MemoryTool,
}

/// `<pool>/custom/default_identity-<session>`: the identity volume, attached
/// to the container read-only at /agent/user and written only by the host
/// bridge. Its `session_id` file must name the session.
pub(crate) fn identity_volume(session: &str) -> anyhow::Result<PathBuf> {
    let parsed = uuid::Uuid::parse_str(session).context("session id is not a UUID")?;
    ensure!(parsed.to_string() == session, "session id is not canonical");
    let pool = std::env::var("OP_CONTAINER_POOL").unwrap_or_else(|_| "3tched-pool".into());
    let volume = PathBuf::from(format!(
        "/var/lib/incus/storage-pools/{pool}/custom/default_identity-{session}"
    ));
    let stored = std::fs::read_to_string(volume.join("session_id"))
        .with_context(|| format!("identity volume identity-{session} is absent"))?;
    ensure!(
        stored.trim() == session,
        "identity volume session_id differs from its name"
    );
    Ok(volume)
}

/// `<identity volume>/memory/cozo`, same contract as the sled ledger.
fn personal_store_path(session: &str) -> anyhow::Result<PathBuf> {
    let volume = identity_volume(session)
        .with_context(|| format!("personal memory has no store for identity-{session}"))?;
    let memory = volume.join("memory");
    std::fs::DirBuilder::new()
        .mode(0o700)
        .recursive(true)
        .create(&memory)?;
    // Kept apart from the sled: a real directory, never a link into ledger/.
    ensure!(
        std::fs::symlink_metadata(&memory)?.file_type().is_dir(),
        "personal memory path is not a plain directory"
    );
    Ok(memory.join("cozo"))
}

/// Kept only in this requester's host process, never in the agent record.
struct RecentSearch {
    id: String,
    partition: String,
    at: std::time::Instant,
    words: BTreeSet<u64>,
    turn: Option<String>,
    topic: Option<String>,
    probe: Option<op_plugins::state_plugins::cognitive::SearchInput>,
}

impl RecentSearch {
    fn new(
        ctx: &BackendContext<'_>, partition: String, query: &str,
        source: Option<op_plugins::state_plugins::cognitive::SearchSource>,
    ) -> Result<Self, RuntimeError> {
        use std::hash::{DefaultHasher, Hash, Hasher};
        let words = query.split(|c: char| !c.is_alphanumeric()).filter(|s| !s.is_empty())
            .take(128).map(|word| {
                let mut h = DefaultHasher::new();
                word.to_lowercase().hash(&mut h);
                h.finish()
            }).collect();
        let turn = chat_search_parent(ctx).map(str::to_owned);
        let topic = turn.as_ref().and(source)
            .map(|source| op_agents::recipes::digest(&(source, query)))
            .transpose().map_err(RuntimeError::before_effect)?;
        Ok(Self {
            id: ctx.operation_id.to_string(), partition, turn, topic,
            at: std::time::Instant::now(), words, probe: None,
        })
    }

    fn repeats(&self, prior: &Self) -> bool {
        prior.partition == self.partition && prior.at.elapsed() <= Duration::from_secs(600)
            && !self.words.is_empty()
            && self.words.intersection(&prior.words).count() * 5 >= self.words.union(&prior.words).count() * 4
    }
}

fn search_partition(ctx: &BackendContext<'_>, context: &ResolvedChatContext) -> Result<Option<String>, RuntimeError> {
    if matches!(context.mode, ChatMode::Personal | ChatMode::UiRender)
        || context.personal_memory_namespace.is_some()
    {
        return Ok(None);
    }
    Ok(Some(op_agents::recipes::digest(&(
        &ctx.caller.principal_id, &ctx.caller.session_id, &ctx.caller.session_genesis,
        context.mode, &context.project_id, &context.memory_namespace,
    )).map_err(RuntimeError::before_effect)?))
}

fn chat_search_parent<'a>(ctx: &'a BackendContext<'_>) -> Option<&'a str> {
    ctx.checkpoint_target.attribution.as_ref()
        .filter(|binding| binding.policy_id == "chat-canvas")
        .and_then(|_| ctx.caller.parent_operation_id())
}

/// A suggestion is an index in a just-returned result, never a new lookup.
/// The live chat caller has checked the result's receipt and disclosure actor.
pub(crate) async fn search_suggestion(
    ctx: &BackendContext<'_>, query: &str,
    output: &op_plugins::state_plugins::cognitive::SearchOutput,
    source: op_plugins::state_plugins::cognitive::SearchSource,
) -> Result<Option<u8>, RuntimeError> {
    use op_plugins::state_plugins::{chat_sdk, cognitive::SearchSource};
    if ctx.checkpoint_target.plugin_id != chat_sdk::PLUGIN_NAME
        || ctx.checkpoint_target.method != chat_sdk::TURN_METHOD
        || !matches!(source, SearchSource::Knowledge | SearchSource::Code | SearchSource::Plugins)
        || crate::chat_stream::turn_consent(ctx.operation_id) != Some(true)
    {
        return Ok(None);
    }
    let context = selected_context(ctx).await?;
    let Some(partition) = search_partition(ctx, &context)? else { return Ok(None) };
    let backend = ctx.runtime.cognitive();
    let turn = ctx.operation_id.to_string();
    let topic = op_agents::recipes::digest(&(source, query)).map_err(RuntimeError::before_effect)?;
    let matched = backend.recent_searches.lock().is_ok_and(|recent| recent.iter().any(|row| {
        row.id == output.search_id && row.partition == partition
            && row.turn.as_ref() == Some(&turn) && row.topic.as_ref() == Some(&topic)
    }));
    if !matched { return Ok(None); }
    completed_search(ctx, &output.search_id)?;
    ctx.runtime.authorize_nested(ctx.caller, "cognitive", "search").await?;
    ctx.runtime.authorize_nested(ctx.caller, "cognitive", crate::runtime_search::authority(source)).await?;
    if selected_context(ctx).await? != context
        || crate::chat_stream::turn_consent(ctx.operation_id) != Some(true)
    {
        return Ok(None);
    }
    Ok(backend.awareness.suggestion(&ctx.caller.session_id, &partition, query, source, output).await)
}

fn completed_search(ctx: &BackendContext<'_>, id: &str) -> Result<(), RuntimeError> {
    let proof = ctx.runtime.core().recover_operation(
        id, &ctx.caller.principal_id, &ctx.caller.session_id,
    ).map_err(RuntimeError::before_effect)?;
    if proof.status != op_state_store::method_receipt::MethodRecoveryStatus::Completed
        || proof.terminal.is_none() || proof.plugin_id.as_deref() != Some("cognitive")
        || proof.method.as_deref() != Some("search")
    {
        return Err(RuntimeError::denied("search has no completed caller receipt"));
    }
    Ok(())
}

/// Never detach a source read from its authority. A sampled comparison gets
/// its own tracked operation after the original response is committed.
pub(crate) fn search_committed(ctx: &BackendContext<'_>, result: &Value) {
    let method = ctx.checkpoint_target.method.as_str();
    if method == "search" {
        let Some(id) = result.get("search_id").and_then(Value::as_str) else { return };
        let pending = ctx.runtime.cognitive().recent_searches.lock().ok().and_then(|mut recent| {
            let row = recent.iter_mut().find(|row| row.id == id)?;
            Some(row.probe.take().map(|probe| (row.partition.clone(), probe)))
        });
        // Only a recordable original call has an entry. Neither personal
        // turns nor observations may affect the watch or start another read.
        let Some(pending) = pending else { return };
        if let Some((partition, probe)) = pending
            && ctx.schedule_search_observation(partition, probe).is_err()
        {
            tracing::warn!("search observation not admitted");
        }
    } else if method != "search_outcome" || result["recorded"] != true {
        return;
    }
    if crate::runtime_agents::search::improvement_due(ctx)
        && ctx.schedule_search_improvement().is_err()
    {
        tracing::warn!("search improvement not admitted");
    }
}

/// Conversations and plugins, read by the cognitive runtime itself.
struct CognitiveSources<'a> {
    backend: &'a CognitiveBackend,
    context: ResolvedChatContext,
    personal: bool,
    readable: Vec<op_plugins::state_plugins::cognitive::SearchSource>,
}

impl crate::runtime_search::NativeSources for CognitiveSources<'_> {
    async fn validate(&self, ctx: &BackendContext<'_>) -> Result<(), RuntimeError> {
        if selected_context(ctx).await? != self.context {
            return Err(RuntimeError::denied("search context changed"));
        }
        let grants = ctx.runtime.current_grants(ctx.caller).await?;
        for source in &self.readable {
            let method = source_authority(*source, self.personal);
            if !ctx.schema.methods.get(method).and_then(|m| m.required_capability.as_ref())
                .is_some_and(|cap| grants.contains(cap))
            {
                return Err(RuntimeError::denied("search authority changed"));
            }
        }
        Ok(())
    }
    async fn read(
        &self,
        source: op_plugins::state_plugins::cognitive::SearchSource,
        query: &str,
        vector: Option<Vec<f32>>,
        limit: u8,
    ) -> anyhow::Result<Vec<op_plugins::state_plugins::cognitive::SearchHit>> {
        use op_plugins::state_plugins::cognitive::{SearchHit, SearchSource};
        if self.personal {
            ensure!(source == SearchSource::Conversations, "personal questions cannot be embedded");
            let memory = self.backend.personal_memory(&self.context.session_id).await
                .map_err(|_| anyhow!("personal search store unavailable"))?;
            let namespace = &self.context.memory_namespace;
            let entries = memory.store.query_entries(EntryQuery {
                namespace_id: Some(namespace.clone()), limit: Some(256), ..EntryQuery::default()
            }).await?;
            let query = query.to_lowercase();
            return Ok(entries.into_iter().filter_map(|entry| {
                let text = match entry.value {
                    Value::String(s) => s,
                    value => value.to_string(),
                };
                (entry.key.to_lowercase().contains(&query) || text.to_lowercase().contains(&query))
                    .then_some(SearchHit {
                        source, place: entry.key, text, score: 1.0,
                        links: Vec::new(), evidence: None,
                    })
            }).take(usize::from(limit)).collect());
        }
        let mut bound = json!({});
        let namespace = match source {
            SearchSource::Conversations => {
                bind_memory("memory_semantic_query", &self.context, &mut bound)?;
                Some(required_str(&bound, "container_id")?)
            }
            SearchSource::Plugins => None,
            _ => bail!("not a source of the cognitive runtime"),
        };
        let server = self.backend.cognitive().await.map_err(|_| anyhow!("cognitive source unavailable"))?;
        server.search_native(namespace, vector.context("source requires a question vector")?, limit).await
    }
}

fn source_authority(source: op_plugins::state_plugins::cognitive::SearchSource, personal: bool) -> &'static str {
    if personal { "memory_query" } else { crate::runtime_search::authority(source) }
}

/// `<plugin_id>.<schema_hash16>.blob`, read from the sealed catalog.
fn sealed_plugin_ids(dir: &std::path::Path) -> anyhow::Result<Vec<String>> {
    let mut ids = Vec::new();
    for entry in std::fs::read_dir(dir).context("sealed catalog is unreadable")? {
        let name = entry?.file_name();
        if let Some((id, _)) = name
            .to_str()
            .and_then(|name| name.strip_suffix(".blob"))
            .and_then(|name| name.rsplit_once('.'))
        {
            ids.push(id.to_owned());
        }
    }
    Ok(ids)
}

fn memory_operation(method: &str) -> &'static str {
    match method {
        "memory_store" => "store",
        "memory_delete" => "delete",
        "memory_retrieve" => "retrieve",
        "memory_recall" | "memory_query" => "query",
        "memory_semantic_query" => "semantic_query",
        "memory_list_namespaces" => "list_namespaces",
        _ => unreachable!(),
    }
}

impl CognitiveBackend {
    /// Retain the already-open identity owner separately from plugin documents.
    /// Notebook selections use that owner; memory/session metadata use documents.
    pub(crate) fn new(
        identity_store: Arc<CozoGraphShuttle>,
        documents: Arc<RuntimeDocuments>,
    ) -> Self {
        Self {
            memory: MemoryMethods::from_documents(documents.clone()),
            sessions: SessDeclMethods::new(documents),
            cognitive: OnceCell::new(),
            awareness: Arc::new(op_cognitive::ContextAwarenessEngine::new(Default::default())),
            identity_store,
            queries: Default::default(),
            personal: Default::default(),
            recent_searches: Default::default(),
        }
    }

    pub(crate) async fn cognitive(&self) -> Result<&Arc<CognitiveServer>, RuntimeError> {
        self.cognitive
            .get_or_try_init(|| async {
                let path = std::env::var("COGNITIVE_DB_PATH")
                    .unwrap_or_else(|_| "/var/lib/op-dbus/cognitive-memory.db".into());
                let server = tokio::time::timeout(
                    Duration::from_secs(60),
                    CognitiveServer::new_durable_with_context(&path, self.awareness.clone()),
                )
                .await
                .map_err(|_| {
                    RuntimeError::backend(anyhow!("durable cognitive initialization timed out"))
                })?
                .map_err(|error| {
                    RuntimeError::backend(anyhow!("durable cognitive runtime unavailable: {error}"))
                })?;
                self.identity_store
                    .ensure_distinct_from(&server.cozo_shuttle())?;
                for personal in self.personal.lock().await.values() {
                    personal
                        .shuttle
                        .ensure_distinct_from(&server.cozo_shuttle())?;
                }
                Ok(Arc::new(server))
            })
            .await
    }

    pub(crate) async fn dispatch(
        &self,
        ctx: &BackendContext<'_>,
        plugin: &str,
        method: &str,
        args: &Value,
    ) -> Result<BackendOutcome, RuntimeError> {
        if !supports(plugin, method) {
            return Err(RuntimeError::unsupported(format!(
                "no native adapter for {plugin}.{method}"
            )));
        }
        revalidate(ctx).await?;
        match plugin {
            "memory" => {
                let context = MemoryAccessContext {
                    principal_id: ctx.caller.principal_id.clone(),
                    session_id: ctx.caller.session_id.clone(),
                };
                let result =
                    bounded_document(ctx, self.memory.dispatch(&context, method, args)).await?;
                // MemoryState declares backend/isolation only, not entry contents.
                // Durable methods already return the exact CAS-committed domain result.
                Ok(private_result(ctx, result, BackendStateUpdate::Unchanged))
            }
            "sess_decl" => {
                let context = SessDeclAccessContext {
                    principal_id: ctx.caller.principal_id.clone(),
                    session_id: ctx.caller.session_id.clone(),
                };
                let result =
                    bounded_document(ctx, self.sessions.dispatch(&context, method, args)).await?;
                let observed = bounded_document(
                    ctx,
                    self.sessions
                        .dispatch(&context, "list_sessions", &json!({})),
                )
                .await?;
                let sessions = observed
                    .get("sessions")
                    .cloned()
                    .context("session readback omitted sessions")?;
                Ok(private_result(
                    ctx,
                    result,
                    BackendStateUpdate::Replace(json!({"sessions": sessions})),
                ))
            }
            "notebooklm" => self.notebook(ctx, method, args).await,
            "cognitive" => self.dispatch_cognitive(ctx, method, args).await,
            _ => unreachable!("supported plugin was checked"),
        }
    }

    async fn dispatch_cognitive(
        &self,
        ctx: &BackendContext<'_>,
        method: &str,
        args: &Value,
    ) -> Result<BackendOutcome, RuntimeError> {
        if method == "invoke_tool" {
            let requested = required_str(args, "tool_name")?;
            let mut arguments = args.get("arguments").cloned().unwrap_or_else(|| json!({}));
            let target = generic_target(requested, &mut arguments)?;
            if !ctx.schema.methods.contains_key(target) || !supports("cognitive", target) {
                return Err(RuntimeError::denied(
                    "tool has no sealed cognitive method authority",
                ));
            }
            let result = nested(ctx, "cognitive", target, arguments).await?;
            return Ok(private_result(
                ctx,
                json!({"success":true,"tool_name":requested,"result":result}),
                BackendStateUpdate::Unchanged,
            ));
        }
        if let Some((target, arguments)) = hot_target(method, args)? {
            let result = nested(ctx, "cognitive", &target.declaration.name, arguments).await?;
            return Ok(private_result(ctx, result, BackendStateUpdate::Unchanged));
        }
        if let Some(agent) = cognitive_agents::method_by_name(method) {
            let context = selected_context(ctx).await?;
            admit_agent(ctx, &context, agent).await?;
            let result = match agent.category.as_str() {
                "persona" => self.specialist(ctx, args, Some(agent), context).await?,
                "execution" => execute_agent(ctx, agent, args).await?,
                "orchestration" => workflow(ctx, agent, args).await?,
                _ => return Err(RuntimeError::unsupported("unknown native agent category")),
            };
            return Ok(private_result(ctx, result, BackendStateUpdate::Unchanged));
        }
        match method {
            "workflow_query" | "workflow_run" => {
                let target = if method == "workflow_query" {
                    "query_workflows"
                } else {
                    "start_workflow"
                };
                let result = nested(ctx, "workflows", target, args.clone()).await?;
                return Ok(private_result(ctx, result, BackendStateUpdate::Unchanged));
            }
            "schema_read" | "oscal_subids" => {
                let dir = ctx.runtime.catalog_dir().to_path_buf();
                let args = args.clone();
                let schema_read = method == "schema_read";
                let result = tokio::task::spawn_blocking(move || {
                    if schema_read {
                        crate::sealed_schema_reader::read_sealed_schema_result(
                            &dir,
                            required_str(&args, "plugin_id")?,
                        )
                    } else {
                        crate::sealed_schema_reader::read_oscal_subids_result(
                            &dir,
                            args.get("plugin_id").and_then(Value::as_str),
                            args.get("prefix").and_then(Value::as_str),
                        )
                    }
                })
                .await
                .map_err(|error| RuntimeError::backend(error.into()))??;
                return Ok(private_result(ctx, result, BackendStateUpdate::Unchanged));
            }
            "specialist" => {
                let context = selected_context(ctx).await?;
                let result = self.specialist(ctx, args, None, context).await?;
                return Ok(private_result(ctx, result, BackendStateUpdate::Unchanged));
            }
            _ => {}
        }
        if method == "memory_stats" {
            return self.memory_stats(ctx).await;
        }
        if method == "search" {
            return self.search(ctx, args).await;
        }
        if method == "search_outcome" {
            use op_plugins::state_plugins::cognitive::{SearchOutcomeInput, SearchStepAction};
            let input: SearchOutcomeInput = serde_json::from_value(args.clone())?;
            let context = selected_context(ctx).await?;
            let partition = search_partition(ctx, &context)?
                .ok_or_else(|| RuntimeError::denied("personal searches do not have an outcome"))?;
            ctx.runtime.authorize_nested(ctx.caller, "cognitive", "search").await?;
            completed_search(ctx, &input.search_id)?;
            if let Some(parent) = chat_search_parent(ctx)
                && !self.recent_searches.lock().is_ok_and(|recent| recent.iter().any(|row| {
                    row.id == input.search_id && row.partition == partition
                        && row.turn.as_deref() == Some(parent) && row.topic.is_some()
                }))
            {
                return Err(RuntimeError::denied("the hit was not returned to this turn"));
            }
            let session = crate::runtime_agents::search::Session::open(
                ctx, input.search_id, Some(partition),
            ).await?;
            session.call(ctx, SearchStepAction::Used { hit: input.hit }).await?;
            if selected_context(ctx).await? != context {
                return Err(RuntimeError::denied("search context changed"));
            }
            return Ok(private_result(ctx, json!({"recorded":true}), BackendStateUpdate::Unchanged));
        }
        // Personal-mode memory goes to the identity's own volume store and
        // never opens the shared cognitive store.
        let memory_context = if is_memory_method(method) {
            let context = selected_context(ctx).await?;
            if matches!(context.mode, ChatMode::Personal) {
                return self.personal_memory_call(ctx, method, args, &context).await;
            }
            Some(context)
        } else {
            None
        };
        let runtime = self.cognitive().await?;
        revalidate(ctx).await?;
        if method == "get_health" {
            let (remaining, limit) = runtime.quota_manager().status().await;
            let state = json!({"execution_model":"in_process",
                "queries_remaining":remaining,"queries_limit":limit});
            let result = json!({"bridge_owned":true,"execution_model":"in-process","auth_status":"bridge",
                "queries_remaining":remaining,"queries_limit":limit});
            return Ok(private_result(
                ctx,
                result,
                BackendStateUpdate::Merge(state),
            ));
        }
        if method == "doctor" {
            let result = doctor(runtime).await;
            return Ok(private_result(ctx, result, BackendStateUpdate::Unchanged));
        }
        if method == "list_tools" {
            let grants = ctx.runtime.current_grants(ctx.caller).await?;
            let mut tools = Vec::new();
            for (name, declaration) in &ctx.schema.methods {
                if supports("cognitive", name) && name != "invoke_tool" {
                    if let Some(cap) = &declaration.required_capability {
                        if grants.contains(cap) {
                            tools.push(name.clone());
                        }
                    }
                }
            }
            tools.sort();
            return Ok(private_result(
                ctx,
                json!({"tools":tools}),
                BackendStateUpdate::Unchanged,
            ));
        }
        let mut bound = args.clone();
        let context = if let Some(context) = memory_context {
            Some(context)
        } else if matches!(method, "code_context" | "code_index") {
            Some(selected_context(ctx).await?)
        } else {
            None
        };
        if let Some(context) = &context {
            if is_memory_method(method) {
                bind_memory(method, context, &mut bound)
                    .map_err(|error| RuntimeError::denied(error.to_string()))?;
            }
            if method == "code_index" && context.read_only {
                return Err(RuntimeError::denied(
                    "selected chat mode does not permit indexing",
                ));
            }
            if method == "code_context" {
                let object = bound
                    .as_object_mut()
                    .context("code_context expects an object")?;
                let delegated = ctx.checkpoint_target.attribution.as_ref().is_some_and(|binding| {
                    binding.executor_session_id != binding.requestor_session_id
                        || binding.executor_principal_id != binding.requestor_principal_id
                });
                let scope = if delegated { ctx.operation_id.to_string() } else { ctx.caller.session_id.clone() };
                object.insert("session_id".into(), scope.into());
                object.insert(
                    "memory_namespace".into(),
                    if !delegated && context.mode.has_memory() {
                        context.memory_namespace.clone().into()
                    } else {
                        Value::Null
                    },
                );
            }
        }
        let tool = if is_memory_method(method) {
            let operation = memory_operation(method);
            bound
                .as_object_mut()
                .context("memory arguments must be an object")?
                .insert("operation".into(), operation.into());
            "cognitive_memory"
        } else {
            method
        };
        let registry = if matches!(method,
            "memory_store" | "memory_delete" | "memory_semantic_query"
                | "search_blob_vectors" | "refresh_blob_vectors"
        ) {
            runtime.semantic_registry().await.map_err(RuntimeError::before_effect)?
        } else {
            runtime.tool_registry()
        };
        if registry.get_definition(tool).await.is_none() {
            return Err(RuntimeError::backend(anyhow!(
                "native {tool} backend is unavailable; configure its retained provider"
            )));
        }
        revalidate(ctx).await?;
        let input = simd_json::serde::to_owned_value(&bound)?;
        let result = tokio::time::timeout(Duration::from_secs(120), registry.execute(tool, input))
            .await
            .map_err(|_| {
                RuntimeError::unknown(anyhow!(
                    "native cognitive operation timed out; do not retry effects"
                ))
            })?
            .map_err(|error| after_effect(ctx, error))?;
        let mut result = serde_json::to_value(result)?;
        if method == "memory_list_namespaces" {
            let context = context.as_ref().context("memory context is absent")?;
            filter_namespaces(context, &mut result);
        }
        if matches!(method, "memory_store" | "memory_delete") {
            let store = runtime.cozo_shuttle();
            tokio::task::spawn_blocking(move || store.sync_runtime_document_store())
                .await
                .map_err(|error| RuntimeError::unknown(error.into()))?
                .map_err(|error| RuntimeError::unknown(error.into()))?;
            let namespace = required_str(&bound, "namespace")?;
            let key = required_str(&bound, "key")?;
            let entry = runtime
                .memory_store()
                .retrieve_entry(namespace, key)
                .await
                .map_err(RuntimeError::unknown)?;
            let matches = if method == "memory_store" {
                entry.as_ref().is_some_and(|entry| {
                    Some(entry.id.as_str()) == result.get("id").and_then(Value::as_str)
                        && Some(&entry.value) == bound.get("value")
                })
            } else {
                entry.is_none()
            };
            if !matches {
                return Err(RuntimeError::unknown(anyhow!(
                    "durable cognitive memory readback differs from native result"
                )));
            }
        }
        // The sealed cognitive root exposes runtime health, not private memory
        // entries or code corpus contents. Their authority remains Cozo/Qdrant.
        Ok(private_result(ctx, result, BackendStateUpdate::Unchanged))
    }

    /// One question over every source this caller may read. The sources are
    /// read here, inside the one admitted call, with the caller's own rights.
    async fn search(
        &self,
        ctx: &BackendContext<'_>,
        args: &Value,
    ) -> Result<BackendOutcome, RuntimeError> {
        use op_plugins::state_plugins::cognitive::{SearchInput, SearchSource};
        let input: SearchInput = serde_json::from_value(args.clone())?;
        let context = selected_context(ctx).await?;
        let partition = search_partition(ctx, &context)?;
        let personal = partition.is_none();
        let probe = ctx.search_observation(partition.as_deref())?;
        let id = ctx.operation_id.to_string();
        let original = probe.as_deref().unwrap_or(&id);
        if probe.is_some() { completed_search(ctx, original)?; }
        let session = crate::runtime_agents::search::Session::open(
            ctx, original.to_owned(), partition.clone(),
        ).await?;
        let grants = ctx.runtime.current_grants(ctx.caller).await?;
        let readable = crate::runtime_search::SOURCES.into_iter()
            .filter(|source| !personal || *source == SearchSource::Conversations)
            .filter(|source| *source != SearchSource::Conversations || context.mode.has_memory())
            .filter(|source| ctx.schema.methods.get(source_authority(*source, personal))
                .and_then(|method| method.required_capability.as_ref())
                .is_some_and(|capability| grants.contains(capability)
                    && (context.mode != ChatMode::Project || context.effective_capabilities.contains(capability))))
            .collect::<Vec<_>>();
        let native = CognitiveSources { backend: self, context, personal, readable: readable.clone() };
        let plugin_ids = if input.source.is_none() && readable.contains(&SearchSource::Plugins) {
            let dir = ctx.runtime.catalog_dir().to_path_buf();
            tokio::task::spawn_blocking(move || sealed_plugin_ids(&dir)).await
                .map_err(|error| RuntimeError::backend(error.into()))?
                .map_err(RuntimeError::before_effect)?
        } else { Vec::new() };
        let current = partition.filter(|_| probe.is_none())
            .map(|partition| RecentSearch::new(ctx, partition, &input.query, input.source))
            .transpose()?;
        let repeated = current.as_ref().and_then(|current| {
            let recent = self.recent_searches.lock().ok()?;
            recent.iter().rev().find(|prior| current.repeats(prior)).map(|prior| prior.id.clone())
        }).filter(|prior| completed_search(ctx, prior).is_ok());
        let request = crate::runtime_search::Request {
            session: &session, readable, plugin_ids, personal, repeated, probe: probe.is_some(),
        };
        let (output, observe) = crate::runtime_search::search(ctx, &input, request, &native).await?;
        if let Some(mut current) = current {
            current.probe = observe.map(|source| SearchInput {
                query: input.query, context: None, source: Some(source), limit: Some(1),
            });
            let mut recent = self.recent_searches.lock()
                .map_err(|_| RuntimeError::unknown(anyhow!("search history unavailable")))?;
            while recent.len() >= 100 || recent.front().is_some_and(|r| r.at.elapsed() > Duration::from_secs(600)) {
                recent.pop_front();
            }
            recent.push_back(current);
        }
        Ok(private_result(ctx, serde_json::to_value(output)?, BackendStateUpdate::Unchanged))
    }

    /// Counts over the namespaces this caller may see: the identity's own
    /// store in personal mode, otherwise the shared store filtered exactly as
    /// `memory_list_namespaces` filters it.
    async fn memory_stats(&self, ctx: &BackendContext<'_>) -> Result<BackendOutcome, RuntimeError> {
        let context = selected_context(ctx).await?;
        if !context.mode.has_memory() {
            return Err(RuntimeError::denied("memory is disabled in the selected mode"));
        }
        let store = if matches!(context.mode, ChatMode::Personal) {
            self.personal_memory(&context.session_id).await?.store.clone()
        } else {
            self.cognitive().await?.memory_store()
        };
        revalidate(ctx).await?;
        let stats = store
            .get_stats_where(|name| visible_namespace(&context, name))
            .await
            .map_err(RuntimeError::backend)?;
        let entries_by_kind: Vec<Value> = stats
            .entries_by_kind
            .into_iter()
            .map(|(kind, count)| json!({"kind": kind, "count": count}))
            .collect();
        Ok(private_result(
            ctx,
            json!({
                "total_namespaces": stats.total_namespaces,
                "total_entries": stats.total_entries,
                "entries_by_kind": entries_by_kind,
            }),
            BackendStateUpdate::Unchanged,
        ))
    }

    async fn personal_memory(&self, session: &str) -> Result<Arc<PersonalMemory>, RuntimeError> {
        let mut open = self.personal.lock().await;
        if let Some(memory) = open.get(session) {
            return Ok(memory.clone());
        }
        let path = personal_store_path(session).map_err(RuntimeError::before_effect)?;
        let shuttle =
            tokio::task::spawn_blocking(move || CozoGraphShuttle::new_persistent_private(path))
                .await
                .map_err(|error| RuntimeError::backend(error.into()))?
                .map_err(|error| {
                    RuntimeError::backend(anyhow!("personal memory store unavailable: {error}"))
                })?;
        let shuttle = Arc::new(shuttle);
        self.identity_store.ensure_distinct_from(&shuttle)?;
        if let Some(shared) = self.cognitive.get() {
            shared.cozo_shuttle().ensure_distinct_from(&shuttle)?;
        }
        for other in open.values() {
            other.shuttle.ensure_distinct_from(&shuttle)?;
        }
        let store = Arc::new(
            CognitiveMemoryStore::new(shuttle.clone())
                .await
                .map_err(RuntimeError::backend)?,
        );
        let memory = Arc::new(PersonalMemory {
            tool: MemoryTool::new(store.clone(), None),
            store,
            shuttle,
        });
        open.insert(session.to_owned(), memory.clone());
        Ok(memory)
    }

    async fn personal_memory_call(
        &self,
        ctx: &BackendContext<'_>,
        method: &str,
        args: &Value,
        context: &ResolvedChatContext,
    ) -> Result<BackendOutcome, RuntimeError> {
        if method == "memory_semantic_query" {
            return Err(RuntimeError::unsupported(
                "personal memory has no vector index; use memory_query",
            ));
        }
        // Owner rule (2026-12-14): Personal memory is never vectorized.
        if method == "memory_store" && args.get("semantic").and_then(Value::as_bool) == Some(true)
        {
            return Err(RuntimeError::unsupported(
                "personal memory is never vectorized; store without semantic",
            ));
        }
        let mut bound = args.clone();
        bind_memory(method, context, &mut bound)
            .map_err(|error| RuntimeError::denied(error.to_string()))?;
        bound
            .as_object_mut()
            .context("memory arguments must be an object")?
            .insert("operation".into(), memory_operation(method).into());
        let memory = self.personal_memory(&context.session_id).await?;
        revalidate(ctx).await?;
        let input = simd_json::serde::to_owned_value(&bound)?;
        let output = tokio::time::timeout(Duration::from_secs(120), memory.tool.execute(input))
            .await
            .map_err(|_| {
                RuntimeError::unknown(anyhow!(
                    "personal memory operation timed out; do not retry effects"
                ))
            })?
            .map_err(|error| after_effect(ctx, error))?;
        let mut result = serde_json::to_value(output)?;
        if method == "memory_list_namespaces" {
            filter_namespaces(context, &mut result);
        }
        if matches!(method, "memory_store" | "memory_delete") {
            let shuttle = memory.shuttle.clone();
            tokio::task::spawn_blocking(move || shuttle.sync_runtime_document_store())
                .await
                .map_err(|error| RuntimeError::unknown(error.into()))?
                .map_err(|error| RuntimeError::unknown(error.into()))?;
            let namespace = required_str(&bound, "namespace")?;
            let key = required_str(&bound, "key")?;
            let entry = memory
                .store
                .retrieve_entry(namespace, key)
                .await
                .map_err(RuntimeError::unknown)?;
            let matches = if method == "memory_store" {
                entry.as_ref().is_some_and(|entry| {
                    Some(entry.id.as_str()) == result.get("id").and_then(Value::as_str)
                        && Some(&entry.value) == bound.get("value")
                })
            } else {
                entry.is_none()
            };
            if !matches {
                return Err(RuntimeError::unknown(anyhow!(
                    "personal memory readback differs from native result"
                )));
            }
        }
        Ok(private_result(ctx, result, BackendStateUpdate::Unchanged))
    }

    /// Saves one committed call of a Personal session (chat turns included)
    /// in that identity's personal store, under `session/<id>/personal_record`
    /// (outside the `[a-z0-9_-]` names a caller may give a personal
    /// namespace), keyed by operation id and tagged with plugin and method.
    /// Called only from the tracker's commit (`runtime_sled_ledger`), in place
    /// of the sled ledger; the store has no vector index, so none of it is
    /// ever vectorized.
    pub(crate) async fn record_personal_activity(
        &self,
        session: &str,
        key: &str,
        tags: Vec<String>,
        record: Value,
    ) -> anyhow::Result<()> {
        let memory = self
            .personal_memory(session)
            .await
            .map_err(|error| anyhow!("{error}"))?;
        let namespace = format!("{}personal_record", namespace_prefix_for_session(session));
        if memory.store.get_namespace_by_name(&namespace).await?.is_none() {
            memory
                .store
                .upsert_namespace(
                    &namespace,
                    op_cognitive::memory_store::NamespaceKind::Session,
                    Some("Personal session calls and chat turns, never vectorized"),
                    None,
                    None,
                    json!({"session_id": session}),
                )
                .await?;
        }
        memory
            .store
            .store_entry(&namespace, key, record, tags, None)
            .await?;
        let shuttle = memory.shuttle.clone();
        tokio::task::spawn_blocking(move || shuttle.sync_runtime_document_store()).await??;
        ensure!(
            memory.store.retrieve_entry(&namespace, key).await?.is_some(),
            "personal record readback missing"
        );
        Ok(())
    }

    async fn specialist(
        &self,
        ctx: &BackendContext<'_>,
        args: &Value,
        catalog: Option<&CatalogAgentMethod>,
        context: ResolvedChatContext,
    ) -> Result<Value, RuntimeError> {
        let input = if let Some(catalog) = catalog {
            SpecialistInput {
                operation: serde_json::from_value(catalog.operation.clone().into())?,
                question: required_str(args, "question")?.into(),
                path: args.get("path").and_then(Value::as_str).map(str::to_owned),
                domain_hints: vec![catalog.agent_type.clone()],
            }
        } else {
            serde_json::from_value(args.clone())?
        };
        if input.question.trim().is_empty() {
            return Err(RuntimeError::backend(anyhow!(
                "specialist question is empty"
            )));
        }
        // Design belongs to the identity's own chatbot. It is not handed to
        // another agent, and never to `researcher`.
        if input.domain_hints.iter().any(|hint| hint == DESIGN_SPECIALTY) {
            return Err(RuntimeError::denied(
                "design is decided by the identity's own chatbot; no other agent answers for it",
            ));
        }
        let operation = serde_json::to_value(&input.operation)?;
        let component_id = input.path.as_deref().and_then(|path| {
            let normalized = path.trim_start_matches('/');
            let rest = normalized
                .strip_prefix("srv/git/3tchedDbus/crates/")
                .or_else(|| normalized.strip_prefix("crates/"))?;
            let name = rest.split('/').next()?;
            (!name.is_empty()).then(|| format!("crate:{name}"))
        });
        let query = input
            .domain_hints
            .first()
            .cloned()
            .or_else(|| catalog.map(|binding| binding.agent_type.clone()))
            .unwrap_or_default();
        let mut agent_id = None;
        if component_id.is_none() && !query.is_empty() {
            let found = nested(
                ctx,
                "agents",
                "find_owner",
                json!({"component_id": query}),
            )
            .await?;
            agent_id = found
                .get("agent")
                .and_then(|agent| agent.get("agent_id"))
                .and_then(Value::as_str)
                .map(str::to_owned);
        }
        if agent_id.is_none() && component_id.is_none() {
            agent_id = Some("researcher".into());
        }
        let role = crate::runtime_execution_delegation::resolve_role_binding(
            ctx.runtime, ctx.caller,
            op_plugins::state_plugins::execution_delegation::CanonicalExecutorRole::Builder,
        ).await?.role;
        let now = chrono::Utc::now().timestamp_millis();
        role.validate(now).map_err(RuntimeError::before_effect)?;
        if context.project_id.as_deref().is_some_and(|id| id != role.project_id)
            || role.budget.max_tool_calls < 2 || role.budget.max_transitions < 4
        {
            return Err(RuntimeError::denied("specialist needs a matching project and study budget"));
        }
        let mut budget = role.budget;
        budget.max_tool_calls = 2;
        budget.max_transitions = 4;
        budget.deadline_unix_ms = budget.deadline_unix_ms.min(now.saturating_add(300_000));
        let resources = match input.path {
            Some(path) => vec![path],
            None => role.resource_prefixes,
        };
        let definitions = op_agents::recipes::NATIVE_DEFINITIONS.as_ref()
            .map_err(|_| RuntimeError::denied("native catalog unavailable"))?;
        let source_refs = definitions.get(&query)
            .and_then(|definition| definition.source_refs.first())
            .filter(|source| source.source_id == format!("native:registry:{query}"))
            .into_iter().collect::<Vec<_>>();
        let submit = json!({
            "agent_id": agent_id,
            "component_id": component_id,
            "intent": {
                "goal": format!(
                    "{}: {}",
                    operation.as_str().unwrap_or("consult"),
                    input.question
                ),
                "desired_output_contract": {"type": "object"},
                "success_evidence": [format!("specialist:{}", operation.as_str().unwrap_or("consult"))],
                "project_id": role.project_id,
                "resources": resources,
                "read_only": true,
                "constraints": ["answer from lasting specialist; no direct static persona execution"],
                "dependencies": [],
                "budget": budget,
                "source_refs": source_refs,
            },
            "text_ref": null,
        });
        let summary = nested(ctx, "agents", "submit_request", submit).await?;
        let answer = summary
            .get("result")
            .and_then(|result| result.get("summary"))
            .and_then(Value::as_str)
            .map(str::to_owned)
            .or_else(|| {
                summary
                    .get("pending_reasons")
                    .and_then(Value::as_array)
                    .map(|items| {
                        items
                            .iter()
                            .filter_map(Value::as_str)
                            .collect::<Vec<_>>()
                            .join(", ")
                    })
                    .filter(|text| !text.is_empty())
            })
            .unwrap_or_else(|| {
                summary
                    .get("outcome")
                    .and_then(Value::as_str)
                    .unwrap_or("lasting specialist request recorded")
                    .to_owned()
            });
        if answer.trim().is_empty() {
            return Err(RuntimeError::unknown(anyhow!(
                "lasting specialist returned no answer or pending outcome"
            )));
        }
        Ok(serde_json::to_value(SpecialistOutput {
            answer,
            persona: SpecialistPersona {
                name: summary
                    .get("lead_agent_id")
                    .and_then(Value::as_str)
                    .unwrap_or("lasting-agent")
                    .to_owned(),
                domains: input.domain_hints,
                piece_ids: Vec::new(),
                sources: Vec::new(),
            },
            context_used: 0,
            provider: "agents".into(),
            model: String::new(),
        })?)
    }

    async fn notebook(
        &self,
        ctx: &BackendContext<'_>,
        method: &str,
        args: &Value,
    ) -> Result<BackendOutcome, RuntimeError> {
        // Exact notebooklm.* grants authorize the configured shared provider
        // account. Selection and all returned state are private to this caller.
        if method == "notebook_query_status" {
            let input: QueryStatusInput = serde_json::from_value(args.clone())?;
            let result = self
                .queries
                .status(
                    &ctx.caller.principal_id,
                    &ctx.caller.session_id,
                    &input.query_id,
                )
                .await?;
            return Ok(private_result(
                ctx,
                serde_json::to_value(result)?,
                BackendStateUpdate::Unchanged,
            ));
        }
        let selected = selected_notebook(ctx).await?;
        if method == "notebook_query_start" {
            let input: NotebookQueryInput = serde_json::from_value(args.clone())?;
            let (notebook_id, timeout) =
                crate::notebooklm_queries::NotebookQueries::prepare(&input, selected.as_deref())?;
            let invocation = crate::nlm_cli::nlm_argv("notebook_query", args, Some(&notebook_id))?;
            revalidate(ctx).await?;
            let runtime = ctx.runtime.clone();
            let caller = ctx.caller.for_background();
            let capability = ctx
                .declaration
                .required_capability
                .clone()
                .context("query capability absent")?;
            let result = self
                .queries
                .start(
                    &ctx.caller.principal_id,
                    &ctx.caller.session_id,
                    notebook_id,
                    timeout,
                    async move {
                        runtime
                            .require_capability(&caller, &capability)
                            .await
                            .map_err(|error| anyhow!("{error}"))?;
                        let result = crate::nlm_cli::run_notebooklm_query(&invocation).await?;
                        runtime
                            .require_capability(&caller, &capability)
                            .await
                            .map_err(|error| anyhow!("{error}"))?;
                        Ok(result)
                    },
                )
                .await?;
            return Ok(private_result(
                ctx,
                serde_json::to_value(result)?,
                BackendStateUpdate::Unchanged,
            ));
        }
        let result = match crate::nlm_cli::notebooklm_dispatch(method, args, selected.as_deref())? {
            crate::nlm_cli::NotebooklmDispatch::LocalSelect { notebook_id } => {
                // Resolve the real provider notebook before committing selection.
                nested(
                    ctx,
                    "notebooklm",
                    "notebook_get",
                    json!({"notebook_id":notebook_id}),
                )
                .await?;
                revalidate(ctx).await?;
                let store = ctx.runtime.identity_store().clone();
                let session = ctx.caller.session_id.clone();
                let expected = notebook_id.clone();
                tokio::task::spawn_blocking(move || -> anyhow::Result<()> {
                    store.run_query(
                        "?[session_id, notebook_id] <- [[$session, $notebook]] :put notebooklm_selection {session_id => notebook_id}",
                        Some(json!({"session":session,"notebook":notebook_id})),
                    )?;
                    store.sync_runtime_document_store()?;
                    Ok(())
                }).await.map_err(|error| RuntimeError::unknown(error.into()))?.map_err(RuntimeError::unknown)?;
                let readback = selected_notebook(ctx)
                    .await
                    .map_err(|error| {
                        RuntimeError::unknown(anyhow!(
                            "selection committed but readback failed: {error}"
                        ))
                    })?
                    .ok_or_else(|| {
                        RuntimeError::unknown(anyhow!("committed notebook selection is absent"))
                    })?;
                if readback != expected {
                    return Err(RuntimeError::unknown(anyhow!(
                        "durable notebook selection differs from the committed selection"
                    )));
                }
                json!({"selected_notebook_id":readback,"session_id":ctx.caller.session_id})
            }
            crate::nlm_cli::NotebooklmDispatch::Cli(invocation) => {
                revalidate(ctx).await?;
                crate::nlm_cli::run_notebooklm_method(method, &invocation)
                    .await
                    .map_err(|error| {
                        if notebook_has_effect(method, args) {
                            RuntimeError::unknown(error)
                        } else {
                            RuntimeError::backend(error)
                        }
                    })?
            }
        };
        let mut state = NotebookLmPlugin::current_state();
        state.selected_notebook_id = selected_notebook(ctx).await.map_err(|error| {
            RuntimeError::unknown(anyhow!(
                "NotebookLM readback failed after execution: {error}"
            ))
        })?;
        if let Some(status) = crate::nlm_cli::auth_status_from_value(&result) {
            state.status = if status == "configured" {
                "ready"
            } else {
                "authentication_required"
            }
            .into();
            state.auth.profile_configured = status == "configured";
            let action = crate::nlm_cli::ready_marker_action(&status);
            crate::nlm_cli::apply_ready_marker(crate::nlm_cli::NOTEBOOKLM_AUTH_READY, action)
                .map_err(|error| {
                    RuntimeError::unknown(anyhow!(
                        "NotebookLM auth ready marker update failed: {error}"
                    ))
                })?;
        }
        crate::nlm_cli::touch_bin_ready_marker(&crate::nlm_cli::nlm_bin()).map_err(|error| {
            RuntimeError::unknown(anyhow!(
                "NotebookLM binary ready marker update failed: {error}"
            ))
        })?;
        Ok(private_result(
            ctx,
            result,
            BackendStateUpdate::Replace(serde_json::to_value(state)?),
        ))
    }
}

/// Diagnostics of the native runtime this bridge owns. Reports whether each
/// backend is reachable and configured, never memory contents or counts.
async fn doctor(runtime: &CognitiveServer) -> Value {
    let mut components = Vec::new();
    let mut recommendations: Vec<String> = Vec::new();
    let mut healthy = true;

    match runtime.memory_store().get_stats_where(|_| false).await {
        Ok(_) => components.push(json!({"name":"memory_store","status":"ok",
            "details":{"reachable":true}})),
        Err(error) => {
            healthy = false;
            components.push(json!({"name":"memory_store","status":"error",
                "details":{"error":error.to_string()}}));
            recommendations.push("The durable cognitive Cozo store did not answer a query.".into());
        }
    }
    let semantic = runtime.qdrant_shuttle().is_some();
    let status = if semantic { "ok" } else { "unavailable" };
    components.push(json!({"name":"semantic_shuttle","status":status,
        "details":{"configured":semantic}}));
    if !semantic {
        healthy = false;
        recommendations.push("Qdrant semantic shuttle is not configured; memory_semantic_query and blob vectors are unavailable.".into());
    }
    let rag = runtime.rag_pipeline().is_some();
    let status = if rag { "ok" } else { "unavailable" };
    components.push(json!({"name":"code_rag","status":status,
        "details":{"configured":rag}}));
    if !rag {
        healthy = false;
        recommendations.push("Code RAG pipeline is not configured (no Voyage key); code_search, code_context and code_index are unavailable.".into());
    }
    components.push(json!({"name":"context_awareness","status":"ok",
        "details":{"active_sessions":runtime.context_engine().get_active_session_count()}}));
    let quota = runtime.quota_manager();
    let (remaining, limit) = quota.status().await;
    let tier = quota.tier().await;
    let status = if remaining == 0 { "exhausted" } else { "ok" };
    components.push(json!({"name":"quota","status":status,
        "details":{"tier":tier.name,"remaining":remaining,"limit":limit}}));
    if remaining == 0 {
        recommendations.push("Query quota is exhausted until the daily reset.".into());
    }
    let gemini = op_cognitive::gemini_fallback::GeminiFallback::new()
        .is_available()
        .await;
    let status = if gemini { "ok" } else { "unavailable" };
    components.push(json!({"name":"gemini_fallback","status":status,
        "details":{"available":gemini}}));
    if !gemini {
        recommendations.push("Gemini fallback is unavailable; gemini_query will fail until its key is configured.".into());
    }
    let overall = if healthy { "healthy" } else { "degraded" };
    json!({
        "timestamp": chrono::Utc::now().to_rfc3339(),
        "overall_status": overall,
        "components": components,
        "recommendations": recommendations,
    })
}

fn private_result(
    ctx: &BackendContext<'_>,
    result: Value,
    state: BackendStateUpdate,
) -> BackendOutcome {
    BackendOutcome {
        result,
        state,
        scope: StateScope::Private {
            principal_id: ctx.caller.principal_id.clone(),
            session_id: ctx.caller.session_id.clone(),
        },
        additional: Vec::new(),
        guard: None,
    }
}

async fn bounded_document<F>(ctx: &BackendContext<'_>, operation: F) -> Result<Value, RuntimeError>
where
    F: Future<Output = anyhow::Result<Value>>,
{
    tokio::time::timeout(Duration::from_secs(60), operation)
        .await
        .map_err(|_| {
            after_effect(
                ctx,
                anyhow!("native document operation timed out; reconcile before another mutation"),
            )
        })?
        .map_err(|error| document_error(ctx, error))
}

async fn revalidate(ctx: &BackendContext<'_>) -> Result<(), RuntimeError> {
    let capability = ctx
        .declaration
        .required_capability
        .as_deref()
        .context("native operation lacks a sealed capability")?;
    ctx.runtime.require_capability(ctx.caller, capability).await
}

async fn nested(
    ctx: &BackendContext<'_>,
    plugin: &str,
    method: &str,
    args: Value,
) -> Result<Value, RuntimeError> {
    revalidate(ctx).await?;
    Ok(ctx.mounted_child(plugin, method, args).await?.result)
}

async fn selected_context(ctx: &BackendContext<'_>) -> Result<ResolvedChatContext, RuntimeError> {
    // Read the asking session's context in process. A nested project.get_context
    // call starts a new checkpointed operation inside this admitted one, which
    // Runtime::call refuses ("new operation requires persisted continuation"),
    // so every memory method failed with outcome_unknown. Same authorization
    // and resolution as get_context; no nested effect root.
    revalidate(ctx).await?;
    let context = crate::runtime_workspace::project::current_chat_context(ctx)
        .await
        .map_err(RuntimeError::before_effect)?;
    if context.session_id != ctx.caller.session_id {
        return Err(RuntimeError::denied(
            "project context is not bound to the verified session",
        ));
    }
    Ok(context)
}

fn document_error(ctx: &BackendContext<'_>, error: anyhow::Error) -> RuntimeError {
    if error.downcast_ref::<RuntimeDocumentUncertain>().is_some() {
        RuntimeError::unknown(error)
    } else if error.downcast_ref::<RuntimeDocumentRejected>().is_some() {
        RuntimeError::backend(error)
    } else {
        after_effect(ctx, error)
    }
}

fn after_effect(ctx: &BackendContext<'_>, error: anyhow::Error) -> RuntimeError {
    if ctx.declaration.side_effect == SideEffect::Mutation {
        RuntimeError::unknown(error)
    } else {
        RuntimeError::backend(error)
    }
}

fn required_str<'a>(value: &'a Value, key: &str) -> anyhow::Result<&'a str> {
    value
        .get(key)
        .and_then(Value::as_str)
        .filter(|value| !value.trim().is_empty())
        .with_context(|| format!("{key} is required"))
}

fn is_memory_method(method: &str) -> bool {
    matches!(
        method,
        "memory_store"
            | "memory_recall"
            | "memory_retrieve"
            | "memory_query"
            | "memory_delete"
            | "memory_list_namespaces"
            | "memory_semantic_query"
    )
}

fn bind_memory(
    method: &str,
    context: &ResolvedChatContext,
    args: &mut Value,
) -> anyhow::Result<()> {
    ensure!(
        context.mode.has_memory(),
        "memory is disabled in the selected mode"
    );
    let writes = matches!(method, "memory_store" | "memory_delete");
    ensure!(
        !writes || !context.read_only,
        "memory is read-only in this mode"
    );
    ensure!(
        !writes || args.get("key").and_then(Value::as_str) != Some("_identity"),
        "memory identity metadata is not caller writable"
    );
    let personal_root = context.personal_memory_namespace.as_deref();
    let namespace = match (context.mode, args.get("namespace").and_then(Value::as_str)) {
        (ChatMode::Personal, Some(name)) if !name.contains('/') => {
            validate_personal_namespace(name)?;
            format!(
                "{}personal/{name}",
                namespace_prefix_for_session(&context.session_id)
            )
        }
        // Container-scoped ControlPlane also admits the bound personal root
        // or a bare personal sub-name under this session.
        (ChatMode::ControlPlane, Some(name)) if personal_root.is_some() && !name.contains('/') => {
            validate_personal_namespace(name)?;
            format!(
                "{}personal/{name}",
                namespace_prefix_for_session(&context.session_id)
            )
        }
        (_, Some(name)) if personal_root == Some(name) => name.to_owned(),
        (_, Some(name))
            if personal_root.is_some_and(|root| {
                name.strip_prefix(root)
                    .is_some_and(|rest| rest.starts_with('/'))
            }) =>
        {
            name.to_owned()
        }
        _ => context.memory_namespace.clone(),
    };
    let object = args
        .as_object_mut()
        .context("memory arguments must be an object")?;
    object.insert("namespace".into(), namespace.clone().into());
    object.insert("container_id".into(), namespace.into());
    object.insert("identity_id".into(), context.session_id.clone().into());
    object.remove("wireguard_pubkey");
    Ok(())
}

/// The one namespace-visibility rule shared by listing and stats.
fn visible_namespace(context: &ResolvedChatContext, name: &str) -> bool {
    name == "agent_pieces"
        || name == context.memory_namespace
        || name.starts_with(&namespace_prefix_for_session(&context.session_id))
}

fn filter_namespaces(context: &ResolvedChatContext, result: &mut Value) {
    if let Some(namespaces) = result.get_mut("namespaces").and_then(Value::as_array_mut) {
        namespaces.retain(|entry| {
            entry
                .get("name")
                .and_then(Value::as_str)
                .is_some_and(|name| visible_namespace(context, name))
        });
        let count = namespaces.len();
        result["count"] = count.into();
    }
}

fn generic_target<'a>(requested: &'a str, arguments: &mut Value) -> anyhow::Result<&'a str> {
    ensure!(
        requested != "invoke_tool",
        "recursive generic invocation is forbidden"
    );
    if requested != "cognitive_memory" {
        return Ok(requested);
    }
    let target = match required_str(arguments, "operation")? {
        "store" => "memory_store",
        "retrieve" => "memory_retrieve",
        "query" => "memory_query",
        "semantic_query" => "memory_semantic_query",
        "delete" => "memory_delete",
        "list_namespaces" => "memory_list_namespaces",
        "stats" => "memory_stats",
        _ => bail!("memory operation has no sealed method authority"),
    };
    arguments
        .as_object_mut()
        .context("tool arguments must be an object")?
        .remove("operation");
    Ok(target)
}

fn hot_target(
    method: &str,
    args: &Value,
) -> anyhow::Result<Option<(&'static CatalogAgentMethod, Value)>> {
    let agent = match method {
        "rust_pro" => "rust-pro",
        "python_pro" => "python-pro",
        "typescript_pro" => "typescript-pro",
        "sequential_thinking" => "sequential-thinking",
        "context_manager" => "context-manager",
        "code_review_orchestrator" => "code-review-orchestrator",
        _ => return Ok(None),
    };
    let operation = required_str(args, "operation")?;
    let target = cognitive_agents::catalog_agent_method(agent, operation)
        .context("unsupported native agent operation")?;
    let mut normalized = args
        .as_object()
        .context("agent arguments must be an object")?
        .clone();
    normalized.remove("operation");
    normalized.retain(|_, value| !value.is_null());
    if agent == "rust-pro" && !matches!(operation, "build" | "run") {
        ensure!(
            normalized.get("release").and_then(Value::as_bool) != Some(true),
            "release is supported only for build and run"
        );
        normalized.remove("release");
    }
    Ok(Some((target, normalized.into())))
}

async fn admit_agent(
    ctx: &BackendContext<'_>,
    context: &ResolvedChatContext,
    agent: &CatalogAgentMethod,
) -> Result<(), RuntimeError> {
    if context.read_only
        && (agent.category == "execution"
            || matches!(agent.operation.as_str(), "run" | "run_workflow"))
    {
        return Err(RuntimeError::denied("selected chat mode is read-only"));
    }
    if context.mode == ChatMode::Project {
        let capability = agent
            .declaration
            .required_capability
            .as_deref()
            .context("catalog capability absent")?;
        if !context.allowed_agents.contains(&agent.agent_type)
            || !context.effective_capabilities.contains(capability)
        {
            return Err(RuntimeError::denied(
                "selected project does not allow this agent and capability",
            ));
        }
    }
    revalidate(ctx).await
}

async fn execute_agent(
    ctx: &BackendContext<'_>,
    agent: &CatalogAgentMethod,
    args: &Value,
) -> Result<Value, RuntimeError> {
    let implementation = op_agents::unified::GLOBAL_REGISTRY
        .get_normalized(&agent.agent_type)
        .context("native execution implementation is absent")?;
    // Language identifies a planner, not a credential-bearing executor.
    let role = op_plugins::state_plugins::execution_delegation::CanonicalExecutorRole::Builder;
    let plan = op_agents::execution_plan::plan_catalog_execution(
        implementation.id(),
        &agent.operation,
        args,
    )
    .map_err(RuntimeError::before_effect)?;
    revalidate(ctx).await?;
    let op_agents::execution_plan::CatalogExecutionPlan {
        command,
        working_directory,
        resource,
        timeout_secs,
        ..
    } = plan;
    let delegated = crate::runtime_execution_delegation::execute_command(
        ctx,
        role,
        Some("builder"),
        crate::runtime_execution_delegation::COGNITIVE_PROJECT_ID,
        &resource,
        false,
        command,
        working_directory.as_deref(),
        timeout_secs,
    )
    .await?;
    let output = delegated.output;
    let exit_code = i32::try_from(output.exit_code).map_err(|_| {
        RuntimeError::unknown(anyhow!("delegated executor returned an invalid exit status"))
    })?;
    Ok(json!({
        "agent_type": agent.agent_type,
        "operation": agent.operation,
        "exit_code": exit_code,
        "stdout": output.stdout,
        "stderr": output.stderr,
    }))
}

async fn selected_notebook(ctx: &BackendContext<'_>) -> Result<Option<String>, RuntimeError> {
    let store = ctx.runtime.identity_store().clone();
    let session = ctx.caller.session_id.clone();
    let rows = tokio::task::spawn_blocking(move || {
        store.run_query(
        "?[notebook_id] := *notebooklm_selection{session_id, notebook_id}, session_id = $session",
        Some(json!({"session":session})),
    )
    })
    .await
    .map_err(|error| RuntimeError::backend(error.into()))??;
    Ok(rows
        .as_array()
        .and_then(|rows| rows.first())
        .and_then(|row| row.get("notebook_id"))
        .and_then(Value::as_str)
        .map(str::to_owned))
}

fn notebook_has_effect(method: &str, args: &Value) -> bool {
    !matches!(
        method,
        "notebook_list"
            | "notebook_get"
            | "notebook_describe"
            | "source_list_drive"
            | "source_describe"
            | "source_get_content"
            | "chat_list"
            | "chat_get"
            | "studio_status"
            | "research_status"
            | "notebook_share_status"
            | "server_info"
            | "get_health"
    ) || args.get("output_path").and_then(Value::as_str).is_some()
}

async fn workflow(
    ctx: &BackendContext<'_>,
    agent: &CatalogAgentMethod,
    args: &Value,
) -> Result<Value, RuntimeError> {
    let owner = op_agents::unified::GLOBAL_REGISTRY
        .get_normalized(&agent.agent_type)
        .context("native orchestration implementation is absent")?;
    let defaults = || {
        owner
            .workflow_steps()
            .into_iter()
            .map(|step| {
                json!({
                    "name":step.name,"agent_type":step.agent_type,"operation":step.operation,
                    "arguments":step.args_template,"condition":step.condition,
                })
            })
            .collect::<Vec<_>>()
    };
    if matches!(agent.operation.as_str(), "list" | "list_steps") {
        return Ok(json!({"workflow_agent":agent.agent_type,"steps":defaults()}));
    }
    let steps = args
        .get("steps")
        .and_then(Value::as_array)
        .cloned()
        .unwrap_or_else(defaults);
    let mut errors = Vec::new();
    if steps.is_empty() || steps.len() > 64 {
        errors.push(json!({"code":"invalid_size","message":"workflow requires 1 to 64 steps"}));
    }
    let allowed: BTreeSet<String> = owner
        .delegated_agents()
        .into_iter()
        .map(|name| name.replace('_', "-"))
        .collect();
    for (index, step) in steps.iter().enumerate() {
        if let Err(error) = validate_workflow_step(&allowed, step) {
            errors.push(json!({"index":index,"code":"invalid_step","message":error.to_string()}));
        }
    }
    let mut execution_tail = false;
    for (index, step) in steps.iter().enumerate() {
        let Ok(target) = step_target(step) else {
            continue;
        };
        if target.category == "execution" {
            execution_tail = true;
        } else if execution_tail {
            errors.push(json!({
                "index": index,
                "code": "post_execution_step",
                "message": "a one-way delegated execution tail cannot return to an in-process agent"
            }));
        }
    }
    if agent.operation == "validate" {
        return Ok(
            json!({"valid":errors.is_empty(),"workflow_agent":agent.agent_type,"errors":errors,"steps":steps}),
        );
    }
    if !matches!(agent.operation.as_str(), "run" | "run_workflow") {
        return Err(RuntimeError::unsupported(
            "unsupported orchestration operation",
        ));
    }
    if !errors.is_empty() {
        return Err(RuntimeError::backend(anyhow!(
            "workflow validation failed: {errors:?}"
        )));
    }
    // Admit every required child grant before the first effect, then re-admit
    // each step at its actual runtime execution boundary.
    for step in &steps {
        let target = step_target(step)?;
        ctx.runtime
            .require_capability(
                ctx.caller,
                target
                    .declaration
                    .required_capability
                    .as_deref()
                    .context("child capability absent")?,
            )
            .await?;
    }
    let mut results = Vec::with_capacity(steps.len());
    let mut previous: Option<Value> = None;
    for (index, step) in steps.iter().enumerate() {
        let target = step_target(step)?;
        let mut arguments = normalized_step_arguments(target, step)?;
        let schema = serde_json::to_value(&target.declaration.args)?;
        if schema
            .get("properties")
            .and_then(Value::as_object)
            .is_some_and(|properties| properties.contains_key("context"))
        {
            let object = arguments
                .as_object_mut()
                .context("workflow arguments must be an object")?;
            if !object.contains_key("context") {
                let mut context = args
                    .get("context")
                    .and_then(Value::as_str)
                    .unwrap_or_default()
                    .to_string();
                if let Some(previous) = &previous {
                    context.push_str("\nprevious_step_result: ");
                    context.push_str(&serde_json::to_string(previous)?);
                }
                if !context.is_empty() {
                    object.insert("context".into(), context.into());
                }
            }
        }
        jsonschema::validate(&schema, &arguments).map_err(|error| {
            RuntimeError::before_effect(anyhow!(
                "workflow child arguments violate schema after context binding: {error}"
            ))
        })?;
        let result = (if target.category == "execution" {
            ctx.runtime
                .require_capability(
                    ctx.caller,
                    target
                        .declaration
                        .required_capability
                        .as_deref()
                        .context("child capability absent")?,
                )
                .await?;
            execute_agent(ctx, target, &arguments).await
        } else {
            nested(ctx, "cognitive", &target.declaration.name, arguments).await
        })
        .map_err(|error| {
                if results.is_empty() {
                    error
                } else {
                    RuntimeError::unknown(anyhow!(
                        "workflow stopped after committed child effects: {error}"
                    ))
                }
            })?;
        let successful = if target.category == "execution" {
            result
                .get("exit_code")
                .and_then(Value::as_i64)
                .context("executor result omitted exit_code")?
                == 0
        } else {
            result
                .get("success")
                .and_then(Value::as_bool)
                .unwrap_or(true)
        };
        let expected = step
            .get("condition")
            .and_then(Value::as_str)
            .map(|condition| condition != "expect_failure")
            .unwrap_or(true);
        if successful != expected {
            return Err(RuntimeError::unknown(anyhow!(
                "workflow child {} violated its expected outcome after execution",
                target.declaration.name
            )));
        }
        previous = Some(result.clone());
        results.push(json!({"index":index,"agent_type":target.agent_type,"operation":target.operation,"success":true,"result":result}));
    }
    Ok(
        json!({"ok":true,"workflow_agent":agent.agent_type,"steps_completed":results.len(),"results":results,"context":args.get("context")}),
    )
}

fn step_target(step: &Value) -> anyhow::Result<&'static CatalogAgentMethod> {
    cognitive_agents::catalog_agent_method(
        required_str(step, "agent_type")?,
        required_str(step, "operation")?,
    )
    .context("workflow child has no sealed catalog declaration")
}

fn normalized_step_arguments(target: &CatalogAgentMethod, step: &Value) -> anyhow::Result<Value> {
    let mut arguments = step.get("arguments").cloned().unwrap_or_else(|| json!({}));
    let schema = serde_json::to_value(&target.declaration.args)?;
    let object = arguments
        .as_object_mut()
        .context("workflow arguments must be an object")?;
    if !object.contains_key("question")
        && schema
            .get("properties")
            .and_then(Value::as_object)
            .is_some_and(|properties| properties.contains_key("question"))
    {
        if let Some(question) = object.remove("query") {
            object.insert("question".into(), question);
        }
    }
    Ok(arguments)
}

fn validate_workflow_step(allowed: &BTreeSet<String>, step: &Value) -> anyhow::Result<()> {
    let target = step_target(step)?;
    ensure!(
        target.category != "orchestration",
        "nested orchestration is not permitted"
    );
    ensure!(
        allowed.contains(&target.agent_type.replace('_', "-")),
        "orchestration does not allow this child agent"
    );
    if let Some(condition) = step.get("condition").and_then(Value::as_str) {
        ensure!(
            matches!(condition, "expect_success" | "expect_failure"),
            "unsupported workflow condition"
        );
    }
    let arguments = normalized_step_arguments(target, step)?;
    jsonschema::validate(&serde_json::to_value(&target.declaration.args)?, &arguments)
        .map_err(|error| anyhow!("workflow child arguments violate schema: {error}"))
}

#[cfg(test)]
mod personal_memory_tests {
    use super::personal_store_path;

    #[test]
    fn personal_store_needs_a_canonical_session_and_its_identity_volume() {
        assert!(personal_store_path("not-a-uuid").is_err());
        assert!(personal_store_path("2A2D9AA8-5468-309C-2DB4-342221450DE8").is_err());
        // A canonical session without an identity volume has no personal store.
        assert!(personal_store_path("00000000-0000-4000-8000-000000000001").is_err());
    }

    #[test]
    fn personal_memory_is_never_paired_with_qdrant() {
        let source = include_str!("runtime_cognitive.rs");
        assert!(source.contains("tool: MemoryTool::new(store.clone(), None),"));
    }

    #[test]
    fn container_control_plane_may_use_bound_personal_memory() {
        use super::bind_memory;
        use op_plugins::state_plugins::project::{ChatMode, ResolvedChatContext};
        let context = ResolvedChatContext {
            mode: ChatMode::ControlPlane,
            session_id: "sess".into(),
            memory_namespace: "session/sess/control_plane".into(),
            personal_memory_namespace: Some("session/sess/personal".into()),
            ..ResolvedChatContext::default()
        };
        let mut args = serde_json::json!({"key": "k", "value": "v", "namespace": "notes"});
        bind_memory("memory_store", &context, &mut args).unwrap();
        assert_eq!(args["namespace"], "session/sess/personal/notes");
        let mut root =
            serde_json::json!({"key": "k", "value": "v", "namespace": "session/sess/personal"});
        bind_memory("memory_store", &context, &mut root).unwrap();
        assert_eq!(root["namespace"], "session/sess/personal");
        let mut plane = serde_json::json!({"key": "k", "value": "v"});
        bind_memory("memory_store", &context, &mut plane).unwrap();
        assert_eq!(plane["namespace"], "session/sess/control_plane");
    }

    #[test]
    fn memory_stats_counts_only_namespaces_listing_would_show() {
        use super::{namespace_prefix_for_session, visible_namespace};
        use op_plugins::state_plugins::project::{ChatMode, ResolvedChatContext};
        let context = ResolvedChatContext {
            mode: ChatMode::ControlPlane,
            session_id: "sess".into(),
            memory_namespace: "project/shared".into(),
            ..ResolvedChatContext::default()
        };
        let own = format!("{}notes", namespace_prefix_for_session("sess"));
        let other = format!("{}notes", namespace_prefix_for_session("other"));
        assert!(visible_namespace(&context, "project/shared"));
        assert!(visible_namespace(&context, "agent_pieces"));
        assert!(visible_namespace(&context, &own));
        assert!(!visible_namespace(&context, &other));
        assert!(!visible_namespace(&context, "soul:chatbot"));
    }

    #[test]
    fn generic_memory_stats_reaches_its_sealed_method_and_soul_stays_closed() {
        use super::generic_target;
        let mut args = serde_json::json!({"operation": "stats"});
        assert_eq!(generic_target("cognitive_memory", &mut args).unwrap(), "memory_stats");
        let mut soul = serde_json::json!({"operation": "ensure_soul"});
        assert!(generic_target("cognitive_memory", &mut soul).is_err());
    }

    #[test]
    fn ported_methods_are_bridge_supported_and_sealed() {
        let schema = op_plugins::cognitive_plugin_schema();
        for method in ["memory_stats", "search_blob_vectors", "refresh_blob_vectors", "doctor"] {
            assert!(super::supports("cognitive", method), "{method} is not dispatched");
            assert!(schema.methods.contains_key(method), "{method} is not sealed");
        }
    }
}
