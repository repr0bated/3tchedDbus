//! Bridge-owned cognitive runtime.
//!
//! Single persistent backend (CozoDB) hosts every relation:
//! memory namespaces/entries, users, sessions, compliance graph, subid registry, audit log.
//! This type owns no listener; `op-grpc-bridge` dispatches authenticated calls
//! into its tool registry in process.

use crate::code_tools::register_code_tools;
use crate::cognitive_tools::CognitiveToolRegistry;
use crate::context_awareness::{ContextAwarenessConfig, ContextAwarenessEngine};
use crate::cozo_shuttle::CozoGraphShuttle;
use crate::memory_store::CognitiveMemoryStore;
use crate::qdrant_shuttle::QdrantSemanticShuttle;
use crate::quota::QuotaManager;
use crate::rag_pipeline::{RagPipeline, default_collection_from_env};
use crate::session::SessionManager;
use crate::typed_tools;
use op_mcp::tool_registry::ToolRegistry;
use std::path::PathBuf;
use std::sync::Arc;

pub struct CognitiveServer {
    memory_store: Arc<CognitiveMemoryStore>,
    cozo_shuttle: Arc<CozoGraphShuttle>,
    qdrant_shuttle: Option<Arc<QdrantSemanticShuttle>>,
    reconnected: tokio::sync::OnceCell<(Arc<QdrantSemanticShuttle>, Arc<ToolRegistry>)>,
    tool_registry: Arc<ToolRegistry>,
    session_manager: Arc<SessionManager>,
    quota_manager: Arc<QuotaManager>,
    /// Code-RAG pipeline (Voyage + Qdrant). `None` when no Voyage key is found.
    rag_pipeline: Option<Arc<RagPipeline>>,
    /// Proactive coding-context awareness engine.
    context_engine: Arc<ContextAwarenessEngine>,
}

impl CognitiveServer {
    /// Create a new in-memory Cognitive server.
    pub async fn new_in_memory() -> Result<Self, Box<dyn std::error::Error>> {
        Self::new(":memory:").await
    }

    /// `db_path` is the CozoDB directory backing relations, or `":memory:"` for ephemeral mode.
    /// If opening a persistent path fails (e.g. `op-grpc-bridge` holds the RocksDB write lock),
    /// this gracefully falls back to in-memory mode rather than crashing.
    pub async fn new(db_path: &str) -> Result<Self, Box<dyn std::error::Error>> {
        let cozo_shuttle = if db_path == ":memory:" || db_path.is_empty() || db_path == "memory" {
            Arc::new(CozoGraphShuttle::new_in_memory()?)
        } else {
            match CozoGraphShuttle::new_persistent(PathBuf::from(db_path)) {
                Ok(shuttle) => Arc::new(shuttle),
                Err(e) => {
                    tracing::warn!(
                        error = %e,
                        path = %db_path,
                        "Could not open persistent CozoDB (likely locked by op-grpc-bridge). Falling back to in-memory store."
                    );
                    Arc::new(CozoGraphShuttle::new_in_memory()?)
                }
            }
        };
        Self::new_with_shuttle(cozo_shuttle).await
    }

    /// Open the production durable store without an in-memory fallback.
    ///
    /// The bridge uses this constructor so a locked or unavailable Cozo path is
    /// reported to the caller as `Unavailable` instead of acknowledging writes
    /// that disappear at restart.  The process may still start and serve
    /// non-cognitive plugins because initialization is lazy at the call site.
    pub async fn new_durable(db_path: &str) -> Result<Self, Box<dyn std::error::Error>> {
        Self::new_durable_with_context(
            db_path, Arc::new(ContextAwarenessEngine::new(ContextAwarenessConfig::default())),
        ).await
    }

    /// The bridge has a live awareness engine before its first durable-store
    /// read. A scoped suggestion must not open a database or vector client.
    pub async fn new_durable_with_context(
        db_path: &str, context_engine: Arc<ContextAwarenessEngine>,
    ) -> Result<Self, Box<dyn std::error::Error>> {
        if db_path.is_empty() || db_path == ":memory:" || db_path == "memory" {
            return Err("a durable CognitiveServer requires a persistent Cozo path".into());
        }
        let cozo_shuttle = Arc::new(CozoGraphShuttle::new_persistent(PathBuf::from(db_path))?);
        Self::initialize(cozo_shuttle, context_engine).await
    }

    /// Create a Cognitive server with a pre-configured CozoGraphShuttle.
    pub async fn new_with_shuttle(
        cozo_shuttle: Arc<CozoGraphShuttle>,
    ) -> Result<Self, Box<dyn std::error::Error>> {
        Self::initialize(
            cozo_shuttle, Arc::new(ContextAwarenessEngine::new(ContextAwarenessConfig::default())),
        ).await
    }

    async fn initialize(
        cozo_shuttle: Arc<CozoGraphShuttle>, context_engine: Arc<ContextAwarenessEngine>,
    ) -> Result<Self, Box<dyn std::error::Error>> {
        let memory_store = Arc::new(CognitiveMemoryStore::new(cozo_shuttle.clone()).await?);

        let tool_registry = Arc::new(ToolRegistry::new());

        let qdrant_shuttle = match QdrantSemanticShuttle::new().await {
            Ok(shuttle) => Some(Arc::new(shuttle)),
            Err(e) => {
                tracing::warn!(
                    error = %e,
                    "Qdrant Semantic Shuttle unavailable; cognitive will continue without vector retrieval"
                );
                None
            }
        };

        let session_manager = Arc::new(SessionManager::with_defaults());
        let quota_manager = Arc::new(QuotaManager::with_defaults());

        CognitiveToolRegistry::register_all(
            &tool_registry,
            memory_store.clone(),
            qdrant_shuttle.clone(),
        )
        .await?;

        typed_tools::register_typed_tools(
            &tool_registry,
            memory_store.clone(),
            session_manager.clone(),
            quota_manager.clone(),
        )
        .await?;

        // Code-RAG pipeline: optional, like qdrant_shuttle. Without a Voyage key
        // (env or ~/.ssh/mongo-voyage) the cognitive runtime still serves memory tools.
        let rag_pipeline = match RagPipeline::from_env(cozo_shuttle.clone()) {
            Ok(p) => Some(Arc::new(p)),
            Err(e) => {
                tracing::warn!(
                    error = %e,
                    "RAG pipeline unavailable; code-context tools will not be registered"
                );
                None
            }
        };

        if let Some(rag) = &rag_pipeline {
            let n = register_code_tools(
                &tool_registry,
                rag.clone(),
                context_engine.clone(),
                default_collection_from_env(),
            )
            .await?;
            tracing::info!(registered = n, "Registered code-context tools");
        }

        Ok(Self {
            memory_store,
            cozo_shuttle,
            qdrant_shuttle,
            reconnected: tokio::sync::OnceCell::new(),
            tool_registry,
            session_manager,
            quota_manager,
            rag_pipeline,
            context_engine,
        })
    }

    pub fn memory_store(&self) -> Arc<CognitiveMemoryStore> {
        self.memory_store.clone()
    }

    pub fn cozo_shuttle(&self) -> Arc<CozoGraphShuttle> {
        self.cozo_shuttle.clone()
    }

    pub fn tool_registry(&self) -> Arc<ToolRegistry> {
        self.tool_registry.clone()
    }

    /// Local recall and activity must survive a vector service outage at
    /// startup. Shared writes still require a mirror (even non-semantic
    /// replacements must clear stale vectors) and reconnect before writing.
    pub async fn semantic_registry(&self) -> anyhow::Result<Arc<ToolRegistry>> {
        if self.qdrant_shuttle.is_some() {
            return Ok(self.tool_registry());
        }
        let (_, tools) = self
            .reconnected
            .get_or_try_init(|| async {
                let shuttle = Arc::new(QdrantSemanticShuttle::new().await?);
                let tools = Arc::new(ToolRegistry::new());
                tools
                    .register(Arc::new(crate::cognitive_tools::MemoryTool::new(
                        self.memory_store(),
                        Some(shuttle.clone()),
                    )))
                    .await?;
                crate::blob_vectors_tool::register_blob_vectors_tools(
                    &tools,
                    self.memory_store(),
                    Some(shuttle.clone()),
                )
                .await?;
                Ok::<_, anyhow::Error>((shuttle, tools))
            })
            .await?;
        Ok(tools.clone())
    }

    pub fn qdrant_shuttle(&self) -> Option<Arc<QdrantSemanticShuttle>> {
        self.qdrant_shuttle
            .clone()
            .or_else(|| self.reconnected.get().map(|(client, _)| client.clone()))
    }

    /// Search shares one Voyage-4 question embedding across all compatible
    /// sources. Only the bridge may supply the already authorized namespace.
    pub async fn search_native(
        &self, namespace: Option<&str>, embedding: Vec<f32>, limit: u8,
    ) -> anyhow::Result<Vec<op_plugins::state_plugins::cognitive::SearchHit>> {
        anyhow::ensure!((1..=25).contains(&limit), "invalid native search limit");
        self.semantic_registry().await?;
        let shuttle = self.qdrant_shuttle()
            .ok_or_else(|| anyhow::anyhow!("semantic search unavailable"))?;
        match namespace {
            Some(namespace) => crate::cognitive_tools::MemoryTool::new(self.memory_store(), Some(shuttle))
                .search_messages(namespace, embedding, u64::from(limit)).await,
            None => shuttle.search_plugins(&self.cozo_shuttle, embedding, u64::from(limit)).await,
        }
    }

    pub fn session_manager(&self) -> Arc<SessionManager> {
        self.session_manager.clone()
    }

    pub fn quota_manager(&self) -> Arc<QuotaManager> {
        self.quota_manager.clone()
    }

    pub fn rag_pipeline(&self) -> Option<Arc<RagPipeline>> {
        self.rag_pipeline.clone()
    }

    pub fn context_engine(&self) -> Arc<ContextAwarenessEngine> {
        self.context_engine.clone()
    }
}
