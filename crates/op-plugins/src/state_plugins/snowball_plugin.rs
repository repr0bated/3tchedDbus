//! `snowball` StatePlugin — exposes the live streaming-snowball audit chain
//! (`op-snowball`) through the `org.opdbus.v1.plugins` surface, reachable over
//! `PluginService.CallMethod`.
//!
//! This is the correct home for the capability the Lovable frontend mistakenly
//! called as a standalone `operation.snowball.v1.SnowballService` gRPC
//! package — there is no such proto and there must not be one. New backend
//! capabilities register here as plugins; the served gRPC surface stays the one
//! shared route-builder.
//!
//! The ledger has no snapshots (owner, 2026-12-14): snapshot, rollback,
//! retention, DR current-state, stats and projector-stats methods are retired.
//! The legacy `StatePlugin` view reports whether the chain exists, and refuses
//! writes so it cannot create a competing writer lifecycle.

use anyhow::Result;
use async_trait::async_trait;
use op_state::{
    ApplyResult, Checkpoint, DiffMetadata, PluginCapabilities, StateAction, StateDiff, StatePlugin,
};
use op_state_store::PluginSchema;
use serde::{Deserialize, Serialize};
use simd_json::OwnedValue as Value;
use std::path::PathBuf;

/// Default on-disk location of the streaming snowball when
/// `$OPDBUS_SNOWBALL_PATH` is unset.
const DEFAULT_BASE_PATH: &str = "/var/lib/opdbus/snowball";

// ── Audit-trail query surface (accountability-audit-trail spec) ──────────────
//
// These types are declared at module scope (not inside `snowball_schema()`
// like the older output structs) because `op-grpc-bridge`'s MutationEngine
// imports them to implement the `query_events` / `verify_chain` dispatch arm.
// The same `EventChain` that the gRPC `EventChainService` serves is read here,
// so the D-Bus/MCP path and the gRPC path never disagree.

/// Input for `query_events` — paginated audit-trail query.
#[derive(Debug, Clone, Serialize, Deserialize, schemars::JsonSchema, Default)]
#[schemars(extend("x-oscal-subid" = "sch.service.snowball.query-events-input@v1"))]
pub struct QueryEventsInput {
    /// Filter by plugin_id. Absent or empty means all plugins.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub plugin_id: Option<String>,
    /// Return events with `event_id >= from_event_id`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub from_event_id: Option<u64>,
    /// Return events with `event_id <= to_event_id`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub to_event_id: Option<u64>,
    /// Max events to return. Default 50, clamped to 100.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub limit: Option<u32>,
    /// Filter by decision: `allow`, `deny`, or absent for all.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub decision: Option<String>,
}

/// One audit event, flattened for transport across the plugin surface.
#[derive(Debug, Clone, Serialize, Deserialize, schemars::JsonSchema)]
#[schemars(extend("x-oscal-subid" = "sch.service.snowball.audit-event-record@v1"))]
pub struct AuditEventRecord {
    pub event_id: u64,
    pub event_hash: String,
    pub prev_hash: String,
    /// ISO 8601 / RFC 3339 timestamp.
    pub timestamp: String,
    pub actor_id: String,
    pub capability_id: String,
    pub plugin_id: String,
    pub method_name: String,
    pub operation_type: String,
    pub target: String,
    pub tags_touched: Vec<String>,
    pub decision: String,
    pub input_patch_hash: String,
    pub result_effective_hash: String,
}

/// Output for `query_events`.
#[derive(Debug, Clone, Serialize, Deserialize, schemars::JsonSchema)]
#[schemars(extend("x-oscal-subid" = "sch.service.snowball.query-events-output@v1"))]
pub struct QueryEventsOutput {
    /// The page of events, oldest-first within the requested range.
    pub events: Vec<AuditEventRecord>,
    /// True when more events match the filter beyond this page.
    pub has_more: bool,
    /// Total number of events currently in the chain.
    pub total_in_chain: u64,
}

/// Semantic retrieval restricted to the authenticated caller's current session.
#[derive(Debug, Clone, Serialize, Deserialize, schemars::JsonSchema)]
#[serde(deny_unknown_fields)]
#[schemars(extend("x-oscal-subid" = "sch.service.snowball.search-own-events-input@v1"))]
pub struct SearchOwnEventsInput {
    /// Natural-language question, bounded to 4000 UTF-8 bytes.
    pub query: String,
    /// Maximum results, between 1 and 20; defaults to 10.
    #[serde(default)]
    pub limit: Option<u32>,
}

#[derive(Debug, Clone, Serialize, Deserialize, schemars::JsonSchema)]
#[schemars(extend("x-oscal-subid" = "sch.service.snowball.evidence-match@v1"))]
pub struct EvidenceMatch {
    /// Similarity is a retrieval ranking, not proof of an explanation.
    pub score: f32,
    /// Metadata resolved from the authoritative chain, never the vector payload.
    pub event: AuditEventRecord,
}

#[derive(Debug, Clone, Serialize, Deserialize, schemars::JsonSchema)]
#[schemars(extend("x-oscal-subid" = "sch.service.snowball.search-own-events-output@v1"))]
pub struct SearchOwnEventsOutput {
    /// Actual Voyage embedding model used for this query.
    pub embedding_model: String,
    pub matches: Vec<EvidenceMatch>,
    /// Index hits rejected because canonical session/event provenance did not match.
    pub rejected_hits: u32,
}

pub const SEARCH_OWN_EVENTS_CAPABILITY: &str = "cap.obs.snowball.events.self.search@v1";

/// Input for `verify_chain` — hash-chain integrity check.
#[derive(Debug, Clone, Serialize, Deserialize, schemars::JsonSchema, Default)]
#[schemars(extend("x-oscal-subid" = "sch.service.snowball.verify-chain-input@v1"))]
pub struct VerifyChainInput {
    /// Verify from this event_id. Absent or 0 means from genesis.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub from_event_id: Option<u64>,
    /// Verify to this event_id. Absent or 0 means to the latest event.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub to_event_id: Option<u64>,
}

/// Output for `verify_chain`.
#[derive(Debug, Clone, Serialize, Deserialize, schemars::JsonSchema)]
#[schemars(extend("x-oscal-subid" = "sch.service.snowball.verify-chain-output@v1"))]
pub struct VerifyChainOutput {
    /// True when every event in range hashes correctly and links to its predecessor.
    pub valid: bool,
    /// Number of events checked.
    pub events_verified: u64,
    /// One entry per detected integrity violation. Empty when `valid` is true.
    pub errors: Vec<String>,
}

/// Snowball plugin state schema.
#[derive(Debug, Clone, Serialize, Deserialize, schemars::JsonSchema)]
#[schemars(extend("x-oscal-subid" = "sch.software.plugin.snowball.schema@v1"))]
#[schemars(extend("x-oscal-category" = "service"))]
pub struct SnowballState {
    /// `active` once the chain exists on disk, `uninitialized` before first write.
    #[schemars(extend("x-oscal-subid" = "obs.software.snowball.status@v1"))]
    pub status: String,
    /// Snowball base path.
    #[schemars(extend("x-oscal-subid" = "exp.software.snowball.base-path@v1"))]
    pub base_path: String,
}

pub struct SnowballPlugin {
    base_path: PathBuf,
}

impl Default for SnowballPlugin {
    fn default() -> Self {
        Self::new()
    }
}

impl SnowballPlugin {
    pub fn new() -> Self {
        let base_path = std::env::var("OPDBUS_SNOWBALL_PATH")
            .map(PathBuf::from)
            .unwrap_or_else(|_| PathBuf::from(DEFAULT_BASE_PATH));
        Self { base_path }
    }

    /// Report whether the chain exists on disk. Reading never creates it.
    async fn read_live(&self) -> Result<SnowballState> {
        let status = if tokio::fs::try_exists(&self.base_path).await? {
            "active"
        } else {
            "uninitialized"
        };
        Ok(SnowballState {
            status: status.to_string(),
            base_path: self.base_path.display().to_string(),
        })
    }
}

#[async_trait]
impl StatePlugin for SnowballPlugin {
    fn name(&self) -> &str {
        "snowball"
    }

    fn version(&self) -> &str {
        "3.0.0"
    }

    fn schema(&self) -> Option<PluginSchema> {
        Some(snowball_schema().subsidiary(|capability| {
            matches!(
                capability,
                "cap.obs.snowball.events.self.search@v1" | "snowball.read"
            )
        }))
    }

    async fn calculate_diff(&self, current: &Value, desired: &Value) -> Result<StateDiff> {
        // The only writable projection of an append-only audit chain is its DR
        // `current_state` blob. Emit a real Modify when the desired state
        // differs, otherwise a NoOp.
        let actions = if current == desired {
            vec![StateAction::NoOp {
                resource: "current_state".to_string(),
            }]
        } else {
            vec![StateAction::Modify {
                resource: "current_state".to_string(),
                changes: desired.clone(),
            }]
        };
        Ok(StateDiff {
            plugin: self.name().to_string(),
            actions,
            metadata: DiffMetadata {
                timestamp: chrono::Utc::now().timestamp(),
                current_hash: String::new(),
                desired_hash: String::new(),
            },
        })
    }

    async fn apply_state(&self, diff: &StateDiff) -> Result<ApplyResult> {
        let _ = diff;
        anyhow::bail!(
            "Snowball state mutation requires the canonical shared Snowball method adapter"
        )
    }

    async fn verify_state(&self, desired: &Value) -> Result<bool> {
        let current = simd_json::serde::to_owned_value(self.read_live().await?)?;
        Ok(&current == desired)
    }

    async fn create_checkpoint(&self) -> Result<Checkpoint> {
        anyhow::bail!("Snowball checkpoints require the canonical shared Snowball method adapter")
    }

    async fn rollback(&self, checkpoint: &Checkpoint) -> Result<()> {
        let _ = checkpoint;
        anyhow::bail!("Snowball rollback requires the canonical shared Snowball method adapter")
    }

    fn capabilities(&self) -> PluginCapabilities {
        PluginCapabilities {
            supports_rollback: false,
            supports_checkpoints: false,
            supports_verification: true,
            atomic_operations: false,
        }
    }
}

pub(crate) fn snowball_schema() -> PluginSchema {
    let root = serde_json::to_value(schemars::schema_for!(SnowballState))
        .expect("schemars schema serializes to JSON");
    let mut schema = super::schemars_adapter::plugin_schema_from_json(
        "snowball",
        "3.0.0",
        "Streaming snowball audit chain — event query, chain verification and own-session search",
        &root,
    );

    // Add methods
    use super::plugin_scaffold_helpers::method_decl_from_schemars_with_output;
    use op_state_store::SideEffect;

    // Audit-trail query surface, read from the same EventChain the gRPC
    // EventChainService serves.
    schema.methods.insert(
        "query_events".to_string(),
        method_decl_from_schemars_with_output::<QueryEventsInput, QueryEventsOutput>(
            "query_events",
            SideEffect::Read,
            true,
            "snowball.read",
            "obs.service.snowball.events.query@v1",
        ),
    );
    schema.methods.insert(
        "verify_chain".to_string(),
        method_decl_from_schemars_with_output::<VerifyChainInput, VerifyChainOutput>(
            "verify_chain",
            SideEffect::Read,
            true,
            "snowball.read",
            "obs.service.snowball.chain.verify@v1",
        ),
    );
    schema.methods.insert(
        "search_own_events".to_string(),
        method_decl_from_schemars_with_output::<SearchOwnEventsInput, SearchOwnEventsOutput>(
            "search_own_events",
            SideEffect::Read,
            true,
            SEARCH_OWN_EVENTS_CAPABILITY,
            "obs.service.snowball.events.self.search@v1",
        ),
    );
    schema.capabilities.insert(
        SEARCH_OWN_EVENTS_CAPABILITY.to_string(),
        op_state_store::CapabilityDecl {
            id: SEARCH_OWN_EVENTS_CAPABILITY.to_string(),
            description: "Search canonical audit metadata for the caller's own current session in Accountability mode using Voyage. Does not grant access to other actors or sessions.".to_string(),
        },
    );
    schema.capabilities.insert(
        "snowball.read".to_string(),
        op_state_store::CapabilityDecl {
            id: "snowball.read".to_string(),
            description: "Grants: query_events, verify_chain.".to_string(),
        },
    );
    schema
}

// Self-registration: the plugin registry discovers this via inventory
// (single source of the catalog; no central dispatch list).
inventory::submit! {
    crate::default_registry::PluginReg::new("snowball", |_ctx| std::sync::Arc::new(SnowballPlugin::new()))
}
