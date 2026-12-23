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

// ── Seals: agents' final reports and tool calls on the ledger ───────────────
//
// An agent seals its final report, and each tool call it made, as one
// completed `snowball.seal_report` / `snowball.seal_tool_call` call. The call
// commits through the same MutationEngine path as every other method, so the
// seal is the state publication of a hash-chained ledger event bound to the
// calling identity. `list_seals` reads them back from the chain; there is no
// second store and no HANDOFF file.

pub const SEAL_CAPABILITY: &str = "snowball.seal";
pub const SEAL_TEXT_LIMIT: usize = 16 * 1024;
pub const SEAL_FIELD_LIMIT: usize = 512;

/// Input for `seal_report` — one agent's final report for one run.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize, schemars::JsonSchema)]
#[serde(deny_unknown_fields)]
#[schemars(extend("x-oscal-subid" = "sch.service.snowball.seal-report@v1"))]
pub struct SealReport {
    /// The agent run this report closes; tool calls carry the same id.
    pub run_id: String,
    /// Agent and model that did the work.
    pub agent: String,
    /// The task, in the owner's words.
    pub task: String,
    /// done, blocked or partial.
    pub status: String,
    /// What came of the work: results, decisions, risks.
    pub summary: String,
    /// Commits made, `<repo>@<sha> subject`.
    #[serde(default)]
    pub commits: Vec<String>,
    /// What is left for the next agent, if anything.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub next: Option<String>,
}

/// Input for `seal_tool_call` — one tool call an agent made during a run.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize, schemars::JsonSchema)]
#[serde(deny_unknown_fields)]
#[schemars(extend("x-oscal-subid" = "sch.service.snowball.seal-tool-call@v1"))]
pub struct SealToolCall {
    /// The agent run this call belongs to; ties it to that run's report.
    pub run_id: String,
    /// Agent and model that made the call.
    pub agent: String,
    /// Tool name, e.g. `bash`, `edit`, `snowball.query_events`.
    pub tool: String,
    /// What was asked of the tool (command, path, arguments), no secrets.
    pub input: String,
    /// What the tool returned or did, in brief.
    pub outcome: String,
    /// False when the call failed.
    pub ok: bool,
}

/// One sealed entry as published on the ledger.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize, schemars::JsonSchema)]
#[serde(tag = "kind", rename_all = "snake_case")]
#[schemars(extend("x-oscal-subid" = "sch.service.snowball.seal@v1"))]
pub enum Seal {
    Report(SealReport),
    ToolCall(SealToolCall),
}

impl Seal {
    pub fn run_id(&self) -> &str {
        match self {
            Self::Report(report) => &report.run_id,
            Self::ToolCall(call) => &call.run_id,
        }
    }
}

/// Output for `seal_report` / `seal_tool_call`.
#[derive(Debug, Clone, Serialize, Deserialize, schemars::JsonSchema)]
#[schemars(extend("x-oscal-subid" = "sch.service.snowball.seal-receipt@v1"))]
pub struct SealReceipt {
    pub run_id: String,
    /// `report` or `tool_call`.
    pub kind: String,
}

pub const SEAL_COMMENT_LIMIT: usize = 4 * 1024;

/// Input for `comment_seal` — a note on one sealed entry, by its event hash.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize, schemars::JsonSchema)]
#[serde(deny_unknown_fields)]
#[schemars(extend("x-oscal-subid" = "sch.service.snowball.comment-seal@v1"))]
pub struct CommentSealInput {
    /// `event_hash` of the sealed entry, as `list_seals` shows it.
    pub event_hash: String,
    /// The comment, 1..=4096 bytes.
    pub text: String,
}

/// A comment on a sealed entry. NOT authoritative: it is linked to the seal
/// but kept outside the ledger, unsigned, and never changes the sealed record.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize, schemars::JsonSchema)]
#[serde(deny_unknown_fields)]
#[schemars(extend("x-oscal-subid" = "obs.service.snowball.seal-comment@v1"))]
pub struct SealComment {
    /// The commenting call's ledger operation id.
    pub comment_id: String,
    /// The principal that wrote it.
    pub author: String,
    /// RFC 3339.
    pub created_at: String,
    pub text: String,
    /// Always false. A comment is commentary on the record, not the record.
    pub authoritative: bool,
}

/// Input for `list_seals`.
#[derive(Debug, Clone, Serialize, Deserialize, schemars::JsonSchema, Default)]
#[serde(deny_unknown_fields)]
#[schemars(extend("x-oscal-subid" = "sch.service.snowball.list-seals-input@v1"))]
pub struct ListSealsInput {
    /// Only this run.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub run_id: Option<String>,
    /// Most recent runs to return. Default 50, clamped to 200.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub limit: Option<u32>,
}

/// A seal's signature by the sealing identity's perspective key: the
/// Decoy-signed binding (PKB1, standard base64) that ties the perspective key to
/// the identity's WireGuard key, the ledger operation it was signed for, and
/// the Ed25519 signature (standard base64) over the seal and that operation.
#[derive(Debug, Clone, Serialize, Deserialize, schemars::JsonSchema)]
#[serde(deny_unknown_fields)]
#[schemars(extend("x-oscal-subid" = "sch.service.snowball.seal-signature@v1"))]
pub struct SealSignature {
    pub binding: String,
    pub operation_id: String,
    pub signature: String,
    /// Set when the caller has no WireGuard identity of its own: the
    /// control plane (Malkovich) signed for this principal, over the principal
    /// and the seal together. The seal's `agent` still names who made it.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub on_behalf_of: Option<String>,
}

/// Whether a listed seal is signed, and whether its signature verifies.
#[derive(Debug, Clone, Serialize, Deserialize, schemars::JsonSchema)]
#[serde(tag = "status", rename_all = "snake_case")]
#[schemars(extend("x-oscal-subid" = "obs.service.snowball.seal-signature-status@v1"))]
pub enum SignatureStatus {
    /// Sealed before the identity had a perspective key.
    Unsigned,
    /// Signed by the perspective key the Decoy bound to the sealing identity.
    Verified { perspective_pubkey: String },
    /// The caller has no WireGuard identity, so the control plane (Malkovich)
    /// signed it with its own Decoy-bound perspective key, for that caller.
    ControlPlane { perspective_pubkey: String, on_behalf_of: String },
    /// Signed, but the signature, its binding or its identity does not check.
    Invalid { reason: String },
}

/// One seal with the ledger event it is bound to.
#[derive(Debug, Clone, Serialize, Deserialize, schemars::JsonSchema)]
#[schemars(extend("x-oscal-subid" = "sch.service.snowball.sealed-entry@v1"))]
pub struct SealedEntry {
    pub event_id: u64,
    pub event_hash: String,
    pub prev_hash: String,
    /// RFC 3339.
    pub timestamp: String,
    /// The identity that sealed it.
    pub actor_id: String,
    pub operation_id: String,
    pub seal: Seal,
    pub signature: SignatureStatus,
    /// Non-authoritative comments linked to this entry, oldest first.
    #[serde(default)]
    pub comments: Vec<SealComment>,
}

/// One agent run: its report (once sealed) and its tool calls, oldest first.
#[derive(Debug, Clone, Serialize, Deserialize, schemars::JsonSchema)]
#[schemars(extend("x-oscal-subid" = "sch.service.snowball.sealed-run@v1"))]
pub struct SealedRun {
    pub run_id: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub report: Option<SealedEntry>,
    pub tool_calls: Vec<SealedEntry>,
}

/// Output for `list_seals`, newest run first.
#[derive(Debug, Clone, Serialize, Deserialize, schemars::JsonSchema)]
#[schemars(extend("x-oscal-subid" = "sch.service.snowball.list-seals-output@v1"))]
pub struct ListSealsOutput {
    pub runs: Vec<SealedRun>,
    /// True when older runs exist beyond `limit`.
    pub has_more: bool,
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
    /// The seal this caller's last `seal_report` / `seal_tool_call` put on the
    /// ledger. Every seal stays on the chain; `list_seals` reads them all.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[schemars(extend("x-oscal-subid" = "obs.software.snowball.seal@v1"))]
    pub seal: Option<Seal>,
    /// The perspective-key signature of `seal`, when the identity has a key.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[schemars(extend("x-oscal-subid" = "obs.software.snowball.seal-signature@v1"))]
    pub seal_signature: Option<SealSignature>,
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
    pub async fn read_live(&self) -> Result<SnowballState> {
        let status = if tokio::fs::try_exists(&self.base_path).await? {
            "active"
        } else {
            "uninitialized"
        };
        Ok(SnowballState {
            status: status.to_string(),
            base_path: self.base_path.display().to_string(),
            seal: None,
            seal_signature: None,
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
        "Streaming snowball audit chain — event query, chain verification, own-session search and agent seals",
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
    schema.methods.insert(
        "seal_report".to_string(),
        method_decl_from_schemars_with_output::<SealReport, SealReceipt>(
            "seal_report",
            SideEffect::Mutation,
            false,
            SEAL_CAPABILITY,
            "mut.service.snowball.seal.report@v1",
        ),
    );
    schema.methods.insert(
        "seal_tool_call".to_string(),
        method_decl_from_schemars_with_output::<SealToolCall, SealReceipt>(
            "seal_tool_call",
            SideEffect::Mutation,
            false,
            SEAL_CAPABILITY,
            "mut.service.snowball.seal.tool-call@v1",
        ),
    );
    schema.methods.insert(
        "comment_seal".to_string(),
        method_decl_from_schemars_with_output::<CommentSealInput, SealComment>(
            "comment_seal",
            SideEffect::Mutation,
            false,
            SEAL_CAPABILITY,
            "mut.service.snowball.seal.comment@v1",
        ),
    );
    schema.methods.insert(
        "list_seals".to_string(),
        method_decl_from_schemars_with_output::<ListSealsInput, ListSealsOutput>(
            "list_seals",
            SideEffect::Read,
            true,
            "snowball.read",
            "obs.service.snowball.seals.list@v1",
        ),
    );
    schema.capabilities.insert(
        SEAL_CAPABILITY.to_string(),
        op_state_store::CapabilityDecl {
            id: SEAL_CAPABILITY.to_string(),
            description: "Grants: seal_report, seal_tool_call, comment_seal. Puts the caller's own agent report or tool call on the ledger as a sealed entry bound to the caller's identity, and adds non-authoritative comments to sealed entries.".to_string(),
        },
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
            description: "Grants: query_events, verify_chain, list_seals.".to_string(),
        },
    );
    schema
}

// Self-registration: the plugin registry discovers this via inventory
// (single source of the catalog; no central dispatch list).
inventory::submit! {
    crate::default_registry::PluginReg::new("snowball", |_ctx| std::sync::Arc::new(SnowballPlugin::new()))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn report() -> Seal {
        Seal::Report(SealReport {
            run_id: "run-1".into(),
            agent: "agent".into(),
            task: "task".into(),
            status: "done".into(),
            summary: "summary".into(),
            commits: vec!["abc".into()],
            next: Some("next".into()),
        })
    }

    fn validator(schema: serde_json::Value) -> jsonschema::Validator {
        jsonschema::Validator::new(&schema).expect("schema compiles")
    }

    fn assert_valid(validator: &jsonschema::Validator, value: &serde_json::Value) {
        let errors: Vec<String> = validator
            .iter_errors(value)
            .map(|error| format!("{} at {}", error, error.instance_path))
            .collect();
        assert!(errors.is_empty(), "{errors:#?}");
    }

    #[test]
    fn published_state_conforms_to_the_state_schema() {
        let state = SnowballState {
            status: "active".into(),
            base_path: "/var/lib/op-dbus/snowball".into(),
            seal: Some(report()),
            seal_signature: None,
        };
        let schema = serde_json::to_value(schemars::schema_for!(SnowballState)).unwrap();
        assert_valid(&validator(schema), &serde_json::to_value(state).unwrap());
    }

    #[test]
    fn list_seals_output_conforms_to_its_declared_contract() {
        let entry = SealedEntry {
            event_id: 1,
            event_hash: "h".into(),
            prev_hash: "p".into(),
            timestamp: "2026-12-23T00:00:00Z".into(),
            actor_id: "a".into(),
            operation_id: "o".into(),
            seal: report(),
            signature: SignatureStatus::Unsigned,
            comments: vec![],
        };
        let mut on_behalf = entry.clone();
        on_behalf.signature = SignatureStatus::ControlPlane {
            perspective_pubkey: "k".into(),
            on_behalf_of: "a".into(),
        };
        let output = ListSealsOutput {
            runs: vec![SealedRun {
                run_id: "run-1".into(),
                report: Some(entry),
                tool_calls: vec![on_behalf],
            }],
            has_more: false,
        };
        let schema = snowball_schema();
        let returns = schema.methods["list_seals"].returns.as_ref().expect("contract");
        assert_valid(
            &validator(serde_json::to_value(returns).unwrap()),
            &serde_json::to_value(output).unwrap(),
        );
    }
}
