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

// Source-owned Jev field context. Candidate classifications require review.
inventory::submit! {
    op_blob::field_context::PluginFieldContexts {
        plugin_id: "snowball",
        contract_sha256: "b1fe9bf067316efcbb93c98293d29dc54106dfe2b3a8bac7002f94a59c5996e5",
        annotations_json: r####"{"version":2,"runs":[{"model":"jev-1.16.0","questions_sha256":"ccbfe5b0f3852cf895b03e49d8f616019e7b471535a6ecde2ba77def254c27a3","date":"2026-12-28"}],"categories":["observability_audit_governance","text_markup_structured_content","quantities","workflow_distributed_systems_orchestration","enumerations_sets_choice","identifiers_references","coding_vcs_software_architecture","networking_infrastructure_systems","ui_presentation_expressions","temporal_date_time","ai_search_analytics","security_secrets_cryptography"],"types":["chain_link","enum","limit","plugin_ref","agent_ref","git_oid","explanation","workflow_run_id","command","query","actor_ref","timestamp","display_text","record_ref","public_key","capability_ref","digest","method_ref","tag_list","count","score","model_ref","file_path","signature"],"restricted_reasons":["recorded_content","personal"],"labels":[
{"run":0,"secret":["no",30,"contents"],"personal":["no",50,"contents"],"restricted":"no","targets":["method_input:comment_seal#/methods/comment_seal/args"]},
{"run":0,"secret":["no",30,"schema"],"personal":["no",60,"schema"],"restricted":"no","targets":["method_input:comment_seal#/methods/comment_seal/args/additionalProperties"]},
{"run":0,"category":0,"type":[0,970],"secret":["no",0,"model"],"personal":["no",10,"model"],"restricted":"no","targets":["method_input:comment_seal#/methods/comment_seal/args/properties/event_hash"]},
{"run":0,"category":1,"secret":["no",10,"model"],"personal":["no",90,"model"],"restricted":"no","targets":["method_input:comment_seal#/methods/comment_seal/args/properties/text"]},
{"run":0,"secret":["no",40,"contents"],"personal":["no",60,"contents"],"restricted":"no","targets":["method_input:list_seals#/methods/list_seals/args"]},
{"run":0,"secret":["no",20,"schema"],"personal":["no",20,"schema"],"restricted":"no","targets":["method_input:list_seals#/methods/list_seals/args/additionalProperties"]},
{"run":0,"category":2,"secret":["no",0,"model"],"personal":["no",0,"model"],"restricted":"no","targets":["method_input:list_seals#/methods/list_seals/args/properties/limit"]},
{"run":0,"category":3,"secret":["no",20,"model"],"personal":["no",10,"model"],"restricted":"no","targets":["method_input:list_seals#/methods/list_seals/args/properties/run_id"]},
{"run":0,"secret":["no",20,"contents"],"personal":["no",180,"contents"],"restricted":"no","targets":["method_input:query_events#/methods/query_events/args"]},
{"run":0,"category":4,"type":[1,1000],"secret":["no",0,"model"],"personal":["no",0,"model"],"restricted":"no","targets":["method_input:query_events#/methods/query_events/args/properties/decision"]},
{"run":0,"category":5,"secret":["no",0,"model"],"personal":["no",0,"model"],"restricted":"no","targets":["method_input:query_events#/methods/query_events/args/properties/from_event_id"]},
{"run":0,"category":2,"type":[2,750],"secret":["no",0,"model"],"personal":["no",0,"model"],"restricted":"no","targets":["method_input:query_events#/methods/query_events/args/properties/limit"]},
{"run":0,"category":5,"type":[3,1000],"secret":["no",0,"model"],"personal":["no",0,"model"],"restricted":"no","targets":["method_input:query_events#/methods/query_events/args/properties/plugin_id"]},
{"run":0,"category":5,"secret":["no",0,"model"],"personal":["no",0,"model"],"restricted":"no","targets":["method_input:query_events#/methods/query_events/args/properties/to_event_id"]},
{"run":0,"secret":["unresolved",60,"contents"],"personal":["unresolved",90,"contents"],"restricted":"unresolved","targets":["method_input:seal_report#/methods/seal_report/args"]},
{"run":0,"secret":["no",30,"schema"],"personal":["no",30,"schema"],"restricted":"no","targets":["method_input:seal_report#/methods/seal_report/args/additionalProperties"]},
{"run":0,"category":5,"type":[4,920],"secret":["no",10,"model"],"personal":["no",30,"model"],"restricted":"no","targets":["method_input:seal_report#/methods/seal_report/args/properties/agent","method_result:list_seals#/methods/list_seals/returns/$defs/Seal/oneOf/0/properties/agent","state#/fields/seal/field_type/one_of/0/object/agent"]},
{"run":0,"secret":["no",0,"contents"],"personal":["no",50,"contents"],"restricted":"no","targets":["method_input:seal_report#/methods/seal_report/args/properties/commits","method_result:list_seals#/methods/list_seals/returns/$defs/Seal/oneOf/0/properties/commits","state#/fields/seal/field_type/one_of/0/object/commits"]},
{"run":0,"category":6,"type":[5,990],"secret":["no",30,"model"],"personal":["no",30,"model"],"restricted":"no","targets":["method_input:seal_report#/methods/seal_report/args/properties/commits/items"]},
{"run":0,"category":1,"type":[6,810],"secret":["no",10,"model"],"personal":["no",20,"model"],"restricted":"no","targets":["method_input:seal_report#/methods/seal_report/args/properties/next","method_result:list_seals#/methods/list_seals/returns/$defs/Seal/oneOf/0/properties/next","state#/fields/seal/field_type/one_of/0/object/next"]},
{"run":0,"category":3,"type":[7,910],"secret":["no",20,"model"],"personal":["no",10,"model"],"restricted":"no","targets":["method_input:seal_report#/methods/seal_report/args/properties/run_id","method_result:list_seals#/methods/list_seals/returns/$defs/Seal/oneOf/0/properties/run_id","state#/fields/seal/field_type/one_of/0/object/run_id"]},
{"run":0,"category":4,"type":[1,890],"secret":["no",0,"model"],"personal":["no",0,"model"],"restricted":"no","targets":["method_input:seal_report#/methods/seal_report/args/properties/status","method_result:list_seals#/methods/list_seals/returns/$defs/Seal/oneOf/0/properties/status","state#/fields/seal/field_type/one_of/0/object/status"]},
{"run":0,"category":1,"type":[6,990],"secret":["no",20,"model"],"personal":["no",50,"model"],"restricted":"no","targets":["method_input:seal_report#/methods/seal_report/args/properties/summary","method_result:list_seals#/methods/list_seals/returns/$defs/Seal/oneOf/0/properties/summary","state#/fields/seal/field_type/one_of/0/object/summary"]},
{"run":0,"category":1,"secret":["no",10,"model"],"personal":["no",50,"model"],"restricted":"unresolved","targets":["method_input:seal_report#/methods/seal_report/args/properties/task","method_result:list_seals#/methods/list_seals/returns/$defs/Seal/oneOf/0/properties/task","state#/fields/seal/field_type/one_of/0/object/task"]},
{"run":0,"secret":["no",190,"contents"],"personal":["no",40,"contents"],"restricted":"no","targets":["method_input:seal_tool_call#/methods/seal_tool_call/args"]},
{"run":0,"secret":["no",50,"schema"],"personal":["no",30,"schema"],"restricted":"no","targets":["method_input:seal_tool_call#/methods/seal_tool_call/args/additionalProperties"]},
{"run":0,"category":5,"type":[4,880],"secret":["no",10,"model"],"personal":["no",50,"model"],"restricted":"no","targets":["method_input:seal_tool_call#/methods/seal_tool_call/args/properties/agent","method_result:list_seals#/methods/list_seals/returns/$defs/Seal/oneOf/1/properties/agent","state#/fields/seal/field_type/one_of/1/object/agent"]},
{"run":0,"category":7,"type":[8,960],"secret":["no",30,"model"],"personal":["no",70,"model"],"restricted":"no","targets":["method_input:seal_tool_call#/methods/seal_tool_call/args/properties/input","method_result:list_seals#/methods/list_seals/returns/$defs/Seal/oneOf/1/properties/input","state#/fields/seal/field_type/one_of/1/object/input"]},
{"run":0,"category":4,"secret":["no",0,"schema"],"personal":["no",0,"schema"],"restricted":"no","targets":["method_input:seal_tool_call#/methods/seal_tool_call/args/properties/ok","method_result:list_seals#/methods/list_seals/returns/$defs/Seal/oneOf/1/properties/ok","state#/fields/seal/field_type/one_of/1/object/ok"]},
{"run":0,"category":1,"type":[6,980],"secret":["no",40,"model"],"personal":["no",20,"model"],"restricted":"no","targets":["method_input:seal_tool_call#/methods/seal_tool_call/args/properties/outcome","method_result:list_seals#/methods/list_seals/returns/$defs/Seal/oneOf/1/properties/outcome","state#/fields/seal/field_type/one_of/1/object/outcome"]},
{"run":0,"category":3,"type":[7,920],"secret":["no",10,"model"],"personal":["no",10,"model"],"restricted":"no","targets":["method_input:seal_tool_call#/methods/seal_tool_call/args/properties/run_id","method_result:list_seals#/methods/list_seals/returns/$defs/Seal/oneOf/1/properties/run_id","state#/fields/seal/field_type/one_of/1/object/run_id"]},
{"run":0,"category":5,"secret":["no",0,"model"],"personal":["no",0,"model"],"restricted":"no","targets":["method_input:seal_tool_call#/methods/seal_tool_call/args/properties/tool","method_result:list_seals#/methods/list_seals/returns/$defs/Seal/oneOf/1/properties/tool","state#/fields/seal/field_type/one_of/1/object/tool"]},
{"run":0,"secret":["no",20,"contents"],"personal":["no",170,"contents"],"restricted":"yes","reasons":[0],"targets":["method_input:search_own_events#/methods/search_own_events/args"]},
{"run":0,"secret":["no",20,"schema"],"personal":["no",110,"schema"],"restricted":"no","targets":["method_input:search_own_events#/methods/search_own_events/args/additionalProperties"]},
{"run":0,"category":2,"type":[2,890],"secret":["no",0,"model"],"personal":["no",0,"model"],"restricted":"no","targets":["method_input:search_own_events#/methods/search_own_events/args/properties/limit"]},
{"run":0,"category":8,"type":[9,730],"secret":["no",20,"model"],"personal":["no",170,"model"],"restricted":"yes","reasons":[0],"targets":["method_input:search_own_events#/methods/search_own_events/args/properties/query"]},
{"run":0,"secret":["no",50,"contents"],"personal":["no",30,"contents"],"restricted":"no","targets":["method_input:verify_chain#/methods/verify_chain/args"]},
{"run":0,"category":5,"secret":["no",0,"model"],"personal":["no",0,"model"],"restricted":"no","targets":["method_input:verify_chain#/methods/verify_chain/args/properties/from_event_id"]},
{"run":0,"category":5,"secret":["no",0,"model"],"personal":["no",0,"model"],"restricted":"no","targets":["method_input:verify_chain#/methods/verify_chain/args/properties/to_event_id"]},
{"run":0,"secret":["no",10,"contents"],"personal":["yes",120,"contents"],"restricted":"yes","reasons":[1],"targets":["method_result:comment_seal#/methods/comment_seal/returns"]},
{"run":0,"secret":["no",40,"schema"],"personal":["no",50,"schema"],"restricted":"no","targets":["method_result:comment_seal#/methods/comment_seal/returns/additionalProperties"]},
{"run":0,"category":0,"type":[10,920],"secret":["no",10,"panel"],"personal":["yes",940,"panel"],"restricted":"yes","reasons":[1],"targets":["method_result:comment_seal#/methods/comment_seal/returns/properties/author","method_result:list_seals#/methods/list_seals/returns/$defs/SealComment/properties/author"]},
{"run":0,"category":4,"secret":["no",10,"schema"],"personal":["no",10,"schema"],"restricted":"no","targets":["method_result:comment_seal#/methods/comment_seal/returns/properties/authoritative","method_result:list_seals#/methods/list_seals/returns/$defs/SealComment/properties/authoritative"]},
{"run":0,"category":5,"secret":["no",10,"model"],"personal":["no",10,"model"],"restricted":"no","targets":["method_result:comment_seal#/methods/comment_seal/returns/properties/comment_id","method_result:list_seals#/methods/list_seals/returns/$defs/SealComment/properties/comment_id"]},
{"run":0,"category":9,"type":[11,1000],"secret":["no",0,"model"],"personal":["no",10,"model"],"restricted":"no","targets":["method_result:comment_seal#/methods/comment_seal/returns/properties/created_at","method_result:list_seals#/methods/list_seals/returns/$defs/SealComment/properties/created_at"]},
{"run":0,"category":1,"type":[12,800],"secret":["no",20,"model"],"personal":["no",90,"model"],"restricted":"no","targets":["method_result:comment_seal#/methods/comment_seal/returns/properties/text"]},
{"run":0,"secret":["no",170,"contents"],"personal":["yes",50,"contents"],"restricted":"yes","reasons":[1],"targets":["method_result:list_seals#/methods/list_seals/returns"]},
{"run":0,"secret":["unresolved",20,"contents"],"personal":["unresolved",50,"contents"],"restricted":"unresolved","targets":["method_result:list_seals#/methods/list_seals/returns/$defs/Seal"]},
{"run":0,"secret":["unresolved",50,"contents"],"personal":["unresolved",80,"contents"],"restricted":"unresolved","targets":["method_result:list_seals#/methods/list_seals/returns/$defs/Seal/oneOf/0"]},
{"run":0,"secret":["no",60,"schema"],"personal":["no",60,"schema"],"restricted":"no","targets":["method_result:list_seals#/methods/list_seals/returns/$defs/Seal/oneOf/0/additionalProperties"]},
{"run":0,"category":6,"type":[5,990],"secret":["no",30,"model"],"personal":["no",120,"model"],"restricted":"no","targets":["method_result:list_seals#/methods/list_seals/returns/$defs/Seal/oneOf/0/properties/commits/items"]},
{"run":0,"category":4,"type":[1,1000],"secret":["no",10,"model"],"personal":["no",10,"model"],"restricted":"no","targets":["method_result:list_seals#/methods/list_seals/returns/$defs/Seal/oneOf/0/properties/kind"]},
{"run":0,"secret":["no",130,"contents"],"personal":["no",50,"contents"],"restricted":"no","targets":["method_result:list_seals#/methods/list_seals/returns/$defs/Seal/oneOf/1"]},
{"run":0,"secret":["no",70,"schema"],"personal":["no",70,"schema"],"restricted":"no","targets":["method_result:list_seals#/methods/list_seals/returns/$defs/Seal/oneOf/1/additionalProperties"]},
{"run":0,"category":4,"type":[1,1000],"secret":["no",10,"model"],"personal":["no",10,"model"],"restricted":"no","targets":["method_result:list_seals#/methods/list_seals/returns/$defs/Seal/oneOf/1/properties/kind"]},
{"run":0,"secret":["no",10,"contents"],"personal":["yes",90,"contents"],"restricted":"yes","reasons":[1],"targets":["method_result:list_seals#/methods/list_seals/returns/$defs/SealComment"]},
{"run":0,"secret":["no",30,"schema"],"personal":["no",80,"schema"],"restricted":"no","targets":["method_result:list_seals#/methods/list_seals/returns/$defs/SealComment/additionalProperties"]},
{"run":0,"category":1,"secret":["no",20,"model"],"personal":["no",50,"model"],"restricted":"no","targets":["method_result:list_seals#/methods/list_seals/returns/$defs/SealComment/properties/text"]},
{"run":0,"secret":["no",10,"contents"],"personal":["yes",80,"contents"],"restricted":"yes","reasons":[1],"targets":["method_result:list_seals#/methods/list_seals/returns/$defs/SealedEntry"]},
{"run":0,"category":0,"type":[10,990],"secret":["no",10,"panel"],"personal":["yes",730,"panel"],"restricted":"yes","reasons":[1],"targets":["method_result:list_seals#/methods/list_seals/returns/$defs/SealedEntry/properties/actor_id"]},
{"run":0,"secret":["no",10,"contents"],"personal":["yes",90,"contents"],"restricted":"yes","reasons":[1],"targets":["method_result:list_seals#/methods/list_seals/returns/$defs/SealedEntry/properties/comments"]},
{"run":0,"secret":["no",20,"contents"],"personal":["yes",220,"contents"],"restricted":"yes","reasons":[1],"targets":["method_result:list_seals#/methods/list_seals/returns/$defs/SealedEntry/properties/comments/items"]},
{"run":0,"category":0,"type":[0,970],"secret":["no",0,"model"],"personal":["no",10,"model"],"restricted":"no","targets":["method_result:list_seals#/methods/list_seals/returns/$defs/SealedEntry/properties/event_hash"]},
{"run":0,"category":5,"type":[13,780],"secret":["no",10,"model"],"personal":["no",10,"model"],"restricted":"no","targets":["method_result:list_seals#/methods/list_seals/returns/$defs/SealedEntry/properties/event_id"]},
{"run":0,"category":5,"secret":["no",10,"model"],"personal":["no",10,"model"],"restricted":"no","targets":["method_result:list_seals#/methods/list_seals/returns/$defs/SealedEntry/properties/operation_id"]},
{"run":0,"category":0,"type":[0,990],"secret":["no",0,"model"],"personal":["no",0,"model"],"restricted":"no","targets":["method_result:list_seals#/methods/list_seals/returns/$defs/SealedEntry/properties/prev_hash"]},
{"run":0,"secret":["unresolved",70,"contents"],"personal":["unresolved",30,"contents"],"restricted":"unresolved","targets":["method_result:list_seals#/methods/list_seals/returns/$defs/SealedEntry/properties/seal"]},
{"run":0,"secret":["no",20,"contents"],"personal":["yes",50,"contents"],"restricted":"yes","reasons":[1],"targets":["method_result:list_seals#/methods/list_seals/returns/$defs/SealedEntry/properties/signature"]},
{"run":0,"category":9,"type":[11,1000],"secret":["no",0,"model"],"personal":["no",0,"model"],"restricted":"no","targets":["method_result:list_seals#/methods/list_seals/returns/$defs/SealedEntry/properties/timestamp"]},
{"run":0,"secret":["no",30,"contents"],"personal":["yes",40,"contents"],"restricted":"yes","reasons":[1],"targets":["method_result:list_seals#/methods/list_seals/returns/$defs/SealedRun"]},
{"run":0,"secret":["no",50,"contents"],"personal":["yes",80,"contents"],"restricted":"yes","reasons":[1],"targets":["method_result:list_seals#/methods/list_seals/returns/$defs/SealedRun/properties/report"]},
{"run":0,"secret":["no",50,"contents"],"personal":["yes",90,"contents"],"restricted":"yes","reasons":[1],"targets":["method_result:list_seals#/methods/list_seals/returns/$defs/SealedRun/properties/report/anyOf/0"]},
{"run":0,"category":4,"secret":["no",10,"schema"],"personal":["no",20,"schema"],"restricted":"no","targets":["method_result:list_seals#/methods/list_seals/returns/$defs/SealedRun/properties/report/anyOf/1"]},
{"run":0,"category":3,"type":[7,830],"secret":["no",10,"model"],"personal":["no",10,"model"],"restricted":"no","targets":["method_result:list_seals#/methods/list_seals/returns/$defs/SealedRun/properties/run_id"]},
{"run":0,"secret":["no",70,"contents"],"personal":["yes",30,"contents"],"restricted":"yes","reasons":[1],"targets":["method_result:list_seals#/methods/list_seals/returns/$defs/SealedRun/properties/tool_calls"]},
{"run":0,"secret":["no",60,"contents"],"personal":["yes",40,"contents"],"restricted":"yes","reasons":[1],"targets":["method_result:list_seals#/methods/list_seals/returns/$defs/SealedRun/properties/tool_calls/items"]},
{"run":0,"category":6,"secret":["no",10,"contents"],"personal":["yes",10,"contents"],"restricted":"yes","reasons":[1],"targets":["method_result:list_seals#/methods/list_seals/returns/$defs/SignatureStatus"]},
{"run":0,"secret":["no",40,"contents"],"personal":["no",100,"contents"],"restricted":"no","targets":["method_result:list_seals#/methods/list_seals/returns/$defs/SignatureStatus/oneOf/0"]},
{"run":0,"category":4,"secret":["no",10,"model"],"personal":["no",10,"model"],"restricted":"no","targets":["method_result:list_seals#/methods/list_seals/returns/$defs/SignatureStatus/oneOf/0/properties/status"]},
{"run":0,"secret":["no",50,"contents"],"personal":["no",110,"contents"],"restricted":"no","targets":["method_result:list_seals#/methods/list_seals/returns/$defs/SignatureStatus/oneOf/1"]},
{"run":0,"category":7,"type":[14,1000],"secret":["no",10,"model"],"personal":["no",190,"model"],"restricted":"no","targets":["method_result:list_seals#/methods/list_seals/returns/$defs/SignatureStatus/oneOf/1/properties/perspective_pubkey"]},
{"run":0,"category":4,"secret":["no",10,"model"],"personal":["no",10,"model"],"restricted":"no","targets":["method_result:list_seals#/methods/list_seals/returns/$defs/SignatureStatus/oneOf/1/properties/status"]},
{"run":0,"secret":["no",20,"contents"],"personal":["yes",240,"contents"],"restricted":"yes","reasons":[1],"targets":["method_result:list_seals#/methods/list_seals/returns/$defs/SignatureStatus/oneOf/2"]},
{"run":0,"category":5,"secret":["no",20,"panel"],"personal":["yes",500,"tiebreak"],"restricted":"yes","reasons":[1],"targets":["method_result:list_seals#/methods/list_seals/returns/$defs/SignatureStatus/oneOf/2/properties/on_behalf_of"]},
{"run":0,"category":7,"type":[14,1000],"secret":["no",10,"model"],"personal":["no",260,"model"],"restricted":"unresolved","targets":["method_result:list_seals#/methods/list_seals/returns/$defs/SignatureStatus/oneOf/2/properties/perspective_pubkey"]},
{"run":0,"category":4,"secret":["no",10,"model"],"personal":["no",10,"model"],"restricted":"no","targets":["method_result:list_seals#/methods/list_seals/returns/$defs/SignatureStatus/oneOf/2/properties/status"]},
{"run":0,"category":6,"secret":["no",10,"contents"],"personal":["no",30,"contents"],"restricted":"no","targets":["method_result:list_seals#/methods/list_seals/returns/$defs/SignatureStatus/oneOf/3"]},
{"run":0,"category":1,"type":[6,990],"secret":["no",10,"model"],"personal":["no",20,"model"],"restricted":"no","targets":["method_result:list_seals#/methods/list_seals/returns/$defs/SignatureStatus/oneOf/3/properties/reason"]},
{"run":0,"category":4,"secret":["no",10,"model"],"personal":["no",10,"model"],"restricted":"no","targets":["method_result:list_seals#/methods/list_seals/returns/$defs/SignatureStatus/oneOf/3/properties/status"]},
{"run":0,"category":4,"secret":["no",0,"schema"],"personal":["no",0,"schema"],"restricted":"no","targets":["method_result:list_seals#/methods/list_seals/returns/properties/has_more"]},
{"run":0,"secret":["no",30,"contents"],"personal":["yes",40,"contents"],"restricted":"yes","reasons":[1],"targets":["method_result:list_seals#/methods/list_seals/returns/properties/runs"]},
{"run":0,"secret":["no",60,"contents"],"personal":["yes",50,"contents"],"restricted":"yes","reasons":[1],"targets":["method_result:list_seals#/methods/list_seals/returns/properties/runs/items"]},
{"run":0,"secret":["no",70,"contents"],"personal":["yes",170,"contents"],"restricted":"yes","reasons":[1],"targets":["method_result:query_events#/methods/query_events/returns"]},
{"run":0,"secret":["no",20,"contents"],"personal":["yes",290,"contents"],"restricted":"yes","reasons":[1],"targets":["method_result:query_events#/methods/query_events/returns/$defs/AuditEventRecord","method_result:search_own_events#/methods/search_own_events/returns/$defs/AuditEventRecord"]},
{"run":0,"category":0,"type":[10,990],"secret":["no",10,"panel"],"personal":["yes",680,"tiebreak"],"restricted":"yes","reasons":[1],"targets":["method_result:query_events#/methods/query_events/returns/$defs/AuditEventRecord/properties/actor_id","method_result:search_own_events#/methods/search_own_events/returns/$defs/AuditEventRecord/properties/actor_id"]},
{"run":0,"category":3,"type":[15,990],"secret":["no",10,"model"],"personal":["no",10,"model"],"restricted":"no","targets":["method_result:query_events#/methods/query_events/returns/$defs/AuditEventRecord/properties/capability_id","method_result:search_own_events#/methods/search_own_events/returns/$defs/AuditEventRecord/properties/capability_id"]},
{"run":0,"category":4,"type":[1,900],"secret":["no",0,"model"],"personal":["no",10,"model"],"restricted":"no","targets":["method_result:query_events#/methods/query_events/returns/$defs/AuditEventRecord/properties/decision","method_result:search_own_events#/methods/search_own_events/returns/$defs/AuditEventRecord/properties/decision"]},
{"run":0,"category":0,"type":[0,960],"secret":["no",0,"model"],"personal":["no",20,"model"],"restricted":"no","targets":["method_result:query_events#/methods/query_events/returns/$defs/AuditEventRecord/properties/event_hash","method_result:search_own_events#/methods/search_own_events/returns/$defs/AuditEventRecord/properties/event_hash"]},
{"run":0,"category":5,"type":[13,890],"secret":["no",0,"model"],"personal":["no",10,"model"],"restricted":"no","targets":["method_result:query_events#/methods/query_events/returns/$defs/AuditEventRecord/properties/event_id","method_result:search_own_events#/methods/search_own_events/returns/$defs/AuditEventRecord/properties/event_id"]},
{"run":0,"category":5,"type":[16,1000],"secret":["no",0,"model"],"personal":["no",10,"model"],"restricted":"no","targets":["method_result:query_events#/methods/query_events/returns/$defs/AuditEventRecord/properties/input_patch_hash","method_result:search_own_events#/methods/search_own_events/returns/$defs/AuditEventRecord/properties/input_patch_hash"]},
{"run":0,"category":6,"type":[17,1000],"secret":["no",10,"model"],"personal":["no",10,"model"],"restricted":"no","targets":["method_result:query_events#/methods/query_events/returns/$defs/AuditEventRecord/properties/method_name","method_result:search_own_events#/methods/search_own_events/returns/$defs/AuditEventRecord/properties/method_name"]},
{"run":0,"category":4,"type":[1,720],"secret":["no",0,"model"],"personal":["no",10,"model"],"restricted":"no","targets":["method_result:query_events#/methods/query_events/returns/$defs/AuditEventRecord/properties/operation_type","method_result:search_own_events#/methods/search_own_events/returns/$defs/AuditEventRecord/properties/operation_type"]},
{"run":0,"category":5,"type":[3,1000],"secret":["no",10,"model"],"personal":["no",10,"model"],"restricted":"no","targets":["method_result:query_events#/methods/query_events/returns/$defs/AuditEventRecord/properties/plugin_id","method_result:search_own_events#/methods/search_own_events/returns/$defs/AuditEventRecord/properties/plugin_id"]},
{"run":0,"category":0,"type":[0,990],"secret":["no",0,"model"],"personal":["no",10,"model"],"restricted":"no","targets":["method_result:query_events#/methods/query_events/returns/$defs/AuditEventRecord/properties/prev_hash","method_result:search_own_events#/methods/search_own_events/returns/$defs/AuditEventRecord/properties/prev_hash"]},
{"run":0,"category":5,"type":[16,830],"secret":["no",0,"model"],"personal":["no",10,"model"],"restricted":"no","targets":["method_result:query_events#/methods/query_events/returns/$defs/AuditEventRecord/properties/result_effective_hash","method_result:search_own_events#/methods/search_own_events/returns/$defs/AuditEventRecord/properties/result_effective_hash"]},
{"run":0,"category":4,"type":[18,1000],"secret":["no",10,"contents"],"personal":["no",20,"contents"],"restricted":"no","targets":["method_result:query_events#/methods/query_events/returns/$defs/AuditEventRecord/properties/tags_touched","method_result:search_own_events#/methods/search_own_events/returns/$defs/AuditEventRecord/properties/tags_touched"]},
{"run":0,"category":4,"type":[18,860],"secret":["no",10,"model"],"personal":["no",30,"model"],"restricted":"no","targets":["method_result:query_events#/methods/query_events/returns/$defs/AuditEventRecord/properties/tags_touched/items","method_result:search_own_events#/methods/search_own_events/returns/$defs/AuditEventRecord/properties/tags_touched/items"]},
{"run":0,"category":5,"secret":["no",20,"model"],"personal":["no",100,"model"],"restricted":"no","targets":["method_result:query_events#/methods/query_events/returns/$defs/AuditEventRecord/properties/target","method_result:search_own_events#/methods/search_own_events/returns/$defs/AuditEventRecord/properties/target"]},
{"run":0,"category":9,"type":[11,1000],"secret":["no",0,"model"],"personal":["no",10,"model"],"restricted":"no","targets":["method_result:query_events#/methods/query_events/returns/$defs/AuditEventRecord/properties/timestamp","method_result:search_own_events#/methods/search_own_events/returns/$defs/AuditEventRecord/properties/timestamp"]},
{"run":0,"secret":["no",40,"contents"],"personal":["yes",80,"contents"],"restricted":"yes","reasons":[1],"targets":["method_result:query_events#/methods/query_events/returns/properties/events"]},
{"run":0,"secret":["no",40,"contents"],"personal":["yes",350,"contents"],"restricted":"yes","reasons":[1],"targets":["method_result:query_events#/methods/query_events/returns/properties/events/items"]},
{"run":0,"category":4,"secret":["no",0,"schema"],"personal":["no",0,"schema"],"restricted":"no","targets":["method_result:query_events#/methods/query_events/returns/properties/has_more"]},
{"run":0,"category":2,"type":[19,1000],"secret":["no",0,"model"],"personal":["no",0,"model"],"restricted":"no","targets":["method_result:query_events#/methods/query_events/returns/properties/total_in_chain"]},
{"run":0,"secret":["no",150,"contents"],"personal":["no",70,"contents"],"restricted":"no","targets":["method_result:seal_report#/methods/seal_report/returns"]},
{"run":0,"category":4,"type":[1,1000],"secret":["no",0,"model"],"personal":["no",0,"model"],"restricted":"no","targets":["method_result:seal_report#/methods/seal_report/returns/properties/kind","method_result:seal_tool_call#/methods/seal_tool_call/returns/properties/kind"]},
{"run":0,"category":3,"secret":["no",20,"model"],"personal":["no",10,"model"],"restricted":"no","targets":["method_result:seal_report#/methods/seal_report/returns/properties/run_id"]},
{"run":0,"secret":["no",140,"contents"],"personal":["no",50,"contents"],"restricted":"no","targets":["method_result:seal_tool_call#/methods/seal_tool_call/returns"]},
{"run":0,"category":3,"type":[7,780],"secret":["no",20,"model"],"personal":["no",10,"model"],"restricted":"no","targets":["method_result:seal_tool_call#/methods/seal_tool_call/returns/properties/run_id"]},
{"run":0,"secret":["no",60,"contents"],"personal":["yes",430,"contents"],"restricted":"yes","reasons":[1],"targets":["method_result:search_own_events#/methods/search_own_events/returns"]},
{"run":0,"secret":["no",30,"contents"],"personal":["yes",200,"contents"],"restricted":"yes","reasons":[1],"targets":["method_result:search_own_events#/methods/search_own_events/returns/$defs/EvidenceMatch"]},
{"run":0,"secret":["no",30,"contents"],"personal":["yes",520,"contents"],"restricted":"yes","reasons":[1],"targets":["method_result:search_own_events#/methods/search_own_events/returns/$defs/EvidenceMatch/properties/event"]},
{"run":0,"category":10,"type":[20,980],"secret":["no",0,"model"],"personal":["no",10,"model"],"restricted":"no","targets":["method_result:search_own_events#/methods/search_own_events/returns/$defs/EvidenceMatch/properties/score"]},
{"run":0,"category":10,"type":[21,1000],"secret":["no",0,"model"],"personal":["no",0,"model"],"restricted":"no","targets":["method_result:search_own_events#/methods/search_own_events/returns/properties/embedding_model"]},
{"run":0,"secret":["no",20,"contents"],"personal":["yes",180,"contents"],"restricted":"yes","reasons":[1],"targets":["method_result:search_own_events#/methods/search_own_events/returns/properties/matches"]},
{"run":0,"secret":["no",50,"contents"],"personal":["yes",330,"contents"],"restricted":"yes","reasons":[1],"targets":["method_result:search_own_events#/methods/search_own_events/returns/properties/matches/items"]},
{"run":0,"category":2,"type":[19,1000],"secret":["no",0,"model"],"personal":["no",10,"model"],"restricted":"no","targets":["method_result:search_own_events#/methods/search_own_events/returns/properties/rejected_hits"]},
{"run":0,"secret":["no",40,"contents"],"personal":["no",40,"contents"],"restricted":"no","targets":["method_result:verify_chain#/methods/verify_chain/returns"]},
{"run":0,"secret":["no",10,"contents"],"personal":["no",20,"contents"],"restricted":"no","targets":["method_result:verify_chain#/methods/verify_chain/returns/properties/errors"]},
{"run":0,"category":1,"type":[6,760],"secret":["no",10,"model"],"personal":["no",10,"model"],"restricted":"no","targets":["method_result:verify_chain#/methods/verify_chain/returns/properties/errors/items"]},
{"run":0,"category":2,"type":[19,1000],"secret":["no",0,"model"],"personal":["no",0,"model"],"restricted":"no","targets":["method_result:verify_chain#/methods/verify_chain/returns/properties/events_verified"]},
{"run":0,"category":4,"secret":["no",0,"schema"],"personal":["no",0,"schema"],"restricted":"no","targets":["method_result:verify_chain#/methods/verify_chain/returns/properties/valid"]},
{"run":0,"category":7,"type":[22,970],"secret":["no",10,"model"],"personal":["no",10,"model"],"restricted":"no","targets":["state#/fields/base_path"]},
{"run":0,"category":0,"type":[0,750],"secret":["unresolved",30,"contents"],"personal":["unresolved",70,"contents"],"restricted":"unresolved","targets":["state#/fields/seal"]},
{"run":0,"secret":["unresolved",170,"contents"],"personal":["unresolved",130,"contents"],"restricted":"unresolved","targets":["state#/fields/seal/field_type/one_of/0"]},
{"run":0,"category":6,"type":[5,950],"secret":["no",20,"model"],"personal":["no",30,"model"],"restricted":"no","targets":["state#/fields/seal/field_type/one_of/0/object/commits/field_type/array"]},
{"run":0,"category":4,"type":[1,1000],"secret":["no",10,"model"],"personal":["no",10,"model"],"restricted":"no","targets":["state#/fields/seal/field_type/one_of/0/object/kind"]},
{"run":0,"secret":["no",190,"contents"],"personal":["no",160,"contents"],"restricted":"no","targets":["state#/fields/seal/field_type/one_of/1"]},
{"run":0,"category":4,"type":[1,1000],"secret":["no",10,"model"],"personal":["no",10,"model"],"restricted":"no","targets":["state#/fields/seal/field_type/one_of/1/object/kind"]},
{"run":0,"category":11,"type":[23,990],"secret":["no",40,"contents"],"personal":["yes",310,"contents"],"restricted":"yes","reasons":[1],"targets":["state#/fields/seal_signature"]},
{"run":0,"category":5,"secret":["no",60,"model"],"personal":["no",80,"model"],"restricted":"no","targets":["state#/fields/seal_signature/field_type/object/binding"]},
{"run":0,"category":0,"secret":["no",20,"panel"],"personal":["yes",690,"tiebreak"],"restricted":"yes","reasons":[1],"targets":["state#/fields/seal_signature/field_type/object/on_behalf_of"]},
{"run":0,"category":6,"secret":["no",10,"model"],"personal":["no",10,"model"],"restricted":"no","targets":["state#/fields/seal_signature/field_type/object/operation_id"]},
{"run":0,"category":11,"type":[23,990],"secret":["no",70,"model"],"personal":["no",60,"model"],"restricted":"no","targets":["state#/fields/seal_signature/field_type/object/signature"]},
{"run":0,"category":4,"secret":["no",10,"model"],"personal":["no",0,"model"],"restricted":"no","targets":["state#/fields/status"]}
]}"####,
    }
}
// End source-owned Jev field context.
