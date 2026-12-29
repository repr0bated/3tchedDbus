//! One bridge-owned append ledger: the Snowball ledger on the bridge's identity
//! sled (`snowball_ledger`). SHM is its committed read projection. Cozo is only
//! an in-memory, non-authoritative locator index rebuilt from the ledger (or
//! restored from a hash-bound checkpoint). No identity-store writes.
use anyhow::{Context, Result, bail, ensure};
use op_core::projection_shm::{
    self, PrivateProjectionDirectory, ProjectionBatchPublication, ProjectionDocuments,
};
use op_cozo_store::{CozoGraphShuttle, NamedRows};
use op_state_store::method_receipt::MethodRecoveryStatus;
use op_state_store::{ChainConfig, ChainEvent as AuditEvent, EventChain, OperationType};
use serde::{Deserialize, Serialize};
use serde_json::Value;
use std::collections::BTreeMap;
use std::path::PathBuf;

use super::operations::OperationState;
use super::projection::{
    fold, path_segments, public_state, scope_key, select_object, state_hash, validate_scope,
};
use super::snowball_edges::{
    self as edges, Cause, EdgeInput, IdentityRows, PublicIdentity, SnowballEdge,
};
use super::snowball_ledger::{Checkpoint, SnowballLedger};
use super::*;

const MAX_RECORD_BYTES: usize = 64 * 1024 * 1024;

/// Plugin methods whose completed publications are kept in the in-memory
/// completed-publication index.
const COMPLETED_INDEX_METHODS: [(&str, &[&str]); 2] = [
    ("snowball", &["seal_report", "seal_tool_call"]),
    ("livelog", &["post"]),
];

#[path = "core_checkpoint.rs"]
mod checkpoint;
#[path = "core_state_commit.rs"]
mod state_commit;

#[derive(Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub(super) struct Publication {
    pub scope: StateScope,
    pub plugin_id: String,
    pub schema_hash: String,
    pub object_path: String,
    pub operation_id: String,
    pub state: Option<Value>,
}

/// Attribution only. The dedicated identity owner remains the sole recovery
/// authority for the paired public metadata and private credentials.
#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub(super) struct IdentityPublication {
    schema_hash: String,
    state_hash: String,
    generation: u64,
}

#[derive(Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case", deny_unknown_fields)]
pub(super) enum LedgerAction {
    State {
        publications: Vec<Publication>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        orchestration: Option<OrchestrationDelta>,
    },
    Attempt {
        #[serde(default, skip_serializing_if = "Option::is_none")]
        origin: Option<op_state_store::method_receipt::MethodOrigin>,
        operation_id: String,
        schema_hash: String,
        arguments_digest: String,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        attribution: Option<op_execution_tracker::DelegationAttribution>,
        /// Actual sealed input binding, separate from an intentionally redacted
        /// audit mutation payload. Never exposed as a recovery result.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        request_digest: Option<String>,
    },
    /// Redacted execution control, never method arguments or domain output.
    Control {
        record: op_execution_tracker::ExecutionRecord,
        /// Derived by the append owner from the prior durable decision.
        final_transition: bool,
    },
    Terminal {
        operation_id: String,
        status: MethodRecoveryStatus,
        code: String,
        publications: Vec<Publication>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        identity_publication: Option<IdentityPublication>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        result_digest: Option<String>,
    },
}

impl LedgerAction {
    pub(super) fn publications(&self) -> &[Publication] {
        match self {
            Self::State { publications, .. } | Self::Terminal { publications, .. } => publications,
            Self::Attempt { .. } | Self::Control { .. } => &[],
        }
    }

    fn identity_publication(&self) -> Option<&IdentityPublication> {
        match self {
            Self::Terminal {
                identity_publication,
                ..
            } => identity_publication.as_ref(),
            _ => None,
        }
    }

    fn effective_hash(&self, plugin: &str) -> Result<Option<String>> {
        if let Some(publication) = self
            .publications()
            .iter()
            .find(|publication| publication.plugin_id == plugin)
        {
            return state_hash(publication.state.as_ref()).map(Some);
        }
        Ok((plugin == "identity_sled")
            .then(|| self.identity_publication())
            .flatten()
            .map(|publication| publication.state_hash.clone()))
    }
}

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub(super) struct LedgerRecord {
    version: u32,
    pub owner: StateScope,
    pub event: AuditEvent,
    pub action: LedgerAction,
}

/// One Snowball ledger line: the keccak-chained record and its edge (the
/// compliance-shaped causal link, itself sha256-chained). Both are verified
/// on replay; the edge is bound to the record's event id, hash and actor.
#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub(super) struct SnowballLine {
    pub record: LedgerRecord,
    pub edge: SnowballEdge,
}

/// Public identity metadata for an actor in a scope (no secrets). Installed
/// by the runtime; absent in fixtures, where edges carry principal/session.
pub(crate) type IdentitySource =
    std::sync::Arc<dyn Fn(&StateScope, &str) -> Option<PublicIdentity> + Send + Sync>;

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct ProjectionHead {
    event_id: u64,
    event_hash: String,
    schema_hash: String,
    state_hash: String,
}

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct IdentityProjectionHead {
    head: ProjectionHead,
    generation: u64,
}

pub(super) struct PersistentCore {
    /// Authoritative: the Snowball ledger on the bridge's identity sled.
    ledger: SnowballLedger,
    /// Disposable locator index (in memory); never a record body or authority.
    index: CozoGraphShuttle,
    /// Each scope/plugin's latest durable tree (SHM reconstruction and
    /// explicit projection recovery), folded by append and checkpoint.
    latest: BTreeMap<(StateScope, String), (u64, Publication)>,
    /// Edge chain head (sha256), last event per episode, identity rows.
    edge_tip: String,
    episode_heads: BTreeMap<StateScope, String>,
    identity_rows: IdentityRows,
    identity_source: Option<IdentitySource>,
    catalog_dir: PathBuf,
    state_dir: String,
    private_root: PrivateProjectionDirectory,
    tip: Option<AuditEvent>,
    /// Last durable ledger line when it is ahead of `tip`. Startup does not
    /// fold that tail into derived state. The next append links here, then
    /// this cursor is cleared.
    chain_tip: Option<(u64, String)>,
    /// Derived state does not include every durable line. A checkpoint would
    /// publish that hole as the new tip, so it is refused while this is set.
    state_lags: bool,
    /// Event ids left on the sled and excluded from derived state. Carried
    /// into later checkpoints. An acknowledged span does not set `state_lags`.
    omitted: Vec<OmittedSpan>,
    heads: BTreeMap<(StateScope, String), ProjectionHead>,
    identity_head: Option<IdentityProjectionHead>,
    pub(super) operations: BTreeMap<(StateScope, String), OperationState>,
    failure: Option<String>,
    pub(super) control_stats: BTreeMap<StateScope, op_execution_tracker::ExecutionStats>,
    pub(super) active_controls:
        BTreeMap<(StateScope, String), op_execution_tracker::ExecutionRecord>,
    /// Completed publications of the methods `completed_publications` serves,
    /// in ledger order, with the durable tip they were read through. Built by
    /// one verified walk, then extended from the records appended since, so a
    /// read does not rescan and reverify the whole chain. Disposable and
    /// rebuilt from the ledger; never an authority.
    completed_index: Option<CompletedIndex>,
}

#[derive(Default)]
struct CompletedIndex {
    /// Last durable event id folded into `entries`, and its event hash.
    through: u64,
    through_hash: Option<String>,
    entries: Vec<IndexedPublication>,
}

struct IndexedPublication {
    owner: StateScope,
    plugin_id: String,
    scope: StateScope,
    publication: LedgerPublication,
}

pub(super) struct StateCommit {
    pub event: AuditEvent,
    pub published: Vec<(StateScope, String, u64)>,
    pub scope: StateScope,
    pub object_path: String,
}

fn genesis_hash() -> String {
    EventChain::new(ChainConfig {
        auto_batch: false,
        ..Default::default()
    })
    .last_hash()
    .to_owned()
}

fn binding(owner: &StateScope, action: &LedgerAction) -> Result<String> {
    Ok(blake3::hash(&serde_json::to_vec(&(owner, action))?)
        .to_hex()
        .to_string())
}

pub(super) fn journal_event(event: &AuditEvent) -> JournalEvent {
    JournalEvent {
        event_id: event.event_id,
        prev_hash: event.prev_hash.clone(),
        event_hash: event.event_hash.clone(),
        timestamp: Timestamp {
            seconds: event.timestamp.timestamp(),
            nanos: event.timestamp.timestamp_subsec_nanos() as i32,
        },
        actor_id: event.actor_id.clone(),
        capability_id: event.capability_id.clone().unwrap_or_default(),
        plugin_id: event.plugin_id.clone(),
        schema_version: event.schema_version.clone(),
        operation_type: format!("{:?}", event.op),
        target: event.target.clone(),
        tags_touched: event.tags_touched.clone(),
        decision: if event.decision == op_state_store::Decision::Allow {
            Decision::Allow as i32
        } else {
            Decision::Deny as i32
        },
        input_patch_hash: event.input_patch_hash.clone(),
        result_effective_hash: event.result_effective_hash.clone().unwrap_or_default(),
    }
}

// The archived Snowball v3 schema at contract 64ce8e13 and the admitted
// signing schema at b1fe9bf0 have byte-equivalent existing field definitions.
// The only additional state field, seal_signature, is optional. The method
// and capability changes do not alter an already hash-bound state document.
// Accept only this exact pair during historical projection recovery, never
// as authorization for a new call or for any future schema.
fn snowball_projection_pin_compatible(
    plugin: &str,
    contract: &str,
    expected: &str,
    persisted_projection: bool,
) -> bool {
    persisted_projection
        && plugin == "snowball"
        && contract == "b1fe9bf067316efcbb93c98293d29dc54106dfe2b3a8bac7002f94a59c5996e5"
        && matches!(
            expected,
            "64ce8e135d30ee5a89e19a9f84b37150f6937ef132d37454a10286ab7502a6ea"
                | "6fc459f5f4e5e547c97c89cf97a3df5add51dae26e9387f4016e29f2da42b2cf"
        )
}

#[cfg(test)]
#[test]
fn snowball_historical_projection_pin_is_exact_and_recovery_only() {
    let current = "b1fe9bf067316efcbb93c98293d29dc54106dfe2b3a8bac7002f94a59c5996e5";
    let old = "64ce8e135d30ee5a89e19a9f84b37150f6937ef132d37454a10286ab7502a6ea";
    let old_blob = "6fc459f5f4e5e547c97c89cf97a3df5add51dae26e9387f4016e29f2da42b2cf";
    for expected in [old, old_blob] {
        assert!(snowball_projection_pin_compatible("snowball", current, expected, true));
        assert!(!snowball_projection_pin_compatible("snowball", current, expected, false));
        assert!(!snowball_projection_pin_compatible("other", current, expected, true));
        assert!(!snowball_projection_pin_compatible("snowball", "future", expected, true));
    }
    assert!(!snowball_projection_pin_compatible("snowball", current, "unknown", true));
}

impl PersistentCore {
    fn open(catalog: &Catalog, ledger_dir: PathBuf) -> Result<Self> {
        let catalog_dir = std::env::var_os("OP_BLOB_CATALOG_DIR")
            .map(PathBuf::from)
            .unwrap_or_else(|| PathBuf::from(op_blob::catalog::DEFAULT_SHM_DIR));
        let state_dir = projection_shm::shm_state_dir();
        projection_shm::prepare_projection_directory_in(&state_dir)?;
        ensure!(
            projection_shm::pending_identity_publication_in(&state_dir)?.is_none(),
            "identity publication is pending; its identity owner must recover it before bridge activation"
        );
        let private_root = PrivateProjectionDirectory::prepare(
            &std::path::Path::new(&state_dir).join(".bridge-private"),
        )?;
        private_root.ensure_distinct_from(std::path::Path::new(&state_dir))?;
        let (ledger, checkpoint) = SnowballLedger::open(&ledger_dir)?;
        let mut owner = Self {
            ledger,
            index: CozoGraphShuttle::new_in_memory()?,
            latest: BTreeMap::new(),
            edge_tip: edges::edge_genesis_hash(),
            episode_heads: BTreeMap::new(),
            identity_rows: IdentityRows::new(),
            identity_source: None,
            catalog_dir,
            state_dir,
            private_root,
            tip: None,
            chain_tip: None,
            state_lags: false,
            omitted: Vec::new(),
            heads: BTreeMap::new(),
            identity_head: None,
            operations: BTreeMap::new(),
            control_stats: BTreeMap::new(),
            active_controls: BTreeMap::new(),
            failure: None,
            completed_index: None,
        };
        for plugin in catalog.plugins() {
            owner.pin(catalog, &plugin.id, &plugin.schema_hash)?;
        }
        // The Snowball ledger is an append-only log on the identity sled. It is
        // not a subvolume and startup never plays it back from genesis. A valid
        // checkpoint is the derived state up to its tip; the durable records
        // after that tip are folded in once, record by record, so a restart
        // resumes from the whole ledger and not from a stale checkpoint. The
        // append cursor is the durable tail: the open segment's last line, or,
        // when that segment is empty, the last line of the newest sealed
        // segment. A missing checkpoint never restarts at id 1 while any line
        // exists.
        owner.reset_control_index()?;
        owner.reset_owner_definition_index()?;
        let mut restored = false;
        let mut fold_from = None;
        match checkpoint {
            Ok(None) => {
                tracing::info!("bridge Snowball ledger opened with no checkpoint and no replay");
            }
            Ok(Some(checkpoint)) => {
                let retained = Checkpoint {
                    header: checkpoint.header.clone(),
                    state: checkpoint.state.clone(),
                };
                match owner.restore_checkpoint(checkpoint) {
                    Ok((after, head)) => {
                        restored = true;
                        tracing::info!(after, "bridge Snowball ledger checkpoint restored");
                        fold_from = Some((after, head, retained));
                    }
                    Err(error) => {
                        tracing::error!(%error, "bridge ledger checkpoint rejected; derived state starts empty and the ledger is not replayed");
                    }
                }
            }
            Err(error) => {
                tracing::error!(%error, "bridge ledger checkpoint unreadable; derived state starts empty and the ledger is not replayed");
            }
        }
        owner.ledger.index_open_offsets()?;
        if let Some((after, head, retained)) = fold_from {
            match owner.fold_tail(after, head) {
                Ok(0) => {}
                Ok(folded) => tracing::info!(
                    after,
                    folded,
                    "bridge Snowball ledger tail after the checkpoint folded into derived state"
                ),
                Err(error) => {
                    tracing::error!(%error, "bridge ledger tail could not be folded; derived state stays at the checkpoint");
                    owner.restore_checkpoint(retained)?;
                }
            }
        }
        let durable = owner.ledger.durable_tip()?;
        let folded = owner.tip.as_ref().map(|event| event.event_id).unwrap_or(0);
        match durable {
            Some((event_id, _)) if restored && event_id < folded => {
                bail!("bridge ledger durable tip {event_id} is behind the checkpoint tip {folded}");
            }
            Some((event_id, event_hash)) if event_id > folded => {
                owner.chain_tip = Some((event_id, event_hash));
                owner.state_lags = true;
                match owner.ledger.read_record(event_id) {
                    Ok(text) => match serde_json::from_str::<SnowballLine>(&text) {
                        Ok(line)
                            if line.record.event.event_id == event_id
                                && !line.edge.extra.edge_hash.is_empty() =>
                        {
                            owner
                                .episode_heads
                                .insert(line.record.owner, line.record.event.event_hash);
                            owner.edge_tip = line.edge.extra.edge_hash;
                        }
                        Ok(_) => tracing::warn!(
                            event_id,
                            "bridge ledger durable tip has no edge; the next append keeps the checkpoint edge"
                        ),
                        Err(error) => tracing::warn!(
                            %error,
                            event_id,
                            "bridge ledger durable tip is not a snowball line; the next append keeps the checkpoint edge"
                        ),
                    },
                    Err(error) => tracing::warn!(
                        %error,
                        event_id,
                        "bridge ledger durable tip could not be read; the next append keeps the checkpoint edge"
                    ),
                }
                tracing::warn!(
                    event_id,
                    folded,
                    "bridge ledger tail is ahead of derived state; append continues from the durable tip and the tail is not folded"
                );
            }
            Some(_) => {}
            None if restored && folded > 0 => {
                bail!("bridge ledger checkpoint names a tip and the sled has no ledger line");
            }
            None => {}
        }
        // Do not clear another owner's pending marker, particularly identity's
        // credential publication. An interrupted bridge marker must name an
        // exact durable record (or an earlier retained durable tree).
        let latest = std::mem::take(&mut owner.latest);
        if let Some(pending) = projection_shm::pending_projection_publication_in(&owner.state_dir)?
        {
            owner.recover_pending(catalog, &StateScope::Public, &pending, &latest)?;
        }
        let private_scopes: std::collections::BTreeSet<_> = owner
            .heads
            .keys()
            .chain(owner.operations.keys())
            .filter_map(|(scope, _)| {
                matches!(scope, StateScope::Private { .. }).then_some(scope.clone())
            })
            .collect();
        for scope in private_scopes {
            if let Some(directory) = owner.private_directory(&scope, false)? {
                if let Some(pending) = directory.pending_document()? {
                    owner.recover_pending(catalog, &scope, &pending, &latest)?;
                }
            }
        }
        let mut recovered = BTreeMap::<StateScope, ProjectionDocuments>::new();
        for (_, publication) in latest.values() {
            if catalog.plugin(&publication.plugin_id).is_none() {
                continue;
            }
            if owner.live_state_differs(
                &publication.scope,
                &publication.plugin_id,
                publication.state.as_ref(),
            )? {
                tracing::warn!(
                    plugin = %publication.plugin_id,
                    "checkpoint is behind committed SHM; not republishing that plugin"
                );
                continue;
            }
            owner.pin_projection(catalog, &publication.plugin_id, &publication.schema_hash)?;
            recovered
                .entry(publication.scope.clone())
                .or_default()
                .insert(
                    publication.plugin_id.clone(),
                    publication
                        .state
                        .as_ref()
                        .map(serde_json::to_vec)
                        .transpose()?,
                );
        }
        owner.latest = latest;
        for (scope, documents) in recovered {
            owner.publish_recovered(&scope, documents)?;
        }
        Ok(owner)
    }

    /// Reset every derived structure to the empty ledger.
    fn clear_derived(&mut self) -> Result<()> {
        self.tip = None;
        self.chain_tip = None;
        self.state_lags = false;
        self.omitted.clear();
        self.heads.clear();
        self.identity_head = None;
        self.operations.clear();
        self.control_stats.clear();
        self.active_controls.clear();
        self.latest.clear();
        self.edge_tip = edges::edge_genesis_hash();
        self.episode_heads.clear();
        self.identity_rows.clear();
        self.reset_control_index()?;
        self.reset_owner_definition_index()
    }

    /// The derived state at the tip, as checkpoint bytes.
    fn checkpoint_state(&self) -> Result<Vec<u8>> {
        let index = self
            .index
            .db()
            .export_relations(INDEX_RELATIONS.iter())
            .map_err(|error| anyhow::anyhow!("export bridge locator index: {error}"))?;
        let state = CheckpointState {
            tip: self.tip.clone(),
            heads: self
                .heads
                .iter()
                .map(|((scope, plugin), head)| (scope.clone(), plugin.clone(), head))
                .collect(),
            identity_head: self.identity_head.as_ref(),
            operations: self
                .operations
                .iter()
                .map(|((scope, id), state)| (scope.clone(), id.clone(), state))
                .collect(),
            control_stats: self
                .control_stats
                .iter()
                .map(|(scope, stats)| (scope.clone(), stats))
                .collect(),
            active_controls: self
                .active_controls
                .iter()
                .map(|((scope, id), record)| (scope.clone(), id.clone(), record))
                .collect(),
            latest: self
                .latest
                .values()
                .map(|(event_id, publication)| (*event_id, publication))
                .collect(),
            edge_tip: &self.edge_tip,
            episode_heads: self
                .episode_heads
                .iter()
                .map(|(scope, hash)| (scope.clone(), hash))
                .collect(),
            identity_rows: self.identity_rows.values().collect(),
            index,
            omitted: &self.omitted,
        };
        Ok(serde_json::to_vec(&state)?)
    }

    /// Seal the ledger tail behind a checkpoint of the derived state. Refused
    /// while that state does not include the durable tail.
    pub(super) fn write_checkpoint(&mut self) -> Result<super::snowball_ledger::CheckpointHeader> {
        self.require_available()?;
        ensure!(
            !self.state_lags,
            "bridge ledger derived state does not include the durable tail; checkpoint refused"
        );
        let (last, head) = self.tip.as_ref().map_or_else(
            || (0, genesis_hash()),
            |tip| (tip.event_id, tip.event_hash.clone()),
        );
        let state = self.checkpoint_state()?;
        let header = self.ledger.checkpoint(last, &head, state)?;
        tracing::info!(last_event_id = last, "bridge ledger checkpoint written");
        Ok(header)
    }

    /// Restore derived state from a verified checkpoint; returns where replay
    /// starts. The state must be bound to the ledger by hash: its tip names
    /// the checkpoint's id and head hash, and the record at that id (when
    /// still retained) carries that hash.
    fn restore_checkpoint(&mut self, checkpoint: Checkpoint) -> Result<(u64, String)> {
        let Checkpoint { header, state } = checkpoint;
        let state: CheckpointStateOwned =
            serde_json::from_slice(&state).context("decode bridge ledger checkpoint state")?;
        match &state.tip {
            None => ensure!(
                header.last_event_id == 0 && header.head_hash == genesis_hash(),
                "bridge ledger checkpoint genesis binding invalid"
            ),
            Some(tip) => ensure!(
                tip.event_id == header.last_event_id
                    && tip.event_hash == header.head_hash
                    && tip.verify(),
                "bridge ledger checkpoint tip binding invalid"
            ),
        }
        if header.last_event_id > 0 {
            match self.ledger.read_record(header.last_event_id) {
                Ok(line) => {
                    let record = serde_json::from_str::<SnowballLine>(&line)
                        .context("decode checkpoint boundary record")?
                        .record;
                    ensure!(
                        record.event.event_id == header.last_event_id
                            && record.event.event_hash == header.head_hash
                            && record.event.verify(),
                        "bridge ledger checkpoint does not match the ledger record it names"
                    );
                }
                Err(error) => {
                    tracing::warn!(%error, "checkpoint boundary record not retained; binding by tail linkage only")
                }
            }
        }
        self.clear_derived()?;
        self.index
            .db()
            .import_relations(state.index)
            .map_err(|error| anyhow::anyhow!("restore bridge locator index: {error}"))?;
        self.tip = state.tip;
        self.heads = state
            .heads
            .into_iter()
            .map(|(scope, plugin, head)| ((scope, plugin), head))
            .collect();
        self.identity_head = state.identity_head;
        self.operations = state
            .operations
            .into_iter()
            .map(|(scope, id, op)| ((scope, id), op))
            .collect();
        self.control_stats = state.control_stats.into_iter().collect();
        self.active_controls = state
            .active_controls
            .into_iter()
            .map(|(scope, id, record)| ((scope, id), record))
            .collect();
        self.edge_tip = state.edge_tip;
        self.episode_heads = state.episode_heads.into_iter().collect();
        for row in state.identity_rows {
            edges::verify_identity_row(&row)?;
            ensure!(
                row.extra
                    .edges
                    .last()
                    .is_none_or(|edge| edge.event_id <= header.last_event_id),
                "identity row refers past the checkpoint"
            );
            let key = (
                row.properties.scope_class.clone(),
                row.extra
                    .edges
                    .last()
                    .map(|edge| edge.actor_id.clone())
                    .unwrap_or_default(),
            );
            self.identity_rows.insert(key, row);
        }
        self.latest = state
            .latest
            .into_iter()
            .map(|(event_id, publication)| {
                (
                    (publication.scope.clone(), publication.plugin_id.clone()),
                    (event_id, publication),
                )
            })
            .collect();
        self.omitted = state.omitted;
        Ok((header.last_event_id, header.head_hash))
    }

    pub(super) fn require_available(&self) -> Result<()> {
        if let Some(reason) = &self.failure {
            bail!("bridge durable outcome unresolved; reopen for recovery: {reason}");
        }
        Ok(())
    }

    pub(super) fn at_event_id(&self) -> u64 {
        self.chain_tip
            .as_ref()
            .map(|(id, _)| *id)
            .or_else(|| self.tip.as_ref().map(|event| event.event_id))
            .unwrap_or(0)
    }

    fn prev_hash(&self) -> String {
        self.chain_tip
            .as_ref()
            .map(|(_, hash)| hash.clone())
            .or_else(|| self.tip.as_ref().map(|event| event.event_hash.clone()))
            .unwrap_or_else(genesis_hash)
    }

    pub(super) fn pin(
        &self,
        catalog: &Catalog,
        plugin_id: &str,
        expected: &str,
    ) -> Result<op_state_store::PluginSchema> {
        self.pin_schema(catalog, plugin_id, expected, false)
    }

    fn pin_projection(
        &self,
        catalog: &Catalog,
        plugin_id: &str,
        expected: &str,
    ) -> Result<op_state_store::PluginSchema> {
        self.pin_schema(catalog, plugin_id, expected, true)
    }

    fn pin_schema(
        &self,
        catalog: &Catalog,
        plugin_id: &str,
        expected: &str,
        persisted_projection: bool,
    ) -> Result<op_state_store::PluginSchema> {
        // Tunnel 1.1 adds optional observation fields and defaulted method
        // input. The 1.0 tree remains valid verbatim; keep its ledger and
        // state hash unchanged until a normal observation replaces it.
        const TUNNEL_V1_BLOB: &str =
            "a2fc5ffa89ae4a5cdc51fceabbc4920bffb10f2c56b6cec454405fee2ebd11fb";
        const TUNNEL_V1_CONTRACT: &str =
            "e49d181730c8604640234e4326143746e73d74b101ad809b175d438d66fff30c";
        const TUNNEL_V1_1_CONTRACT: &str =
            "8cf1658a3d9918f109a5c7a91544291e75e6ff9e42b39fb8384d5e38b3044a01";
        // Release 391 -> AI SDK chat (2026-12-01). chat_response adds only the
        // optional `ui_message_chunks` property. A tree pinned in release 391
        // stays valid verbatim.
        const CHAT_RESPONSE_R391_BLOB: &str =
            "506ccd7e41d50a314d104ba43d736b65ad61aff513554704092284bfb567a542";
        const CHAT_RESPONSE_R391_CONTRACT: &str =
            "af6b70215346fac27c84b48cdf53d897757a59a52605a2516837236167b97c60";
        const CHAT_RESPONSE_AI_SDK_CONTRACT: &str =
            "f19db5da57549ff49a89d1c10ae24c13e74b11664c667ae8930789c1e74016df";
        // generate_pending_turn no longer returns ChatOutput; the state document
        // is unchanged. Checkpoints may still pin the AI SDK or release 391 contract.
        const CHAT_RESPONSE_NO_ROUTER_CONTRACT: &str =
            "afdba54511521016dca40e4e9ce1f5bc78e3d958d881abd2ddd80ecb8d1af288";
        // Project: only `get_context` returns GetContextOutput. Accept a tree pinned in 395.
        const PROJECT_R395_BLOB: &str =
            "fa704f1ec2acd629d3ce43ba1642b1e6d65e360d00e3c7dbeb790034ea761258";
        const PROJECT_R395_CONTRACT: &str =
            "75b5d838aac2eb2e3ce5850e50ba469f1f7c03c1ba0a4c7122bd35811e87187a";
        const PROJECT_PICKER_CONTRACT: &str =
            "b7ba3b8af9c305d5af1306ba88d6b346dba4a8fcb0316280d55a3e6c1d5baa2a";
        const PROJECT_THREAD_CONTRACT: &str =
            "e540a96dca051e2244ed03271ea9d13756e8c0c4d43dbb4a5538109aa8e80db0";
        const PROJECT_THREAD_BLOB: &str =
            "52b8d1fe3aa3ed91fe1a50c7e728c790872756c1ab842ed47365972b116efe5f";
        // Only the get_context result gained a mode_labels map.
        const PROJECT_LABELS_CONTRACT: &str =
            "3732e2b93b40bf2921584c34c1ae61b5aba5280f9353fcd5937a49ff28aa65c2";
        // The native-provider output description changed, while the stored
        // model registry state schema stayed identical.
        const MODEL_REGISTRY_CHECKPOINT_BLOB: &str =
            "37cd8c402894f180eb92d6e6ee40d8717b0ebc924c53fe98aa47de1d9b934be7";
        const MODEL_REGISTRY_THREETCHED_CONTRACT: &str =
            "8094766aa57516329558a0de4d1d93c8e4d37c3c2a92b7a3e5b93c82a3fe09e5";
        // The grants editor adds a ui_surfaces entry to threetched and two methods
        // to elevation. Neither changes a state field, so stored trees stay valid.
        const THREETCHED_CHAT_CONTRACT: &str =
            "64dc70ad752f1d855212f21777fd8090c3ba51ff6f0c495b0d889ca2450549e6";
        const THREETCHED_CHAT_BLOB: &str =
            "addb1224fd74322daf2838cb2e6bb191e8f9d60b097a53bb34532bcc3f7507b1";
        const THREETCHED_GRANTS_CONTRACT: &str =
            "523c76e6c07d1914457fb301e518fe7bfb2e8215480fb8cb1baebb26563a522a";
        // Exact recovery edges only. Missing generator context, canvas actions
        // and workflow records default to empty; other changes affect methods
        // or discovery metadata. Never use these pins for new operations.
        const CHAT_SDK_THREAD_CONTRACT: &str =
            "595332099eaf75d1f2f7d45f78c3e497403b188003d4f006d61d2fa43b1607ed";
        const CHAT_SDK_CANVAS_CONTRACT: &str =
            "0a8037ca6b8fc9ac9cd68fc62bcf3cc07be7c7b3fb67a74063886e0bc54bd934";
        // ReadSharedLink adds a read method; the pinned SDK state is unchanged.
        const CHAT_SDK_CANVAS_BLOB: &str =
            "8ccd21d33e371facf7c569139f6b5e9722cc68a7fbf1817b89c80bf99679656f";
        const CHAT_SDK_SHARED_LINK_CONTRACT: &str =
            "31741581111d55437851e9af252e64d884081fa85c6c6fa8163505f6803a53e2";
        const CHAT_SDK_OPT_IN_SEARCH_CONTRACT: &str =
            "db2dddde20cfffacd6f6c5d488436622186dfc241bf6dd54ab64d75a1e287cf8";
        const DELEGATION_OPERATIONS_CONTRACT: &str =
            "2752cc8688786011773cafa1e1d799a209bed8afc1b562f3a05fe4b89a8d7013";
        const DELEGATION_PROVIDERS_CONTRACT: &str =
            "abdaf288a7d03318df81847bd1e84cd18773ad979f205d0d7094e1f9708dd63b";
        // Only the role selector narrowed. Retired bindings cannot dispatch.
        const DELEGATION_ROLES_CONTRACT: &str =
            "e85e3e4271d08cf26a09b0e16b56311e4269f08f15be0cda8b5a6f403da5fa16";
        const JEV_TEXT_CONTRACT: &str =
            "2a74980629e6c3efdc7743535193e359144805315021ebe38e388912d3934c4a";
        const JEV_CANVAS_CONTRACT: &str =
            "1e89500940f934dc62c9bdf4aea104b763852a608ebaab974b10bc6c2d87f411";
        const JSON_RENDER_STATIC_CONTRACT: &str =
            "45ef22872d59ac4c3eee65d4a4b5db6b95d6cec58d050ccb4f87d087c4fb9292";
        const JSON_RENDER_CANVAS_CONTRACT: &str =
            "d40a31c264212f14ff71499e7884df21bc4c8a2a4a6460f30df2a48621e199c3";
        // Only the read-only UI authoring instructions changed.
        const JSON_RENDER_AUTHORING_CONTRACT: &str =
            "3ac1c21554e7269658411df12260bb09d66084de2318d6263e88dc141bf66017";
        const THREETCHED_CANVAS_CONTRACT: &str =
            "8351d1c52c370ddcf8a3ef4319b8637b4d366c222e8ca004585622d574f28d95";
        // The CMS picker entries merged; only discovery metadata changed.
        const THREETCHED_CMS_CONTRACT: &str =
            "a7b196d8d7a035095e10ae355e0b54fc8212199a02ab2e737e384c8d9169a245";
        // The tools canvas now describes actor-scoped discovery only.
        const THREETCHED_DISCOVERY_CONTRACT: &str =
            "84c847497c920233bb59f892f15ec77f8f871e30713712af3076776643610e5c";
        // Splitting component reconciliation from workstack control changes
        // method authority, not the stored agents state.
        const AGENTS_CONTROL_CONTRACT: &str =
            "c77d0a90f6498b174cb1f42217105a3ba20d183e0e9a6043757ffcdd404d873e";
        const AGENTS_SYNC_CONTRACT: &str =
            "7b30ebc51f96e01d1c02e871c213bab03b70f148ad484cb6b0e2edff3799e1fe";
+        // The controller, inventory and workflow request DTOs change method
+        // shapes only. Release 730 is the last sealed state before this cut.
+        const AGENTS_CONTROLLER_CONTRACT: &str =
+            "46e24a4dfcde31f659520a4ca00dc88cbe86ff01f7c2a87670ff4128154f36a2";
        // `cognitive.search` adds a method; the stored state is the same.
        const COGNITIVE_MEMORY_CONTRACT: &str =
            "54ee6ade59a8c122df6d9e87bd1a288775f2aef433d0e8c1b72db7305b4ff872";
        const COGNITIVE_SEARCH_CONTRACT: &str =
            "03d467943a067fe722d0649b04d20280b5839615171830700b644c5a22ad5fae";
+        const COGNITIVE_REQUEST_CONTRACT: &str =
+            "cd00a5ce2ffe144a47c5bf786825f723d47c0e47cfb52e1e09845aeac98de692";
        const WORKFLOWS_TASKS_CONTRACT: &str =
            "8da29ff2909a847a0ff176b76cb101fce5b409af8bd8b5a64a28a8d4ec45b328";
        const WORKFLOWS_RECORDS_CONTRACT: &str =
            "7af417db6532cea39b8a0687bff747468977579886f7a8c3b83e2a99b22d7ae8";
+        const WORKFLOWS_CATALOG_CONTRACT: &str =
+            "d7b57ceaa293bc8e91268abf70493ad2ac8bd62e31717935dd408c0e5c153e24";
        let selected = catalog
            .plugin(plugin_id)
            .context("plugin absent from admitted catalog")?;
        let contract = self.contract_hash(catalog, plugin_id)?;
        // The UI Render description changed in four method contracts. chat_sdk
        // also changed its version and a method argument default. Their sealed
        // state fields are identical, so existing projections keep their pins.
        let prior_thread_pin = match (plugin_id, contract.as_str()) {
            ("chat_response", "dcdf1a0bbae346e24f395fff9c654abb557fe6a993f116385b8ab08dd725ea21") => Some((
                CHAT_RESPONSE_NO_ROUTER_CONTRACT,
                "b6d4ffd747e7423d5650d14695da3eebaa671b7ef25bf9ce008967eb8e7b62c4",
            )),
            ("project", PROJECT_THREAD_CONTRACT | PROJECT_LABELS_CONTRACT) => Some((
                PROJECT_PICKER_CONTRACT,
                "e7526afac563845a5ac7889d2b8bedc57984d57602114972f69b3c0bba0a5597",
            )),
            ("chat_sdk", CHAT_SDK_THREAD_CONTRACT | CHAT_SDK_CANVAS_CONTRACT
                | CHAT_SDK_SHARED_LINK_CONTRACT | CHAT_SDK_OPT_IN_SEARCH_CONTRACT) => Some((
                "28454bad785692b5975ecb96bf83f0f27e74ad44605dca57e302af8656945474",
                "7b045c3684f30965dadfc32bccc9fb9caf3afe4eaa5e5259c474497f09233893",
            )),
            ("threetched", THREETCHED_CHAT_CONTRACT | THREETCHED_GRANTS_CONTRACT
                | THREETCHED_CANVAS_CONTRACT | THREETCHED_CMS_CONTRACT
                | THREETCHED_DISCOVERY_CONTRACT) => Some((
                "26571ff0794886d439c6db3459796334265b812b02effaaff41ed6f60e968a07",
                "929b098b45ca23bebb7352cd8a19e884096adccef643f605a42d84855448c12d",
            )),
            ("elevation", "6b24b29c2596c30b2f154a8d319bca0a4d72c80514865f33b2d0395fc9c6339a") => Some((
                "e9c4b720a093f92aa9c3780054b4c409da3f978335c760336771174ce385107b",
                "6dbc967f272420947cb7a2e7af7ce59be4e2b6d1f8360780daa6d9b2c33b3149",
            )),
            _ => None,
        };
        let projection_contract = prior_thread_pin.map_or(contract.as_str(), |(hash, _)| hash);
        ensure!(
            selected.schema_hash == expected
                || contract == expected
                || (persisted_projection
                    && prior_thread_pin.is_some_and(|(hash, blob)| expected == hash || expected == blob))
                || (persisted_projection
                    && plugin_id == "tunnel"
                    && contract == TUNNEL_V1_1_CONTRACT
                    && matches!(expected, TUNNEL_V1_BLOB | TUNNEL_V1_CONTRACT))
                || (persisted_projection
                    && plugin_id == "chat_response"
                    && contract == CHAT_RESPONSE_AI_SDK_CONTRACT
                    && matches!(
                        expected,
                        CHAT_RESPONSE_R391_BLOB | CHAT_RESPONSE_R391_CONTRACT
                    ))
                || (persisted_projection
                    && plugin_id == "chat_response"
                    && projection_contract == CHAT_RESPONSE_NO_ROUTER_CONTRACT
                    && matches!(
                        expected,
                        CHAT_RESPONSE_R391_BLOB
                            | CHAT_RESPONSE_R391_CONTRACT
                            | CHAT_RESPONSE_AI_SDK_CONTRACT
                    ))
                || (persisted_projection
                    && plugin_id == "project"
                    && contract == PROJECT_LABELS_CONTRACT
                    && matches!(expected, PROJECT_THREAD_BLOB | PROJECT_THREAD_CONTRACT))
                || (persisted_projection
                    && plugin_id == "project"
                    && projection_contract == PROJECT_PICKER_CONTRACT
                    && matches!(expected, PROJECT_R395_BLOB | PROJECT_R395_CONTRACT))
                || (persisted_projection
                    && plugin_id == "threetched"
                    && matches!(contract.as_str(), THREETCHED_GRANTS_CONTRACT
                        | THREETCHED_CANVAS_CONTRACT | THREETCHED_CMS_CONTRACT
                        | THREETCHED_DISCOVERY_CONTRACT)
                    && matches!(expected, THREETCHED_CHAT_BLOB | THREETCHED_CHAT_CONTRACT))
                || (persisted_projection
                    && plugin_id == "chat_sdk"
                    && matches!(contract.as_str(), CHAT_SDK_CANVAS_CONTRACT
                        | CHAT_SDK_SHARED_LINK_CONTRACT | CHAT_SDK_OPT_IN_SEARCH_CONTRACT)
                    && matches!(expected, CHAT_SDK_THREAD_CONTRACT
                        | "4746c8b3394a649658e0df8e790c0f358d6e2c963c634283dc28062df2b2c072"))
                || (persisted_projection
                    && plugin_id == "chat_sdk"
                    && matches!(contract.as_str(), CHAT_SDK_SHARED_LINK_CONTRACT | CHAT_SDK_OPT_IN_SEARCH_CONTRACT)
                    && matches!(expected, CHAT_SDK_CANVAS_CONTRACT | CHAT_SDK_CANVAS_BLOB))
                || (persisted_projection
                    && plugin_id == "chat_sdk"
                    && contract == CHAT_SDK_OPT_IN_SEARCH_CONTRACT
                    && expected == CHAT_SDK_SHARED_LINK_CONTRACT)
                || (persisted_projection
                    && plugin_id == "execution_delegation"
                    && contract == DELEGATION_ROLES_CONTRACT
                    && matches!(expected, DELEGATION_PROVIDERS_CONTRACT
                        | "9341e1d7a7cb403e7c7308af28c397c9f33eadd60908e3a8a177220d1cfc1c14"))
                || (persisted_projection
                    && plugin_id == "execution_delegation"
                    && contract == DELEGATION_PROVIDERS_CONTRACT
                    && matches!(expected, DELEGATION_OPERATIONS_CONTRACT
                        | "b0d9c66629eb6b454cc22b2d4a35073ccbe96c7d70f711eeb04f4da35f5ce8df"))
                || (persisted_projection
                    && plugin_id == "jev"
                    && contract == JEV_CANVAS_CONTRACT
                    && matches!(expected, JEV_TEXT_CONTRACT
                        | "21c39a3db296eee76a3db72d3945c07b92cb04e82d9632b497db0d438a32ad6f"))
                || (persisted_projection
                    && plugin_id == "json_render"
                    && contract == JSON_RENDER_AUTHORING_CONTRACT
                    && matches!(expected, JSON_RENDER_CANVAS_CONTRACT
                        | "669ab9be0b504de9cac471d777a8f488cc2d01eae63c259a3cdd1b2559788700"
                        | JSON_RENDER_STATIC_CONTRACT
                        | "4e3843c873a5567904e8a05a8f560d59b256774f5756f565ff4f0100ac9d3c87"))
                || (persisted_projection
                    && plugin_id == "threetched"
                    && contract == THREETCHED_DISCOVERY_CONTRACT
                    && matches!(expected, THREETCHED_CMS_CONTRACT
                        | "46f9f2e31c48b72452844e77b811f8fba8cb776290b59cce09d0db3d02f58cb3"
                        | "2b59f6d548d70c6ed59ba9db9bf1b9fc0b234e668e7580ec67e075c110cc0a42"))
                || (persisted_projection
                    && plugin_id == "threetched"
                    && matches!(contract.as_str(), THREETCHED_CMS_CONTRACT | THREETCHED_DISCOVERY_CONTRACT)
                    && matches!(expected, THREETCHED_CANVAS_CONTRACT
                        | "b4818e544ba0ec6a37d0480492ec6de5f57177904d9810d7ad2fa6fd484e963b"
                        | THREETCHED_GRANTS_CONTRACT
                        | "eae4ba48900fbd819639a954a36df58676a1619a679346972895d59361d82ee8"))
                || (persisted_projection
                    && plugin_id == "agents"
                    && contract == AGENTS_CONTROLLER_CONTRACT
                    && matches!(expected, AGENTS_SYNC_CONTRACT
                        | "f8e74a35dd73deb8fdda1a9c33728658b631c89bdf437b25c1ed7adba6aac7ba"))
                || (persisted_projection
                    && plugin_id == "agents"
                    && matches!(contract.as_str(), AGENTS_SYNC_CONTRACT | AGENTS_CONTROLLER_CONTRACT)
                    && matches!(expected, AGENTS_CONTROL_CONTRACT
                        | "92e0e2fee8dd3b825703e42bfa3444965872005307ec887cac82ddcf297f47e6"))
                || (persisted_projection
                    && plugin_id == "cognitive"
                    && contract == COGNITIVE_REQUEST_CONTRACT
                    && matches!(expected, COGNITIVE_SEARCH_CONTRACT
                        | "af0b19d76caa63121577ef08b79ca320a45dcd74e5ea34e112f6c115c6d506c3"))
                || (persisted_projection
                    && plugin_id == "cognitive"
                    && matches!(contract.as_str(), COGNITIVE_SEARCH_CONTRACT | COGNITIVE_REQUEST_CONTRACT)
                    && matches!(expected, COGNITIVE_MEMORY_CONTRACT
                        | "6d8fe09fe7c6d105e62ebbb86373d5be58f5854372aab591c937bb1468055c62"))
                || (persisted_projection
                    && plugin_id == "workflows"
                    && contract == WORKFLOWS_CATALOG_CONTRACT
                    && matches!(expected, WORKFLOWS_RECORDS_CONTRACT
                        | "d2a26ce83afac3b87b55e3b1009fe59867f84af754e220de84fb401669961cbe"))
                || (persisted_projection
                    && plugin_id == "workflows"
                    && matches!(contract.as_str(), WORKFLOWS_RECORDS_CONTRACT | WORKFLOWS_CATALOG_CONTRACT)
                    && matches!(expected, WORKFLOWS_TASKS_CONTRACT
                        | "29a483dda259b04be355b9f3cfd52b86d9917d649f016ae1f23214245d955d1a"))
                || (persisted_projection
                    && plugin_id == "model_registry"
                    && contract == MODEL_REGISTRY_THREETCHED_CONTRACT
                    && expected == MODEL_REGISTRY_CHECKPOINT_BLOB)
                || snowball_projection_pin_compatible(
                    plugin_id,
                    &contract,
                    expected,
                    persisted_projection,
                ),
            "state schema pin mismatch for {plugin_id}"
        );
        // The SHM manifest names the sealed blob by its schema hash, and the
        // admitted entry was read and verified from the blob at that hash. If
        // the manifest still names it, the admitted schema is the sealed one;
        // re-reading the whole blob (6 MB for threetched) on every ledger step
        // cost most of a call.
        let current = crate::sealed_schema_reader::manifest_plugins(&self.catalog_dir)?;
        ensure!(
            current.get(plugin_id) == Some(&selected.schema_hash),
            "sealed plugin changed since bridge admission"
        );
        serde::Deserialize::deserialize(
            selected
                .schema
                .as_ref()
                .context("sealed plugin schema unavailable")?,
        )
        .map_err(Into::into)
    }

    /// State pin. Stable across a purpose-only reseal; the blob hash is not.
    pub(super) fn contract_hash(&self, catalog: &Catalog, plugin_id: &str) -> Result<String> {
        let sealed = catalog
            .plugin(plugin_id)
            .context("plugin absent from admitted catalog")?
            .sealed_schema_json
            .as_deref()
            .context("sealed plugin schema absent")?;
        op_blob::blob::state_contract_hash(sealed)
            .map_err(|error| anyhow::anyhow!("state contract hash for {plugin_id}: {error}"))
    }

    fn private_directory(
        &self,
        scope: &StateScope,
        create: bool,
    ) -> Result<Option<PrivateProjectionDirectory>> {
        ensure!(
            matches!(scope, StateScope::Private { .. }),
            "public state is not a private namespace"
        );
        let key = scope_key(scope)?;
        if create {
            Ok(Some(self.private_root.prepare_child(&key)?))
        } else {
            self.private_root.open_child(&key)
        }
    }

    /// Verify and visit every record after `after`, whose predecessor hash is
    /// `previous` (genesis for 0). `None` anchors the walk on the first visited
    /// record's own predecessor hash, which is the only anchor available when
    /// the walk starts inside the retained history. Linear in the records
    /// visited.
    fn walk_records(
        ledger: &SnowballLedger,
        after: u64,
        previous: Option<String>,
        mut visit: impl FnMut(SnowballLine) -> Result<()>,
    ) -> Result<u64> {
        let mut sequence = after;
        let mut previous = previous;
        ledger.visit_after(after, |content| {
            ensure!(content.len() <= MAX_RECORD_BYTES, "bridge ledger record encoding invalid");
            let line: SnowballLine = serde_json::from_str(content).context("decode bridge ledger line")?;
            let record = &line.record;
            // The edge is bound to its event; its chain link and cause are
            // checked by the owner when it folds the line.
            ensure!(line.edge.extra.event_id == record.event.event_id
                && line.edge.extra.event_hash == record.event.event_hash,
                "bridge ledger edge is not bound to its event");
            // The first record of a ledger persisted before the Keccak
            // change links to the legacy (MD5) genesis hash, and legacy
            // records verify under MD5 by their stored hash length (see
            // ChainEvent::verify). Every later link must match exactly.
            let linked = match &previous {
                Some(previous) => record.event.prev_hash == *previous,
                // Anchored here: the predecessor is not on the sled.
                None => true,
            };
            ensure!(record.version == 1 && record.event.event_id == sequence + 1
                && (linked
                    || (sequence == 0
                        && record.event.prev_hash == op_state_store::legacy_genesis_hash()))
                && record.event.verify(),
                "bridge ledger event hash or linkage invalid");
            validate_scope(&record.owner)?;
            let payload = record.event.input_payload.as_ref().context("bridge event binding absent")?;
            ensure!(serde_json::to_value(payload)? == serde_json::json!({"record_digest": binding(&record.owner, &record.action)?}),
                "bridge ledger state/scope binding invalid");
            if let StateScope::Private { principal_id, session_id } = &record.owner {
                ensure!(&record.event.actor_id == principal_id && record.event.session_id.as_ref() == Some(session_id),
                    "bridge ledger actor/session binding invalid");
            }
            let expected_hash = record.action.effective_hash(&record.event.plugin_id)?;
            ensure!(record.event.result_effective_hash == expected_hash, "bridge ledger state digest invalid");
            if let Some(publication) = record.action.identity_publication() {
                ensure!(publication.generation > 0 && !publication.schema_hash.is_empty()
                    && blake3::Hash::from_hex(&publication.state_hash).is_ok(),
                    "identity publication attribution is invalid");
            }
            for publication in record.action.publications() {
                ensure!(publication.state.as_ref().is_none_or(Value::is_object), "durable state root is not an object");
                validate_scope(&publication.scope)?;
                path_segments(&publication.plugin_id, &publication.object_path)?;
            }
            previous = Some(record.event.event_hash.clone());
            sequence = sequence.checked_add(1).filter(|id| *id <= i64::MAX as u64)
                .context("bridge ledger sequence exhausted")?;
            let event_id = record.event.event_id;
            visit(line)?;
            Ok(event_id)
        })
    }

    /// Fold every durable record after the restored checkpoint tip into derived
    /// state. The event chain (ids, links, hashes, scope and state digests) is
    /// verified before anything is folded; returns how many records were folded.
    ///
    /// Each line's edge is taken as stored, not rebuilt: a record appended
    /// after an earlier restart that left this same tail unfolded computed its
    /// edge cause and episode link from that restart's stale derived state, so
    /// rebuilding it from the folded state cannot match. The edge stays bound
    /// to its event (checked in the walk); the edge tip, episode heads and
    /// identity rows follow the stored lines exactly as they were appended.
    fn fold_tail(&mut self, after: u64, head: String) -> Result<u64> {
        let mut lines = Vec::new();
        Self::walk_records(&self.ledger, after, Some(head), |line| {
            lines.push(line);
            Ok(())
        })?;
        for line in &lines {
            ensure!(
                line.edge.extra.identity.scope_class == Self::scope_class(&line.record.owner),
                "snowball edge scope class differs from its record"
            );
            self.accept_metadata(&line.record)?;
            self.episode_heads.insert(
                line.record.owner.clone(),
                line.record.event.event_hash.clone(),
            );
            self.edge_tip = line.edge.extra.edge_hash.clone();
            edges::fold_identity_row(&mut self.identity_rows, &line.edge)?;
        }
        Ok(lines.len() as u64)
    }

    /// Walk the retained history: from genesis when the whole chain is on the
    /// sled, otherwise from the oldest record still on the sled. The newest
    /// checkpoint anchors the walk when it *is* the pruning boundary; a
    /// checkpoint that came from ordinary folding must not hide the records
    /// retained before it.
    fn walk_available(&self, visit: impl FnMut(SnowballLine) -> Result<()>) -> Result<u64> {
        if self.ledger.has_full_history()? {
            return Self::walk_records(&self.ledger, 0, Some(genesis_hash()), visit);
        }
        let header = self.ledger.checkpoint_header()?;
        match (self.ledger.oldest_available()?, header) {
            // Nothing sealed yet and nothing folded: the open segment is the chain.
            (None, None) => Self::walk_records(&self.ledger, 0, Some(genesis_hash()), visit),
            (None, Some(header)) => Self::walk_records(
                &self.ledger,
                header.last_event_id,
                Some(header.head_hash),
                visit,
            ),
            // Retained records reach back past the checkpoint: read them all,
            // anchored on the oldest one.
            (Some(first), Some(header)) if first <= header.last_event_id => {
                Self::walk_records(&self.ledger, first - 1, None, visit)
            }
            (Some(_), Some(header)) => Self::walk_records(
                &self.ledger,
                header.last_event_id,
                Some(header.head_hash),
                visit,
            ),
            (Some(1), None) => Self::walk_records(&self.ledger, 0, Some(genesis_hash()), visit),
            // Pruned without a checkpoint: read what is left, anchored on it.
            (Some(first), None) => Self::walk_records(&self.ledger, first - 1, None, visit),
        }
    }

    fn scope_class(owner: &StateScope) -> &'static str {
        match owner {
            StateScope::Public => "host",
            StateScope::Private { .. } => "container",
        }
    }

    /// What caused `action` in `owner`'s episode, from current derived state.
    fn cause_for(&self, owner: &StateScope, action: &LedgerAction) -> Cause {
        let operation = match action {
            LedgerAction::Terminal { operation_id, .. } => Some(operation_id.as_str()),
            LedgerAction::Control { record, .. } => Some(record.context.operation_id.as_str()),
            _ => None,
        };
        if let Some(state) =
            operation.and_then(|id| self.operations.get(&(owner.clone(), id.to_owned())))
        {
            return Cause::CausedBy {
                attempt_hash: state.attempt_hash().to_owned(),
            };
        }
        Cause::Follows {
            previous_hash: self.episode_heads.get(owner).cloned(),
        }
    }

    fn operation_of(action: &LedgerAction) -> Option<&str> {
        match action {
            LedgerAction::Attempt { operation_id, .. }
            | LedgerAction::Terminal { operation_id, .. } => Some(operation_id),
            LedgerAction::Control { record, .. } => Some(&record.context.operation_id),
            LedgerAction::State { .. } => None,
        }
    }

    fn edge_input<'a>(
        &'a self,
        record: &'a LedgerRecord,
        episode: &'a str,
        identity: PublicIdentity,
    ) -> EdgeInput<'a> {
        EdgeInput {
            episode,
            event_id: record.event.event_id,
            event_hash: &record.event.event_hash,
            actor_id: if record.event.actor_id.is_empty() {
                edges::SYSTEM_ACTOR
            } else {
                &record.event.actor_id
            },
            plugin_id: &record.event.plugin_id,
            method: record.event.method_name.as_deref(),
            operation_id: Self::operation_of(&record.action),
            cause: self.cause_for(&record.owner, &record.action),
            identity,
            prev_edge_hash: &self.edge_tip,
        }
    }

    /// Public identity for the edge: the runtime's schema-filtered view when
    /// installed, otherwise what the scope itself names.
    fn public_identity(
        &self,
        owner: &StateScope,
        actor: &str,
        capability: Option<&str>,
    ) -> PublicIdentity {
        let mut identity = self
            .identity_source
            .as_ref()
            .and_then(|source| source(owner, actor))
            .unwrap_or_default();
        if let StateScope::Private { session_id, .. } = owner {
            identity
                .session_id
                .get_or_insert_with(|| session_id.clone());
        }
        identity.authority_scope = capability.filter(|c| !c.is_empty()).map(str::to_owned);
        identity.scope_class = Self::scope_class(owner).into();
        identity
    }

    /// Verify a line's edge against derived state, then fold the record and
    /// the edge. The single path for append and replay.
    pub(super) fn accept_line(&mut self, line: &SnowballLine) -> Result<()> {
        let episode = scope_key(&line.record.owner)?;
        edges::verify_edge(
            &line.edge,
            self.edge_input(&line.record, &episode, PublicIdentity::default()),
        )?;
        ensure!(
            line.edge.extra.identity.scope_class == Self::scope_class(&line.record.owner),
            "snowball edge scope class differs from its record"
        );
        self.accept_metadata(&line.record)?;
        self.episode_heads.insert(
            line.record.owner.clone(),
            line.record.event.event_hash.clone(),
        );
        self.edge_tip = line.edge.extra.edge_hash.clone();
        edges::fold_identity_row(&mut self.identity_rows, &line.edge)
    }

    pub(super) fn set_identity_source(&mut self, source: IdentitySource) {
        self.identity_source = Some(source);
    }

    pub(super) fn identity_rows(&self) -> Vec<edges::IdentityRow> {
        self.identity_rows.values().cloned().collect()
    }

    pub(super) fn accept_metadata(&mut self, record: &LedgerRecord) -> Result<()> {
        self.accept_operation(record)?;
        self.index_execution_control(record)?;
        self.index_owner_definitions(record)?;
        for publication in record.action.publications() {
            self.latest.insert(
                (publication.scope.clone(), publication.plugin_id.clone()),
                (record.event.event_id, publication.clone()),
            );
            self.heads.insert(
                (publication.scope.clone(), publication.plugin_id.clone()),
                ProjectionHead {
                    event_id: record.event.event_id,
                    event_hash: record.event.event_hash.clone(),
                    schema_hash: publication.schema_hash.clone(),
                    state_hash: state_hash(publication.state.as_ref())?,
                },
            );
        }
        if let Some(publication) = record.action.identity_publication() {
            self.identity_head = Some(IdentityProjectionHead {
                head: ProjectionHead {
                    event_id: record.event.event_id,
                    event_hash: record.event.event_hash.clone(),
                    schema_hash: publication.schema_hash.clone(),
                    state_hash: publication.state_hash.clone(),
                },
                generation: publication.generation,
            });
        }
        self.tip = Some(record.event.clone());
        Ok(())
    }

    pub(super) fn append(
        &mut self,
        catalog: &Catalog,
        owner: StateScope,
        op: &CoreMutation,
        schema_hash: &str,
        action: LedgerAction,
    ) -> Result<AuditEvent> {
        self.require_available()?;
        validate_scope(&owner)?;
        let schema = self.pin(catalog, &op.plugin_id, schema_hash)?;
        let payload = simd_json::json!({"record_digest": binding(&owner, &action)?});
        let kind = match &action {
            LedgerAction::Attempt { .. } => OperationType::MethodCall,
            LedgerAction::Terminal { .. } => OperationType::Custom("method_outcome".into()),
            LedgerAction::State { .. } => OperationType::PropertySet,
            LedgerAction::Control { .. } => OperationType::Custom("execution_checkpoint".into()),
        };
        let decision = if matches!(
            &action,
            LedgerAction::Terminal {
                status: MethodRecoveryStatus::Failed,
                ..
            }
        ) {
            op_state_store::Decision::Deny
        } else {
            op_state_store::Decision::Allow
        };
        let event_id = self
            .at_event_id()
            .checked_add(1)
            .filter(|id| *id <= i64::MAX as u64)
            .context("bridge event identity exhausted")?;
        let mut event = AuditEvent::new(
            event_id,
            self.prev_hash(),
            op.actor_id.clone(),
            op.plugin_id.clone(),
            schema.version,
            kind,
            format!("{}:{}", op.object_path, op.member_name),
            schema.tags,
            decision,
            &payload,
        );
        if let StateScope::Private {
            principal_id,
            session_id,
        } = &owner
        {
            ensure!(
                op.actor_id == *principal_id,
                "operation actor differs from verified principal"
            );
            event.session_id = Some(session_id.clone());
        }
        event.capability_id = Some(op.capability_id.clone());
        event.method_name = (!op.member_name.is_empty()).then(|| op.member_name.clone());
        event.result_effective_hash = action.effective_hash(&op.plugin_id)?;
        event.event_hash = event.compute_hash();
        let record = LedgerRecord {
            version: 1,
            owner,
            event,
            action,
        };
        // The edge (cause, point id, actor, public identity) is built from the
        // same derived state replay uses, before anything becomes durable.
        let episode = scope_key(&record.owner)?;
        let actor = if record.event.actor_id.is_empty() {
            edges::SYSTEM_ACTOR
        } else {
            record.event.actor_id.as_str()
        };
        let identity =
            self.public_identity(&record.owner, actor, record.event.capability_id.as_deref());
        let edge = edges::build_edge(self.edge_input(&record, &episode, identity))?;
        let line = SnowballLine { record, edge };
        let encoded = serde_json::to_string(&line)?;
        ensure!(
            encoded.len() <= MAX_RECORD_BYTES,
            "bridge ledger record exceeds byte bound"
        );
        // Durable on the sled (record + newline fsynced) before anything is
        // acknowledged or folded into derived state.
        match self.ledger.append(event_id, &encoded) {
            Ok(()) => {
                if let Err(error) = self.accept_line(&line) {
                    self.failure = Some("durable ledger metadata reconciliation failed".into());
                    return Err(error);
                }
                if self.chain_tip.is_some() {
                    self.state_lags = true;
                }
                self.chain_tip = None;
                let every = super::snowball_ledger::checkpoint_every();
                if every > 0 && self.ledger.since_checkpoint().unwrap_or(0) >= every {
                    // The append is already durable. A failed checkpoint does
                    // not replay the ledger on the next start.
                    if let Err(error) = self.write_checkpoint() {
                        tracing::warn!(%error, "bridge ledger checkpoint deferred");
                    }
                }
                Ok(line.record.event)
            }
            Err(_) => {
                self.failure = Some("Snowball ledger append or fsync barrier uncertain".into());
                bail!("bridge ledger append outcome unknown; reopen for recovery; do not retry");
            }
        }
    }

    fn recover_pending(
        &self,
        catalog: &Catalog,
        scope: &StateScope,
        pending: &projection_shm::PendingDocumentPublication,
        latest: &BTreeMap<(StateScope, String), (u64, Publication)>,
    ) -> Result<()> {
        // Only bridge-generated publication tokens can be reconciled here.
        ensure!(
            pending.operation_id.starts_with("bridge-"),
            "pending state publication belongs to another owner"
        );
        let ids = if pending.plugin_ids.is_empty() {
            vec![pending.plugin_id.clone()]
        } else {
            pending.plugin_ids.clone()
        };
        let mut documents = ProjectionDocuments::new();
        for id in &ids {
            let (_, publication) = latest.get(&(scope.clone(), id.clone())).context(
                "pending bridge publication has no durable predecessor; explicit recovery required",
            )?;
            self.pin_projection(catalog, id, &publication.schema_hash)?;
            documents.insert(
                id.clone(),
                publication
                    .state
                    .as_ref()
                    .map(serde_json::to_vec)
                    .transpose()?,
            );
        }
        let result = match scope {
            StateScope::Public => projection_shm::recover_projection_batch_in(
                &self.state_dir,
                &ids,
                &pending.operation_id,
                || Ok((documents, ())),
            )?,
            StateScope::Private { .. } => self
                .private_directory(scope, false)?
                .context("private namespace absent")?
                .recover_documents(&ids, &pending.operation_id, || Ok((documents, ())))?,
        };
        match result {
            ProjectionBatchPublication::Committed { .. } => Ok(()),
            ProjectionBatchPublication::Pending { error, .. } => {
                Err(error.context("bridge projection remains pending"))
            }
        }
    }

    /// True when committed SHM holds a different tree than the checkpoint.
    /// An absent projection is not a difference: recovery may publish it.
    /// A different tree is the newer live copy and must not be overwritten.
    fn live_state_differs(
        &self,
        scope: &StateScope,
        plugin: &str,
        state: Option<&Value>,
    ) -> Result<bool> {
        let ids = [plugin.to_owned()];
        let snapshot = match scope {
            StateScope::Public => {
                projection_shm::read_projection_snapshot_in(&self.state_dir, &ids)?
            }
            StateScope::Private { .. } => match self.private_directory(scope, false)? {
                Some(directory) => directory.read_snapshot(&ids)?,
                None => return Ok(false),
            },
        };
        let Some(bytes) = snapshot.states.get(plugin) else {
            return Ok(false);
        };
        let live: Value = serde_json::from_slice(bytes)?;
        Ok(state_hash(Some(&live))? != state_hash(state)?)
    }

    fn publish_recovered(&self, scope: &StateScope, documents: ProjectionDocuments) -> Result<()> {
        let token = format!("bridge-{}", uuid::Uuid::new_v4());
        let ids: Vec<_> = documents.keys().cloned().collect();
        let result = match scope {
            StateScope::Public => projection_shm::commit_projection_batch_durable_in(
                &self.state_dir,
                &ids,
                &token,
                |_| Ok((documents, ())),
            )?,
            StateScope::Private { .. } => self
                .private_directory(scope, true)?
                .expect("prepared namespace")
                .commit_documents_durable(&ids, &token, |_| Ok((documents, ())))?,
        };
        match result {
            ProjectionBatchPublication::Committed { .. } => Ok(()),
            ProjectionBatchPublication::Pending { error, .. } => {
                Err(error.context("bridge state recovery publication pending"))
            }
        }
    }

    pub(super) fn commit(
        &mut self,
        catalog: &Catalog,
        owner: StateScope,
        commit: BackendCommit,
        terminal: Option<(String, MethodRecoveryStatus, String, Option<String>)>,
    ) -> Result<StateCommit> {
        self.commit_with_updates(catalog, owner, commit, Vec::new(), terminal, None)
    }

    pub(super) fn snapshot(
        &self,
        catalog: &Catalog,
        scope: &StateScope,
        plugin: &str,
        path: &str,
        project_for_reader: bool,
    ) -> Result<Option<CommittedStateSnapshot>> {
        self.snapshot_at(catalog, scope, plugin, path, project_for_reader).map(|(_, value)| value)
    }

    // Keep the manifest generation even for an absent object. A deletion
    // must not be joined to the generation of a later, separate SHM read.
    fn snapshot_at(&self, catalog: &Catalog, scope: &StateScope, plugin: &str, path: &str, project_for_reader: bool)
        -> Result<(u64, Option<CommittedStateSnapshot>)> {
        self.require_available()?;
        validate_scope(scope)?;
        path_segments(plugin, path)?;
        let selected = catalog
            .plugin(plugin)
            .context("plugin absent from sealed catalog")?;
        let schema = self.pin(catalog, plugin, &selected.schema_hash)?;
        let ids = [plugin.to_owned()];
        let snapshot = match scope {
            StateScope::Public => {
                projection_shm::read_projection_snapshot_in(&self.state_dir, &ids)?
            }
            StateScope::Private { .. } => {
                let Some(directory) = self.private_directory(scope, false)? else {
                    ensure!(
                        !self.heads.contains_key(&(scope.clone(), plugin.to_owned())),
                        "durable private namespace is missing; explicit recovery required"
                    );
                    return Ok((0, None));
                };
                directory.read_snapshot(&ids)?
            }
        };
        self.pin(catalog, plugin, &selected.schema_hash)?;
        let Some(bytes) = snapshot.states.get(plugin) else {
            if let Some(head) = self.heads.get(&(scope.clone(), plugin.to_owned())) {
                ensure!(
                    head.state_hash == state_hash(None)?,
                    "durable state is missing from committed SHM"
                );
            }
            return Ok((snapshot.generation, None));
        };
        let raw: Value = serde_json::from_slice(bytes)?;
        let head = self.heads.get(&(scope.clone(), plugin.to_owned()));
        let mut event_id = head.map_or(0, |head| head.event_id);
        if let Some(head) = head {
            self.pin_projection(catalog, plugin, &head.schema_hash)?;
            ensure!(
                head.state_hash == state_hash(Some(&raw))?,
                "committed SHM differs from the durable bridge state"
            );
        } else if *scope == StateScope::Public && plugin == "identity_sled" {
            if let Some(identity) = &self.identity_head {
                // A dedicated owner may legitimately publish newer metadata
                // outside this ledger. Never fence or misattribute that state.
                // Purpose-only reseals keep the state contract and change the
                // blob hash, so the stored pin is checked the same way as a head.
                if self
                    .pin(catalog, plugin, &identity.head.schema_hash)
                    .is_ok()
                    && snapshot.generation >= identity.generation
                    && identity.head.state_hash == state_hash(Some(&raw))?
                {
                    event_id = identity.head.event_id;
                }
            }
        }
        let value = match scope {
            StateScope::Public if project_for_reader => {
                let Some(public) = public_state(plugin, &schema, raw)? else {
                    return Ok((snapshot.generation, None));
                };
                public
            }
            StateScope::Private { .. } if project_for_reader && plugin == crate::ui_decision::PLUGIN => {
                // Strip the exclusive confirmations selection before resolving
                // an object path, hashing the view, or building a stream frame.
                let mut visible = raw;
                if let Some(fields) = visible.as_object_mut() {
                    fields.remove(op_plugins::state_plugins::gemma_brain::workspace::UI_PROPOSALS_FIELD);
                }
                visible
            }
            _ => raw,
        };
        let Some(object) = select_object(&value, plugin, path)? else {
            return Ok((snapshot.generation, None));
        };
        Ok((snapshot.generation, Some(CommittedStateSnapshot {
            effective_hash: state_hash(Some(object))?,
            state: object.clone(),
            event_id,
            generation: snapshot.generation,
            schema_hash: selected.schema_hash.clone(),
        })))
    }

    fn frame(
        &self,
        catalog: &Catalog,
        scope: &StateScope,
        plugin: &str,
        initial: bool,
    ) -> Result<Option<StateChange>> {
        self.frame_at(catalog, scope, plugin, initial).map(|(_, frame)| frame)
    }

    fn frame_at(&self, catalog: &Catalog, scope: &StateScope, plugin: &str, initial: bool)
        -> Result<(u64, Option<StateChange>)> {
        let path = op_plugins::canonical::plugin_path(plugin);
        let (generation, snapshot) = self.snapshot_at(catalog, scope, plugin, &path, true)?;
        let head = self
            .heads
            .get(&(scope.clone(), plugin.to_owned()))
            .or_else(|| {
                (*scope == StateScope::Public && plugin == "identity_sled")
                    .then_some(self.identity_head.as_ref())
                    .flatten()
                    .filter(|identity| {
                        snapshot
                            .as_ref()
                            .is_some_and(|state| state.event_id == identity.head.event_id)
                    })
                    .map(|identity| &identity.head)
            });
        if snapshot.is_none() && (initial || head.is_none()) {
            return Ok((generation, None));
        }
        let entry = catalog
            .plugin(plugin)
            .context("state plugin absent from catalog")?;
        // No frame for a sealed private-only policy on the public channel.
        if matches!(scope, StateScope::Public) && snapshot.is_none() {
            let schema = self.pin(catalog, plugin, &entry.schema_hash)?;
            if public_state(plugin, &schema, serde_json::json!({}))?.is_none() {
                return Ok((generation, None));
            }
            let absent_hash = state_hash(None)?;
            ensure!(head.is_some_and(|h| h.state_hash == absent_hash), "public removal lacks a committed deletion");
        }
        Ok((generation, Some(StateChange {
            change_id: uuid::Uuid::new_v4().to_string(),
            event_id: head.map_or(0, |head| head.event_id),
            plugin_id: plugin.to_owned(),
            object_path: path,
            change_type: if snapshot.is_some() {
                ChangeType::PropertySet as i32
            } else {
                ChangeType::ObjectRemoved as i32
            },
            member_name: String::new(),
            old_value: None,
            new_value: snapshot
                .as_ref()
                .map(|snapshot| json_to_proto_value(&snapshot.state)),
            tags_touched: entry.tags.clone(),
            event_hash: head.map(|head| head.event_hash.clone()).unwrap_or_default(),
            timestamp: Some(now_timestamp()),
            actor_id: String::new(),
            frame_kind: if initial {
                StateFrameKind::InitialState as i32
            } else {
                StateFrameKind::Update as i32
            },
            schema_hash: entry.schema_hash.clone(),
            catalog_hash: catalog.hash().to_owned(),
            state_generation: generation,
        })))
    }
}

pub(crate) const COMMIT_NOTICE_CAPACITY: usize = 1024;

impl BridgeCore {
    /// Open the bridge's Snowball ledger (on its identity sled), restore the
    /// newest verified checkpoint, and reconstruct committed SHM projections
    /// before returning. Startup does not replay the ledger. Never falls
    /// back to memory or to the retired Cozo `bridge-core` store.
    pub fn open(catalog: Catalog, ledger_dir: PathBuf) -> Result<Self> {
        let persistent = PersistentCore::open(&catalog, ledger_dir)?;
        let (notice_tx, _) = broadcast::channel(COMMIT_NOTICE_CAPACITY);
        Ok(Self {
            inner: Arc::new(BridgeCoreInner {
                commit: Mutex::new(()),
                catalog,
                fixture: None,
                persistent: Some(Mutex::new(persistent)),
                notice_tx: Some(notice_tx),
                publication_ready: Default::default(),
            }),
        })
    }

    /// Install the runtime's public-identity view for edges (no secrets).
    pub(crate) fn set_identity_source(&self, source: IdentitySource) -> Result<()> {
        let mut owner = self
            .inner
            .persistent
            .as_ref()
            .context("durable bridge required")?
            .lock()
            .map_err(|_| anyhow::anyhow!("durable bridge owner poisoned"))?;
        owner.set_identity_source(source);
        Ok(())
    }

    /// Every identity's aggregate row (compliance `cc_entities` shape).
    pub fn identity_rows(&self) -> Result<Vec<edges::IdentityRow>> {
        let owner = self
            .inner
            .persistent
            .as_ref()
            .context("durable bridge required")?
            .lock()
            .map_err(|_| anyhow::anyhow!("durable bridge owner poisoned"))?;
        owner.require_available()?;
        Ok(owner.identity_rows())
    }

    /// Vectorization input for one episode (scope) after `after`, in the
    /// compliance `cc_chunks` shape. Text is only what each sealed plugin
    /// schema describes (shared schema filter); the caller applies the
    /// personal/soul exclusion before embedding, as for the sled ledger.
    pub fn export_compliance_chunks(
        &self,
        scope: &StateScope,
        after: u64,
    ) -> Result<Vec<edges::ComplianceChunk>> {
        validate_scope(scope)?;
        let _boundary = self
            .inner
            .commit
            .lock()
            .map_err(|_| anyhow::anyhow!("bridge commit owner poisoned"))?;
        let owner = self
            .inner
            .persistent
            .as_ref()
            .context("durable bridge required")?
            .lock()
            .map_err(|_| anyhow::anyhow!("durable bridge owner poisoned"))?;
        owner.require_available()?;
        let catalog = &self.inner.catalog;
        let mut chunks = Vec::new();
        owner.walk_available(|line| {
            let SnowballLine { record, edge } = line;
            if &record.owner != scope || record.event.event_id <= after {
                return Ok(());
            }
            let heading = match &edge.extra.method {
                Some(method) => format!("{}.{method}", edge.extra.plugin_id),
                None => edge.extra.plugin_id.clone(),
            };
            let mut lines = vec![format!("plugin: {}", edge.extra.plugin_id)];
            if let Some(method) = &edge.extra.method {
                lines.push(format!("method: {method}"));
            }
            lines.push(format!("edge: {} {}", edge.kind, edge.to_id));
            for publication in record.action.publications() {
                let (Some(state), Some(sealed)) = (
                    publication.state.as_ref(),
                    catalog
                        .plugin(&publication.plugin_id)
                        .and_then(|plugin| plugin.sealed_schema_json.as_deref()),
                ) else {
                    continue;
                };
                let Ok(schema) = serde_json::from_str::<Value>(sealed) else {
                    continue;
                };
                for field in op_state_store::schema_projection::described_fields(&schema, state) {
                    let label = if field.description.is_empty() {
                        field.path
                    } else {
                        format!("{} ({})", field.path, field.description)
                    };
                    lines.push(format!("{label}: {}", field.value));
                }
            }
            let text = lines.join("\n");
            chunks.push(edges::filtered(&edges::ComplianceChunk {
                id: edge.extra.point_id.clone(),
                document_id: edge.source_document_id.clone(),
                version_id: edge.id.clone(),
                parent_chunk_id: edge.to_id.clone(),
                classification: edge.kind.clone(),
                status: "current".into(),
                heading,
                token_estimate: (text.len() as u64).div_ceil(4),
                text,
                citation: edge.from_id.clone(),
                content_hash: record.event.event_hash.clone(),
                source_url: format!("snowball://bridge-ledger/{}", record.event.event_id),
                seq: record.event.event_id,
            })?);
            Ok(())
        })?;
        Ok(chunks)
    }

    /// Vectorization point: seal the ledger tail behind a hash-bound
    /// checkpoint so the next start replays only what follows it.
    pub fn checkpoint_ledger(&self) -> Result<u64> {
        let _boundary = self
            .inner
            .commit
            .lock()
            .map_err(|_| anyhow::anyhow!("bridge commit owner poisoned"))?;
        let mut owner = self
            .inner
            .persistent
            .as_ref()
            .context("durable bridge required")?
            .lock()
            .map_err(|_| anyhow::anyhow!("durable bridge owner poisoned"))?;
        Ok(owner.write_checkpoint()?.last_event_id)
    }

    /// Metadata-only durable wakes. Consumers must filter scope and use the
    /// state_committed bit before emitting state-change doorbells.
    pub fn subscribe_commits(&self) -> broadcast::Receiver<StateNotice> {
        self.notices().subscribe()
    }

    /// Explicit recovery for an admitted domain-recovery method. Reads never
    /// call this. Unknown multi-namespace outcomes require a full reopen, while
    /// a missing durable predecessor is an error rather than an invented tree.
    pub fn recover_projection_from_ledger(
        &self,
        scope: &StateScope,
        plugin_id: &str,
    ) -> Result<()> {
        validate_scope(scope)?;
        ensure!(
            plugin_id != "identity_sled",
            "identity recovery belongs to its paired owner"
        );
        let _boundary = self
            .inner
            .commit
            .lock()
            .map_err(|_| anyhow::anyhow!("bridge commit owner poisoned"))?;
        let mut owner = self
            .inner
            .persistent
            .as_ref()
            .context("durable bridge required")?
            .lock()
            .map_err(|_| anyhow::anyhow!("durable bridge owner poisoned"))?;
        owner.require_available()?;
        let (event_id, publication) = owner
            .latest
            .get(&(scope.clone(), plugin_id.to_owned()))
            .cloned()
            .context("no durable bridge tree exists for explicit recovery")?;
        owner.pin_projection(&self.inner.catalog, plugin_id, &publication.schema_hash)?;
        let pending = match scope {
            StateScope::Public => {
                projection_shm::pending_projection_publication_in(&owner.state_dir)?
            }
            StateScope::Private { .. } => owner
                .private_directory(scope, false)?
                .map(|directory| directory.pending_document())
                .transpose()?
                .flatten(),
        };
        let outcome = if let Some(pending) = pending {
            ensure!(
                pending.plugin_id == plugin_id
                    && (pending.plugin_ids.is_empty()
                        || (pending.plugin_ids.len() == 1 && pending.plugin_ids[0] == plugin_id)),
                "multi-plugin pending publication requires full durable reopen"
            );
            owner.recover_pending(
                &self.inner.catalog,
                scope,
                &pending,
                &BTreeMap::from([(
                    (scope.clone(), plugin_id.to_owned()),
                    (event_id, publication),
                )]),
            )
        } else {
            let documents = BTreeMap::from([(
                plugin_id.to_owned(),
                publication
                    .state
                    .as_ref()
                    .map(serde_json::to_vec)
                    .transpose()?,
            )]);
            owner.publish_recovered(scope, documents)
        };
        if outcome.is_err() {
            owner.failure = Some("explicit projection recovery did not commit".into());
        }
        outcome
    }

    pub fn committed_snapshot(
        &self,
        scope: &StateScope,
        plugin_id: &str,
        object_path: &str,
    ) -> Result<Option<CommittedStateSnapshot>> {
        let _boundary = self
            .inner
            .commit
            .lock()
            .map_err(|_| anyhow::anyhow!("bridge commit owner poisoned"))?;
        let owner = self
            .inner
            .persistent
            .as_ref()
            .context("durable bridge required")?
            .lock()
            .map_err(|_| anyhow::anyhow!("durable bridge owner poisoned"))?;
        owner.snapshot(&self.inner.catalog, scope, plugin_id, object_path, true)
    }

    /// Native policy evaluation only. Never serialize this raw observation to
    /// a consumer; the caller must first admit the exact target method.
    pub(crate) fn backend_snapshot(
        &self,
        scope: &StateScope,
        plugin_id: &str,
        object_path: &str,
    ) -> Result<Option<CommittedStateSnapshot>> {
        let _boundary = self
            .inner
            .commit
            .lock()
            .map_err(|_| anyhow::anyhow!("bridge commit owner poisoned"))?;
        let owner = self
            .inner
            .persistent
            .as_ref()
            .context("durable bridge required")?
            .lock()
            .map_err(|_| anyhow::anyhow!("durable bridge owner poisoned"))?;
        owner.snapshot(&self.inner.catalog, scope, plugin_id, object_path, false)
    }

    pub fn committed_subscription(
        &self,
        scope: &StateScope,
        include_initial_state: bool,
    ) -> Result<(Vec<StateChange>, broadcast::Receiver<StateNotice>)> {
        let _boundary = self
            .inner
            .commit
            .lock()
            .map_err(|_| anyhow::anyhow!("bridge commit owner poisoned"))?;
        let owner = self
            .inner
            .persistent
            .as_ref()
            .context("durable bridge required")?
            .lock()
            .map_err(|_| anyhow::anyhow!("durable bridge owner poisoned"))?;
        owner.require_available()?;
        validate_scope(scope)?;
        let receiver = self.notices().subscribe();
        let mut frames = Vec::new();
        if include_initial_state {
            for plugin in self.inner.catalog.plugins() {
                if matches!(scope, StateScope::Private { .. }) && plugin.id == "identity_sled" {
                    continue;
                }
                if let Some(frame) = owner.frame(&self.inner.catalog, scope, &plugin.id, true)? {
                    frames.push(frame);
                }
            }
        }
        Ok((frames, receiver))
    }

    pub fn committed_frame(
        &self,
        scope: &StateScope,
        notice: &StateNotice,
    ) -> Result<Option<StateChange>> {
        if scope != &notice.scope || !notice.state_committed {
            return Ok(None);
        }
        self.observed_frame(scope, &notice.plugin_id, false).map(|(_, frame)| frame)
    }

    pub(crate) fn public_frame(&self, plugin: &str, initial: bool) -> Result<Option<StateChange>> {
        let (generation, frame) = self.observed_frame(&StateScope::Public, plugin, initial)?;
        ensure!(generation > 0, "public SHM has no committed manifest");
        Ok(frame)
    }

    fn observed_frame(&self, scope: &StateScope, plugin: &str, initial: bool) -> Result<(u64, Option<StateChange>)> {
        let _boundary = self
            .inner
            .commit
            .lock()
            .map_err(|_| anyhow::anyhow!("bridge commit owner poisoned"))?;
        let owner = self
            .inner
            .persistent
            .as_ref()
            .context("durable bridge required")?
            .lock()
            .map_err(|_| anyhow::anyhow!("durable bridge owner poisoned"))?;
        owner.frame_at(&self.inner.catalog, scope, plugin, initial)
    }

    pub fn journal_events(
        &self,
        scope: &StateScope,
        from: u64,
        to: u64,
    ) -> Result<Vec<JournalEvent>> {
        validate_scope(scope)?;
        let _boundary = self
            .inner
            .commit
            .lock()
            .map_err(|_| anyhow::anyhow!("bridge commit owner poisoned"))?;
        let owner = self
            .inner
            .persistent
            .as_ref()
            .context("durable bridge required")?
            .lock()
            .map_err(|_| anyhow::anyhow!("durable bridge owner poisoned"))?;
        owner.require_available()?;
        let mut events = Vec::new();
        owner.walk_available(|line| {
            let record = line.record;
            if &record.owner == scope
                && (from == 0 || record.event.event_id >= from)
                && (to == 0 || record.event.event_id <= to)
            {
                events.push(journal_event(&record.event));
            }
            Ok(())
        })?;
        Ok(events)
    }

    /// Completed `<plugin>.<method>` calls on the durable ledger, across every
    /// scope, each with its bound event and the state it published. Read from
    /// the chain itself on every call; nothing is copied or cached.
    /// Durable ledger records after `after`, oldest first, the newest `limit`
    /// of them, as (event, action) JSON, with the durable tip. Callers expose
    /// metadata only, never a payload or state.
    pub fn ledger_records_after(
        &self,
        after: u64,
        limit: usize,
    ) -> Result<(Vec<(serde_json::Value, serde_json::Value)>, u64)> {
        let _boundary = self
            .inner
            .commit
            .lock()
            .map_err(|_| anyhow::anyhow!("bridge commit owner poisoned"))?;
        let owner = self
            .inner
            .persistent
            .as_ref()
            .context("durable bridge required")?
            .lock()
            .map_err(|_| anyhow::anyhow!("durable bridge owner poisoned"))?;
        owner.require_available()?;
        let tip = owner.ledger.durable_tip()?.map(|(id, _)| id).unwrap_or(0);
        let start = after.max(tip.saturating_sub(limit as u64));
        let mut found = Vec::new();
        if start < tip {
            owner.ledger.visit_after(start, |text| {
                let line: SnowballLine =
                    serde_json::from_str(text).context("decode bridge ledger line")?;
                let id = line.record.event.event_id;
                found.push((
                    serde_json::to_value(&line.record.event)?,
                    serde_json::to_value(&line.record.action)?,
                ));
                Ok(id)
            })?;
        }
        Ok((found, tip))
    }

}

impl PersistentCore {
    /// The completed publication a terminal record carries for its own
    /// plugin and method, if it is one of `methods`.
    fn indexed_publication(
        record: &LedgerRecord,
        methods: &[(&str, &[&str])],
    ) -> Option<IndexedPublication> {
        let plugin = record.event.plugin_id.as_str();
        let wanted = methods
            .iter()
            .find(|(candidate, _)| *candidate == plugin)
            .map(|(_, methods)| *methods)?;
        let method = record
            .event
            .method_name
            .as_deref()
            .filter(|method| wanted.contains(method))?;
        let LedgerAction::Terminal {
            operation_id,
            status: MethodRecoveryStatus::Completed,
            publications,
            ..
        } = &record.action
        else {
            return None;
        };
        // Records appended before the writer stamped publications with
        // their operation id carry one bridge commit token instead, so
        // fall back to the operation's own plugin in that batch: a
        // terminal publishes only what its operation folded.
        let publication = publications
            .iter()
            .find(|publication| {
                publication.plugin_id == plugin && &publication.operation_id == operation_id
            })
            .or_else(|| {
                publications
                    .iter()
                    .find(|publication| publication.plugin_id == plugin)
            })?;
        let state = publication.state.clone()?;
        Some(IndexedPublication {
            owner: record.owner.clone(),
            plugin_id: plugin.to_owned(),
            scope: publication.scope.clone(),
            publication: LedgerPublication {
                event: journal_event(&record.event),
                method: method.to_owned(),
                operation_id: operation_id.clone(),
                state,
            },
        })
    }

    /// Verify one ledger line exactly as `walk_records` does, linking it to
    /// `previous` (the hash of event `sequence`).
    fn verify_line(
        line: &SnowballLine,
        sequence: u64,
        previous: Option<&str>,
    ) -> Result<()> {
        let record = &line.record;
        ensure!(
            line.edge.extra.event_id == record.event.event_id
                && line.edge.extra.event_hash == record.event.event_hash,
            "bridge ledger edge is not bound to its event"
        );
        let linked = match previous {
            Some(previous) => record.event.prev_hash == previous,
            None => true,
        };
        ensure!(
            record.version == 1
                && record.event.event_id == sequence + 1
                && (linked
                    || (sequence == 0
                        && record.event.prev_hash == op_state_store::legacy_genesis_hash()))
                && record.event.verify(),
            "bridge ledger event hash or linkage invalid"
        );
        validate_scope(&record.owner)?;
        let payload = record
            .event
            .input_payload
            .as_ref()
            .context("bridge event binding absent")?;
        ensure!(
            serde_json::to_value(payload)?
                == serde_json::json!({"record_digest": binding(&record.owner, &record.action)?}),
            "bridge ledger state/scope binding invalid"
        );
        if let StateScope::Private {
            principal_id,
            session_id,
        } = &record.owner
        {
            ensure!(
                &record.event.actor_id == principal_id
                    && record.event.session_id.as_ref() == Some(session_id),
                "bridge ledger actor/session binding invalid"
            );
        }
        let expected_hash = record.action.effective_hash(&record.event.plugin_id)?;
        ensure!(
            record.event.result_effective_hash == expected_hash,
            "bridge ledger state digest invalid"
        );
        if let Some(publication) = record.action.identity_publication() {
            ensure!(
                publication.generation > 0
                    && !publication.schema_hash.is_empty()
                    && blake3::Hash::from_hex(&publication.state_hash).is_ok(),
                "identity publication attribution is invalid"
            );
        }
        for publication in record.action.publications() {
            ensure!(
                publication.state.as_ref().is_none_or(Value::is_object),
                "durable state root is not an object"
            );
            validate_scope(&publication.scope)?;
            path_segments(&publication.plugin_id, &publication.object_path)?;
        }
        Ok(())
    }

    /// Bring `completed_index` up to the durable tip. The first call walks
    /// and verifies the retained history once; later calls read and verify
    /// only the records appended since, each by id, so no ledger mutex is
    /// held across a scan of the chain.
    fn refresh_completed_index(&mut self) -> Result<()> {
        const INDEXED: [(&str, &[&str]); 2] = COMPLETED_INDEX_METHODS;
        let tip = self.ledger.durable_tip()?;
        let tip_id = tip.as_ref().map(|(id, _)| *id).unwrap_or(0);
        let rebuild = match &self.completed_index {
            None => true,
            Some(index) => {
                index.through > tip_id
                    || (index.through == tip_id
                        && index.through_hash.as_deref() != tip.as_ref().map(|(_, h)| h.as_str()))
            }
        };
        if rebuild {
            let mut entries = Vec::new();
            let mut through = 0;
            let mut through_hash = None;
            self.walk_available(|line| {
                through = line.record.event.event_id;
                through_hash = Some(line.record.event.event_hash.clone());
                if let Some(found) = PersistentCore::indexed_publication(&line.record, &INDEXED) {
                    entries.push(found);
                }
                Ok(())
            })?;
            self.completed_index = Some(CompletedIndex {
                through,
                through_hash,
                entries,
            });
            return Ok(());
        }
        let index = self.completed_index.as_mut().expect("index present");
        while index.through < tip_id {
            let next = index.through + 1;
            let content = self.ledger.read_record(next)?;
            ensure!(
                content.len() <= MAX_RECORD_BYTES,
                "bridge ledger record encoding invalid"
            );
            let line: SnowballLine =
                serde_json::from_str(&content).context("decode bridge ledger line")?;
            // The first record of a full history links to genesis.
            let genesis = genesis_hash();
            let previous = match index.through_hash.as_deref() {
                Some(previous) => Some(previous),
                None if index.through == 0 => Some(genesis.as_str()),
                None => None,
            };
            Self::verify_line(&line, index.through, previous)?;
            if let Some(found) = PersistentCore::indexed_publication(&line.record, &INDEXED) {
                index.entries.push(found);
            }
            index.through = line.record.event.event_id;
            index.through_hash = Some(line.record.event.event_hash.clone());
        }
        Ok(())
    }

}

impl BridgeCore {
    pub fn completed_publications(
        &self,
        plugin: &str,
        methods: &[&str],
        scope: Option<&StateScope>,
    ) -> Result<Vec<LedgerPublication>> {
        let _boundary = self
            .inner
            .commit
            .lock()
            .map_err(|_| anyhow::anyhow!("bridge commit owner poisoned"))?;
        let mut owner = self
            .inner
            .persistent
            .as_ref()
            .context("durable bridge required")?
            .lock()
            .map_err(|_| anyhow::anyhow!("durable bridge owner poisoned"))?;
        owner.require_available()?;
        // Methods outside the indexed set keep the original full walk.
        if !COMPLETED_INDEX_METHODS
            .iter()
            .any(|(indexed, set)| *indexed == plugin && methods.iter().all(|m| set.contains(m)))
        {
            let mut found = Vec::new();
            owner.walk_available(|line| {
                if let Some(entry) = PersistentCore::indexed_publication(
                    &line.record,
                    &[(plugin, methods)],
                ) && scope.is_none_or(|s| s == &entry.owner)
                    && scope.is_none_or(|s| s == &entry.scope)
                {
                    found.push(entry.publication);
                }
                Ok(())
            })?;
            return Ok(found);
        }
        owner.refresh_completed_index()?;
        let index = owner
            .completed_index
            .as_ref()
            .expect("completed index refreshed");
        Ok(index
            .entries
            .iter()
            .filter(|entry| {
                entry.plugin_id == plugin
                    && methods.contains(&entry.publication.method.as_str())
                    && scope.is_none_or(|s| s == &entry.owner)
                    && scope.is_none_or(|s| s == &entry.scope)
            })
            .map(|entry| entry.publication.clone())
            .collect())
    }

    pub fn verify_journal(&self, from: u64, to: u64) -> Result<ChainVerification> {
        if self.inner.persistent.is_none() {
            return Ok(self.journal().verify(from, to));
        }
        let _boundary = self
            .inner
            .commit
            .lock()
            .map_err(|_| anyhow::anyhow!("bridge commit owner poisoned"))?;
        let owner = self
            .inner
            .persistent
            .as_ref()
            .expect("checked persistent owner")
            .lock()
            .map_err(|_| anyhow::anyhow!("durable bridge owner poisoned"))?;
        owner.require_available()?;
        let mut count = 0;
        owner.walk_available(|line| {
            let record = line.record;
            if (from == 0 || record.event.event_id >= from)
                && (to == 0 || record.event.event_id <= to)
            {
                count += 1;
            }
            Ok(())
        })?;
        Ok(ChainVerification {
            valid: true,
            events_verified: count,
            errors: Vec::new(),
        })
    }

    pub fn commit_backend_state(
        &self,
        mut commit: BackendCommit,
    ) -> std::result::Result<MutationOutcome, CoreRejection> {
        let result = commit.result.take();
        let _boundary = self
            .inner
            .commit
            .lock()
            .map_err(|_| reject(ErrorCode::Internal, "bridge commit owner poisoned"))?;
        let mut owner = self
            .inner
            .persistent
            .as_ref()
            .ok_or_else(|| reject(ErrorCode::Internal, "durable bridge required"))?
            .lock()
            .map_err(|_| reject(ErrorCode::Internal, "durable bridge owner poisoned"))?;
        let state = owner
            .commit(&self.inner.catalog, commit.scope.clone(), commit, None)
            .map_err(|_| {
                reject(
                    ErrorCode::Internal,
                    "authoritative state commit failed; inspect durable recovery before retry",
                )
            })?;
        let event = journal_event(&state.event);
        let change = owner
            .frame(
                &self.inner.catalog,
                &state.scope,
                &state.event.plugin_id,
                false,
            )
            .map_err(|_| {
                reject(
                    ErrorCode::Internal,
                    "committed state projection unavailable",
                )
            })?
            .unwrap_or_else(|| self.metadata_frame(&state));
        self.notify_committed(&state);
        Ok(MutationOutcome {
            event,
            change,
            result,
        })
    }

    pub(super) fn notify_committed(&self, state: &StateCommit) {
        for (scope, plugin_id, _) in &state.published {
            let _ = self.notices().send(StateNotice {
                scope: scope.clone(),
                plugin_id: plugin_id.clone(),
                event_id: state.event.event_id,
                state_committed: true,
            });
        }
        if !state.published.is_empty() { self.publication_ready().notify_waiters(); }
    }

    fn metadata_frame(&self, state: &StateCommit) -> StateChange {
        StateChange {
            change_id: uuid::Uuid::new_v4().to_string(),
            event_id: state.event.event_id,
            plugin_id: state.event.plugin_id.clone(),
            object_path: state.object_path.clone(),
            change_type: ChangeType::MethodCall as i32,
            member_name: state.event.method_name.clone().unwrap_or_default(),
            old_value: None,
            new_value: None,
            tags_touched: state.event.tags_touched.clone(),
            event_hash: state.event.event_hash.clone(),
            timestamp: Some(journal_event(&state.event).timestamp),
            actor_id: state.event.actor_id.clone(),
            frame_kind: StateFrameKind::Update as i32,
            schema_hash: self
                .inner
                .catalog
                .plugin(&state.event.plugin_id)
                .map(|plugin| plugin.schema_hash.clone())
                .unwrap_or_default(),
            catalog_hash: self.inner.catalog.hash().to_owned(),
            state_generation: state
                .published
                .iter()
                .find(|(scope, plugin, _)| {
                    scope == &state.scope && plugin == &state.event.plugin_id
                })
                .map_or(0, |(_, _, generation)| *generation),
        }
    }
}
/// Locator relations restored with a checkpoint (all disposable indexes).
const INDEX_RELATIONS: [&str; 5] = [
    "bridge_control_latest",
    "bridge_control_events",
    "bridge_owner_definition_sources",
    "bridge_owner_definition_catalog",
    "bridge_owner_definition_management_catalog",
];

/// Derived state at a checkpoint. Built from the existing ledger types; no
/// separate schema. Written by reference, read owned.
#[derive(Serialize)]
#[serde(deny_unknown_fields)]
struct CheckpointState<'a> {
    tip: Option<AuditEvent>,
    heads: Vec<(StateScope, String, &'a ProjectionHead)>,
    identity_head: Option<&'a IdentityProjectionHead>,
    operations: Vec<(StateScope, String, &'a OperationState)>,
    control_stats: Vec<(StateScope, &'a op_execution_tracker::ExecutionStats)>,
    active_controls: Vec<(
        StateScope,
        String,
        &'a op_execution_tracker::ExecutionRecord,
    )>,
    latest: Vec<(u64, &'a Publication)>,
    edge_tip: &'a str,
    episode_heads: Vec<(StateScope, &'a String)>,
    identity_rows: Vec<&'a edges::IdentityRow>,
    index: BTreeMap<String, NamedRows>,
    #[serde(default, skip_serializing_if = "slice_is_empty")]
    omitted: &'a [OmittedSpan],
}

fn slice_is_empty(spans: &[OmittedSpan]) -> bool {
    spans.is_empty()
}

/// Inclusive event ids that stay on the sled and are not in derived state.
#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
struct OmittedSpan {
    first_event_id: u64,
    last_event_id: u64,
}

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct CheckpointStateOwned {
    tip: Option<AuditEvent>,
    heads: Vec<(StateScope, String, ProjectionHead)>,
    identity_head: Option<IdentityProjectionHead>,
    operations: Vec<(StateScope, String, OperationState)>,
    control_stats: Vec<(StateScope, op_execution_tracker::ExecutionStats)>,
    active_controls: Vec<(StateScope, String, op_execution_tracker::ExecutionRecord)>,
    latest: Vec<(u64, Publication)>,
    edge_tip: String,
    episode_heads: Vec<(StateScope, String)>,
    identity_rows: Vec<edges::IdentityRow>,
    index: BTreeMap<String, NamedRows>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    omitted: Vec<OmittedSpan>,
}

fn refuse_if_bridge_is_running() -> Result<()> {
    let path = std::env::var_os("OPDBUS_READY_PATH")
        .map(std::path::PathBuf::from)
        .unwrap_or_else(|| std::path::PathBuf::from("/run/opdbus/runit-ready/op-grpc-bridge"));
    let bytes = match std::fs::read(&path) {
        Ok(bytes) => bytes,
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => return Ok(()),
        Err(error) => return Err(error).context("read bridge ready receipt"),
    };
    let value: Value = serde_json::from_slice(&bytes).context("decode bridge ready receipt")?;
    let Some(pid) = value.get("pid").and_then(|pid| pid.as_u64()) else {
        return Ok(());
    };
    let stat = match std::fs::read_to_string(format!("/proc/{pid}/stat")) {
        Ok(stat) => stat,
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => return Ok(()),
        Err(error) => return Err(error).context("read bridge process identity"),
    };
    if let Some(expected) = value
        .get("start_time_ticks")
        .and_then(|ticks| ticks.as_u64())
    {
        let fields = stat
            .rsplit_once(") ")
            .context("bridge process identity is invalid")?
            .1;
        let actual = fields
            .split_ascii_whitespace()
            .nth(19)
            .and_then(|ticks| ticks.parse::<u64>().ok());
        if actual != Some(expected) {
            return Ok(());
        }
    }
    bail!("op-grpc-bridge is running as pid {pid}; stop it before acknowledge-omitted");
}

/// Record the unapplied tail and checkpoint past it. Does not fold those lines.
pub(super) fn acknowledge_omitted(root: &std::path::Path) -> Result<super::AcknowledgedOmission> {
    refuse_if_bridge_is_running()?;
    ensure!(
        root.join("chain").is_dir(),
        "bridge ledger has no chain directory: {}",
        root.display()
    );
    let (ledger, checkpoint) = SnowballLedger::open(root)?;
    let checkpoint = checkpoint.context("bridge ledger checkpoint is unreadable")?;
    let folded = checkpoint
        .as_ref()
        .map(|cp| cp.header.last_event_id)
        .unwrap_or(0);
    let mut seen = 0_u64;
    let mut last_seen = folded;
    let mut edge_tip: Option<String> = None;
    let mut episode_heads: BTreeMap<StateScope, String> = BTreeMap::new();
    ledger.visit_after(folded, |text| {
        let line: SnowballLine =
            serde_json::from_str(text).context("bridge ledger line is not JSON")?;
        let id = line.record.event.event_id;
        ensure!(
            !line.edge.extra.edge_hash.is_empty(),
            "bridge ledger line {id} has no edge hash"
        );
        seen += 1;
        last_seen = id;
        edge_tip = Some(line.edge.extra.edge_hash);
        episode_heads.insert(line.record.owner, line.record.event.event_hash);
        Ok(id)
    })?;
    if seen == 0 {
        return Ok(super::AcknowledgedOmission {
            acknowledged: false,
            first_event_id: None,
            last_event_id: None,
            checkpoint_event_id: None,
            dropped_count: None,
        });
    }
    let first = folded
        .checked_add(1)
        .context("bridge ledger sequence exhausted")?;
    let (durable_id, durable_hash) = ledger
        .durable_tip()?
        .context("bridge ledger tail disappeared during acknowledge")?;
    ensure!(
        durable_id == last_seen,
        "bridge ledger durable tip {durable_id} is not the visited tip {last_seen}"
    );
    let parsed: SnowballLine = serde_json::from_str(&ledger.read_record(last_seen)?)
        .context("durable tip is not a ledger line")?;
    ensure!(
        parsed.record.event.event_id == last_seen,
        "durable tip event id does not match its line"
    );
    ensure!(
        parsed.record.event.event_hash == durable_hash,
        "durable tip event hash does not match its line"
    );
    ensure!(
        parsed.record.event.verify(),
        "durable tip event hash does not verify"
    );
    let span = OmittedSpan {
        first_event_id: first,
        last_event_id: last_seen,
    };
    let state_bytes = match checkpoint {
        Some(checkpoint) => {
            let mut state: CheckpointStateOwned = serde_json::from_slice(&checkpoint.state)
                .context("decode bridge ledger checkpoint state")?;
            state.tip = Some(parsed.record.event);
            state.edge_tip = edge_tip.context("omitted tail has no edge")?;
            for (owner, hash) in episode_heads {
                if let Some(existing) = state
                    .episode_heads
                    .iter_mut()
                    .find(|(scope, _)| scope == &owner)
                {
                    existing.1 = hash;
                } else {
                    state.episode_heads.push((owner, hash));
                }
            }
            state.omitted.push(span);
            serde_json::to_vec(&state)?
        }
        None => {
            let edge_tip = edge_tip.as_deref().context("omitted tail has no edge")?;
            let episode_heads: Vec<(StateScope, &String)> = episode_heads
                .iter()
                .map(|(scope, hash)| (scope.clone(), hash))
                .collect();
            let omitted = [span];
            let state = CheckpointState {
                tip: Some(parsed.record.event),
                heads: Vec::new(),
                identity_head: None,
                operations: Vec::new(),
                control_stats: Vec::new(),
                active_controls: Vec::new(),
                latest: Vec::new(),
                edge_tip,
                episode_heads,
                identity_rows: Vec::new(),
                index: BTreeMap::new(),
                omitted: &omitted,
            };
            serde_json::to_vec(&state)?
        }
    };
    let header = ledger.checkpoint_over_gap(last_seen, &durable_hash, state_bytes)?;
    Ok(super::AcknowledgedOmission {
        acknowledged: true,
        first_event_id: Some(first),
        last_event_id: Some(last_seen),
        checkpoint_event_id: Some(header.last_event_id),
        dropped_count: Some(seen),
    })
}

#[cfg(test)]
mod checkpoint_ledger_encoding_contracts {
    use super::LedgerAction;

    #[test]
    fn legacy_attempt_binding_does_not_gain_optional_attribution() {
        let original = br#"{"kind":"attempt","operation_id":"00000000-0000-0000-0000-000000000001","schema_hash":"schema","arguments_digest":"arguments"}"#;
        let action: LedgerAction = serde_json::from_slice(original).unwrap();
        assert_eq!(serde_json::to_vec(&action).unwrap(), original);
    }

    #[test]
    fn legacy_terminal_binding_does_not_gain_null_result_digest() {
        let original = br#"{"kind":"terminal","operation_id":"00000000-0000-0000-0000-000000000001","status":"completed","code":"completed","publications":[]}"#;
        let action: LedgerAction = serde_json::from_slice(original).unwrap();
        assert_eq!(serde_json::to_vec(&action).unwrap(), original);
    }
}

#[cfg(test)]
#[test]
fn legacy_state_binding_does_not_gain_orchestration_metadata() {
    let original = br#"{"kind":"state","publications":[]}"#;
    let action: LedgerAction = serde_json::from_slice(original).unwrap();
    assert_eq!(serde_json::to_vec(&action).unwrap(), original);
}

#[cfg(test)]
mod snowball_checkpoint_contracts {
    use super::*;
    use op_cozo_store::{DataValue, Num};

    fn bare(dir: &std::path::Path) -> PersistentCore {
        let (ledger, _) = SnowballLedger::open(&dir.join("ledger")).unwrap();
        let private = dir.join("shm/.bridge-private");
        std::fs::create_dir_all(dir.join("shm")).unwrap();
        let owner = PersistentCore {
            ledger,
            index: CozoGraphShuttle::new_in_memory().unwrap(),
            latest: BTreeMap::new(),
            edge_tip: edges::edge_genesis_hash(),
            episode_heads: BTreeMap::new(),
            identity_rows: IdentityRows::new(),
            identity_source: None,
            catalog_dir: dir.join("catalog"),
            state_dir: dir.join("shm").display().to_string(),
            private_root: PrivateProjectionDirectory::prepare(&private).unwrap(),
            tip: None,
            chain_tip: None,
            state_lags: false,
            omitted: Vec::new(),
            heads: BTreeMap::new(),
            identity_head: None,
            operations: BTreeMap::new(),
            failure: None,
            control_stats: BTreeMap::new(),
            active_controls: BTreeMap::new(),
            completed_index: None,
        };
        owner.reset_control_index().unwrap();
        owner.reset_owner_definition_index().unwrap();
        owner
    }

    fn tip(id: u64, prev: String) -> AuditEvent {
        let mut event = AuditEvent::new(
            id,
            prev,
            "actor".into(),
            "plugin".into(),
            "1".into(),
            OperationType::PropertySet,
            "/p:m".into(),
            Vec::new(),
            op_state_store::Decision::Allow,
            &simd_json::json!({"record_digest": "x"}),
        );
        event.event_hash = event.compute_hash();
        event
    }

    #[test]
    fn checkpoint_is_rejected_when_the_boundary_record_differs_from_the_tip() {
        let dir = tempfile::tempdir().unwrap();
        let mut writer = bare(dir.path());
        let event = tip(1, genesis_hash());
        writer.ledger.append(1, r#"{"placeholder":1}"#).unwrap();
        writer.tip = Some(event.clone());
        writer.heads.insert(
            (StateScope::Public, "plugin".into()),
            ProjectionHead {
                event_id: 1,
                event_hash: event.event_hash.clone(),
                schema_hash: "s".into(),
                state_hash: "h".into(),
            },
        );
        writer.latest.insert(
            (StateScope::Public, "plugin".into()),
            (
                1,
                Publication {
                    scope: StateScope::Public,
                    plugin_id: "plugin".into(),
                    schema_hash: "s".into(),
                    object_path: "/p".into(),
                    operation_id: "op".into(),
                    state: Some(serde_json::json!({"a": 1})),
                },
            ),
        );
        let header = writer.write_checkpoint().unwrap();
        assert_eq!(
            (header.last_event_id, header.head_hash.as_str()),
            (1, event.event_hash.as_str())
        );
        drop(writer);

        let (_, checkpoint) = SnowballLedger::open(&dir.path().join("ledger")).unwrap();
        let mut reader = bare(dir.path());
        assert!(
            reader
                .restore_checkpoint(checkpoint.unwrap().unwrap())
                .is_err()
        );
    }

    #[test]
    fn checkpoint_restores_derived_state_and_index_bound_to_the_tip() {
        let dir = tempfile::tempdir().unwrap();
        let mut writer = bare(dir.path());
        let event = tip(1, genesis_hash());
        let record = LedgerRecord {
            version: 1,
            owner: StateScope::Public,
            event: event.clone(),
            action: LedgerAction::State {
                publications: Vec::new(),
                orchestration: None,
            },
        };
        let identity = writer.public_identity(&StateScope::Public, "actor", None);
        let episode = scope_key(&record.owner).unwrap();
        let edge = edges::build_edge(writer.edge_input(&record, &episode, identity)).unwrap();
        let line = SnowballLine { record, edge };
        writer
            .ledger
            .append(1, &serde_json::to_string(&line).unwrap())
            .unwrap();
        writer.accept_line(&line).unwrap();
        assert_eq!(writer.identity_rows().len(), 1);
        writer.tip = Some(event.clone());
        writer
            .control_stats
            .insert(StateScope::Public, Default::default());
        writer.latest.insert(
            (StateScope::Public, "plugin".into()),
            (
                1,
                Publication {
                    scope: StateScope::Public,
                    plugin_id: "plugin".into(),
                    schema_hash: "s".into(),
                    object_path: "/p".into(),
                    operation_id: "op".into(),
                    state: Some(serde_json::json!({"a": 1})),
                },
            ),
        );
        writer
            .control_query(
                "?[scope,operation_id,event_id,event_hash] <- [['public','op',1,$hash]] \
             :put bridge_control_latest {scope,operation_id => event_id,event_hash}",
                BTreeMap::from([(
                    "hash".into(),
                    DataValue::Str(event.event_hash.as_str().into()),
                )]),
                true,
            )
            .unwrap();
        let line_edge_hash = writer.edge_tip.clone();
        writer.write_checkpoint().unwrap();
        drop(writer);

        let (_, checkpoint) = SnowballLedger::open(&dir.path().join("ledger")).unwrap();
        let mut reader = bare(dir.path());
        let (after, previous) = reader
            .restore_checkpoint(checkpoint.unwrap().unwrap())
            .unwrap();
        assert_eq!((after, previous.as_str()), (1, event.event_hash.as_str()));
        assert_eq!(reader.at_event_id(), 1);
        assert!(reader.control_stats.contains_key(&StateScope::Public));
        assert!(
            reader
                .latest
                .contains_key(&(StateScope::Public, "plugin".to_owned()))
        );
        // Edge chain head and the identity row come back bound to the tip.
        assert_eq!(reader.edge_tip, line_edge_hash);
        let rows = reader.identity_rows();
        assert_eq!(rows.len(), 1);
        assert_eq!(
            rows[0].extra.edges[0].point_id,
            edges::ledger_event_point_id(
                if event.actor_id.is_empty() {
                    edges::SYSTEM_ACTOR
                } else {
                    &event.actor_id
                },
                None,
                &event.event_hash
            )
            .to_string()
        );
        let rows = reader
            .control_query(
                "?[event_id] := *bridge_control_latest[_, 'op', event_id, _]",
                BTreeMap::new(),
                false,
            )
            .unwrap();
        assert_eq!(rows.rows, vec![vec![DataValue::Num(Num::Int(1))]]);
        // Nothing after the checkpoint: the tail replay visits zero records.
        assert_eq!(
            PersistentCore::walk_records(&reader.ledger, after, Some(previous), |_| Ok(())).unwrap(),
            0
        );
    }

    fn bound(id: u64, prev: String, owner: &StateScope, action: &LedgerAction) -> AuditEvent {
        let mut event = AuditEvent::new(
            id,
            prev,
            "actor".into(),
            "plugin".into(),
            "1".into(),
            OperationType::PropertySet,
            "/p:m".into(),
            Vec::new(),
            op_state_store::Decision::Allow,
            &simd_json::json!({"record_digest": binding(owner, action).unwrap()}),
        );
        event.result_effective_hash = action.effective_hash(&event.plugin_id).unwrap();
        event.event_hash = event.compute_hash();
        event
    }

    fn line_for(writer: &PersistentCore, record: LedgerRecord) -> SnowballLine {
        let identity = writer.public_identity(&record.owner, "actor", None);
        let episode = scope_key(&record.owner).unwrap();
        let edge = edges::build_edge(writer.edge_input(&record, &episode, identity)).unwrap();
        SnowballLine { record, edge }
    }

    #[test]
    fn restart_folds_the_durable_tail_after_the_checkpoint() {
        let dir = tempfile::tempdir().unwrap();
        let mut writer = bare(dir.path());
        let empty = LedgerAction::State {
            publications: Vec::new(),
            orchestration: None,
        };
        let first = bound(1, genesis_hash(), &StateScope::Public, &empty);
        let line = line_for(
            &writer,
            LedgerRecord {
                version: 1,
                owner: StateScope::Public,
                event: first.clone(),
                action: empty,
            },
        );
        writer.ledger.append(1, &serde_json::to_string(&line).unwrap()).unwrap();
        writer.accept_line(&line).unwrap();
        writer.write_checkpoint().unwrap();
        // Written after the checkpoint, as a crash before the next one leaves it.
        let published = Publication {
            scope: StateScope::Public,
            plugin_id: "plugin".into(),
            schema_hash: "s".into(),
            object_path: "/org/opdbus/v1/plugins/plugin".into(),
            operation_id: "op".into(),
            state: Some(serde_json::json!({"a": 2})),
        };
        let action = LedgerAction::State {
            publications: vec![published.clone()],
            orchestration: None,
        };
        let second = bound(2, first.event_hash.clone(), &StateScope::Public, &action);
        let line = line_for(
            &writer,
            LedgerRecord {
                version: 1,
                owner: StateScope::Public,
                event: second,
                action,
            },
        );
        writer.ledger.append(2, &serde_json::to_string(&line).unwrap()).unwrap();
        drop(writer);

        let (_, checkpoint) = SnowballLedger::open(&dir.path().join("ledger")).unwrap();
        let mut reader = bare(dir.path());
        reader.ledger.index_open_offsets().unwrap();
        let (after, previous) = reader
            .restore_checkpoint(checkpoint.unwrap().unwrap())
            .unwrap();
        assert_eq!(after, 1);
        assert_eq!(reader.fold_tail(after, previous).unwrap(), 1);
        assert_eq!(reader.at_event_id(), 2);
        let head = &reader.heads[&(StateScope::Public, "plugin".to_owned())];
        assert_eq!(head.event_id, 2);
        assert_eq!(head.state_hash, state_hash(published.state.as_ref()).unwrap());
    }
}
