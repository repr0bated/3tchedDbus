//! Read-only backing for an already bound FUSE descriptor. All values and
//! generations come from the single durable SHM publication owner.
use std::{collections::{BTreeMap, HashSet}, sync::Arc};
use _3tched_fs::publication::{CarrierRef, HEARTBEAT, MAX_DOCUMENT, Pending, PluginPins, Readiness, Request, Source};
use crate::{core::{StateNotice, StateScope}, proto::{ChangeType, StateChange, StateFrameKind}, runtime::{Runtime, VerifiedCaller}};
use prost::Message;
use tokio::sync::broadcast;
use op_plugins::state_plugins::browser_desktop::{BrowserDesktopState, PLUGIN_NAME as DESKTOP};
use op_cozo_store::DesktopBinding as Owner;
use serde::Deserialize;
use op_plugins::state_plugins::gemma_brain::workspace::{
    UI_PROPOSAL_DECIDE_CAPABILITY, UI_PROPOSALS_FIELD, UiProposal,
};

const GEMMA: &str = "gemma_brain";
type DecisionCarrier = crate::ui_decision::DecisionCarrier;

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn only_a_private_committed_notice_for_the_exact_human_link_wakes_the_cursor() {
        let own = StateScope::Private { principal_id: "a".into(), session_id: "b".into() };
        let mut event = StateNotice {
            scope: own.clone(), plugin_id: DESKTOP.into(), event_id: 1, state_committed: true,
        };
        assert!(desktop_notice(&own, &event));
        assert!(!desktop_notice(&StateScope::Public, &event));
        for scope in [
            StateScope::Public,
            StateScope::Private { principal_id: "a".into(), session_id: "other".into() },
            StateScope::Private { principal_id: "foreign".into(), session_id: "b".into() },
        ] {
            event.scope = scope;
            assert!(!desktop_notice(&own, &event));
        }
        event.scope = own.clone();
        event.plugin_id = "identity_sled".into();
        assert!(!desktop_notice(&own, &event));
        event.plugin_id = DESKTOP.into();
        event.state_committed = false;
        assert!(!desktop_notice(&own, &event));
    }

    #[test]
    fn the_confirmation_selection_shows_only_the_callers_own_open_proposals() {
        let own = StateScope::Private { principal_id: "a".into(), session_id: "b".into() };
        let mut event = StateNotice {
            scope: own.clone(), plugin_id: GEMMA.into(), event_id: 1, state_committed: true,
        };
        assert!(confirmation_notice(&own, &event));
        assert!(!confirmation_notice(&StateScope::Public, &event));
        event.scope = StateScope::Private { principal_id: "a".into(), session_id: "other".into() };
        assert!(!confirmation_notice(&own, &event));
        event.scope = own.clone();
        event.plugin_id = DESKTOP.into();
        assert!(!confirmation_notice(&own, &event));
        let proposal = |id: &str, expires_at: i64| serde_json::json!({
            "proposal_id": id, "revision": 1, "effect_operation_id": "e", "request_operation_id": "r",
            "origin": {"kind": "direct"},
            "action": {"plugin": "service", "method": "run", "arguments": {"name": "x"},
                "arguments_digest": "d", "schema_hash": "h", "scope": "host", "target": null,
                "resource": null, "binding_revision": null, "resources_revision": null},
            "impact": "Starts x on this host.", "created_at": 0, "expires_at": expires_at, "status": "pending"
        });
        let state = serde_json::json!({
            "specs": {"s": {"secret": true}}, "jobs": {}, "document_revision": 3,
            UI_PROPOSALS_FIELD: {"open": proposal("open", 100), "lapsed": proposal("lapsed", 10)},
        });
        let view = confirmations_view(&state, 50).unwrap();
        assert_eq!(view.as_object().unwrap().len(), 1);
        let open = view[UI_PROPOSALS_FIELD].as_object().unwrap();
        assert_eq!(open.keys().collect::<Vec<_>>(), ["open"]);
        assert_eq!(confirmations_view(&serde_json::Value::Null, 50).unwrap()[UI_PROPOSALS_FIELD], serde_json::json!({}));
        let mut forged = state.clone();
        forged[UI_PROPOSALS_FIELD]["open"]["extra"] = true.into();
        assert!(confirmations_view(&forged, 50).is_err());
    }

    #[test]
    fn another_mount_or_a_detached_link_cannot_adopt_a_private_subscription() {
        let (detach, detached) = tokio::sync::watch::channel(false);
        let mount = ("guest".to_owned(), detached);
        assert!(owns_workspace(&mount, "guest"));
        assert!(!owns_workspace(&mount, "other"));
        detach.send_replace(true);
        assert!(!owns_workspace(&mount, "guest"));
        let (sender, detached) = tokio::sync::watch::channel(false);
        drop(sender);
        assert!(!owns_workspace(&("guest".to_owned(), detached), "guest"));
    }

    #[test]
    fn stale_policy_and_credential_fields_cannot_cross_private_shm() {
        let mut value = serde_json::json!({"mode":"on_demand","revision":4,"phase":"running"});
        let current = BrowserDesktopState::deserialize(&value).unwrap();
        assert!(matches_projection(&value, &current));
        value["revision"] = 3.into();
        assert!(!matches_projection(&value, &current));
        value["revision"] = 4.into();
        value["phase"] = "attached".into();
        assert!(!matches_projection(&value, &current));
        value["phase"] = "running".into();
        value["sealed_id"] = "sensitive".into();
        assert!(!matches_projection(&value, &current));
    }
}

fn desktop_notice(scope: &StateScope, event: &StateNotice) -> bool {
    event.state_committed && event.plugin_id == DESKTOP && matches!(scope, StateScope::Private { .. })
        && &event.scope == scope
}

fn confirmation_notice(scope: &StateScope, event: &StateNotice) -> bool {
    event.state_committed && event.plugin_id == GEMMA && matches!(scope, StateScope::Private { .. })
        && &event.scope == scope
}

/// Only the caller's own open proposals: no workspace spec, job, tag or any
/// other gemma_brain field crosses this selection.
fn open_proposals(state: &serde_json::Value, now: i64) -> Result<BTreeMap<String, UiProposal>, i32> {
    let proposals: BTreeMap<String, UiProposal> = match state.get(UI_PROPOSALS_FIELD) {
        None | Some(serde_json::Value::Null) => BTreeMap::new(),
        Some(value) => serde_json::from_value(value.clone()).map_err(|_| libc::EIO)?,
    };
    Ok(proposals.into_iter().filter(|(_, proposal)| proposal.is_open(now)).collect())
}

#[cfg(test)]
fn confirmations_view(state: &serde_json::Value, now: i64) -> Result<serde_json::Value, i32> {
    Ok(serde_json::json!({ UI_PROPOSALS_FIELD: open_proposals(state, now)? }))
}

/// The confirmation reader is the requesting human itself, never the
/// configured renderer, and needs a current exact decision grant.
/// Delivery is bound to one live browser connection; a replaced or ended
/// connection ends the selection.
struct Confirmations {
    scope: StateScope,
    carrier: Arc<DecisionCarrier>,
}

impl Confirmations {
    async fn require(&self, runtime: &Runtime, caller: &VerifiedCaller, generation: u64) -> Result<(), i32> {
        caller.authority.revalidate().await.map_err(|_| libc::EACCES)?;
        if caller.private_scope() != self.scope { return Err(libc::ESTALE); }
        if !self.carrier.live() || !self.carrier.same_caller(caller) { return Err(libc::EPIPE); }
        let grants = runtime.current_grants(caller).await.map_err(|_| libc::EACCES)?;
        if !grants.contains(UI_PROPOSAL_DECIDE_CAPABILITY) { return Err(libc::EACCES); }
        pin(runtime, generation)
    }
}

fn matches_projection(value: &serde_json::Value, current: &BrowserDesktopState) -> bool {
    value.is_object() && BrowserDesktopState::deserialize(value).is_ok_and(|state| {
        state.mode == current.mode && state.revision == current.revision && state.phase == current.phase
    })
}

type Workspace = (String, tokio::sync::watch::Receiver<bool>);

fn owns_workspace((native, detached): &Workspace, expected: &str) -> bool {
    native == expected && detached.has_changed().is_ok() && !*detached.borrow()
}

struct Private {
    workspace: Workspace,
    owner: Owner,
    hash: String,
    scope: StateScope,
}

impl Private {
    async fn require(&self, runtime: &Runtime, caller: &VerifiedCaller, generation: u64) -> Result<BrowserDesktopState, i32> {
        let current = crate::runtime_desktop::reader(runtime, caller).await.map_err(|_| libc::EACCES)?;
        let checks = [
            ("workspace", owns_workspace(&self.workspace, &current.owner.native_uuid)),
            ("owner", current.owner == self.owner),
            ("schema", current.hash == self.hash),
            ("scope", caller.private_scope() == self.scope),
        ];
        if let Some((failed, _)) = checks.iter().find(|(_, ok)| !ok) {
            tracing::warn!(check = *failed, "desktop subscription no longer matches its pinned workspace");
            return Err(libc::ESTALE);
        }
        pin(runtime, generation).inspect_err(|_| tracing::warn!("desktop subscription catalog pin changed"))?;
        Ok(current.state)
    }
}

fn pin(runtime: &Runtime, generation: u64) -> Result<(), i32> {
    _3tched_fs::source::verify_pinned_catalog(
        runtime.catalog_dir(), runtime.catalog().hash(), generation, &BTreeMap::new(), &BTreeMap::new(),
    ).map_err(|_| libc::ESTALE)
}

struct Cursor {
    rx: broadcast::Receiver<StateNotice>,
    first: Option<StateNotice>,
}

impl Cursor {
    fn pending(&mut self) -> Result<bool, i32> {
        if self.rx.len() + usize::from(self.first.is_some()) > crate::core::COMMIT_NOTICE_CAPACITY {
            return Err(libc::EOVERFLOW);
        }
        if self.first.is_none() {
            self.first = match self.rx.try_recv() {
                Ok(notice) => Some(notice),
                Err(broadcast::error::TryRecvError::Empty) => None,
                Err(broadcast::error::TryRecvError::Closed) => return Err(libc::EPIPE),
                Err(broadcast::error::TryRecvError::Lagged(_)) => return Err(libc::EOVERFLOW),
            };
        }
        Ok(self.first.is_some())
    }
}

struct Ready {
    cursor: std::sync::Mutex<Cursor>,
    runtime: Arc<Runtime>,
    caller: VerifiedCaller,
    renderer: Option<VerifiedCaller>,
    private: Option<Arc<Private>>,
    confirmations: Option<Arc<Confirmations>>,
    generation: u64,
}

impl Readiness for Ready {
    fn wait(&self) -> Pending<'_, bool> {
        Box::pin(async move {
            let deadline = tokio::time::Instant::now() + HEARTBEAT;
            loop {
                // Register before inspecting the sole cursor; do not turn
                // commits from private or withheld scopes into readiness.
                let wake = self.runtime.core().publication_ready().notified();
                tokio::pin!(wake);
                wake.as_mut().enable();
                if let Some(confirmations) = &self.confirmations {
                    let matched = {
                        let mut cursor = self.cursor.lock().map_err(|_| libc::EIO)?;
                        let mut matched = false;
                        for _ in 0..=cursor.rx.len() {
                            if !cursor.pending()? { break; }
                            if confirmation_notice(&confirmations.scope, cursor.first.as_ref().ok_or(libc::EIO)?) {
                                matched = true;
                                break;
                            }
                            cursor.first.take();
                        }
                        matched
                    };
                    if !matched && tokio::time::timeout_at(deadline, wake).await.is_ok() {
                        continue;
                    }
                    confirmations.require(&self.runtime, &self.caller, self.generation).await?;
                    return Ok(matched);
                }
                if let Some(private) = &self.private {
                    let matched = {
                        let mut cursor = self.cursor.lock().map_err(|_| libc::EIO)?;
                        let mut matched = false;
                        for _ in 0..=cursor.rx.len() {
                            if !cursor.pending()? { break; }
                            if desktop_notice(&private.scope, cursor.first.as_ref().ok_or(libc::EIO)?) {
                                matched = true;
                                break;
                            }
                            cursor.first.take();
                        }
                        matched
                    };
                    if !matched && tokio::time::timeout_at(deadline, wake).await.is_ok() {
                        continue;
                    }
                    private.require(&self.runtime, &self.caller, self.generation).await?;
                    return Ok(matched);
                }
                let renderer = self.renderer.as_ref().ok_or(libc::EACCES)?;
                let grants = read_authority(&self.runtime, &self.caller, renderer, self.generation).await?;
                let mut selected = None;
                {
                    let mut cursor = self.cursor.lock().map_err(|_| libc::EIO)?;
                    let budget = 1 + cursor.rx.len();
                    for _ in 0..budget {
                        if !cursor.pending()? { break; }
                        let notice = cursor.first.as_ref().ok_or(libc::EIO)?;
                        if notice.state_committed && notice.scope == StateScope::Public
                            && visible(&self.runtime, &grants, &notice.plugin_id)?
                            && public_selected(&self.runtime, &self.caller, &notice.plugin_id)? {
                            selected = Some(notice.plugin_id.clone());
                            break;
                        }
                        cursor.first.take();
                    }
                }
                if let Some(plugin) = selected {
                    let current = read_authority(&self.runtime, &self.caller, renderer, self.generation).await?;
                    if !visible(&self.runtime, &current, &plugin)? || !public_selected(&self.runtime, &self.caller, &plugin)? {
                        return Err(libc::EACCES);
                    }
                    return Ok(true);
                }
                if tokio::time::timeout_at(deadline, wake).await.is_err() {
                    read_authority(&self.runtime, &self.caller, renderer, self.generation).await?;
                    return Ok(false);
                }
            }
        })
    }
}

async fn read_authority(runtime: &Runtime, caller: &VerifiedCaller, renderer: &VerifiedCaller, generation: u64) -> Result<HashSet<String>, i32> {
    caller.authority.revalidate().await.map_err(|_| libc::EACCES)?;
    let mut grants = runtime.current_grants(renderer).await.map_err(|_| libc::EACCES)?;
    // The renderer's capability is not a desktop installation. The identity
    // container is also used by native clients; consult the requesting owner,
    // not a container/host label, before publishing the desktop-only schema.
    use op_plugins::state_plugins::linux_desktop::{GOVERNANCE_READ, SERVICE_INSPECT, SERVICE_START, SERVICE_STOP};
    if (grants.contains(GOVERNANCE_READ) || grants.contains(SERVICE_INSPECT))
        && !crate::desktop_resources::standalone_installation_available(runtime, caller).await
    {
        for capability in [GOVERNANCE_READ, SERVICE_INSPECT, SERVICE_START, SERVICE_STOP] {
            grants.remove(capability);
        }
    }
    pin(runtime, generation)?;
    Ok(grants)
}

fn visible(runtime: &Runtime, grants: &HashSet<String>, p: &str) -> Result<bool, i32> {
    if runtime.catalog().plugin(p).is_none() { return Ok(false); }
    runtime.can_render_with_grants(grants, p).map_err(|_| libc::EACCES)
}

fn public_selected(runtime: &Runtime, caller: &VerifiedCaller, p: &str) -> Result<bool, i32> {
    // The sealed policy withholds empty declarations and the caller's own
    // private shadow wins. Never open identity_sled's credential registry.
    if !runtime.catalog().plugin(p).and_then(|e| e.schema.as_ref())
        .and_then(|s| s["public_state"]["paths"].as_array()).is_some_and(|p| !p.is_empty())
    {
        return Ok(false);
    }
    Ok(p == "identity_sled" || runtime.core().committed_snapshot(&caller.private_scope(), p, &op_plugins::canonical::plugin_path(p)).map_err(|_| libc::EIO)?.is_none())
}

pub(crate) struct Publication {
    runtime: Arc<Runtime>, caller: VerifiedCaller, renderer: Option<VerifiedCaller>,
    // Only the local Our mount supplies its live native workspace. A
    // renderer and a private cursor can never share one descriptor.
    workspace: Option<Workspace>,
    private: Option<Arc<Private>>,
    confirmations: Option<Arc<Confirmations>>,
    /// The live connection named before a confirmations selection, and this
    /// descriptor's own delivery key on it.
    carrier: Option<Arc<DecisionCarrier>>,
    delivery: uuid::Uuid,
    retained: Option<BrowserDesktopState>,
    generation: u64, cursor: Option<Arc<Ready>>,
    disclosed: Vec<String>,
    public_values: bool,
}
impl Publication {
    pub(crate) async fn open(runtime: Arc<Runtime>, caller: VerifiedCaller, hash: &str, generation: u64) -> Result<Self, i32> {
        Self::open_mounted(runtime, caller, hash, generation, None).await
    }

    pub(crate) async fn open_mounted(
        runtime: Arc<Runtime>, caller: VerifiedCaller, hash: &str, generation: u64, workspace: Option<Workspace>,
    ) -> Result<Self, i32> {
        if runtime.catalog().hash() != hash { return Err(libc::ESTALE); }
        let renderer = if workspace.is_none() {
            Some(runtime.configured_renderer(&caller).await.map_err(|_| libc::EACCES)?)
        } else {
            None
        };
        let this = Self {
            runtime, caller, generation, renderer, workspace, private: None, confirmations: None,
            carrier: None, delivery: uuid::Uuid::new_v4(), retained: None,
            cursor: None, disclosed: Vec::new(), public_values: false,
        };
        this.guard().await?;
        Ok(this)
    }
    async fn guard(&self) -> Result<HashSet<String>, i32> {
        if let Some(cursor) = &self.cursor {
            cursor.cursor.lock().map_err(|_| libc::EIO)?.pending()?;
        }
        if let Some(confirmations) = &self.confirmations {
            confirmations.require(&self.runtime, &self.caller, self.generation).await?;
            return Ok(HashSet::new());
        }
        if let Some(private) = &self.private {
            let state = private.require(&self.runtime, &self.caller, self.generation).await?;
            if self.retained.as_ref().is_some_and(|prior| prior.mode != state.mode
                || prior.phase != state.phase || prior.revision != state.revision)
            {
                return Err(libc::ESTALE);
            }
            return Ok(HashSet::new());
        }
        let Some(renderer) = &self.renderer else {
            self.caller.authority.revalidate().await.map_err(|_| libc::EACCES)?;
            pin(&self.runtime, self.generation)?;
            return Ok(HashSet::new());
        };
        let grants = read_authority(&self.runtime, &self.caller, renderer, self.generation).await?;
        for p in &self.disclosed {
            if !self.visible(p, &grants)? || (self.public_values && !self.public_selected(p)?) {
                return Err(libc::EACCES);
            }
        }
        Ok(grants)
    }
    fn visible(&self, p: &str, grants: &HashSet<String>) -> Result<bool, i32> {
        if self.private.is_some() { return Ok(p == DESKTOP); }
        if self.confirmations.is_some() { return Ok(p == GEMMA); }
        visible(&self.runtime, grants, p)
    }
    fn public_selected(&self, p: &str) -> Result<bool, i32> {
        public_selected(&self.runtime, &self.caller, p)
    }
    fn disclosed_pins(&self) -> Result<Vec<u8>, i32> {
        let pins = self.disclosed.iter().map(|p| {
            let entry = self.runtime.catalog().plugin(p).ok_or(libc::ESTALE)?;
            Ok((p.clone(), entry.schema_hash.clone()))
        }).collect::<Result<PluginPins, i32>>()?;
        let bytes = serde_json::to_vec(&pins).map_err(|_| libc::EIO)?;
        if bytes.len() > MAX_DOCUMENT { return Err(libc::EFBIG); }
        Ok(bytes)
    }
    async fn select(&mut self, req: Request, schema_pin: Option<String>) -> Result<Vec<u8>, i32> {
        if let Some(plugin) = req.plugin() {
            let entry = self.runtime.catalog().plugin(plugin).ok_or(libc::ESTALE)?;
            if schema_pin.as_deref() != Some(entry.schema_hash.as_str()) { return Err(libc::ESTALE); }
        } else if schema_pin.is_some() {
            return Err(libc::EINVAL);
        }
        if !matches!(req, Request::Check | Request::Binding) {
            self.retained = None;
            if matches!(req, Request::SubscribeDesktop) {
                if self.renderer.is_some() || self.cursor.is_some() || self.private.is_some() {
                    return Err(libc::EACCES);
                }
                let workspace = self.workspace.take().ok_or(libc::EACCES)?;
                let reader = crate::runtime_desktop::reader(&self.runtime, &self.caller).await.map_err(|_| libc::EACCES)?;
                if !owns_workspace(&workspace, &reader.owner.native_uuid) { return Err(libc::ESTALE); }
                self.private = Some(Arc::new(Private {
                    workspace, owner: reader.owner,
                    hash: reader.hash,
                    scope: self.caller.private_scope(),
                }));
            } else if matches!(req, Request::SubscribeConfirmations(_)) {
                if self.cursor.is_some() || self.private.is_some() || self.confirmations.is_some() {
                    return Err(libc::EACCES);
                }
                let carrier = self.carrier.clone().ok_or(libc::EACCES)?;
                let confirmations = Confirmations { scope: self.caller.private_scope(), carrier };
                confirmations.require(&self.runtime, &self.caller, self.generation).await?;
                // The renderer's grants never widen or replace the requester's own.
                self.renderer = None;
                self.confirmations = Some(Arc::new(confirmations));
            } else if self.confirmations.is_some() {
                if !matches!(req, Request::Next) && req.plugin() != Some(GEMMA) {
                    return Err(libc::EACCES);
                }
            } else if self.private.is_some() {
                if !matches!(req, Request::Next) && req.plugin() != Some(DESKTOP) {
                    return Err(libc::EACCES);
                }
            } else if self.renderer.is_none() {
                self.renderer = Some(self.runtime.configured_renderer(&self.caller).await.map_err(|_| libc::EACCES)?);
            }
        }
        let grants = self.guard().await?;
        if matches!(req, Request::Check) { return Ok(vec![]); }
        self.disclosed.clear();
        self.public_values = matches!(req, Request::Next | Request::Initial(_) | Request::Current(_));
        let initial = matches!(req, Request::Initial(_));
        let bytes = match req {
            Request::Binding => _3tched_fs::publication::binding_tag(&self.caller.session_id).to_vec(),
            Request::Check => unreachable!(),
            Request::Subscribe | Request::SubscribeDesktop | Request::SubscribeConfirmations(_) => {
                if self.cursor.is_some() { return Err(libc::EALREADY); }
                let scope = match (&self.private, &self.confirmations) {
                    (Some(reader), _) => &reader.scope,
                    (None, Some(reader)) => &reader.scope,
                    (None, None) => &StateScope::Public,
                };
                let (_, rx) = self.runtime.core().committed_subscription(scope, false).map_err(|_| libc::EIO)?;
                self.cursor = Some(Arc::new(Ready {
                    cursor: std::sync::Mutex::new(Cursor { rx, first: None }),
                    runtime: self.runtime.clone(), caller: self.caller.clone(),
                    renderer: self.renderer.clone(), private: self.private.clone(),
                    confirmations: self.confirmations.clone(), generation: self.generation,
                }));
                if self.private.is_some() {
                    self.disclosed.push(DESKTOP.into());
                    self.disclosed_pins()?
                } else if self.confirmations.is_some() {
                    self.disclosed.push(GEMMA.into());
                    self.disclosed_pins()?
                } else {
                    vec![]
                }
            }
            Request::Catalog => {
                for entry in self.runtime.catalog().plugins() {
                    if self.visible(&entry.id, &grants)? { self.disclosed.push(entry.id.clone()); }
                }
                self.disclosed_pins()?
            }
            Request::Next => {
                // Drain exactly the bounded backlog present at selection (also
                // used at turn completion), never chase later commits.
                let ready = self.cursor.as_ref().ok_or(libc::EBADF)?.clone();
                let mut cursor = ready.cursor.lock().map_err(|_| libc::EIO)?;
                let count = usize::from(cursor.pending()?) + cursor.rx.len();
                for _ in 0..count {
                    if !cursor.pending()? { break; }
                    let notice = cursor.first.take().ok_or(libc::EIO)?;
                    if self.disclosed.contains(&notice.plugin_id) { continue; }
                    let selected = match (&self.private, &self.confirmations) {
                        (Some(private), _) => desktop_notice(&private.scope, &notice),
                        (None, Some(confirmations)) => confirmation_notice(&confirmations.scope, &notice),
                        (None, None) => notice.state_committed && notice.scope == StateScope::Public
                            && self.visible(&notice.plugin_id, &grants)? && self.public_selected(&notice.plugin_id)?,
                    };
                    if selected { self.disclosed.push(notice.plugin_id); }
                }
                self.disclosed_pins()?
            }
            Request::Schema(p) => {
                if !self.visible(&p, &grants)? { return Err(libc::EACCES); }
                let entry = self.runtime.catalog().plugin(&p).ok_or(libc::ESTALE)?;
                let frame = StateChange { plugin_id:p.clone(), object_path:entry.dbus_path.clone(), change_type:ChangeType::SchemaMigration as i32, member_name:entry.schema_hash.clone(), new_value:Some(crate::core::json_to_proto_value(entry.schema.as_ref().ok_or(libc::ESTALE)?)), schema_hash:entry.schema_hash.clone(), catalog_hash:self.runtime.catalog().hash().to_owned(), frame_kind:StateFrameKind::InitialState as i32, ..Default::default() };
                self.disclosed.push(p); encode(&frame)?
            }
            Request::Initial(p) | Request::Current(p) => {
                if !self.visible(&p, &grants)? { return Err(libc::EACCES); }
                if let Some(confirmations) = &self.confirmations {
                    let path = op_plugins::canonical::plugin_path(GEMMA);
                    let entry = self.runtime.catalog().plugin(GEMMA).ok_or(libc::ESTALE)?;
                    let snapshot = self.runtime.core().committed_snapshot(&confirmations.scope, GEMMA, &path)
                        .map_err(|error| {
                            tracing::warn!(error = format!("{error:#}"), "confirmations committed snapshot unreadable");
                            libc::EIO
                        })?;
                    let now = chrono::Utc::now().timestamp();
                    let (open, event_id, generation) = match &snapshot {
                        Some(snapshot) => (open_proposals(&snapshot.state, now)?, snapshot.event_id, snapshot.generation),
                        None => (BTreeMap::new(), 0, 0),
                    };
                    // Exactly what this connection is shown is what it may
                    // decide; the previous delivery is superseded.
                    confirmations.carrier.deliver(self.delivery, &open)?;
                    let view = serde_json::json!({ UI_PROPOSALS_FIELD: open });
                    self.disclosed.push(p.clone());
                    encode(&StateChange {
                        plugin_id: p, object_path: path, event_id,
                        change_type: ChangeType::PropertySet as i32,
                        new_value: Some(crate::core::json_to_proto_value(&view)),
                        schema_hash: entry.schema_hash.clone(),
                        catalog_hash: self.runtime.catalog().hash().to_owned(),
                        frame_kind: if initial { StateFrameKind::InitialState } else { StateFrameKind::Update } as i32,
                        state_generation: generation,
                        ..Default::default()
                    })?
                } else if let Some(private) = &self.private {
                    let path = op_plugins::canonical::plugin_path(DESKTOP);
                    // The authorized readback is the desktop's truth; the
                    // committed snapshot only names the event it was published
                    // at. An unreadable snapshot is logged, not turned into a
                    // bare EIO that leaves the page with no desktop state.
                    let snapshot = match self.runtime.core().committed_snapshot(&private.scope, DESKTOP, &path) {
                        Ok(snapshot) => snapshot.map(Ok),
                        Err(error) => {
                            tracing::warn!(error = format!("{error:#}"), "desktop committed snapshot unreadable; serving readback");
                            Some(Err(()))
                        }
                    };
                    if let Some(snapshot) = snapshot {
                        let current = private.require(&self.runtime, &self.caller, self.generation).await?;
                        let snapshot = snapshot.ok();
                        let published = snapshot.as_ref().filter(|snapshot| snapshot.event_id != 0
                            && snapshot.schema_hash == private.hash
                            && matches_projection(&snapshot.state, &current));
                        if published.is_none() {
                            tracing::info!("desktop frame served from readback; published snapshot is out of date");
                        }
                        let state = match published {
                            Some(snapshot) => snapshot.state.clone(),
                            None => serde_json::to_value(&current).map_err(|_| libc::EIO)?,
                        };
                        let (event_id, generation) = snapshot.as_ref().map_or((0, 0), |s| (s.event_id, s.generation));
                        self.retained = Some(current);
                        self.disclosed.push(p.clone());
                        encode(&StateChange {
                            plugin_id: p, object_path: path, event_id,
                            change_type: ChangeType::PropertySet as i32,
                            new_value: Some(crate::core::json_to_proto_value(&state)),
                            schema_hash: private.hash.clone(),
                            catalog_hash: self.runtime.catalog().hash().to_owned(),
                            frame_kind: if initial { StateFrameKind::InitialState } else { StateFrameKind::Update } as i32,
                            state_generation: generation,
                            ..Default::default()
                        })?
                    } else { vec![] }
                } else if self.public_selected(&p)? {
                    let frame = self.runtime.core().public_frame(&p, initial).map_err(|_| libc::EIO)?;
                    self.disclosed.push(p);
                    frame.as_ref().map(encode).transpose()?.unwrap_or_default()
                } else { vec![] }
            }
        };
        self.guard().await?;
        Ok(bytes)
    }
}
fn encode(frame: &StateChange) -> Result<Vec<u8>, i32> {
    if frame.encoded_len() > MAX_DOCUMENT { return Err(libc::EFBIG); }
    Ok(frame.encode_to_vec())
}
impl Publication {
    /// Name the live connection a later confirmations selection delivers to.
    /// It must be this caller's own and is fixed for the descriptor.
    pub(crate) fn bind_decision_carrier(&mut self, carrier: Arc<DecisionCarrier>) -> Result<(), i32> {
        if self.carrier.is_some() || self.cursor.is_some() { return Err(libc::EALREADY); }
        if !carrier.live() || !carrier.same_caller(&self.caller) { return Err(libc::EACCES); }
        self.carrier = Some(carrier);
        Ok(())
    }
}

impl Drop for Publication {
    fn drop(&mut self) {
        if let Some(carrier) = &self.carrier { carrier.retire(self.delivery); }
    }
}

impl Source for Publication {
    fn readiness(&self) -> Result<Arc<dyn Readiness>, i32> {
        Ok(self.cursor.clone().ok_or(libc::EBADF)?)
    }
    fn bind_carrier(&mut self, carrier: CarrierRef) -> Pending<'_, ()> {
        Box::pin(async move {
            let CarrierRef::Local(carrier) = carrier else { return Err(libc::EINVAL) };
            let carrier = carrier.downcast::<DecisionCarrier>().map_err(|_| libc::EINVAL)?;
            self.bind_decision_carrier(carrier)
        })
    }
    fn query(&mut self, req: Request, schema_pin: Option<String>) -> Pending<'_, Vec<u8>> {
        Box::pin(async move { let result = self.select(req, schema_pin).await; if result.is_err() { self.cursor = None; } result })
    }
}
