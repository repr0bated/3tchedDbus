//! Read-only backing for an already bound FUSE descriptor. All values and
//! generations come from the single durable SHM publication owner.
use std::{collections::{BTreeMap, HashSet}, sync::Arc};
use _3tched_fs::publication::{HEARTBEAT, MAX_DOCUMENT, Pending, PluginPins, Readiness, Request, Source};
use crate::{core::{StateNotice, StateScope}, proto::{ChangeType, StateChange, StateFrameKind}, runtime::{Runtime, VerifiedCaller}};
use prost::Message;
use tokio::sync::broadcast;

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
    renderer: VerifiedCaller,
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
                let grants = read_authority(&self.runtime, &self.caller, &self.renderer, self.generation).await?;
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
                    let current = read_authority(&self.runtime, &self.caller, &self.renderer, self.generation).await?;
                    if !visible(&self.runtime, &current, &plugin)? || !public_selected(&self.runtime, &self.caller, &plugin)? {
                        return Err(libc::EACCES);
                    }
                    return Ok(true);
                }
                if tokio::time::timeout_at(deadline, wake).await.is_err() {
                    read_authority(&self.runtime, &self.caller, &self.renderer, self.generation).await?;
                    return Ok(false);
                }
            }
        })
    }
}

async fn read_authority(runtime: &Runtime, caller: &VerifiedCaller, renderer: &VerifiedCaller, generation: u64) -> Result<HashSet<String>, i32> {
    caller.authority.revalidate().await.map_err(|_| libc::EACCES)?;
    let grants = runtime.current_grants(renderer).await.map_err(|_| libc::EACCES)?;
    _3tched_fs::source::verify_pinned_catalog(runtime.catalog_dir(), runtime.catalog().hash(), generation, &BTreeMap::new(), &BTreeMap::new()).map_err(|_| libc::ESTALE)?;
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
    runtime: Arc<Runtime>, caller: VerifiedCaller, renderer: VerifiedCaller,
    generation: u64, cursor: Option<Arc<Ready>>,
    disclosed: Vec<String>,
    public_values: bool,
}
impl Publication {
    pub(crate) async fn open(runtime: Arc<Runtime>, caller: VerifiedCaller, hash: &str, generation: u64) -> Result<Self, i32> {
        if runtime.catalog().hash() != hash { return Err(libc::ESTALE); }
        let renderer = runtime.configured_renderer(&caller).await.map_err(|_| libc::EACCES)?;
        let this = Self { runtime, caller, renderer, generation, cursor: None, disclosed: Vec::new(), public_values: false };
        this.guard().await?;
        Ok(this)
    }
    async fn guard(&self) -> Result<HashSet<String>, i32> {
        if let Some(cursor) = &self.cursor {
            cursor.cursor.lock().map_err(|_| libc::EIO)?.pending()?;
        }
        let grants = read_authority(&self.runtime, &self.caller, &self.renderer, self.generation).await?;
        for p in &self.disclosed {
            if !self.visible(p, &grants)? || (self.public_values && !self.public_selected(p)?) {
                return Err(libc::EACCES);
            }
        }
        Ok(grants)
    }
    fn visible(&self, p: &str, grants: &HashSet<String>) -> Result<bool, i32> {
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
        let grants = self.guard().await?;
        if matches!(req, Request::Check) { return Ok(vec![]); }
        self.disclosed.clear();
        self.public_values = matches!(req, Request::Next | Request::Initial(_) | Request::Current(_));
        let initial = matches!(req, Request::Initial(_));
        let bytes = match req {
            Request::Binding => _3tched_fs::publication::binding_tag(&self.caller.session_id).to_vec(),
            Request::Check => unreachable!(),
            Request::Subscribe => {
                if self.cursor.is_some() { return Err(libc::EALREADY); }
                let (_, rx) = self.runtime.core().committed_subscription(&StateScope::Public, false).map_err(|_| libc::EIO)?;
                self.cursor = Some(Arc::new(Ready {
                    cursor: std::sync::Mutex::new(Cursor { rx, first: None }),
                    runtime: self.runtime.clone(), caller: self.caller.clone(),
                    renderer: self.renderer.clone(), generation: self.generation,
                }));
                vec![]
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
                    if notice.state_committed && notice.scope == StateScope::Public
                        && !self.disclosed.contains(&notice.plugin_id)
                        && self.visible(&notice.plugin_id, &grants)? && self.public_selected(&notice.plugin_id)?
                    {
                        self.disclosed.push(notice.plugin_id);
                    }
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
                if self.public_selected(&p)? {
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
impl Source for Publication {
    fn readiness(&self) -> Result<Arc<dyn Readiness>, i32> {
        Ok(self.cursor.clone().ok_or(libc::EBADF)?)
    }
    fn query(&mut self, req: Request, schema_pin: Option<String>) -> Pending<'_, Vec<u8>> {
        Box::pin(async move { let result = self.select(req, schema_pin).await; if result.is_err() { self.cursor = None; } result })
    }
}
