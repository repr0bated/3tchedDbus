//! Descriptor table for the protected projection. Reply asynchronously on the
//! mount's existing Tokio runtime. No waiting on the FUSE dispatcher, no
//! per-file thread. Kernel release cancels pending work and drops the real cursor.
use super::*;
use crate::publication::{PluginPins, Readiness, Request as Select, Source};
use crate::store::ViewManifest;
use std::collections::BTreeMap;
use tokio::sync::{Mutex as AsyncMutex, oneshot, watch};

const DEADLINE: Duration = Duration::from_secs(30);
type ReadySlot = Arc<Mutex<Option<Arc<dyn Readiness>>>>;
struct Selected {
    source: Box<dyn Source>, bytes: Option<Arc<Buffer>>, budget: Arc<Budget>,
    view: ViewManifest, store: ObjectStore,
    catalog: PathBuf, selected: Option<String>,
    ready: ReadySlot,
}
impl Selected {
    fn pin(&self, plugin: Option<&str>) -> Result<Option<String>, i32> {
        let mut hashes = BTreeMap::new();
        let mut schemas = BTreeMap::new();
        if let Some(plugin) = plugin {
            let object = self.store.object_for_view(&self.view, plugin).map_err(|_| ESTALE)?;
            hashes.insert(plugin.to_owned(), object.source_schema_hash);
            schemas.insert(plugin.to_owned(), object.schema);
        }
        crate::source::verify_pinned_catalog(&self.catalog, &self.view.source_catalog_hash, self.view.source_catalog_generation, &hashes, &schemas).map_err(|_| ESTALE)?;
        Ok(hashes.into_values().next())
    }
    async fn select(&mut self, req: Select, carrier: Option<Arc<dyn BoundDuplexStream>>) -> Result<i32, i32> {
        if matches!(req, Select::Check) {
            self.check().await?;
            return Ok(0);
        }
        if let Some(carrier) = carrier {
            let carrier = carrier.confirmation_carrier().await.map_err(|error| error.errno())?;
            self.source.bind_carrier(carrier).await?;
        }
        let plugin = req.plugin().map(str::to_owned);
        let schema_pin = self.pin(plugin.as_deref())?;
        let list = matches!(req, Select::Catalog | Select::Next | Select::SubscribeDesktop | Select::SubscribeConfirmations(_));
        let subscribing = matches!(req, Select::Subscribe | Select::SubscribeDesktop | Select::SubscribeConfirmations(_));
        self.bytes = None;
        // Charge the retained response, not the 16 MiB ceiling across the
        // source round trip: holding DOCUMENT_LIMIT per in-flight query let
        // four concurrent readers exhaust TOTAL_LIMIT and every other open on
        // the mount failed with ENOMEM. The ceiling is still enforced below.
        let mut bytes = self.source.query(req, schema_pin).await?;
        if bytes.capacity() > DOCUMENT_LIMIT { return Err(libc::EFBIG); }
        if subscribing { *self.ready.lock() = Some(self.source.readiness()?); }
        if list {
            let mut pins: PluginPins = serde_json::from_slice(&bytes).map_err(|_| EIO)?;
            pins.retain(|p, _| self.view.objects.contains_key(p));
            for (p, pin) in &pins {
                if self.pin(Some(p))?.as_deref() != Some(pin.as_str()) { return Err(ESTALE); }
            }
            bytes = serde_json::to_vec(&pins).map_err(|_| EIO)?;
        }
        self.pin(plugin.as_deref())?;
        let size = bytes.len() as i32;
        let reservation = self.budget.take(bytes.capacity(), TOTAL_LIMIT)?;
        self.bytes = Some(Arc::new(Buffer::from_reserved(reservation, bytes)?));
        self.selected = plugin;
        Ok(size)
    }
    async fn check(&mut self) -> Result<(), i32> {
        self.source.query(Select::Check, None).await?;
        self.pin(self.selected.as_deref()).map(drop)
    }
}
struct Entry {
    ino: u64,
    uid: u32,
    data: Arc<AsyncMutex<Option<Selected>>>,
    end: watch::Sender<()>,
    ready: ReadySlot,
    waiting: Arc<AtomicBool>,
    first_use: Option<oneshot::Sender<()>>,
    _slot: Charge,
}
#[derive(Default)]
pub(super) struct Files { table: Arc<Mutex<HashMap<u64, Entry>>>, rt: Option<tokio::runtime::Handle> }
impl Files {
    pub(super) fn new() -> Self { Self { rt: tokio::runtime::Handle::try_current().ok(), ..Default::default() } }
    fn is_node(node: &Node) -> bool { matches!(node.kind, NodeKind::File(crate::namespace::FileSource::Publications)) }
}
impl TypedFuse {
    pub(super) fn is_publication(&self, ino: u64) -> bool { self.namespace.node(ino).is_some_and(Files::is_node) }
    pub(super) fn publication_open(&mut self, ino: u64, uid: u32, flags: i32, reply: ReplyOpen) {
        if flags & libc::O_ACCMODE != libc::O_RDONLY || !self.caller_allowed(uid) { reply.error(EACCES); return; }
        let (Some(route), ProjectionTarget::View(view), Some(rt)) = (self.route.clone(), self.namespace.target.clone(), self.publications.rt.clone()) else { reply.error(EACCES); return; };
        let slot = match self.slots.take(1, HANDLE_LIMIT) { Ok(s) => s, Err(e) => { reply.error(e); return; } };
        let fh = self.next_handle();
        let store = self.store.clone();
        let budget = self.budget.clone();
        let catalog = self.namespace.declared_catalog_dir.clone();
        let table = Arc::downgrade(&self.publications.table);
        let ready = ReadySlot::default();
        rt.spawn(async move {
            let opened = tokio::time::timeout(DEADLINE, async {
                let view = store.read_view(&view).map_err(|_| ESTALE)?;
                let hash = &view.source_catalog_hash;
                let generation = view.source_catalog_generation;
                let source = match route {
                    CallRoute::Bus {address,session} => dispatch::publication(&address,&session,hash,generation).await?,
                    CallRoute::Local(executor) => executor.publication(hash,generation).await?,
                };
                let mut selected = Selected { source, bytes:None, budget, store, catalog, view, selected:None, ready:ready.clone() };
                selected.check().await?;
                Ok(selected)
            }).await.unwrap_or(Err(libc::ETIMEDOUT));
            let selected = match opened {
                Ok(selected) => selected,
                Err(errno) => { reply.error(errno); return; }
            };
            let (claim, claimed) = oneshot::channel();
            {
                let Some(files) = table.upgrade() else { reply.error(ESTALE); return; };
                let (end, _) = watch::channel(());
                files.lock().insert(fh, Entry {
                    ino, uid, end, ready, waiting: Default::default(), first_use: Some(claim),
                    data: Arc::new(AsyncMutex::new(Some(selected))), _slot: slot,
                });
            }
            // Pin before acknowledging OPEN. Reap an undeliverable open reply
            // even if the kernel never hands the opener a usable descriptor.
            reply.opened(fh, fuser::consts::FOPEN_DIRECT_IO);
            if tokio::time::timeout(DEADLINE, claimed).await.is_err() {
                if let Some(files) = table.upgrade() {
                    let mut files = files.lock();
                    if files.get(&fh).is_some_and(|entry| entry.first_use.is_some()) {
                        files.remove(&fh);
                    }
                }
            }
        });
    }
    fn publication_handle(&self, ino:u64, fh:u64, uid:u32) -> Result<(tokio::sync::OwnedMutexGuard<Option<Selected>>, watch::Receiver<()>),i32> {
        let mut table = self.publications.table.lock();
        let entry = table.get_mut(&fh).filter(|e| e.ino == ino).ok_or(EBADF)?;
        if entry.uid != uid { return Err(EACCES); }
        if let Some(first) = entry.first_use.take() { let _ = first.send(()); }
        Ok((entry.data.clone().try_lock_owned().map_err(|_| EBUSY)?, entry.end.subscribe()))
    }
    pub(super) fn publication_control(&self, ino: u64, fh: u64, uid: u32, cmd: u32, reply: ReplyIoctl) {
        let (ready, mut end, waiting) = {
            let mut table = self.publications.table.lock();
            let Some(entry) = table.get(&fh).filter(|e| e.ino == ino) else { reply.error(EBADF); return };
            if entry.uid != uid { reply.error(EACCES); return; }
            if cmd == crate::publication::END {
                table.remove(&fh);
                reply.ioctl(0, &[]);
                return;
            }
            let Some(ready) = entry.ready.lock().clone() else { reply.error(EBADF); return };
            if entry.waiting.swap(true, Ordering::AcqRel) { reply.error(EBUSY); return; }
            (ready, entry.end.subscribe(), TargetGuard(entry.waiting.clone()))
        };
        let files = Arc::downgrade(&self.publications.table);
        self.publications.rt.as_ref().unwrap().spawn(async move {
            let result = tokio::select! {
                biased;
                _ = end.changed() => Err(ESTALE),
                result = tokio::time::timeout(DEADLINE, ready.wait()) => result.unwrap_or(Err(libc::ETIMEDOUT)),
            };
            if result.is_err() {
                if let Some(files) = files.upgrade() { files.lock().remove(&fh); }
            }
            drop(waiting);
            match result { Ok(pending) => reply.ioctl(i32::from(pending), &[]), Err(errno) => reply.error(errno) }
        });
    }
    pub(super) fn publication_ioctl(&self, ino:u64, fh:u64, uid:u32, input:&[u8], reply:ReplyIoctl) {
        let Some(end) = input.iter().position(|b| *b==0) else { reply.error(EINVAL); return; };
        let Ok(req) = serde_json::from_slice(&input[..end]) else { reply.error(EINVAL); return; };
        // Resolve the named carrier on the dispatcher, before the handle is taken.
        let carrier = match &req {
            Select::SubscribeConfirmations(id) => match self.confirmation_carrier(*id, uid) {
                Ok(carrier) => Some(carrier),
                Err(errno) => { reply.error(errno); return; }
            },
            _ => None,
        };
        let (mut slot, mut end) = match self.publication_handle(ino,fh,uid) { Ok(h)=>h,Err(e)=>{reply.error(e);return} };
        let files = Arc::downgrade(&self.publications.table);
        self.publications.rt.as_ref().unwrap().spawn(async move {
            let Some(selected) = slot.as_mut() else {reply.error(ESTALE);return};
            let result = tokio::select! { _ = end.changed()=>Err(ESTALE), n=tokio::time::timeout(DEADLINE,selected.select(req, carrier))=>n.unwrap_or(Err(libc::ETIMEDOUT)) };
            if result.is_err() {
                *slot = None;
                if let Some(files) = files.upgrade() { files.lock().remove(&fh); }
            }
            drop(slot);
            match result { Ok(n) => reply.ioctl(n, &[]), Err(e) => reply.error(e) }
        });
    }
    pub(super) fn publication_read(&self, ino:u64,fh:u64,uid:u32,offset:usize,size:usize,reply:ReplyData) {
        let (mut slot, mut end) = match self.publication_handle(ino,fh,uid) { Ok(h)=>h,Err(e)=>{reply.error(e);return} };
        let files = Arc::downgrade(&self.publications.table);
        self.publications.rt.as_ref().unwrap().spawn(async move {
            let Some(selected) = slot.as_mut() else {reply.error(ESTALE);return};
            let valid = tokio::select! { _ = end.changed()=>Err(ESTALE), r=tokio::time::timeout(DEADLINE,selected.check())=>r.unwrap_or(Err(libc::ETIMEDOUT)) };
            match valid {
                Ok(()) => {
                    let buffer = selected.bytes.clone();
                    drop(slot);
                    let bytes = buffer.as_ref().map_or(&[][..], |b| b.bytes.as_slice());
                    reply.data(&bytes[offset.min(bytes.len())..offset.saturating_add(size).min(bytes.len())]);
                }
                Err(e) => {
                    *slot = None;
                    if let Some(files) = files.upgrade() { files.lock().remove(&fh); }
                    drop(slot);
                    reply.error(e);
                }
            }
        });
    }
    pub(super) fn publication_release(&self, ino:u64, fh:u64, reply:ReplyEmpty) {
        let mut table = self.publications.table.lock();
        if table.get(&fh).is_some_and(|e| e.ino == ino) { table.remove(&fh); reply.ok(); } else { reply.error(EBADF); }
    }
}
