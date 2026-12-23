//! Bounded client side of a schema-declared duplex stream over the existing
//! identity-bound plugins-bus connection.
//!
//! The browser socket is never transferred. The FUSE daemon exchanges bounded
//! byte chunks with the bridge, while the process using the mount sees only a
//! normal non-seekable FUSE descriptor. Read and write pumps are independent,
//! preserving full duplex operation and kernel poll wakeups.

use std::collections::VecDeque;
use std::io;
use std::sync::Arc;

use parking_lot::Mutex;
use tokio::sync::Notify;
use tokio::task::JoinHandle;
use zbus::Proxy;

use crate::dispatch::CallError;
use crate::fuse_fs::{BoundDuplexStream, DuplexOpen};
use crate::model::DuplexStreamDecl;

struct State {
    read: VecDeque<u8>,
    read_eof: bool,
    write: VecDeque<u8>,
    shutdown_requested: bool,
    write_closed: bool,
    aborted: bool,
    error: Option<i32>,
    poll_waiter: Option<fuser::PollHandle>,
}

impl Default for State {
    fn default() -> Self {
        Self {
            read: VecDeque::new(),
            read_eof: false,
            write: VecDeque::new(),
            shutdown_requested: false,
            write_closed: false,
            aborted: false,
            error: None,
            poll_waiter: None,
        }
    }
}

struct Inner {
    proxy: Proxy<'static>,
    state: Mutex<State>,
    read_room: Notify,
    write_data: Notify,
    max_chunk: usize,
    buffer_limit: usize,
    handle: tokio::runtime::Handle,
}

impl Inner {
    fn wake(waiter: Option<fuser::PollHandle>) {
        if let Some(waiter) = waiter {
            let _ = waiter.notify();
        }
    }

    fn fail(&self, errno: i32) {
        let waiter = {
            let mut state = self.state.lock();
            if state.error.is_none() {
                state.error = Some(if errno > 0 { errno } else { libc::EIO });
                // Revocation and transport uncertainty fail closed; buffered
                // bytes are not disclosed after the bridge rejected the path.
                state.read.clear();
                state.write.clear();
            }
            state.poll_waiter.take()
        };
        self.read_room.notify_waiters();
        self.write_data.notify_waiters();
        Self::wake(waiter);
    }

    fn begin_abort(self: &Arc<Self>) -> bool {
        let (new, waiter) = {
            let mut state = self.state.lock();
            let new = !state.aborted;
            state.aborted = true;
            state.read.clear();
            state.write.clear();
            (new, state.poll_waiter.take())
        };
        self.read_room.notify_waiters();
        self.write_data.notify_waiters();
        Self::wake(waiter);
        if new {
            let proxy = self.proxy.clone();
            self.handle.spawn(async move {
                let _: Result<i32, _> = proxy.call("AbortDuplex", &()).await;
            });
        }
        new
    }

    fn errno(&self) -> Option<i32> {
        let state = self.state.lock();
        if state.aborted {
            Some(libc::ECONNABORTED)
        } else {
            state.error
        }
    }
}

/// A nonblocking endpoint backed by independent bounded D-Bus chunk pumps.
pub(crate) struct RemoteDuplex {
    inner: Arc<Inner>,
    tasks: Mutex<Vec<JoinHandle<()>>>,
}

impl RemoteDuplex {
    pub(crate) async fn open(
        proxy: Proxy<'static>,
        plugin: &str,
        stream: &str,
        schema_hash: &str,
        declaration: &DuplexStreamDecl,
        open: DuplexOpen,
    ) -> Result<Box<dyn BoundDuplexStream>, CallError> {
        let (control, subscribe) = match open {
            DuplexOpen::Subscribe(id) => (id, true),
            DuplexOpen::Claim(id) => (id, false),
        };
        let status: i32 = proxy
            .call("OpenDuplex", &(plugin, stream, schema_hash, control.to_string(), subscribe))
            .await
            .map_err(|error| CallError::Transport(format!("open duplex stream: {error}")))?;
        if status != 0 {
            return Err(CallError::Refused(format!(
                "bridge refused duplex stream with errno {status}"
            )));
        }
        let max_chunk = usize::try_from(declaration.max_chunk_bytes)
            .map_err(|_| CallError::Contract("duplex chunk limit exceeds usize".into()))?;
        let buffer_limit = usize::try_from(declaration.buffer_bytes)
            .map_err(|_| CallError::Contract("duplex buffer limit exceeds usize".into()))?;
        if max_chunk == 0 || buffer_limit < max_chunk {
            return Err(CallError::Contract(
                "invalid sealed duplex stream bounds".into(),
            ));
        }
        let inner = Arc::new(Inner {
            proxy,
            state: Mutex::new(State::default()),
            read_room: Notify::new(),
            write_data: Notify::new(),
            max_chunk,
            // Until the guest reads the notice, the pump cannot claim
            // further room on the subscription.
            buffer_limit: if subscribe { 1 } else { buffer_limit },
            handle: tokio::runtime::Handle::current(),
        });
        let tasks = vec![
            inner.handle.spawn(read_pump(inner.clone())),
            inner.handle.spawn(write_pump(inner.clone())),
            inner.handle.spawn(end_watcher(inner.clone())),
        ];
        Ok(Box::new(Self {
            inner,
            tasks: Mutex::new(tasks),
        }))
    }
}

async fn read_pump(inner: Arc<Inner>) {
    loop {
        let notified = inner.read_room.notified();
        let amount = {
            let state = inner.state.lock();
            if state.aborted || state.error.is_some() || state.read_eof {
                return;
            }
            inner
                .buffer_limit
                .saturating_sub(state.read.len())
                .min(inner.max_chunk)
        };
        if amount == 0 {
            notified.await;
            continue;
        }
        let response: Result<(i32, Vec<u8>, bool), _> = inner
            .proxy
            .call("ReadDuplex", &(amount as u64,))
            .await;
        let (errno, bytes, eof) = match response {
            Ok(response) => response,
            Err(_) => {
                inner.fail(libc::EPIPE);
                return;
            }
        };
        if errno != 0 {
            inner.fail(errno);
            return;
        }
        if bytes.len() > amount || (bytes.is_empty() && !eof) {
            inner.fail(libc::EPROTO);
            return;
        }
        let waiter = {
            let mut state = inner.state.lock();
            if state.aborted || state.error.is_some() {
                return;
            }
            state.read.extend(bytes);
            state.read_eof = eof;
            state.poll_waiter.take()
        };
        Inner::wake(waiter);
    }
}

async fn write_pump(inner: Arc<Inner>) {
    loop {
        let notified = inner.write_data.notified();
        let (bytes, shutdown) = {
            let state = inner.state.lock();
            if state.aborted || state.error.is_some() || state.write_closed {
                return;
            }
            let amount = state.write.len().min(inner.max_chunk);
            let bytes = state.write.iter().take(amount).copied().collect::<Vec<_>>();
            (bytes, amount == 0 && state.shutdown_requested)
        };
        if bytes.is_empty() && !shutdown {
            notified.await;
            continue;
        }
        if shutdown {
            let status: Result<i32, _> = inner.proxy.call("ShutdownDuplexWrite", &()).await;
            match status {
                Ok(0) => {
                    let waiter = {
                        let mut state = inner.state.lock();
                        state.write_closed = true;
                        state.poll_waiter.take()
                    };
                    Inner::wake(waiter);
                }
                Ok(errno) => inner.fail(errno),
                Err(_) => inner.fail(libc::EPIPE),
            }
            return;
        }
        let expected = bytes.len();
        let response: Result<(i32, u64), _> =
            inner.proxy.call("WriteDuplex", &(bytes,)).await;
        let (errno, written) = match response {
            Ok(response) => response,
            Err(_) => {
                inner.fail(libc::EIO);
                return;
            }
        };
        let written = usize::try_from(written).unwrap_or(usize::MAX);
        if errno != 0 || written == 0 || written > expected {
            inner.fail(if errno != 0 { errno } else { libc::EPROTO });
            return;
        }
        let waiter = {
            let mut state = inner.state.lock();
            if written > state.write.len() {
                drop(state);
                inner.fail(libc::EPROTO);
                return;
            }
            state.write.drain(..written);
            state.poll_waiter.take()
        };
        Inner::wake(waiter);
    }
}

async fn end_watcher(inner: Arc<Inner>) {
    let status: Result<i32, _> = inner.proxy.call("WaitDuplexEnd", &()).await;
    match status {
        Ok(0) => inner.fail(libc::ECONNRESET),
        Ok(errno) => inner.fail(errno),
        Err(_) => inner.fail(libc::EPIPE),
    }
}

impl BoundDuplexStream for RemoteDuplex {
    fn read_tls(
        &self,
        info: crate::mounted::NegotiatedTls,
        operation: uuid::Uuid,
    ) -> std::pin::Pin<Box<dyn std::future::Future<Output = Result<serde_json::Value, CallError>> + Send + '_>> {
        Box::pin(async move {
            self.authorize().map_err(|e| CallError::Refused(e.to_string()))?;
            // Use this stream's existing sender for the private attachment
            // and the standard PluginV1 method, preserving one operation id.
            let status: i32 = self.inner.proxy
                .call("BindDuplexTls", &(info.encode().to_vec(),)).await
                .map_err(|e| CallError::Transport(e.to_string()))?;
            if status != 0 {
                return Err(CallError::Refused("TLS carrier attachment refused".into()));
            }
            let result = crate::dispatch::plugin_call(
                self.inner.proxy.connection(), "tls", "get_connection",
                &serde_json::json!({}), &operation.to_string(),
            ).await?;
            self.authorize().map_err(|e| CallError::Refused(e.to_string()))?;
            Ok(result)
        })
    }

    fn confirmation_carrier(
        &self,
    ) -> std::pin::Pin<Box<dyn std::future::Future<Output = Result<crate::publication::CarrierRef, CallError>> + Send + '_>> {
        Box::pin(async move {
            self.authorize().map_err(|e| CallError::Refused(e.to_string()))?;
            let (status, token): (i32, String) = self.inner.proxy
                .call("IssueConfirmationRendezvous", &()).await
                .map_err(|e| CallError::Transport(e.to_string()))?;
            if status != 0 {
                return Err(CallError::Refused("confirmation carrier refused".into()));
            }
            let token = uuid::Uuid::parse_str(&token)
                .map_err(|_| CallError::Transport("invalid confirmation rendezvous".into()))?;
            Ok(crate::publication::CarrierRef::Rendezvous(token))
        })
    }

    fn decide_ui_proposal(
        &self,
        arguments: serde_json::Value,
        operation: uuid::Uuid,
    ) -> std::pin::Pin<Box<dyn std::future::Future<Output = Result<serde_json::Value, CallError>> + Send + '_>> {
        Box::pin(async move {
            self.authorize().map_err(|e| CallError::Refused(e.to_string()))?;
            // This stream's own sender: the bridge pairs the decision with
            // the connection it already holds for that sender.
            let result = crate::dispatch::plugin_call(
                self.inner.proxy.connection(), crate::mounted::proposal::PLUGIN,
                crate::mounted::proposal::DECIDE, &arguments, &operation.to_string(),
            ).await?;
            self.authorize().map_err(|e| CallError::Refused(e.to_string()))?;
            Ok(result)
        })
    }

    fn attach_provider(
        &self,
        method: String,
        arguments: serde_json::Value,
        operation: uuid::Uuid,
    ) -> std::pin::Pin<Box<dyn std::future::Future<Output = Result<serde_json::Value, CallError>> + Send + '_>> {
        Box::pin(async move {
            if !crate::mounted::provider::is_attachment(crate::mounted::provider::PLUGIN, &method) {
                return Err(CallError::Refused("not a provider attachment step".into()));
            }
            self.authorize().map_err(|e| CallError::Refused(e.to_string()))?;
            // This stream's own sender: the bridge pairs the step with the
            // connection it already holds for that sender.
            let result = crate::dispatch::plugin_call(
                self.inner.proxy.connection(), crate::mounted::provider::PLUGIN,
                &method, &arguments, &operation.to_string(),
            ).await?;
            self.authorize().map_err(|e| CallError::Refused(e.to_string()))?;
            Ok(result)
        })
    }

    fn authorize(&self) -> io::Result<()> {
        match self.inner.errno() {
            Some(errno) => Err(io::Error::from_raw_os_error(errno)),
            None => Ok(()),
        }
    }

    fn read(&self, output: &mut [u8]) -> io::Result<usize> {
        if output.is_empty() {
            return Ok(0);
        }
        let (result, room) = {
            let mut state = self.inner.state.lock();
            if state.aborted {
                return Err(io::Error::from_raw_os_error(libc::ECONNABORTED));
            }
            if let Some(errno) = state.error {
                return Err(io::Error::from_raw_os_error(errno));
            }
            let amount = output.len().min(state.read.len()).min(self.inner.max_chunk);
            if amount == 0 {
                if state.read_eof {
                    return Ok(0);
                }
                return Err(io::Error::from(io::ErrorKind::WouldBlock));
            }
            for byte in output.iter_mut().take(amount) {
                *byte = state.read.pop_front().expect("bounded read length");
            }
            (amount, true)
        };
        if room {
            self.inner.read_room.notify_one();
        }
        Ok(result)
    }

    fn write(&self, input: &[u8]) -> io::Result<usize> {
        if input.is_empty() {
            return Ok(0);
        }
        let written = {
            let mut state = self.inner.state.lock();
            if state.aborted {
                return Err(io::Error::from_raw_os_error(libc::ECONNABORTED));
            }
            if let Some(errno) = state.error {
                return Err(io::Error::from_raw_os_error(errno));
            }
            if state.shutdown_requested || state.write_closed {
                return Err(io::Error::from(io::ErrorKind::BrokenPipe));
            }
            let room = self.inner.buffer_limit.saturating_sub(state.write.len());
            let amount = room.min(input.len()).min(self.inner.max_chunk);
            if amount == 0 {
                return Err(io::Error::from(io::ErrorKind::WouldBlock));
            }
            state.write.extend(&input[..amount]);
            amount
        };
        self.inner.write_data.notify_one();
        Ok(written)
    }

    fn shutdown_write(&self) -> io::Result<()> {
        {
            let mut state = self.inner.state.lock();
            if state.aborted {
                return Err(io::Error::from_raw_os_error(libc::ECONNABORTED));
            }
            if let Some(errno) = state.error {
                return Err(io::Error::from_raw_os_error(errno));
            }
            if state.write_closed {
                return Ok(());
            }
            state.shutdown_requested = true;
        }
        self.inner.write_data.notify_one();
        Err(io::Error::from(io::ErrorKind::WouldBlock))
    }

    fn abort(&self) {
        self.inner.begin_abort();
    }

    fn poll(
        &self,
        events: u32,
        handle: Option<fuser::PollHandle>,
    ) -> io::Result<u32> {
        let ready = {
            let mut state = self.inner.state.lock();
            let mut ready = 0;
            if state.aborted || state.error.is_some() {
                ready |= (libc::POLLERR | libc::POLLHUP) as u32;
            } else {
                if events & (libc::POLLIN | libc::POLLPRI) as u32 != 0
                    && (!state.read.is_empty() || state.read_eof)
                {
                    ready |= libc::POLLIN as u32;
                    if state.read_eof && state.read.is_empty() {
                        ready |= libc::POLLHUP as u32;
                    }
                }
                if events & libc::POLLOUT as u32 != 0
                    && ((state.shutdown_requested && state.write_closed)
                        || (!state.shutdown_requested
                            && state.write.len() < self.inner.buffer_limit))
                {
                    ready |= libc::POLLOUT as u32;
                }
            }
            // Edge-triggered epoll (Tokio's AsyncFd) asks for POLLIN|POLLOUT
            // together. Keep the scheduled kernel waiter even when some event
            // is already ready, or a later read-buffer fill or write drain
            // produces no edge and the reader stalls. The kernel handle is
            // per open file, so a replaced handle needs no separate wake.
            if let Some(handle) = handle {
                state.poll_waiter = Some(handle);
            }
            ready
        };
        Ok(ready)
    }
}

impl Drop for RemoteDuplex {
    fn drop(&mut self) {
        let graceful = {
            let state = self.inner.state.lock();
            state.read_eof && state.write_closed && state.error.is_none()
        };
        for task in self.tasks.lock().drain(..) {
            task.abort();
        }
        if !graceful {
            self.inner.begin_abort();
        }
    }
}
