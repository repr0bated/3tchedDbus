//! Edge-triggered desktop revocation, armed before the final admission read.
//! File events are only invalidations; authorization always comes from the
//! runtime's current pinned seal, protected grants and verified caller.

use std::{
    ffi::{CString, OsString},
    io,
    os::{fd::{AsRawFd, FromRawFd, OwnedFd}, unix::ffi::OsStrExt},
    path::{Path, PathBuf},
    time::Duration,
};

use anyhow::{Context as _, Result, ensure};
use op_plugins::state_plugins::browser_desktop::PLUGIN_NAME;
use tokio::{io::unix::AsyncFd, sync::{broadcast, watch}};

use crate::{
    core::{StateNotice, StateScope},
    runtime::{Runtime, VerifiedCaller},
    runtime_fuse::DesktopBinding,
};

struct Files {
    events: AsyncFd<OwnedFd>,
    watches: Vec<(i32, Option<OsString>)>,
}

impl Files {
    fn new() -> Result<Self> {
        // SAFETY: flags only. The returned descriptor has one owning handle.
        let fd = unsafe { libc::inotify_init1(libc::IN_NONBLOCK | libc::IN_CLOEXEC) };
        if fd < 0 { return Err(io::Error::last_os_error().into()); }
        let events = AsyncFd::new(unsafe { OwnedFd::from_raw_fd(fd) })?;
        Ok(Self { events, watches: Vec::new() })
    }

    fn file(&mut self, path: &Path) -> Result<()> {
        self.watch(
            path.parent().context("missing authority directory")?,
            Some(path.file_name().context("missing authority filename")?.to_owned()),
        )
    }

    fn watch(&mut self, dir: &Path, file: Option<OsString>) -> Result<()> {
        let path = CString::new(dir.as_os_str().as_bytes())?;
        let mask = libc::IN_ONLYDIR | libc::IN_DONT_FOLLOW | libc::IN_MOVED_TO
            | libc::IN_MOVED_FROM | libc::IN_MODIFY | libc::IN_CREATE | libc::IN_DELETE
            | libc::IN_ATTRIB | libc::IN_CLOSE_WRITE | libc::IN_DELETE_SELF | libc::IN_MOVE_SELF;
        // SAFETY: the NUL-terminated path and the descriptor live through this call.
        let wd = unsafe { libc::inotify_add_watch(self.events.as_raw_fd(), path.as_ptr(), mask) };
        if wd < 0 { return Err(io::Error::last_os_error().into()); }
        self.watches.push((wd, file));
        Ok(())
    }

    /// Bound a drain even under an event flood. Overflow, lost reservations
    /// and malformed records are fatal, not an invitation to trust old grants.
    fn drain(&self) -> Result<bool> {
        let mut changed = false;
        let mut bytes = [0u8; 4096];
        for _ in 0..16 {
            // SAFETY: this buffer is writable for exactly the requested length.
            let n = unsafe { libc::read(self.events.as_raw_fd(), bytes.as_mut_ptr().cast(), bytes.len()) };
            if n < 0 {
                let error = io::Error::last_os_error();
                if error.kind() == io::ErrorKind::WouldBlock { return Ok(changed); }
                return Err(error.into());
            }
            ensure!(n > 0, "authority watch ended");
            let mut input = &bytes[..n as usize];
            while !input.is_empty() {
                let header = size_of::<libc::inotify_event>();
                ensure!(input.len() >= header, "truncated authority event");
                // SAFETY: size was checked, and the byte buffer has no alignment guarantee.
                let event = unsafe { input.as_ptr().cast::<libc::inotify_event>().read_unaligned() };
                let end = header + event.len as usize;
                ensure!(end <= input.len() && event.mask & (libc::IN_IGNORED | libc::IN_Q_OVERFLOW
                    | libc::IN_UNMOUNT | libc::IN_DELETE_SELF | libc::IN_MOVE_SELF) == 0,
                    "authority watch lost");
                let name = input[header..end].split(|b| *b == 0).next().unwrap_or_default();
                changed |= self.watches.iter().any(|(wd, file)| {
                    *wd == event.wd && (name.is_empty() || file.as_ref().is_none_or(|f| f.as_bytes() == name))
                });
                input = &input[end..];
            }
        }
        anyhow::bail!("authority watch backlog exceeded")
    }

    async fn changed(&self) -> Result<()> {
        loop {
            let mut ready = self.events.readable().await?;
            ready.clear_ready();
            if self.drain()? { return Ok(()); }
        }
    }
}

fn invalidates(notice: &StateNotice, scope: &StateScope) -> bool {
    notice.state_committed && (matches!(notice.plugin_id.as_str(), "identity_sled" | "human_principal" | "incus")
        || (notice.plugin_id == PLUGIN_NAME && &notice.scope == scope))
}

pub(crate) struct Authority {
    files: Files,
    process: AsyncFd<OwnedFd>,
    scope: StateScope,
    notices: broadcast::Receiver<StateNotice>,
    revoked: watch::Receiver<bool>,
    expires: i64,
}

impl Authority {
    pub(crate) fn arm(
        runtime: &Runtime,
        caller: &VerifiedCaller,
        binding: &DesktopBinding,
        revoked: watch::Receiver<bool>,
    ) -> Result<Self> {
        let notices = runtime.core().subscribe_commits();
        let mut files = Files::new()?;
        let grants = std::env::var_os("OP_GRANTS_PATH")
            .map(PathBuf::from)
            .unwrap_or_else(|| "/dev/shm/opdbus/capability-grants.json".into());
        files.file(&grants)?;
        files.file(Path::new(&op_core::projection_shm::credential_projection_file_path("identity_sled")))?;
        files.watch(runtime.catalog_dir(), None)?;
        // Pin before the final namespace/UUID/start-tick check. PID reuse
        // cannot make this descriptor follow another instance.
        let pid = binding.init_pid();
        ensure!(pid > 0, "desktop owner is missing");
        // SAFETY: pidfd_open accepts scalar arguments and returns a fresh fd.
        let fd = unsafe { libc::syscall(libc::SYS_pidfd_open, pid, 0) };
        if fd < 0 { return Err(io::Error::last_os_error().into()); }
        let process = AsyncFd::new(unsafe { OwnedFd::from_raw_fd(fd as i32) })?;
        let expiry = caller.claims().expires_at;
        let expires = if expiry == 0 { binding.expires_at() } else { binding.expires_at().min(expiry) };
        Ok(Self { files, process, scope: caller.private_scope(), notices, revoked, expires })
    }

    /// Sample already queued changes at the decision boundary even if the
    /// executor hasn't delivered a readiness wake yet.
    pub(crate) fn dirty(&mut self) -> Result<bool> {
        ensure!(self.expires > chrono::Utc::now().timestamp()
            && self.revoked.has_changed().is_ok() && !*self.revoked.borrow(), "desktop lease ended");
        let mut pid = libc::pollfd { fd: self.process.as_raw_fd(), events: libc::POLLIN, revents: 0 };
        // SAFETY: one initialized pollfd, holding the underlying process fd.
        ensure!(unsafe { libc::poll(&mut pid, 1, 0) } == 0, "desktop process ended");
        let mut dirty = self.files.drain()?;
        for _ in 0..crate::core::COMMIT_NOTICE_CAPACITY {
            match self.notices.try_recv() {
                Ok(notice) => dirty |= invalidates(&notice, &self.scope),
                Err(broadcast::error::TryRecvError::Empty) => return Ok(dirty),
                Err(_) => anyhow::bail!("desktop publication watch lost"),
            }
        }
        anyhow::bail!("desktop publication backlog exceeded")
    }

    pub(crate) async fn changed(&mut self) -> Result<()> {
        let wait = async {
            if self.expires == i64::MAX {
                return std::future::pending::<()>().await;
            }
            let millis = self.expires.saturating_mul(1000)
                .saturating_sub(chrono::Utc::now().timestamp_millis()).max(0);
            tokio::time::sleep(Duration::from_millis(millis as u64)).await;
        };
        tokio::pin!(wait);
        loop {
            tokio::select! {
                biased;
                _ = self.revoked.changed() => anyhow::bail!("desktop claim revoked"),
                _ = self.process.readable() => anyhow::bail!("desktop process ended"),
                _ = &mut wait => anyhow::bail!("desktop lease expired"),
                result = self.files.changed() => return result,
                notice = self.notices.recv() => {
                    if invalidates(&notice?, &self.scope) { return Ok(()); }
                }
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn watches_parent_across_replacements_and_fails_on_lost_watch() {
        let root = tempfile::tempdir().unwrap();
        let parent = root.path().join("protected");
        std::fs::create_dir(&parent).unwrap();
        let policy = parent.join("grants");
        std::fs::write(&policy, b"old").unwrap();
        let mut watch = Files::new().unwrap();
        watch.file(&policy).unwrap();
        std::fs::write(parent.join("unrelated"), b"not policy").unwrap();
        assert!(!watch.drain().unwrap());
        for update in [b"first", b"again"] {
            let next = parent.join("new");
            std::fs::write(&next, update).unwrap();
            std::fs::rename(next, &policy).unwrap();
            tokio::time::timeout(Duration::from_secs(1), watch.changed()).await.unwrap().unwrap();
            assert!(!watch.drain().unwrap());
        }
        std::fs::rename(parent, root.path().join("lost")).unwrap();
        assert!(watch.drain().is_err());
    }

    #[test]
    fn notice_requires_exact_scope_except_system_authorities() {
        let own = StateScope::Private { principal_id: "person".into(), session_id: "one".into() };
        let mut event = StateNotice { scope: own.clone(), plugin_id: PLUGIN_NAME.into(), event_id: 1, state_committed: true };
        assert!(invalidates(&event, &own));
        event.scope = StateScope::Private { principal_id: "person".into(), session_id: "another".into() };
        assert!(!invalidates(&event, &own));
        event.plugin_id = "human_principal".into();
        assert!(invalidates(&event, &own));
        event.plugin_id = "chat_sdk".into();
        assert!(!invalidates(&event, &own));
    }
}
