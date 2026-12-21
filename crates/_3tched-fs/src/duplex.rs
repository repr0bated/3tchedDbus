//! Async client for one schema-declared duplex stream projected by 3tchedFS.

use std::fs::File;
use std::io;
use std::os::fd::AsRawFd;
use std::pin::Pin;
use std::sync::{Arc, Weak};
use std::task::{Context, Poll, ready};

use tokio::io::unix::AsyncFd;
use tokio::io::{AsyncRead, AsyncWrite, ReadBuf};

/// Linux `_IO('3', 0x44)`: close only the descriptor's write half.
pub const SHUT_WR_IOCTL: u32 = ((b'3' as u32) << 8) | 0x44;
/// Linux `_IO('3', 0x45)`: abort both halves and wake every pending operation.
pub const ABORT_IOCTL: u32 = ((b'3' as u32) << 8) | 0x45;

/// The sealed schema does not declare this duplex stream on the mounted view.
#[derive(Debug, thiserror::Error)]
#[error("mounted duplex stream {plugin}/{stream} is unsupported")]
pub struct Unsupported {
    pub plugin: String,
    pub stream: String,
}

/// One accepted, non-seekable 3tchedFS byte stream.
pub struct Duplex {
    file: Arc<AsyncFd<File>>,
    max_chunk_bytes: usize,
    write_shutdown: bool,
}

impl Duplex {
    pub(crate) fn new(file: File, max_chunk_bytes: u64) -> io::Result<Self> {
        let max_chunk_bytes = usize::try_from(max_chunk_bytes)
            .map_err(|_| io::Error::new(io::ErrorKind::InvalidInput, "duplex chunk limit exceeds usize"))?;
        if max_chunk_bytes == 0 {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "duplex chunk limit is zero",
            ));
        }
        // SAFETY: F_GETFL only inspects the open file description.
        let flags = unsafe { libc::fcntl(file.as_raw_fd(), libc::F_GETFL) };
        if flags < 0 {
            return Err(io::Error::last_os_error());
        }
        if flags & libc::O_NONBLOCK == 0 {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "duplex descriptor is not nonblocking",
            ));
        }
        Ok(Self {
            file: Arc::new(AsyncFd::new(file)?),
            max_chunk_bytes,
            write_shutdown: false,
        })
    }

    /// The HTTP service may outlive its stream. Never keep it open on behalf
    /// of an extension, and never cache a numeric fd that the OS can reuse.
    pub(crate) fn description(&self) -> Weak<AsyncFd<File>> {
        Arc::downgrade(&self.file)
    }

    /// Block until the host pushes one browser-carrier notice on this already
    /// open stream. The open itself does not wait for a connection.
    pub fn wait_push(&self) -> io::Result<()> {
        let fd = self.file.get_ref().as_raw_fd();
        loop {
            let mut byte = [0u8; 1];
            match Self::read_fd(fd, &mut byte) {
                Ok(0) => {
                    return Err(io::Error::new(
                        io::ErrorKind::UnexpectedEof,
                        "browser carrier closed",
                    ));
                }
                Ok(_) => return Ok(()),
                Err(error) if error.kind() == io::ErrorKind::WouldBlock => {
                    let mut pollfd = libc::pollfd {
                        fd,
                        events: libc::POLLIN,
                        revents: 0,
                    };
                    // SAFETY: pollfd is initialized and fd stays owned by self.file.
                    let result = unsafe { libc::poll(&mut pollfd, 1, -1) };
                    if result < 0 {
                        let error = io::Error::last_os_error();
                        if error.kind() != io::ErrorKind::Interrupted {
                            return Err(error);
                        }
                    }
                }
                Err(error) => return Err(error),
            }
        }
    }

    fn ioctl(fd: i32, command: u32) -> io::Result<()> {
        // SAFETY: command has no argument and fd remains owned by `self.file`.
        let result = unsafe { libc::ioctl(fd, command as libc::c_ulong) };
        if result == 0 {
            Ok(())
        } else {
            Err(io::Error::last_os_error())
        }
    }

    fn read_fd(fd: i32, bytes: &mut [u8]) -> io::Result<usize> {
        loop {
            // SAFETY: bytes is writable for its full length and fd is open.
            let result = unsafe { libc::read(fd, bytes.as_mut_ptr().cast(), bytes.len()) };
            if result >= 0 {
                return Ok(result as usize);
            }
            let error = io::Error::last_os_error();
            if error.kind() != io::ErrorKind::Interrupted {
                return Err(error);
            }
        }
    }

    fn write_fd(fd: i32, bytes: &[u8]) -> io::Result<usize> {
        loop {
            // SAFETY: bytes is readable for its full length and fd is open.
            let result = unsafe { libc::write(fd, bytes.as_ptr().cast(), bytes.len()) };
            if result >= 0 {
                return Ok(result as usize);
            }
            let error = io::Error::last_os_error();
            if error.kind() != io::ErrorKind::Interrupted {
                return Err(error);
            }
        }
    }
}

impl AsyncRead for Duplex {
    fn poll_read(
        self: Pin<&mut Self>,
        context: &mut Context<'_>,
        buffer: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        let this = self.get_mut();
        if buffer.remaining() == 0 {
            return Poll::Ready(Ok(()));
        }
        loop {
            let amount = buffer.remaining().min(this.max_chunk_bytes);
            let result = {
                let mut readiness = ready!(this.file.poll_read_ready(context))?;
                let bytes = buffer.initialize_unfilled_to(amount);
                readiness.try_io(|file| Self::read_fd(file.get_ref().as_raw_fd(), bytes))
            };
            match result {
                Ok(Ok(read)) => {
                    buffer.advance(read);
                    return Poll::Ready(Ok(()));
                }
                Ok(Err(error)) => return Poll::Ready(Err(error)),
                Err(_would_block) => continue,
            }
        }
    }
}

impl AsyncWrite for Duplex {
    fn poll_write(
        self: Pin<&mut Self>,
        context: &mut Context<'_>,
        bytes: &[u8],
    ) -> Poll<io::Result<usize>> {
        let this = self.get_mut();
        if this.write_shutdown {
            return Poll::Ready(Err(io::Error::new(
                io::ErrorKind::BrokenPipe,
                "duplex write half is closed",
            )));
        }
        if bytes.is_empty() {
            return Poll::Ready(Ok(0));
        }
        loop {
            let bytes = &bytes[..bytes.len().min(this.max_chunk_bytes)];
            let result = {
                let mut readiness = ready!(this.file.poll_write_ready(context))?;
                readiness.try_io(|file| Self::write_fd(file.get_ref().as_raw_fd(), bytes))
            };
            match result {
                Ok(result) => return Poll::Ready(result),
                Err(_would_block) => continue,
            }
        }
    }

    fn poll_flush(self: Pin<&mut Self>, _context: &mut Context<'_>) -> Poll<io::Result<()>> {
        Poll::Ready(Ok(()))
    }

    fn poll_shutdown(
        self: Pin<&mut Self>,
        context: &mut Context<'_>,
    ) -> Poll<io::Result<()>> {
        let this = self.get_mut();
        if this.write_shutdown {
            return Poll::Ready(Ok(()));
        }
        loop {
            let result = {
                let mut readiness = ready!(this.file.poll_write_ready(context))?;
                readiness.try_io(|file| {
                    Self::ioctl(file.get_ref().as_raw_fd(), SHUT_WR_IOCTL)
                })
            };
            match result {
                Ok(Ok(())) => {
                    this.write_shutdown = true;
                    return Poll::Ready(Ok(()));
                }
                Ok(Err(error)) => return Poll::Ready(Err(error)),
                Err(_would_block) => continue,
            }
        }
    }
}

impl Drop for Duplex {
    fn drop(&mut self) {
        if !self.write_shutdown {
            let _ = Self::ioctl(self.file.get_ref().as_raw_fd(), ABORT_IOCTL);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::os::fd::OwnedFd;
    use std::os::unix::net::UnixStream;

    #[tokio::test]
    async fn carrier_reference_is_per_stream_and_cannot_keep_a_closed_stream_alive() {
        let (one, _peer) = UnixStream::pair().unwrap();
        let (two, _other_peer) = UnixStream::pair().unwrap();
        one.set_nonblocking(true).unwrap();
        two.set_nonblocking(true).unwrap();
        let one = Duplex::new(File::from(OwnedFd::from(one)), 100).unwrap();
        let two = Duplex::new(File::from(OwnedFd::from(two)), 100).unwrap();
        let first = one.description();
        let second = two.description();
        assert_eq!(
            first.upgrade().unwrap().get_ref().as_raw_fd(),
            one.file.get_ref().as_raw_fd()
        );
        assert!(!first.ptr_eq(&second));
        drop(one);
        assert!(first.upgrade().is_none());
        assert!(second.upgrade().is_some());
    }
}
