//! Input for one verified Xorg attachment. Never resolve a display or open a
//! device here: use the same authenticated client, root and guard as capture.

use std::{borrow::Cow, os::fd::AsRawFd, time::Duration};

use _3tched_fs::mounted::{DesktopCommand, DesktopDecision, DesktopPhase, DesktopRight};
use anyhow::{Context, Result, bail, ensure};
use nix::sys::socket::{MsgFlags, recv, send};
use x11rb_protocol::protocol::{xproto, xtest};

use super::{NativeCapture, ScreenCapture, ScreenFrame, XConnection, XError, active};
use crate::desktop_wire::{Event, Held, Wheel};

pub(crate) enum ControlReply {
    None,
    Presented,
    Focus { accepted: bool, focus: u32 },
    ViewOnly,
}

// Physical USB keyboard-page usages to the Linux evdev codes used by
// Gnoppix's Xorg, not keysyms or text. The guest XKB layout handles modifiers.
fn keycode(usage: u8) -> Result<u8> {
    let code = match usage {
        0x04..=0x1d => [30, 48, 46, 32, 18, 33, 34, 35, 23, 36, 37, 38, 50,
            49, 24, 25, 16, 19, 31, 20, 22, 47, 17, 45, 21, 44][usize::from(usage - 4)],
        0x1e..=0x27 => usage - 0x1e + 2,
        0x28 => 28,
        0x2a..=0x31 => [14, 15, 57, 12, 13, 26, 27, 43][usize::from(usage - 0x2a)],
        0x33..=0x39 => [39, 40, 41, 51, 52, 53, 58][usize::from(usage - 0x33)],
        0x3a..=0x43 => usage - 0x3a + 59,
        0x44..=0x45 => usage - 0x44 + 87,
        0x49..=0x64 => [110, 102, 104, 111, 107, 109, 106, 105, 108, 103,
            69, 98, 55, 74, 78, 96, 79, 80, 81, 75, 76, 77, 71, 72, 73, 82, 83, 86]
            [usize::from(usage - 0x49)],
        0xe0..=0xe7 => [29, 42, 56, 125, 97, 54, 100, 126][usize::from(usage - 0xe0)],
        _ => bail!("unsupported desktop key"),
    };
    Ok(code + 8)
}

pub(super) struct Input {
    keyboard: bool,
    opcode: Option<u8>,
    rejected: bool,
    view_only: bool,
    epoch: u32,
    sequence: u32,
    pending: u32,
    presented: u32,
    focus: Option<u32>,
    held: Held,
    // Actual writes, including transient wheel presses. Buttons use 1..=7,
    // disjoint from X11 keycodes. Never infer cleanup from a planned batch.
    pressed: [bool; 256],
}

impl Input {
    pub(super) fn new(min: u8, max: u8) -> Self {
        Self {
            keyboard: min <= 10 && max >= 134, opcode: None, rejected: false, view_only: false,
            epoch: 0, sequence: 0, pending: 0, presented: 0, focus: None,
            held: Held::default(), pressed: [false; 256],
        }
    }

    pub(super) fn rejected(&mut self, header: &[u8; 32]) -> bool {
        if self.opcode == Some(header[10])
            && u16::from_ne_bytes([header[8], header[9]]) == u16::from(xtest::FAKE_INPUT_REQUEST)
        {
            self.rejected = true;
            return true;
        }
        false
    }
}

impl XConnection {
    // Each XTEST request is 36 bytes. Commit the write and its release obligation
    // without an await in between. A reply fence after each wire event keeps the
    // socket bounded, with space for cleanup even when the IPC writer is stalled.
    fn fake(&mut self, request: xtest::FakeInputRequest) -> Result<()> {
        let opcode = self.input.opcode.context("XTEST not available")?;
        let ([bytes], _) = request.serialize(opcode);
        let n = send(self.socket.as_raw_fd(), &bytes, MsgFlags::MSG_DONTWAIT | MsgFlags::MSG_NOSIGNAL)?;
        ensure!(n == bytes.len(), "incomplete native input write");
        self.sequence = self.sequence.wrapping_add(1);
        if request.type_ != xproto::MOTION_NOTIFY_EVENT {
            self.input.pressed[usize::from(request.detail)] = matches!(request.type_,
                xproto::BUTTON_PRESS_EVENT | xproto::KEY_PRESS_EVENT);
        }
        Ok(())
    }

    pub(super) fn release_input(&mut self) -> Result<()> {
        self.input.focus = None;
        self.input.held = Held::default();
        for detail in 1..=u8::MAX {
            if self.input.pressed[usize::from(detail)] {
                self.fake(xtest::FakeInputRequest {
                    type_: if detail <= 7 { xproto::BUTTON_RELEASE_EVENT } else { xproto::KEY_RELEASE_EVENT },
                    detail, ..Default::default()
                })?;
            }
        }
        Ok(())
    }

    fn withdraw(&mut self) -> Result<ControlReply> {
        self.release_input()?;
        if std::mem::replace(&mut self.input.view_only, true) {
            Ok(ControlReply::None)
        } else {
            Ok(ControlReply::ViewOnly)
        }
    }
}

impl Drop for XConnection {
    fn drop(&mut self) {
        // Cancellation drops the monitor's future, not just the IPC reader.
        // Releases need neither a live grant nor a working async runtime.
        let _ = self.release_input();
    }
}

impl ScreenCapture {
    pub(crate) async fn begin_control(&mut self) -> Result<ControlReply> {
        let native = self.native()?;
        let status = native.authority.guard.status()?;
        active(status)?;
        let x = &mut native.connection;
        if status.phase != DesktopPhase::ActiveControl || !x.input.keyboard {
            return x.withdraw();
        }
        // XTEST has no event base; unlike DAMAGE/XFIXES its first_event can be zero.
        let extension = match x.fixed(0, xproto::QueryExtensionRequest { name: Cow::Borrowed(b"XTEST") }).await {
            Ok(reply) => reply,
            Err(error) if error.downcast_ref::<XError>().is_some_and(|e| e.major == xproto::QUERY_EXTENSION_REQUEST) => {
                return x.withdraw();
            }
            Err(error) => return Err(error),
        };
        if !extension.present || extension.major_opcode < 128 { return x.withdraw(); }
        let opcode = extension.major_opcode;
        match x.fixed(opcode, xtest::GetVersionRequest { major_version: 2, minor_version: 2 }).await {
            Ok(version) if version.major_version == 2 => x.input.opcode = Some(opcode),
            Ok(_) => return x.withdraw(),
            Err(error) if error.downcast_ref::<XError>().is_some_and(|e| e.major == opcode) => return x.withdraw(),
            Err(error) => return Err(error),
        }
        Ok(ControlReply::None)
    }

    pub(crate) fn withdraw_control(&mut self) -> Result<ControlReply> {
        self.native()?.connection.withdraw()
    }

    // A held drag must not survive a resize just because the viewer has
    // exhausted its credit. Peek only: cancelling this wait cannot consume
    // part of an X11 event that belongs to the next reply fence.
    pub(crate) async fn focused_event(&self) -> Result<()> {
        let Ok(native) = &self.0 else { bail!("missing native screen") };
        let x = &native.connection;
        if x.input.focus.is_none() { return std::future::pending().await; }
        let count = x.socket.async_io(tokio::io::Interest::READABLE, || {
            recv(x.socket.as_raw_fd(), &mut [0], MsgFlags::MSG_DONTWAIT | MsgFlags::MSG_PEEK)
                .map_err(|error| std::io::Error::from_raw_os_error(error as i32))
        }).await?;
        ensure!(count == 1, "native screen closed");
        Ok(())
    }

    pub(crate) async fn check_output(&mut self) -> Result<ControlReply> {
        let native = self.native()?;
        native.geometry_current().await?;
        if native.connection.input.rejected { return native.connection.withdraw(); }
        Ok(ControlReply::None)
    }

    pub(crate) fn frame_sent(&mut self, frame: &ScreenFrame) -> Result<()> {
        let x = &mut self.native()?.connection;
        ensure!(x.input.pending == 0, "unpresented guest frame");
        if frame.full {
            x.release_input()?;
            x.input.epoch = x.input.epoch.checked_add(1).context("guest epoch exhausted")?;
            x.input.presented = 0;
        }
        x.input.pending = x.input.presented.checked_add(1).context("guest frame exhausted")?;
        Ok(())
    }

    pub(crate) async fn control(&mut self, record: &[u8], delivered: bool) -> Result<ControlReply> {
        // The door forwards only presentation, focus and input records. Credits
        // and pongs account for gaps; duplicates and reordering are never valid.
        ensure!(record.len() >= 12, "truncated guest control");
        let kind = u16::from_be_bytes(record[..2].try_into()?);
        let epoch = u32::from_be_bytes(record[2..6].try_into()?);
        let sequence = u32::from_be_bytes(record[6..10].try_into()?);
        let body = &record[12..];
        let native = self.native()?;
        let input = &mut native.connection.input;
        ensure!(usize::from(u16::from_be_bytes(record[10..12].try_into()?)) == body.len()
            && sequence > input.sequence && epoch <= input.epoch, "invalid guest control order");
        input.sequence = sequence;
        let word = |bytes: &[u8]| u32::from_be_bytes([bytes[0], bytes[1], bytes[2], bytes[3]]);
        if kind == 0x105 && body.len() == 4 {
            let focus = word(body);
            if epoch == input.epoch && input.focus == Some(focus) {
                native.connection.release_input()?;
            }
            return Ok(ControlReply::Focus { accepted: false, focus });
        }
        // A geometry change can overtake already validated old-epoch input.
        if epoch != input.epoch { return Ok(ControlReply::None); }
        if kind == 0x102 && body.len() == 4 {
            ensure!(delivered && input.pending != 0 && word(body) == input.pending, "unmatched guest presentation");
            input.presented = std::mem::take(&mut input.pending);
            return Ok(ControlReply::Presented);
        }
        if input.view_only || native.connection.configured { return Ok(ControlReply::None); }
        ensure!(input.presented != 0, "guest image not presented");
        let events = match (kind, body.len()) {
            (0x104, 4) if word(body) == input.presented && input.focus.is_none() => None,
            (0x106, 9..) if input.focus == Some(word(body)) && word(&body[4..]) == input.presented => {
                let image = native.previous.as_ref().context("missing guest image")?;
                Some(input.held.batch(&body[8..], image.width, image.height)?)
            }
            _ => bail!("invalid guest control"),
        };
        let revision = native.base_revision.context("missing input revision")?;
        if !native.authorized_input(revision).await? { return native.connection.withdraw(); }
        if !native.geometry_current().await? { return Ok(ControlReply::None); }
        if native.connection.input.rejected { return native.connection.withdraw(); }
        match events {
            None => {
                native.connection.input.focus = Some(sequence);
                Ok(ControlReply::Focus { accepted: true, focus: sequence })
            }
            Some(events) => {
                for (index, &event) in events.as_slice().iter().enumerate() {
                    // The initial decision covers only the first event.
                    if index != 0 && !native.authorized_input(revision).await? {
                        return native.connection.withdraw();
                    }
                    if !native.inject(event, revision)? { return native.connection.withdraw(); }
                    // Fence void requests, including denials, before accepting
                    // more input. A resize also invalidates the focused frame.
                    let current = native.geometry_current().await?;
                    if native.connection.input.rejected { return native.connection.withdraw(); }
                    if !current { break; }
                }
                Ok(ControlReply::None)
            }
        }
    }
}

impl NativeCapture {
    async fn geometry_current(&mut self) -> Result<bool> {
        let x = &mut self.connection;
        let geometry = x.fixed(0, xproto::GetGeometryRequest { drawable: self.root }).await?;
        ensure!(geometry.root == self.root && geometry.depth == self.format.depth, "guest root changed");
        if x.configured || !self.previous.as_ref().is_some_and(|image| {
            (geometry.width, geometry.height) == (image.width, image.height)
        }) {
            x.configured = true;
            x.release_input()?;
            return Ok(false);
        }
        Ok(true)
    }

    async fn authorized_input(&self, revision: u64) -> Result<bool> {
        let guard = &self.authority.guard;
        // The shared guard has one decision slot. Only contention with the
        // door's Deliver may be retried, never a denial or an input effect.
        let deadline = tokio::time::Instant::now() + Duration::from_millis(100);
        loop {
            let decision = super::super::guard_worker(guard, move |worker| {
                Ok(worker.request(DesktopCommand::Check(DesktopRight::Input, revision))?)
            }).await?;
            match decision {
                DesktopDecision::Allowed => {
                    let status = guard.status()?;
                    return Ok(active(status)? == revision && status.phase == DesktopPhase::ActiveControl);
                }
                DesktopDecision::Busy if tokio::time::Instant::now() < deadline => {
                    tokio::time::sleep(Duration::from_millis(1)).await;
                }
                _ => return Ok(false),
            }
        }
    }

    fn inject(&mut self, event: Event, revision: u64) -> Result<bool> {
        let root = self.root;
        let guard = &self.authority.guard;
        let x11 = &mut self.connection;
        let mut emit = |type_, detail, x: u16, y: u16| -> Result<bool> {
            let status = guard.status()?;
            if active(status)? != revision || status.phase != DesktopPhase::ActiveControl
                || x11.input.focus.is_none() || x11.input.rejected
            {
                return Ok(false);
            }
            x11.fake(xtest::FakeInputRequest {
                type_, detail, root, root_x: x as i16, root_y: y as i16, ..Default::default()
            })?;
            Ok(true)
        };
        match event {
            Event::Move { x, y } => emit(xproto::MOTION_NOTIFY_EVENT, 0, x, y),
            Event::Key { down, usage } => {
                let kind = if down { xproto::KEY_PRESS_EVENT } else { xproto::KEY_RELEASE_EVENT };
                emit(kind, keycode(usage)?, 0, 0)
            }
            Event::Button { down, button, x, y } => {
                let kind = if down { xproto::BUTTON_PRESS_EVENT } else { xproto::BUTTON_RELEASE_EVENT };
                Ok(emit(xproto::MOTION_NOTIFY_EVENT, 0, x, y)? && emit(kind, button, 0, 0)?)
            }
            Event::Wheel { direction, steps, x, y } => {
                let button = match direction {
                    Wheel::Up => 4, Wheel::Down => 5, Wheel::Left => 6, Wheel::Right => 7,
                };
                if !emit(xproto::MOTION_NOTIFY_EVENT, 0, x, y)? { return Ok(false); }
                for _ in 0..steps {
                    if !emit(xproto::BUTTON_PRESS_EVENT, button, 0, 0)?
                        || !emit(xproto::BUTTON_RELEASE_EVENT, button, 0, 0)?
                    {
                        return Ok(false);
                    }
                }
                Ok(true)
            }
        }
    }
}
