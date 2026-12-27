//! Private `3tched.desktop.v1` data plane. One complete binary record per
//! WireRecord or browser tab, never per TLS/FUSE read. Integers are unsigned and
//! big endian: kind:u16, display epoch:u32, direction sequence:u32, body len:u16.
//! Epoch zero precedes the first full image. Sequence and frame numbers start at
//! one. A focus grant echoes the sequence of the requesting browser gesture.

use _3tched_fs::mounted::DesktopRefusal;
use tokio_tungstenite::tungstenite::{Message, protocol::WebSocketConfig};

pub(crate) const PROTOCOL: &str = "3tched.desktop.v1";
pub(crate) const HEADER: usize = 12;
pub(crate) const TILE_SIDE: u16 = 128;
pub(crate) const MAX_SIDE: u16 = 3840;
pub(crate) const MAX_PIXELS: u32 = 8_294_400;
const MAX_EVENTS: usize = 32;

#[derive(Debug, thiserror::Error, PartialEq, Eq)]
pub(crate) enum Error {
    #[error("desktop record exceeds bounds")]
    Bounds,
    #[error("invalid desktop record")]
    Invalid,
    #[error("out-of-order desktop record")]
    Order,
    #[error("desktop credit exhausted")]
    Credit,
}

type Result<T, E = Error> = std::result::Result<T, E>;

#[derive(Clone, Copy)]
pub(crate) struct Limits {
    outbound: usize,
    inbound: usize,
    window: u64,
}

impl Limits {
    /// `BrowserCarrier::limits()` from the accepted description. Neither the
    /// size of an individual read nor browser data establishes these limits.
    pub(crate) fn from_sealed((chunk, buffer): (u64, u64)) -> Result<Self> {
        let cap = chunk.min(buffer).min(65536) as usize;
        if cap < HEADER + 16 {
            return Err(Error::Bounds);
        }
        Ok(Self {
            outbound: cap,
            inbound: cap.min(4096),
            window: buffer.min(512 * 1024),
        })
    }

    pub(crate) fn websocket(self) -> WebSocketConfig {
        WebSocketConfig {
            max_frame_size: Some(self.inbound),
            max_message_size: Some(self.inbound),
            write_buffer_size: 0,
            max_write_buffer_size: self.outbound + 14, // largest RFC 6455 header
            ..Default::default()
        }
    }
}

#[derive(Clone, Copy, PartialEq, Eq)]
#[repr(u8)]
pub(crate) enum State {
    Starting = 1,
    Ready = 2,
    ViewOnly = 3,
    Interrupted = 4,
    Denied = 5,
    Unavailable = 6,
    Busy = 7,
    InUse = 8,
    Off = 9,
    OutcomeUnknown = 10,
    Disconnected = 11,
}

// Only the mount's redacted refusal may cross the admission boundary. Guard
// phases, revisions, command bytes and the operation ID never go on this wire.
impl From<DesktopRefusal> for State {
    fn from(reason: DesktopRefusal) -> Self {
        match reason {
            DesktopRefusal::Denied => Self::Denied,
            DesktopRefusal::Off => Self::Off,
            DesktopRefusal::Busy => Self::Busy,
            DesktopRefusal::AlreadyInUse => Self::InUse,
            DesktopRefusal::Unavailable => Self::Unavailable,
        }
    }
}

#[derive(Clone, Copy, PartialEq, Eq)]
#[repr(u8)]
pub(crate) enum CursorMode {
    Embedded = 1,
    Separate = 2,
}

// Do not derive Debug for records, pixels or user input.
#[derive(Clone, Copy)]
pub(crate) enum Pixels<'a> {
    Rgb24(&'a [u8]),
    Png(&'a [u8]),
}

#[derive(Clone, Copy)]
pub(crate) enum Display<'a> {
    State(State),
    Begin {
        frame: u32, base: u32, width: u16, height: u16,
        full: bool, cursor: CursorMode, tiles: u16,
    },
    Tile { x: u16, y: u16, width: u16, height: u16, pixels: Pixels<'a> },
    End(u32),
    Cursor {
        x: u16, y: u16, hot_x: u16, hot_y: u16,
        width: u16, height: u16, rgba: &'a [u8],
    },
    Focus { accepted: bool, focus: u32 },
    Ping { challenge: u32, acknowledged: u32 },
    /// RFC 6902 JSON Patch batch (UTF-8 JSON) updating the json-render desktop spec.
    Patch(&'a [u8]),
}

#[derive(Clone, Copy)]
pub(crate) enum Wheel {
    Up,
    Down,
    Left,
    Right,
}

#[derive(Clone, Copy)]
pub(crate) enum Event {
    Move { x: u16, y: u16 },
    Button { down: bool, button: u8, x: u16, y: u16 },
    Key { down: bool, usage: u8 },
    Wheel { direction: Wheel, steps: u8, x: u16, y: u16 },
}

pub(crate) struct Events {
    data: [Event; MAX_EVENTS],
    count: usize,
}

impl Events {
    pub(crate) fn as_slice(&self) -> &[Event] {
        &self.data[..self.count]
    }
}

pub(crate) enum Tab {
    Credit(u64),
    Presented(u32),
    Resync,
    FocusRequest { frame: u32, focus: u32 },
    Release(u32),
    Input { focus: u32, frame: u32, events: Events },
    Pong(u32),
    Disconnect,
    /// Structured json-render catalog action invocation (UTF-8 JSON).
    Action(Vec<u8>),
}

#[derive(Default, Clone, Copy)]
pub(crate) struct Held([u64; 4]);

impl Held {
    fn transition(&mut self, bit: u8, down: bool) -> Result<()> {
        let word = &mut self.0[usize::from(bit / 64)];
        let mask = 1u64 << (bit % 64);
        if (*word & mask != 0) == down {
            return Err(Error::Order);
        }
        *word ^= mask;
        Ok(())
    }

    // Six bytes per event: kind, usage/button/steps, pixel x, pixel y.
    // 1..3 double as button bits. Keys use the keyboard page of USB HID,
    // excluding Escape (local), reserved usages and unsupported system keys.
    pub(crate) fn batch(&mut self, body: &[u8], width: u16, height: u16) -> Result<Events> {
        let count = usize::from(*body.first().ok_or(Error::Bounds)?);
        if !(1..=MAX_EVENTS).contains(&count) || body.len() != 1 + count * 6 {
            return Err(Error::Bounds);
        }
        let mut events = Events { data: [Event::Move { x: 0, y: 0 }; MAX_EVENTS], count };
        let mut held = *self;
        for (slot, bytes) in events.data.iter_mut().zip(body[1..].chunks_exact(6)) {
            let (kind, arg) = (bytes[0], bytes[1]);
            let x = u16::from_be_bytes([bytes[2], bytes[3]]);
            let y = u16::from_be_bytes([bytes[4], bytes[5]]);
            if x >= width || y >= height {
                return Err(Error::Bounds);
            }
            *slot = match kind {
                1 if arg == 0 => Event::Move { x, y },
                2 | 3 if (1..=3).contains(&arg) => {
                    let down = kind == 2;
                    held.transition(arg, down)?;
                    Event::Button { down, button: arg, x, y }
                }
                4 | 5 if x == 0 && y == 0 && matches!(arg,
                    0x04..=0x28 | 0x2a..=0x31 | 0x33..=0x45 | 0x49..=0x64 | 0xe0..=0xe7
                ) => {
                    let down = kind == 4;
                    held.transition(arg, down)?;
                    Event::Key { down, usage: arg }
                }
                6..=9 if (1..=16).contains(&arg) => {
                    let direction = match kind {
                        6 => Wheel::Up,
                        7 => Wheel::Down,
                        8 => Wheel::Left,
                        _ => Wheel::Right,
                    };
                    Event::Wheel { direction, steps: arg, x, y }
                }
                _ => return Err(Error::Invalid),
            };
        }
        *self = held;
        Ok(events)
    }
}

#[derive(Default, PartialEq, Eq)]
enum Focus {
    #[default]
    Idle,
    Requested(u32),
    Active(u32),
    Releasing(u32),
}

#[derive(Default)]
struct Image {
    width: u16,
    height: u16,
    separate: bool,
    hotspot: Option<(u16, u16)>,
    presented: u32,
    painting: u32,
    complete: bool,
    remaining: u16,
    rows: [u32; (MAX_SIDE / TILE_SIDE) as usize],
}

/// Exactly one per connection. This enforces wire order, NOT capture/input
/// permission: the agent still needs a current guard decision for every batch.
#[derive(Default)]
struct Session {
    epoch: u32,
    state: Option<State>,
    closed: bool,
    view_only: bool,
    image: Image,
    focus: Focus,
    held: Held,
    challenge: u32,
    pong: u32,
}

impl Session {
    fn release(&mut self) {
        self.focus = Focus::Idle;
        self.held = Held::default();
    }

    fn invalidate(&mut self) {
        self.release();
        self.image = Image::default();
    }

    fn state(&mut self, next: State) -> Result<()> {
        match next {
            State::Starting if self.state.is_some() => return Err(Error::Order),
            State::Starting => {}
            State::Ready if self.state == Some(State::Ready) => return Err(Error::Order),
            State::Ready => {}
            State::ViewOnly => {
                if self.view_only || self.state != Some(State::Ready) {
                    return Err(Error::Order);
                }
                self.view_only = true;
                self.release();
                return Ok(());
            }
            State::Interrupted if self.state != Some(State::Ready) => return Err(Error::Order),
            State::Interrupted => self.invalidate(),
            _ => {
                self.closed = true;
                self.invalidate();
            }
        }
        self.state = Some(next);
        Ok(())
    }
}

pub(crate) struct Wire {
    limits: Limits,
    sent: u32,
    received: u32,
    display_bytes: u64,
    credited: u64,
    session: Session,
}

impl Wire {
    /// Alternate terminal record when the response withholds the last encoded
    /// record. A withheld full BEGIN has not advanced the browser's epoch.
    pub(crate) fn disconnected_in_place(&self, previous_epoch: u32) -> Result<Vec<u8>> {
        let mut terminal = Self::new(self.limits);
        terminal.sent = self.sent.checked_sub(1).ok_or(Error::Order)?;
        terminal.session.epoch = previous_epoch;
        let mut bytes = Vec::new();
        terminal.encode(previous_epoch, Display::State(State::Disconnected), &mut bytes)?;
        Ok(bytes)
    }

    pub(crate) fn epoch(&self) -> u32 {
        self.session.epoch
    }

    pub(crate) fn awaiting_presentation(&self) -> bool {
        self.session.image.complete
    }

    pub(crate) fn next_ping(&self) -> Result<Display<'static>> {
        // Four outstanding two-second challenges are the round-trip bound.
        if self.session.challenge - self.session.pong >= 4 {
            return Err(Error::Order);
        }
        Ok(Display::Ping {
            challenge: self.session.challenge.checked_add(1).ok_or(Error::Order)?,
            acknowledged: self.session.pong,
        })
    }

    pub(crate) fn new(limits: Limits) -> Self {
        Self {
            limits, sent: 0, received: 0, display_bytes: 0, credited: 0,
            session: Session::default(),
        }
    }

    /// A release can overtake a grant, and a complete replacement frame or
    /// downgrade retires every outstanding focus token.
    pub(crate) fn focus_reply(&self, accepted: bool, focus: u32) -> Option<Display<'static>> {
        match self.session.focus {
            Focus::Requested(id) if id == focus => {}
            Focus::Releasing(id) | Focus::Active(id) if !accepted && id == focus => {}
            _ => return None,
        }
        Some(Display::Focus { accepted, focus })
    }

    pub(crate) fn view_only(&self) -> bool {
        self.session.view_only
    }

    pub(crate) fn decode(&mut self, message: &Message) -> Result<Tab> {
        let Message::Binary(bytes) = message else { return Err(Error::Invalid) };
        self.decode_record(bytes, false)?.ok_or(Error::Invalid)
    }

    /// The native stream never accepts catalog actions. An in-flight control
    /// record overtaken by a downgrade or epoch change consumes its sequence
    /// without touching held input or interrupting independently granted view.
    pub(crate) fn decode_native(&mut self, bytes: &[u8]) -> Result<Option<Tab>> {
        self.decode_record(bytes, true)
    }

    fn decode_record(&mut self, bytes: &[u8], native: bool) -> Result<Option<Tab>> {
        if bytes.len() < HEADER || bytes.len() > self.limits.inbound {
            return Err(Error::Bounds);
        }
        let kind = u16::from_be_bytes([bytes[0], bytes[1]]);
        let epoch = word(&bytes[2..]);
        let sequence = word(&bytes[6..]);
        let body = &bytes[HEADER..];
        if body.len() != usize::from(u16::from_be_bytes([bytes[10], bytes[11]])) {
            return Err(Error::Bounds);
        }
        let s = &mut self.session;
        // The directions advance independently. An ACK or close can already
        // be in flight when BEGIN advances the display. They confer no access.
        let connection_wide = matches!(kind, 0x101 | 0x107 | 0x108);
        if s.closed || epoch > s.epoch || self.received.checked_add(1) != Some(sequence) {
            return Err(Error::Order);
        }
        if native && matches!(kind, 0x104..=0x106) && (s.view_only || epoch < s.epoch) {
            self.received = sequence;
            return Ok(None);
        }
        if !connection_wide && epoch != s.epoch {
            return Err(Error::Order);
        }
        let record = match (kind, body.len()) {
            (0x101, 8) => {
                let total = u64::from_be_bytes(body.try_into().map_err(|_| Error::Bounds)?);
                if total <= self.credited || total > self.display_bytes {
                    return Err(Error::Credit);
                }
                self.credited = total;
                Tab::Credit(total)
            }
            (0x102, 4) => {
                let frame = word(body);
                if !s.image.complete || s.image.painting != frame {
                    return Err(Error::Order);
                }
                s.image.presented = frame;
                s.image.painting = 0;
                s.image.complete = false;
                Tab::Presented(frame)
            }
            (0x103, 0) if s.image.width != 0 => {
                s.invalidate();
                Tab::Resync
            }
            (0x104, 4) => {
                let frame = word(body);
                if s.view_only || s.focus != Focus::Idle || frame == 0 || frame != s.image.presented {
                    return Err(Error::Order);
                }
                s.focus = Focus::Requested(sequence);
                Tab::FocusRequest { frame, focus: sequence }
            }
            (0x105, 4) => {
                let focus = word(body);
                if s.focus != Focus::Active(focus) && s.focus != Focus::Requested(focus) {
                    return Err(Error::Order);
                }
                s.release();
                s.focus = Focus::Releasing(focus);
                Tab::Release(focus)
            }
            (0x106, 9..) => {
                let focus = word(body);
                let frame = word(&body[4..]);
                if s.focus != Focus::Active(focus) || frame != s.image.presented || frame == 0 {
                    return Err(Error::Order);
                }
                let events = s.held.batch(&body[8..], s.image.width, s.image.height)?;
                Tab::Input { focus, frame, events }
            }
            (0x107, 4) => {
                let challenge = word(body);
                if s.pong.checked_add(1) != Some(challenge) || challenge > s.challenge {
                    return Err(Error::Order);
                }
                s.pong = challenge;
                Tab::Pong(challenge)
            }
            (0x108, 0) => {
                s.closed = true;
                s.invalidate();
                Tab::Disconnect
            }
            (0x109, 1..) if !native => {
                if s.state != Some(State::Ready) || std::str::from_utf8(body).is_err() {
                    return Err(Error::Invalid);
                }
                Tab::Action(body.to_vec())
            }
            _ => return Err(Error::Invalid),
        };
        self.received = sequence;
        Ok(Some(record))
    }

    /// Borrow media until the single copy into the outgoing message. Validate
    /// before reserving output space; exhausted credit can be retried after ACK.
    pub(crate) fn encode(&mut self, epoch: u32, record: Display<'_>, out: &mut Vec<u8>) -> Result<()> {
        out.clear();
        let (kind, fixed, payload): (u16, usize, &[u8]) = match record {
            Display::State(_) => (1, 1, &[]),
            Display::Begin { .. } => (2, 16, &[]),
            Display::Tile { pixels: Pixels::Rgb24(bytes) | Pixels::Png(bytes), .. } => (3, 9, bytes),
            Display::End(_) => (4, 4, &[]),
            Display::Cursor { rgba, .. } => (5, 12, rgba),
            Display::Focus { .. } => (6, 5, &[]),
            Display::Ping { .. } => (7, 8, &[]),
            Display::Patch(bytes) => (8, 0, bytes),
        };
        let len = (HEADER + fixed).checked_add(payload.len()).ok_or(Error::Bounds)?;
        if len > self.limits.outbound {
            return Err(Error::Bounds);
        }
        let sequence = self.sent.checked_add(1).ok_or(Error::Order)?;
        let s = &mut self.session;
        let new_epoch = matches!(record, Display::Begin { full: true, .. });
        if s.closed || s.epoch.checked_add(u32::from(new_epoch)) != Some(epoch) {
            return Err(Error::Order);
        }
        let display = (2..=5).contains(&kind);
        if display {
            if s.state != Some(State::Ready) {
                return Err(Error::Order);
            }
            if self.display_bytes - self.credited + len as u64 > self.limits.window {
                return Err(Error::Credit);
            }
        }
        // Only fixed metadata is staged here. No pixels or user events on the stack.
        let mut fields = [0u8; 16];
        match record {
            Display::State(state) => {
                s.state(state)?;
                fields[0] = state as u8;
            }
            Display::Begin { frame, base, width, height, full, cursor, tiles } => {
                if width == 0 || height == 0 || width > MAX_SIDE || height > MAX_SIDE
                    || u32::from(width) * u32::from(height) > MAX_PIXELS
                {
                    return Err(Error::Bounds);
                }
                let cells = width.div_ceil(TILE_SIDE) * height.div_ceil(TILE_SIDE);
                if tiles == 0 || tiles > cells || (full && tiles != cells) {
                    return Err(Error::Bounds);
                }
                let separate = cursor == CursorMode::Separate;
                if full {
                    if base != 0 || frame != 1 {
                        return Err(Error::Order);
                    }
                    s.invalidate();
                    s.epoch = epoch;
                    s.image.width = width;
                    s.image.height = height;
                    s.image.separate = separate;
                } else {
                    let old = &s.image;
                    if old.painting != 0 || base == 0 || base != old.presented
                        || base.checked_add(1) != Some(frame) || width != old.width
                        || height != old.height || separate != old.separate
                    {
                        return Err(Error::Order);
                    }
                    s.image.rows.fill(0);
                }
                s.image.painting = frame;
                s.image.remaining = tiles;
                fields[..4].copy_from_slice(&frame.to_be_bytes());
                fields[4..8].copy_from_slice(&base.to_be_bytes());
                fields[8..10].copy_from_slice(&width.to_be_bytes());
                fields[10..12].copy_from_slice(&height.to_be_bytes());
                fields[12] = u8::from(full);
                fields[13] = cursor as u8;
                fields[14..].copy_from_slice(&tiles.to_be_bytes());
            }
            Display::Tile { x, y, width, height, pixels } => {
                let image = &mut s.image;
                if image.remaining == 0 || x >= image.width || y >= image.height
                    || !x.is_multiple_of(TILE_SIDE) || !y.is_multiple_of(TILE_SIDE)
                    || width != TILE_SIDE.min(image.width - x) || height != TILE_SIDE.min(image.height - y)
                {
                    return Err(Error::Bounds);
                }
                let row = &mut image.rows[usize::from(y / TILE_SIDE)];
                let bit = 1u32 << (x / TILE_SIDE);
                if *row & bit != 0 {
                    return Err(Error::Order);
                }
                let rgb = usize::from(width) * usize::from(height) * 3;
                fields[8] = match pixels {
                    Pixels::Rgb24(bytes) if bytes.len() == rgb => 1,
                    Pixels::Png(bytes) if bytes.len() < rgb && png_tile(bytes, width, height) => 2,
                    _ => return Err(Error::Invalid),
                };
                *row |= bit;
                image.remaining -= 1;
                put_pairs(&mut fields, &[x, y, width, height]);
            }
            Display::End(frame) => {
                let image = &mut s.image;
                if frame == 0 || image.painting != frame || image.complete || image.remaining != 0 {
                    return Err(Error::Order);
                }
                image.complete = true;
                fields[..4].copy_from_slice(&frame.to_be_bytes());
            }
            Display::Cursor { x, y, hot_x, hot_y, width, height, rgba } => {
                let image = &mut s.image;
                if !image.separate || x >= image.width || y >= image.height {
                    return Err(Error::Bounds);
                }
                if width == 0 && height == 0 {
                    if !rgba.is_empty() || image.hotspot != Some((hot_x, hot_y)) {
                        return Err(Error::Invalid);
                    }
                } else {
                    if width > TILE_SIDE || height > TILE_SIDE || hot_x >= width || hot_y >= height
                        || rgba.len() != usize::from(width) * usize::from(height) * 4
                    {
                        return Err(Error::Bounds);
                    }
                    image.hotspot = Some((hot_x, hot_y));
                }
                put_pairs(&mut fields, &[x, y, hot_x, hot_y, width, height]);
            }
            Display::Focus { accepted, focus } => {
                if accepted {
                    if s.focus != Focus::Requested(focus) {
                        return Err(Error::Order);
                    }
                    s.focus = Focus::Active(focus);
                } else {
                    if !matches!(s.focus, Focus::Active(id) | Focus::Requested(id)
                        | Focus::Releasing(id) if id == focus)
                    {
                        return Err(Error::Order);
                    }
                    s.release();
                }
                fields[0] = u8::from(accepted);
                fields[1..5].copy_from_slice(&focus.to_be_bytes());
            }
            Display::Ping { challenge, acknowledged } => {
                if s.challenge.checked_add(1) != Some(challenge) || acknowledged != s.pong {
                    return Err(Error::Order);
                }
                s.challenge = challenge;
                fields[..4].copy_from_slice(&challenge.to_be_bytes());
                fields[4..8].copy_from_slice(&acknowledged.to_be_bytes());
            }
            Display::Patch(bytes) => {
                if s.state != Some(State::Ready) {
                    return Err(Error::Order);
                }
                if bytes.is_empty() || std::str::from_utf8(bytes).is_err() {
                    return Err(Error::Invalid);
                }
            }
        }
        out.reserve_exact(len);
        out.extend_from_slice(&kind.to_be_bytes());
        out.extend_from_slice(&epoch.to_be_bytes());
        out.extend_from_slice(&sequence.to_be_bytes());
        out.extend_from_slice(&((len - HEADER) as u16).to_be_bytes());
        out.extend_from_slice(&fields[..fixed]);
        out.extend_from_slice(payload);
        self.sent = sequence;
        if display {
            // At most u32::MAX records of at most 64 KiB, well within u64.
            self.display_bytes += len as u64;
        }
        Ok(())
    }
}

fn put_pairs(out: &mut [u8], fields: &[u16]) {
    for (slot, value) in out.chunks_exact_mut(2).zip(fields) {
        slot.copy_from_slice(&value.to_be_bytes());
    }
}

// Callers have checked the enclosing record/chunk length.
fn word(bytes: &[u8]) -> u32 {
    u32::from_be_bytes([bytes[0], bytes[1], bytes[2], bytes[3]])
}

// A single, non-interlaced RGB8 PNG. No animation, profiles or metadata.
// Decompression and checksum verification remain the decoder's responsibility.
fn png_tile(bytes: &[u8], width: u16, height: u16) -> bool {
    if bytes.len() < 33 || &bytes[..16] != b"\x89PNG\r\n\x1a\n\0\0\0\rIHDR"
        || word(&bytes[16..]) != u32::from(width) || word(&bytes[20..]) != u32::from(height)
        || bytes[24..29] != [8, 2, 0, 0, 0]
    {
        return false;
    }
    let mut rest = &bytes[33..];
    let mut data = false;
    while rest.len() >= 12 {
        let size = word(rest) as usize;
        if size > rest.len() - 12 {
            return false;
        }
        match &rest[4..8] {
            b"IDAT" => data |= size != 0,
            b"IEND" => return data && size == 0 && rest.len() == 12,
            _ => return false,
        }
        rest = &rest[12 + size..];
    }
    false
}

#[cfg(test)]
mod tests {
    use super::*;
    use futures::StreamExt;
    use tokio::io::AsyncWriteExt;
    use tokio_tungstenite::{WebSocketStream, tungstenite::protocol::Role};

    // Same independent bytes and order as container-chat/desktop/wire.test.ts.
    const READY: &str = "00010000000000000001000102";
    const BEGIN: &str = "00020000000100000002001000000001000000000001000101020001";
    const TILE: &str = "00030000000100000003000c000000000001000101112233";
    const CREDIT: &str = "0101000000010000000100080000000000000034";
    const END: &str = "00040000000100000004000400000001";
    const CURSOR: &str = "000500000001000000050010000000000000000000010001deadbeef";
    const PRESENTED: &str = "01020000000100000002000400000001";
    const REQUEST: &str = "01040000000100000003000400000001";
    const FOCUS: &str = "0006000000010000000600050100000003";
    const INPUT: &str = concat!(
        "01060000000100000004002d000000030000000106",
        "010000000000020100000000030100000000",
        "040400000000050400000000070200000000"
    );
    const RELEASE: &str = "01050000000100000005000400000003";
    const RELEASED: &str = "0006000000010000000700050000000003";
    const PING: &str = "0007000000010000000800080000000100000000";
    const PONG: &str = "01070000000100000006000400000001";
    const RESYNC: &str = "010300000001000000070000";
    const DISCONNECT: &str = "010800000001000000080000";

    fn wire() -> Wire {
        Wire::new(Limits::from_sealed((1 << 20, 4 << 20)).unwrap())
    }

    fn packet(s: &str) -> Message {
        Message::Binary(hex::decode(s).unwrap())
    }

    fn sent(w: &mut Wire, epoch: u32, record: Display<'_>, expected: &str) {
        let mut bytes = Vec::new();
        w.encode(epoch, record, &mut bytes).unwrap();
        assert_eq!(hex::encode(bytes), expected);
    }

    fn begin(width: u16, height: u16, tiles: u16) -> Display<'static> {
        Display::Begin { frame: 1, base: 0, width, height, full: true, cursor: CursorMode::Separate, tiles }
    }

    fn tile(x: u16, width: u16, pixels: Pixels<'_>) -> Display<'_> {
        Display::Tile { x, y: 0, width, height: 1, pixels }
    }

    fn cursor(width: u16, height: u16, rgba: &[u8]) -> Display<'_> {
        Display::Cursor { x: 0, y: 0, hot_x: 0, hot_y: 0, width, height, rgba }
    }

    fn receiving() -> Wire {
        let mut w = wire();
        sent(&mut w, 0, Display::State(State::Ready), READY);
        sent(&mut w, 1, begin(1, 1, 1), BEGIN);
        sent(&mut w, 1, tile(0, 1, Pixels::Rgb24(&[0x11, 0x22, 0x33])), TILE);
        w
    }

    fn focused() -> Wire {
        let mut w = receiving();
        assert!(matches!(w.decode(&packet(CREDIT)), Ok(Tab::Credit(52))));
        sent(&mut w, 1, Display::End(1), END);
        sent(&mut w, 1, cursor(1, 1, &[0xde, 0xad, 0xbe, 0xef]), CURSOR);
        assert!(matches!(w.decode(&packet(PRESENTED)), Ok(Tab::Presented(1))));
        assert!(matches!(w.decode(&packet(REQUEST)), Ok(Tab::FocusRequest { frame: 1, focus: 3 })));
        sent(&mut w, 1, Display::Focus { accepted: true, focus: 3 }, FOCUS);
        w
    }

    #[test]
    fn complete_exchange_matches_browser_vectors() {
        let mut w = focused();
        let Tab::Input { focus: 3, frame: 1, events } = w.decode(&packet(INPUT)).unwrap() else { panic!() };
        assert!(matches!(events.as_slice(), [
            Event::Move { x: 0, y: 0 }, Event::Button { down: true, button: 1, .. },
            Event::Button { down: false, button: 1, .. }, Event::Key { down: true, usage: 4 },
            Event::Key { down: false, usage: 4 }, Event::Wheel { direction: Wheel::Down, steps: 2, .. },
        ]));
        assert!(w.decode(&packet(INPUT)).is_err());
        assert!(matches!(w.decode(&packet(RELEASE)), Ok(Tab::Release(3))));
        sent(&mut w, 1, Display::Focus { accepted: false, focus: 3 }, RELEASED);
        sent(&mut w, 1, Display::Ping { challenge: 1, acknowledged: 0 }, PING);
        assert!(matches!(w.decode(&packet(PONG)), Ok(Tab::Pong(1))));
        assert!(matches!(w.decode(&packet(RESYNC)), Ok(Tab::Resync)));
        assert!(matches!(w.decode(&packet(DISCONNECT)), Ok(Tab::Disconnect)));
        assert!(w.encode(2, begin(1, 1, 1), &mut Vec::new()).is_err());
    }

    #[tokio::test]
    async fn tls_reads_and_websocket_continuations_are_not_desktop_records() {
        let mut w = receiving();
        let (mut client, server) = tokio::io::duplex(3);
        let mut ws = WebSocketStream::from_raw_socket(server, Role::Server, Some(w.limits.websocket())).await;
        let payload = hex::decode(CREDIT).unwrap();
        let write = async {
            for (opcode, part) in [(0x02, &payload[..5]), (0x80, &payload[5..])] {
                client.write_all(&[opcode, 0x80 | part.len() as u8, 1, 2, 3, 4]).await.unwrap();
                for (i, byte) in part.iter().enumerate() {
                    client.write_u8(byte ^ [1, 2, 3, 4][i % 4]).await.unwrap();
                }
            }
        };
        let (_, message) = tokio::join!(write, ws.next());
        assert!(matches!(w.decode(&message.unwrap().unwrap()), Ok(Tab::Credit(52))));
    }

    #[test]
    fn envelopes_reject_truncation_splicing_wrong_direction_and_wrap() {
        let mut w = receiving();
        let bytes = hex::decode(CREDIT).unwrap();
        for n in 0..bytes.len() {
            assert!(w.decode(&Message::Binary(bytes[..n].to_vec())).is_err());
        }
        for bad in [packet(READY), packet("ffff00000001000000010000"), packet(PRESENTED),
            packet("0101000000010000000100080000000000000035"),
            Message::Text(CREDIT.into()), Message::Binary(bytes.repeat(2)), Message::Binary(vec![0; 4097])] {
            assert!(w.decode(&bad).is_err());
        }
        w.received = u32::MAX;
        assert!(w.decode(&packet("010800000001000000000000")).is_err());
        w.sent = u32::MAX;
        assert!(w.encode(1, Display::End(1), &mut Vec::new()).is_err());
    }

    #[test]
    fn one_bad_transition_invalidates_the_entire_batch() {
        let mut w = focused();
        let bytes = hex::decode(INPUT).unwrap();
        for (offset, bad) in [(5, 0), (15, 2), (19, 2), (20, 33), (28, 4), (32, 1), (33, 2),
            (40, 0x29), (46, 5), (51, 10), (52, 0), (56, 1)] {
            let mut corrupted = bytes.clone();
            corrupted[offset] = bad;
            assert!(w.decode(&Message::Binary(corrupted)).is_err());
        }
        assert!(matches!(w.decode(&packet(INPUT)), Ok(Tab::Input { .. })));
        w.encode(2, begin(1, 1, 1), &mut Vec::new()).unwrap();
        assert!(w.decode(&packet(RELEASE)).is_err());
        assert!(w.decode(&packet("01040000000200000005000400000001")).is_err());
    }

    #[test]
    fn clipped_grid_requires_each_tile_exactly_once_before_presentation() {
        let mut w = wire();
        let mut out = Vec::new();
        assert!(w.encode(1, begin(129, 1, 2), &mut out).is_err());
        sent(&mut w, 0, Display::State(State::Ready), READY);
        for bad in [begin(0, 1, 1), begin(3841, 1, 31), begin(3840, 2161, 510), begin(129, 1, 1)] {
            assert!(w.encode(1, bad, &mut out).is_err());
        }
        w.encode(1, begin(129, 1, 2), &mut out).unwrap();
        for bad in [tile(127, 1, Pixels::Rgb24(&[0; 3])), tile(128, 2, Pixels::Rgb24(&[0; 6])),
            tile(128, 1, Pixels::Rgb24(&[0; 2])), tile(0, 128, Pixels::Png(&[0; 64]))] {
            assert!(w.encode(1, bad, &mut out).is_err());
        }
        w.encode(1, tile(128, 1, Pixels::Rgb24(&[1, 2, 3])), &mut out).unwrap();
        assert!(w.encode(1, tile(128, 1, Pixels::Rgb24(&[4, 5, 6])), &mut out).is_err());
        assert!(w.encode(1, Display::End(1), &mut out).is_err());
        w.encode(1, tile(0, 128, Pixels::Rgb24(&[0; 384])), &mut out).unwrap();
        w.encode(1, Display::End(1), &mut out).unwrap();
        assert_eq!(&out[12..], &1_u32.to_be_bytes());
    }

    #[test]
    fn only_a_presented_png_frame_can_become_a_delta_base() {
        let png = concat!(
            "89504e470d0a1a0a0000000d49484452000000080000000808020000004b6d29dc",
            "0000000c49444154789c6360181e000000c80001ad4076220000000049454e44ae426082"
        );
        let mut bytes = hex::decode(png).unwrap();
        let mut w = wire();
        let mut out = Vec::new();
        sent(&mut w, 0, Display::State(State::Ready), READY);
        sent(&mut w, 1, begin(8, 8, 1), "00020000000100000002001000000001000000000008000801020001");
        fn image(bytes: &[u8]) -> Display<'_> {
            Display::Tile { x: 0, y: 0, width: 8, height: 8, pixels: Pixels::Png(bytes) }
        }
        bytes[19] = 9;
        assert!(w.encode(1, image(&bytes), &mut out).is_err());
        bytes[19] = 8;
        sent(&mut w, 1, image(&bytes), &format!("00030000000100000003004e000000000008000802{png}"));
        sent(&mut w, 1, Display::End(1), END);
        let delta = Display::Begin {
            frame: 2, base: 1, width: 8, height: 8, full: false, cursor: CursorMode::Separate, tiles: 1,
        };
        assert!(w.encode(1, delta, &mut out).is_err());
        assert!(matches!(w.decode(&packet("01020000000100000001000400000001")), Ok(Tab::Presented(1))));
        sent(&mut w, 1, delta, "00020000000100000005001000000002000000010008000800020001");
    }

    #[test]
    fn connection_progress_can_cross_a_new_display_but_never_run_ahead() {
        let mut w = wire();
        sent(&mut w, 0, Display::State(State::Ready), READY);
        sent(&mut w, 0, Display::Ping { challenge: 1, acknowledged: 0 },
            "0007000000000000000200080000000100000000");
        sent(&mut w, 1, begin(1, 1, 1), "00020000000100000003001000000001000000000001000101020001");
        assert!(w.decode(&packet("01070000000200000001000400000001")).is_err());
        assert!(matches!(w.decode(&packet("01070000000000000001000400000001")), Ok(Tab::Pong(1))));
        assert!(w.decode(&packet("01070000000000000002000400000001")).is_err());
        sent(&mut w, 2, begin(1, 1, 1), "00020000000200000004001000000001000000000001000101020001");
        assert!(w.decode(&packet("0101000000010000000200080000000000000039")).is_err());
        assert!(matches!(w.decode(&packet("010100000001000000020008000000000000001c")), Ok(Tab::Credit(28))));
        assert!(w.decode(&packet("010100000001000000030008000000000000001c")).is_err());
        assert!(w.decode(&packet("010800000003000000030000")).is_err());
        assert!(matches!(w.decode(&packet("010800000001000000030000")), Ok(Tab::Disconnect)));
    }

    #[test]
    fn a_reused_frame_number_does_not_authorize_an_old_presentation() {
        let mut w = receiving();
        sent(&mut w, 1, Display::End(1), END);
        sent(&mut w, 2, begin(1, 1, 1), "00020000000200000005001000000001000000000001000101020001");
        sent(&mut w, 2, tile(0, 1, Pixels::Rgb24(&[0x11, 0x22, 0x33])),
            "00030000000200000006000c000000000001000101112233");
        sent(&mut w, 2, Display::End(1), "00040000000200000007000400000001");
        assert!(w.decode(&packet("01020000000100000001000400000001")).is_err());
        assert!(matches!(w.decode(&packet("01020000000200000001000400000001")), Ok(Tab::Presented(1))));
    }

    #[test]
    fn a_release_issued_before_the_tab_sees_approval_cancels_the_grant() {
        let mut w = focused();
        assert!(matches!(w.decode(&packet("01050000000100000004000400000003")), Ok(Tab::Release(3))));
        sent(&mut w, 1, Display::Focus { accepted: false, focus: 3 }, RELEASED);
        assert!(matches!(w.decode(&packet("01040000000100000005000400000001")),
            Ok(Tab::FocusRequest { frame: 1, focus: 5 })));
    }

    #[test]
    fn mount_refusals_are_terminal_and_downgrade_fences_input() {
        let mut w = wire();
        sent(&mut w, 0, Display::State(DesktopRefusal::AlreadyInUse.into()), "00010000000000000001000108");
        assert!(w.encode(0, Display::State(State::Ready), &mut Vec::new()).is_err());
        let mut w = focused();
        sent(&mut w, 1, Display::State(State::ViewOnly), "00010000000100000007000103");
        assert!(w.decode(&packet(INPUT)).is_err());
        assert!(w.decode(&packet("01040000000100000004000400000001")).is_err());
    }

    #[test]
    fn sealed_bounds_include_headers_and_cursor_payload() {
        let mut w = receiving();
        let mut out = Vec::new();
        assert!(w.encode(1, cursor(0, 0, &[]), &mut out).is_err());
        assert!(w.encode(1, cursor(128, 128, &[0; 65536]), &mut out).is_err());
        w.encode(1, cursor(128, 127, &[0; 65024]), &mut out).unwrap();
        assert_eq!(out.len(), 65048);
        assert!(Limits::from_sealed((0, 4096)).is_err());
        let mut small = Wire::new(Limits::from_sealed((128, 52)).unwrap());
        sent(&mut small, 0, Display::State(State::Ready), READY);
        sent(&mut small, 1, begin(1, 1, 1), BEGIN);
        sent(&mut small, 1, tile(0, 1, Pixels::Rgb24(&[0x11, 0x22, 0x33])), TILE);
        assert!(matches!(small.encode(1, Display::End(1), &mut out), Err(Error::Credit)));
        small.decode(&packet(CREDIT)).unwrap();
        sent(&mut small, 1, Display::End(1), END);
    }

    #[test]
    fn spec_stream_patches_and_catalog_actions_round_trip() {
        let mut w = wire();
        let mut out = Vec::new();
        // Patch requires Ready state.
        assert!(w.encode(0, Display::Patch(br#"[{"op":"add","path":"/root","value":"workspace"}]"#), &mut out).is_err());
        sent(&mut w, 0, Display::State(State::Ready), READY);
        let patch = br#"[{"op":"add","path":"/root","value":"workspace"}]"#;
        w.encode(0, Display::Patch(patch), &mut out).unwrap();
        assert_eq!(&out[..2], &[0x00, 0x08]);
        assert_eq!(&out[HEADER..], patch);
        // Action decodes when Ready and valid UTF-8.
        let action = br#"{"action":"runCommand","params":{"cmd":"id"}}"#;
        let mut frame = Vec::new();
        frame.extend_from_slice(&0x0109u16.to_be_bytes());
        frame.extend_from_slice(&0u32.to_be_bytes());
        frame.extend_from_slice(&1u32.to_be_bytes());
        frame.extend_from_slice(&(action.len() as u16).to_be_bytes());
        frame.extend_from_slice(action);
        assert!(matches!(w.decode(&Message::Binary(frame)), Ok(Tab::Action(bytes)) if bytes == action));
    }
}
