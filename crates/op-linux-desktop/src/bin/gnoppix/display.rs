//! The XFCE pixel subset of 3tched.desktop.v1. The guest composites the
//! cursor into RGB tiles. Never accept JSON patches, actions or another codec.
use super::window::{Event, Window};
use anyhow::{Context, Result, bail, ensure};
use std::{io::Cursor, time::Duration};
use tokio::{io::{AsyncWrite, AsyncWriteExt}, time::{Instant, timeout}};

const TILE: u16 = 128;
const SIDE: u16 = 3840;
const MAX_PIXELS: u32 = 8_294_400;
const LIVENESS: Duration = Duration::from_secs(8);
const CREDIT: u16 = 0x101;
const PRESENTED: u16 = 0x102;
const FOCUS: u16 = 0x104;
const RELEASE: u16 = 0x105;
const INPUT: u16 = 0x106;
const PONG: u16 = 0x107;
const DISCONNECT: u16 = 0x108;

// Callers match the complete body length before reading any field.
fn short(bytes: &[u8], i: usize) -> u16 {
    u16::from_be_bytes([bytes[i], bytes[i + 1]])
}
fn word(bytes: &[u8], i: usize) -> u32 {
    u32::from_be_bytes([bytes[i], bytes[i + 1], bytes[i + 2], bytes[i + 3]])
}

#[derive(Default)]
struct Frame {
    width: u16,
    height: u16,
    presented: u32,
    pending: u32,
    remaining: u16,
    rows: [u32; (SIDE / TILE) as usize],
}

impl Frame {
    fn begin(&mut self, body: &[u8]) -> Result<bool> {
        let (frame, base) = (word(body, 0), word(body, 4));
        let (width, height, tiles) = (short(body, 8), short(body, 10), short(body, 14));
        ensure!((1..=SIDE).contains(&width) && (1..=SIDE).contains(&height)
            && u32::from(width) * u32::from(height) <= MAX_PIXELS);
        let cells = width.div_ceil(TILE) * height.div_ceil(TILE);
        ensure!(body[12] <= 1 && body[13] == 1 && (1..=cells).contains(&tiles));
        let full = body[12] == 1;
        if full {
            ensure!(frame == 1 && base == 0 && tiles == cells);
            self.presented = 0;
        } else {
            ensure!(self.pending == 0 && base != 0 && base == self.presented
                && base.checked_add(1) == Some(frame) && (width, height) == (self.width, self.height));
        }
        self.width = width;
        self.height = height;
        self.pending = frame;
        self.remaining = tiles;
        self.rows.fill(0);
        Ok(full)
    }

    fn tile(&mut self, body: &[u8]) -> Result<(u16, u16, u16, u16)> {
        let (x, y, w, h) = (short(body, 0), short(body, 2), short(body, 4), short(body, 6));
        ensure!(self.remaining != 0 && x < self.width && y < self.height
            && x.is_multiple_of(TILE) && y.is_multiple_of(TILE)
            && w == TILE.min(self.width - x) && h == TILE.min(self.height - y));
        let row = &mut self.rows[usize::from(y / TILE)];
        let bit = 1u32 << (x / TILE);
        ensure!(*row & bit == 0, "duplicate tile");
        *row |= bit;
        self.remaining -= 1;
        Ok((x, y, w, h))
    }
}

fn rgb<'a>(body: &'a [u8], w: u16, h: u16, scratch: &'a mut Vec<u8>) -> Result<&'a [u8]> {
    let size = usize::from(w) * usize::from(h) * 3;
    let bytes = &body[9..];
    match body[8] {
        1 if bytes.len() == size => Ok(bytes),
        2 if bytes.len() < size => {
            // Reject oversized images before a decoder can allocate rows.
            ensure!(bytes.len() >= 33 && word(bytes, 16) == u32::from(w) && word(bytes, 20) == u32::from(h)
                && bytes[24..29] == [8, 2, 0, 0, 0]);
            let mut decoder = png::Decoder::new(Cursor::new(bytes));
            decoder.set_limits(png::Limits { bytes: 256 * 1024 });
            let mut reader = decoder.read_info()?;
            ensure!(reader.info().animation_control.is_none() && reader.output_buffer_size() == Some(size));
            scratch.resize(size, 0);
            let decoded = reader.next_frame(scratch)?;
            ensure!(decoded.buffer_size() == size && decoded.color_type == png::ColorType::Rgb);
            reader.finish()?;
            Ok(scratch)
        }
        _ => bail!("invalid desktop tile"),
    }
}

#[derive(Clone, Copy, PartialEq, Eq, Default)]
enum Capture {
    #[default]
    Idle,
    Requested(u32),
    Active(u32),
    Releasing(u32),
}

pub struct Display {
    sent: u32,
    received: u32,
    epoch: u32,
    credit: u64,
    ping: u32,
    acknowledged: u32,
    first_paint: Option<Instant>,
    live_until: Instant,
    ready: bool,
    view_only: bool,
    frame: Frame,
    scratch: Vec<u8>,
    capture: Capture,
    held: [bool; 256],
}

impl Display {
    pub fn new(deadline: Instant) -> Self {
        Self {
            sent: 0, received: 0, epoch: 0, credit: 0, ping: 0, acknowledged: 0,
            first_paint: Some(deadline), live_until: Instant::now() + LIVENESS,
            ready: false, view_only: false, frame: Frame::default(), scratch: Vec::new(),
            capture: Capture::Idle, held: [false; 256],
        }
    }

    pub fn deadline(&self) -> Instant {
        self.first_paint.map_or(self.live_until, |deadline| deadline.min(self.live_until))
    }

    fn status(&self, window: &Window) {
        window.title(if self.frame.presented == 0 { c"Gnoppix - Connecting" }
            else if self.view_only { c"Gnoppix - View only" }
            else { match self.capture {
                Capture::Idle => c"Gnoppix - Click image to take control",
                Capture::Requested(_) => c"Gnoppix - Requesting control",
                Capture::Active(_) => c"Gnoppix - In control - Esc to release",
                Capture::Releasing(_) => c"Gnoppix - Releasing control",
            }});
    }

    fn reset(&mut self) {
        self.held.fill(false);
        self.capture = Capture::Idle;
    }

    async fn send(&mut self, out: &mut (impl AsyncWrite + Unpin), kind: u16, body: &[u8]) -> Result<()> {
        self.sent = self.sent.checked_add(1).context("sequence exhausted")?;
        // Largest client record: 12-byte header + focus, frame, count, one event.
        let mut bytes = [0; 27];
        let size = 12 + body.len();
        bytes[..2].copy_from_slice(&kind.to_be_bytes());
        bytes[2..6].copy_from_slice(&self.epoch.to_be_bytes());
        bytes[6..10].copy_from_slice(&self.sent.to_be_bytes());
        bytes[10..12].copy_from_slice(&(body.len() as u16).to_be_bytes());
        bytes[12..size].copy_from_slice(body);
        timeout(Duration::from_millis(500), out.write_all(&bytes[..size])).await??;
        Ok(())
    }

    pub async fn receive(&mut self, record: &[u8], window: &mut Window, out: &mut (impl AsyncWrite + Unpin)) -> Result<bool> {
        let (kind, epoch, seq) = (short(record, 0), word(record, 2), word(record, 6));
        let body = &record[12..];
        let full = kind == 2 && body.len() == 16 && body[12] == 1;
        ensure!(self.received.checked_add(1) == Some(seq) && self.epoch.checked_add(u32::from(full)) == Some(epoch));
        self.received = seq;
        match (kind, body.len()) {
            (1, 1) => match body[0] {
                1 if seq == 1 => window.title(c"Gnoppix - Starting desktop"),
                2 if !self.ready => {
                    self.ready = true;
                    self.status(window);
                }
                3 if self.ready => {
                    self.view_only = true;
                    self.reset();
                    self.status(window);
                }
                4 if self.ready => {
                    self.ready = false;
                    self.frame = Frame::default();
                    self.reset();
                    window.blank()?;
                    window.title(c"Gnoppix - Interrupted");
                }
                5 => return Err(super::Failure("Desktop access denied.").into()),
                6 => return Err(super::Failure("Desktop unavailable.").into()),
                7 => return Err(super::Failure("Desktop busy.").into()),
                8 => return Err(super::Failure("Desktop already in use.").into()),
                9 => return Err(super::Failure("Desktop is off.").into()),
                10 => return Err(super::Failure("Outcome unknown. Check the receipt before reopening.").into()),
                11 => return Ok(false),
                _ => bail!("invalid desktop state"),
            },
            (2, 16) if self.ready => {
                if self.frame.begin(body)? {
                    self.epoch = epoch;
                    self.reset();
                    window.begin(self.frame.width, self.frame.height)?;
                    self.status(window);
                }
            }
            (3, 10..) if self.ready => {
                let (x, y, w, h) = self.frame.tile(body)?;
                window.tile(x, y, w, h, rgb(body, w, h, &mut self.scratch)?)?;
            }
            (4, 4) if self.ready => {
                let frame = word(body, 0);
                ensure!(frame != 0 && self.frame.pending == frame && self.frame.remaining == 0);
                ensure!(Instant::now() < self.deadline());
                window.paint()?;
                self.first_paint = None;
                let first = self.frame.presented == 0;
                self.frame.presented = frame;
                self.frame.pending = 0;
                self.send(out, PRESENTED, body).await?;
                if first { self.status(window); }
            }
            (6, 5) if self.ready => {
                let id = word(body, 1);
                match (body[0], self.capture) {
                    (1, Capture::Requested(current)) if id == current => self.capture = Capture::Active(id),
                    // A release can cross the positive acknowledgement in flight.
                    (1, Capture::Releasing(current)) if id == current => {}
                    (0, Capture::Requested(current) | Capture::Active(current) | Capture::Releasing(current)) if id == current => self.reset(),
                    _ => bail!("unexpected focus acknowledgement"),
                }
                self.status(window);
            }
            (7, 8) => {
                let (ping, ack) = (word(body, 0), word(body, 4));
                ensure!(self.ping.checked_add(1) == Some(ping) && (self.acknowledged..=self.ping).contains(&ack));
                if ack > self.acknowledged { self.live_until = Instant::now() + LIVENESS; }
                self.acknowledged = ack;
                self.ping = ping;
                self.send(out, PONG, &body[..4]).await?;
            }
            _ => bail!("unexpected desktop record"),
        }
        // Credit all charged wire bytes, including headers, as soon as the
        // record has been consumed. Never wait for END to credit a large frame.
        if (2..=5).contains(&kind) {
            self.credit += record.len() as u64;
            self.send(out, CREDIT, &self.credit.to_be_bytes()).await?;
        }
        Ok(true)
    }

    async fn release(&mut self, window: &Window, out: &mut (impl AsyncWrite + Unpin)) -> Result<()> {
        if let Capture::Active(id) | Capture::Requested(id) = self.capture {
            self.capture = Capture::Releasing(id);
            self.held.fill(false);
            self.status(window);
            self.send(out, RELEASE, &id.to_be_bytes()).await?;
        }
        Ok(())
    }

    pub async fn event(&mut self, event: Event, window: &mut Window, out: &mut (impl AsyncWrite + Unpin)) -> Result<bool> {
        let (kind, arg, point) = match event {
            Event::Quit => {
                self.release(window, out).await?;
                self.send(out, DISCONNECT, &[]).await?;
                return Ok(false);
            }
            Event::Release | Event::Redraw => {
                self.release(window, out).await?;
                if matches!(event, Event::Redraw) && self.frame.presented != 0 && self.frame.pending == 0 {
                    window.paint()?;
                }
                return Ok(true);
            }
            Event::Key(down, key) => (if down { 4 } else { 5 }, key, Some((0, 0))),
            Event::Move(x, y) => (1, 0, window.point(x, y)),
            Event::Button(down, button, x, y) => (if down { 2 } else { 3 }, button, window.point(x, y)),
            Event::Wheel(kind, steps, x, y) => (kind, steps, window.point(x, y)),
        };
        if self.view_only || self.frame.presented == 0 { return Ok(true); }
        let Some((x, y)) = point.filter(|_| window.focused()) else {
            self.release(window, out).await?;
            return Ok(true);
        };
        if kind == 2 && arg == 1 && self.capture == Capture::Idle {
            self.send(out, FOCUS, &self.frame.presented.to_be_bytes()).await?;
            self.capture = Capture::Requested(self.sent);
            self.status(window);
            return Ok(true);
        }
        let Capture::Active(id) = self.capture else { return Ok(true); };
        if (2..=5).contains(&kind) {
            let held = &mut self.held[usize::from(arg)];
            let down = matches!(kind, 2 | 4);
            if *held == down { return Ok(true); }
            *held = down;
        }
        let mut body = [0; 15];
        body[..4].copy_from_slice(&id.to_be_bytes());
        body[4..8].copy_from_slice(&self.frame.presented.to_be_bytes());
        body[8..11].copy_from_slice(&[1, kind, arg]);
        body[11..13].copy_from_slice(&x.to_be_bytes());
        body[13..].copy_from_slice(&y.to_be_bytes());
        self.send(out, INPUT, &body).await?;
        Ok(true)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn clipped_right_edge_cannot_be_substituted_by_a_second_left_tile() {
        let mut frame = Frame::default();
        // Full frame: 129 x 1, two tiles. A duplicate cannot complete it.
        frame.begin(&[0,0,0,1, 0,0,0,0, 0,129, 0,1, 1,1, 0,2]).unwrap();
        let left = [0,0, 0,0, 0,128, 0,1];
        frame.tile(&left).unwrap();
        assert!(frame.tile(&left).is_err());
        assert!(frame.tile(&[0,128, 0,0, 0,128, 0,1]).is_err());
        assert_eq!(frame.remaining, 1);
        frame.tile(&[0,128, 0,0, 0,1, 0,1]).unwrap();
        assert_eq!(frame.remaining, 0);
    }

    #[tokio::test]
    async fn heartbeat_progress_cannot_extend_the_first_paint_deadline() {
        let open = Instant::now() + Duration::from_secs(3);
        let mut display = Display::new(open);
        display.live_until = open + LIVENESS;
        assert_eq!(display.deadline(), open);
    }
}
