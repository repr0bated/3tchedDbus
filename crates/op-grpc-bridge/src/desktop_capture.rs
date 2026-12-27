//! Lossless native pixels from the admitted X11 connection. The root damage
//! object, cursor subscription and their socket all live for one attachment.

use std::{borrow::Cow, sync::Arc};

use _3tched_fs::mounted::{
    DesktopCommand, DesktopDecision, DesktopGuard, DesktopPhase, DesktopRight, DesktopStatus,
};
use anyhow::{Context, Result, bail, ensure};
use tokio::{io::{AsyncReadExt, AsyncWriteExt}, net::UnixStream};
use x11rb_protocol::{
    protocol::{damage, xfixes, xproto},
    x11_utils::{ReplyRequest, Request, TryParse},
};

use crate::desktop_wire::{MAX_PIXELS, MAX_SIDE, TILE_SIDE};

#[path = "desktop_input.rs"]
mod input;
pub(crate) use input::ControlReply;

pub(crate) struct ScreenFrame {
    pub(crate) revision: u64,
    pub(crate) width: u16,
    pub(crate) height: u16,
    pub(crate) full: bool,
    pub(crate) tiles: Vec<ScreenTile>,
}

pub(crate) struct ScreenTile {
    pub(crate) x: u16,
    pub(crate) y: u16,
    pub(crate) width: u16,
    pub(crate) height: u16,
    pub(crate) png: bool,
    pub(crate) pixels: Vec<u8>,
}

fn check_geometry(width: u16, height: u16) -> Result<()> {
    ensure!((1..=MAX_SIDE).contains(&width) && (1..=MAX_SIDE).contains(&height)
        && u32::from(width) * u32::from(height) <= MAX_PIXELS, "unsupported root geometry");
    Ok(())
}

#[derive(Clone, Copy)]
struct Channel {
    shift: u32,
    max: u32,
}

impl Channel {
    fn new(mask: u32, bits: u8) -> Result<Self> {
        ensure!(mask != 0 && mask.count_ones() <= 8 && 32 - mask.leading_zeros() <= u32::from(bits),
            "root color cannot be represented losslessly in RGB24");
        let shift = mask.trailing_zeros();
        let max = mask >> shift;
        ensure!(max & (max + 1) == 0, "unsupported noncontiguous root color mask");
        Ok(Self { shift, max })
    }

    fn component(self, pixel: u32) -> u8 {
        ((((pixel >> self.shift) & self.max) * 255 + self.max / 2) / self.max) as u8
    }
}

struct Format {
    depth: u8,
    visual: u32,
    bytes: usize,
    pad: usize,
    little_endian: bool,
    channels: [Channel; 3],
    byte_offsets: Option<[usize; 3]>,
}

impl Format {
    fn new(setup: &xproto::Setup, screen: &xproto::Screen) -> Result<Self> {
        let visual = screen.allowed_depths.iter().find(|depth| depth.depth == screen.root_depth)
            .and_then(|depth| depth.visuals.iter().find(|v| v.visual_id == screen.root_visual))
            .context("missing root visual")?;
        ensure!(visual.class == xproto::VisualClass::TRUE_COLOR, "unsupported root visual class");
        let layout = setup.pixmap_formats.iter().find(|p| p.depth == screen.root_depth)
            .context("missing root pixmap format")?;
        ensure!(matches!(layout.bits_per_pixel, 8 | 16 | 24 | 32)
            && matches!(layout.scanline_pad, 8 | 16 | 32), "unsupported root pixmap format");
        let little_endian = setup.image_byte_order == xproto::ImageOrder::LSB_FIRST;
        ensure!(little_endian || setup.image_byte_order == xproto::ImageOrder::MSB_FIRST,
            "unsupported root image byte order");
        let (r, g, b) = (visual.red_mask, visual.green_mask, visual.blue_mask);
        ensure!(r & g == 0 && r & b == 0 && g & b == 0, "overlapping root color masks");
        let channels = [
            Channel::new(r, layout.bits_per_pixel)?,
            Channel::new(g, layout.bits_per_pixel)?,
            Channel::new(b, layout.bits_per_pixel)?,
        ];
        let bytes = usize::from(layout.bits_per_pixel / 8);
        let byte_offsets = channels.iter().all(|c| c.max == 255 && c.shift % 8 == 0)
            .then(|| channels.map(|c| {
                let from_low = c.shift as usize / 8;
                if little_endian { from_low } else { bytes - 1 - from_low }
            }));
        Ok(Self { depth: screen.root_depth, visual: screen.root_visual, bytes,
            pad: usize::from(layout.scanline_pad / 8), little_endian, channels, byte_offsets })
    }

    fn append_rgb(&self, native: &[u8], rgb: &mut Vec<u8>) {
        if let Some([r, g, b]) = self.byte_offsets {
            for p in native.chunks_exact(self.bytes) {
                rgb.extend_from_slice(&[p[r], p[g], p[b]]);
            }
        } else {
            for p in native.chunks_exact(self.bytes) {
                let mut value = [0; 4];
                let pixel = if self.little_endian {
                    value[..self.bytes].copy_from_slice(p);
                    u32::from_le_bytes(value)
                } else {
                    value[4 - self.bytes..].copy_from_slice(p);
                    u32::from_be_bytes(value)
                };
                rgb.extend_from_slice(&self.channels.map(|c| c.component(pixel)));
            }
        }
    }
}

#[derive(Clone, Copy)]
struct Tile {
    x: u16,
    y: u16,
    width: u16,
    height: u16,
}

struct Image {
    width: u16,
    height: u16,
    stride: usize,
    native: Vec<u8>,
}

impl Image {
    fn rows(&self, tile: Tile, bytes: usize) -> impl Iterator<Item = &[u8]> {
        let offset = usize::from(tile.x) * bytes;
        let end = offset + usize::from(tile.width) * bytes;
        self.native.chunks_exact(self.stride).skip(usize::from(tile.y)).take(usize::from(tile.height))
            .map(move |row| &row[offset..end])
    }

    fn render(&self, tile: Tile, format: &Format, cursor: &Cursor) -> Vec<u8> {
        let mut rgb = Vec::with_capacity(usize::from(tile.width) * usize::from(tile.height) * 3);
        for row in self.rows(tile, format.bytes) {
            format.append_rgb(row, &mut rgb);
        }
        cursor.blend(tile, &mut rgb);
        rgb
    }
}

#[derive(Clone)]
struct Cursor {
    x: i16,
    y: i16,
    shape: Arc<xfixes::GetCursorImageReply>,
}

impl Cursor {
    fn bounds(&self, tile: Tile) -> (i32, i32, i32, i32) {
        let left = i32::from(self.x) - i32::from(self.shape.xhot) - i32::from(tile.x);
        let top = i32::from(self.y) - i32::from(self.shape.yhot) - i32::from(tile.y);
        (left, top, left + i32::from(self.shape.width), top + i32::from(self.shape.height))
    }

    fn intersects(&self, tile: Tile) -> bool {
        let (left, top, right, bottom) = self.bounds(tile);
        left < i32::from(tile.width) && top < i32::from(tile.height) && right > 0 && bottom > 0
    }

    fn blend(&self, tile: Tile, rgb: &mut [u8]) {
        let (left, top, right, bottom) = self.bounds(tile);
        for y in top.max(0)..bottom.min(i32::from(tile.height)) {
            for x in left.max(0)..right.min(i32::from(tile.width)) {
                let src = ((y - top) * i32::from(self.shape.width) + x - left) as usize;
                let dst = (y * i32::from(tile.width) + x) as usize * 3;
                // XFixes supplies premultiplied ARGB in native protocol words.
                let [alpha, r, g, b] = self.shape.cursor_image[src].to_be_bytes();
                for (background, foreground) in rgb[dst..dst + 3].iter_mut().zip([r, g, b]) {
                    let behind = (u16::from(*background) * u16::from(255 - alpha) + 127) / 255;
                    *background = foreground.saturating_add(behind as u8);
                }
            }
        }
    }
}

fn encode(tile: Tile, rgb: Vec<u8>) -> Result<ScreenTile> {
    let mut compressed = Vec::new();
    let mut encoder = png::Encoder::new(&mut compressed, u32::from(tile.width), u32::from(tile.height));
    encoder.set_color(png::ColorType::Rgb);
    encoder.set_depth(png::BitDepth::Eight);
    encoder.set_compression(png::Compression::Fast);
    let mut writer = encoder.write_header()?;
    writer.write_image_data(&rgb)?;
    writer.finish()?;
    let png = compressed.len() < rgb.len();
    Ok(ScreenTile { x: tile.x, y: tile.y, width: tile.width, height: tile.height, png,
        pixels: if png { compressed.into_boxed_slice().into_vec() } else { rgb } })
}

struct XConnection {
    socket: UnixStream,
    sequence: u16,
    damage_event: Option<u8>,
    cursor_event: Option<u8>,
    dirty: bool,
    cursor_changed: bool,
    configured: bool,
    input: input::Input,
}

impl XConnection {
    async fn send(&mut self, opcode: u8, request: impl Request) -> Result<()> {
        let (bytes, _) = request.serialize(opcode);
        self.socket.write_all(&bytes).await?;
        self.sequence = self.sequence.wrapping_add(1);
        Ok(())
    }

    // Only one reply is outstanding. Core events and both selected extensions
    // have fixed-size events. Never skip an unknown variable-length XGE packet.
    async fn header(&mut self) -> Result<[u8; 32]> {
        // A root configure can queue void release requests while this reply
        // is in flight. They don't change the expected reply's sequence.
        let expected = self.sequence;
        loop {
            let mut header = [0; 32];
            self.socket.read_exact(&mut header).await?;
            match header[0] {
                // FakeInput is a void request. Drain its error before the
                // following reply, retaining the independently usable viewer.
                0 if self.input.rejected(&header) => continue,
                0 => return Err(XError { code: header[1], major: header[10],
                    sequence: u16::from_ne_bytes([header[2], header[3]]) }.into()),
                1 => {
                    ensure!(u16::from_ne_bytes([header[2], header[3]]) == expected,
                        "unexpected native reply sequence");
                    return Ok(header);
                }
                event if event & 0x7f == 35 => bail!("unexpected generic X11 event"),
                xproto::CONFIGURE_NOTIFY_EVENT => {
                    self.dirty = true;
                    self.configured = true;
                    self.release_input()?;
                }
                event if Some(event) == self.damage_event => self.dirty = true,
                event if Some(event) == self.cursor_event => self.cursor_changed = true,
                _ => {}
            }
        }
    }

    async fn fixed<R: ReplyRequest>(&mut self, opcode: u8, request: R) -> Result<R::Reply> {
        self.send(opcode, request).await?;
        let header = self.header().await?;
        ensure!(header[4..8] == [0; 4], "unexpected native reply data");
        Ok(R::Reply::try_parse(&header)?.0)
    }

    async fn extension(&mut self, name: &'static [u8]) -> Result<xproto::QueryExtensionReply> {
        let reply = self.fixed(0, xproto::QueryExtensionRequest { name: Cow::Borrowed(name) }).await?;
        ensure!(reply.present && reply.major_opcode >= 128 && (64..127).contains(&reply.first_event),
            "missing required native capture extension");
        Ok(reply)
    }
}

#[derive(Debug, thiserror::Error)]
#[error("native X11 request failed (opcode {major}, error {code})")]
struct XError {
    code: u8,
    major: u8,
    sequence: u16,
}

struct CaptureAuthority {
    guard: Arc<DesktopGuard>,
    reserved: u64,
}

fn active(status: DesktopStatus) -> Result<u64> {
    ensure!(matches!(status.phase, DesktopPhase::ActiveView | DesktopPhase::ActiveControl),
        "desktop capture authority ended");
    Ok(status.revision)
}

impl CaptureAuthority {
    async fn revision(&self) -> Result<Option<u64>> {
        super::guard_worker(&self.guard, |guard| {
            let revision = active(guard.status()?)?;
            match guard.request(DesktopCommand::Check(DesktopRight::Capture, revision))? {
                DesktopDecision::Allowed => Ok(Some(revision)),
                // A concurrent decision or a control-only downgrade admits no work this tick.
                DesktopDecision::Busy => Ok(None),
                DesktopDecision::Denied if active(guard.status()?)? != revision => Ok(None),
                _ => bail!("desktop capture denied"),
            }
        }).await
    }

    async fn reserve(&mut self, width: u16, height: u16, native_bytes: usize) -> Result<()> {
        // Absolute peak: retained and incoming native images, up to one RGB24
        // frame of clipped tiles, plus cursor/encoder scratch and bounded IPC/credit.
        // The host keeps this high-water charge until the exact viewer claim closes.
        const SCRATCH_AND_QUEUES: u64 = 4 * 1024 * 1024;
        let charge = 2 * native_bytes as u64 + 3 * u64::from(width) * u64::from(height)
            + SCRATCH_AND_QUEUES;
        if charge > self.reserved {
            super::guard_worker(&self.guard, move |guard| {
                ensure!(guard.request(DesktopCommand::ReserveBytes(charge))? == DesktopDecision::Allowed,
                    "desktop capture capacity unavailable");
                Ok(())
            }).await?;
            self.reserved = charge;
        }
        Ok(())
    }
}

// Unsupported native layouts block only a negotiated pixel stream. The
// existing catalog-only attachment still uses the verified workspace lifetime.
pub(crate) struct ScreenCapture(Result<NativeCapture>);

impl ScreenCapture {
    pub(super) fn new(socket: UnixStream, setup: xproto::Setup, guard: Arc<DesktopGuard>) -> Result<Self> {
        ensure!(!setup.roots.is_empty(), "verified display has no screen");
        Ok(Self(NativeCapture::new(socket, setup, guard)))
    }

    fn native(&mut self) -> Result<&mut NativeCapture> {
        self.0.as_mut().map_err(|error| anyhow::anyhow!("{error}")).context("native screen layout")
    }

    pub(crate) async fn capture_frame(&mut self) -> Result<Option<ScreenFrame>> {
        self.native()?.capture_frame().await
    }
}

struct NativeCapture {
    connection: XConnection,
    root: u32,
    format: Format,
    damage_id: u32,
    extensions: Option<(u8, u8)>,
    previous: Option<Image>,
    cursor: Option<Cursor>,
    base_revision: Option<u64>,
    authority: CaptureAuthority,
}

impl NativeCapture {
    fn new(socket: UnixStream, setup: xproto::Setup, guard: Arc<DesktopGuard>) -> Result<Self> {
        // The resolved :N identifies screen zero. XFixes cursor positions
        // cannot disambiguate multiple independent roots.
        let [screen] = setup.roots.as_slice() else { bail!("unsupported X11 screen count") };
        check_geometry(screen.width_in_pixels, screen.height_in_pixels)?;
        let damage_id = setup.resource_id_base;
        ensure!(damage_id != 0 && damage_id & setup.resource_id_mask == 0, "invalid X11 resource base");
        Ok(Self {
            connection: XConnection { socket, sequence: 0, damage_event: None, cursor_event: None,
                dirty: true, cursor_changed: true, configured: false,
                input: input::Input::new(setup.min_keycode, setup.max_keycode) },
            root: screen.root, format: Format::new(&setup, screen)?, damage_id,
            extensions: None, previous: None, cursor: None, base_revision: None,
            authority: CaptureAuthority { guard, reserved: 0 },
        })
    }

    async fn subscribe(&mut self) -> Result<(u8, u8)> {
        if let Some(extensions) = self.extensions { return Ok(extensions); }
        let x = &mut self.connection;
        let damage = x.extension(b"DAMAGE").await?;
        let fixes = x.extension(b"XFIXES").await?;
        let fixes_version = x.fixed(fixes.major_opcode, xfixes::QueryVersionRequest {
            client_major_version: 2, client_minor_version: 0 }).await?;
        let damage_version = x.fixed(damage.major_opcode, damage::QueryVersionRequest {
            client_major_version: 1, client_minor_version: 1 }).await?;
        ensure!(fixes_version.major_version >= 2 && damage_version.major_version == 1,
            "unsupported native capture extension versions");
        x.damage_event = Some(damage.first_event + damage::NOTIFY_EVENT);
        x.cursor_event = Some(fixes.first_event + xfixes::CURSOR_NOTIFY_EVENT);
        x.send(damage.major_opcode, damage::CreateRequest { damage: self.damage_id, drawable: self.root,
            level: damage::ReportLevel::NON_EMPTY }).await?;
        x.send(fixes.major_opcode, xfixes::SelectCursorInputRequest { window: self.root,
            event_mask: xfixes::CursorNotifyMask::DISPLAY_CURSOR }).await?;
        x.send(0, xproto::ChangeWindowAttributesRequest { window: self.root,
            value_list: Cow::Owned(xproto::ChangeWindowAttributesAux::new()
                .event_mask(xproto::EventMask::STRUCTURE_NOTIFY)) }).await?;
        let extensions = (damage.major_opcode, fixes.major_opcode);
        self.extensions = Some(extensions);
        Ok(extensions)
    }

    async fn pointer(&mut self, fixes: u8, position: xproto::QueryPointerReply) -> Result<Cursor> {
        let x = &mut self.connection;
        if !x.cursor_changed && let Some(cursor) = &self.cursor {
            return Ok(Cursor { x: position.root_x, y: position.root_y, shape: cursor.shape.clone() });
        }
        x.cursor_changed = false;
        x.send(fixes, xfixes::GetCursorImageRequest).await?;
        let header = x.header().await?;
        let width = u16::from_ne_bytes([header[12], header[13]]);
        let height = u16::from_ne_bytes([header[14], header[15]]);
        // A large accessibility cursor can overlap several wire tiles. Bound
        // the cursor allocation separately inside the reserved scratch budget.
        let pixels = u32::from(width) * u32::from(height);
        ensure!(pixels > 0 && pixels <= 512 * 512
            && u32::from_ne_bytes(header[4..8].try_into()?) == pixels,
            "unsupported native cursor image");
        let mut response = Vec::from(header);
        response.resize(32 + usize::from(width) * usize::from(height) * 4, 0);
        x.socket.read_exact(&mut response[32..]).await?;
        let shape = xfixes::GetCursorImageReply::try_parse(&response)?.0;
        ensure!(shape.xhot < width && shape.yhot < height, "invalid native cursor hotspot");
        Ok(Cursor { x: shape.x, y: shape.y, shape: Arc::new(shape) })
    }

    async fn read_image(&mut self, damage: u8, revision: u64) -> Result<Option<Image>> {
        let x = &mut self.connection;
        // Clear first. A draw between the subtraction and GetImage schedules another read.
        x.dirty = false;
        x.send(damage, damage::SubtractRequest { damage: self.damage_id, repair: 0, parts: 0 }).await?;
        let geometry = x.fixed(0, xproto::GetGeometryRequest { drawable: self.root }).await?;
        let (width, height) = (geometry.width, geometry.height);
        ensure!(geometry.root == self.root && geometry.depth == self.format.depth, "native root changed");
        check_geometry(width, height)?;
        let stride = (usize::from(width) * self.format.bytes).next_multiple_of(self.format.pad);
        let length = (stride * usize::from(height)).next_multiple_of(4);
        self.authority.reserve(width, height, length).await?;
        if active(self.authority.guard.status()?)? != revision {
            x.dirty = true;
            return Ok(None);
        }
        x.send(0, xproto::GetImageRequest { format: xproto::ImageFormat::Z_PIXMAP, drawable: self.root,
            x: 0, y: 0, width, height, plane_mask: u32::MAX }).await?;
        let expected = x.sequence;
        let header = match x.header().await {
            Ok(header) => header,
            Err(error) if error.downcast_ref::<XError>().is_some_and(|e| e.code == xproto::MATCH_ERROR
                && e.major == xproto::GET_IMAGE_REQUEST && e.sequence == expected) => {
                // A shrink between geometry and GetImage makes the old rectangle invalid.
                let now = x.fixed(0, xproto::GetGeometryRequest { drawable: self.root }).await?;
                ensure!((now.width, now.height) != (width, height), "native root image unavailable");
                x.dirty = true;
                return Ok(None);
            }
            Err(error) => return Err(error),
        };
        ensure!(header[1] == self.format.depth
            && u32::from_ne_bytes(header[8..12].try_into()?) == self.format.visual
            && u32::from_ne_bytes(header[4..8].try_into()?) as usize == length / 4,
            "unexpected native image layout");
        let mut native = vec![0; length];
        x.socket.read_exact(&mut native).await?;
        Ok(Some(Image { width, height, stride, native }))
    }

    /// Cancel only when discarding the connection. In-flight replies belong to this frame.
    async fn capture_frame(&mut self) -> Result<Option<ScreenFrame>> {
        let Some(revision) = self.authority.revision().await.context("native capture admission")? else { return Ok(None) };
        if self.base_revision != Some(revision) || self.connection.configured {
            self.connection.release_input()?;
            self.connection.configured = false;
            self.previous = None;
            self.cursor = None;
            self.connection.dirty = true;
            self.connection.cursor_changed = true;
        }
        let (damage, fixes) = self.subscribe().await.context("native display extensions")?;
        // Order outstanding damage/shape events. No image allocation precedes the charge.
        let position = self.connection.fixed(0, xproto::QueryPointerRequest { window: self.root }).await
            .context("native pointer query")?;
        ensure!(position.same_screen && position.root == self.root, "pointer on another root");
        let update = if self.connection.dirty {
            let Some(image) = self.read_image(damage, revision).await.context("native root image")? else {
                self.connection.cursor_changed = true;
                return Ok(None);
            };
            Some(image)
        } else {
            None
        };
        let cursor = self.pointer(fixes, position).await.context("native cursor image")?;
        // An event observed mid-read invalidates this entire base, even
        // when a rapid resize restores the original pixel dimensions.
        if self.connection.configured { return Ok(None); }
        let moved = self.cursor.as_ref().is_none_or(|old| {
            old.x != cursor.x || old.y != cursor.y || !Arc::ptr_eq(&old.shape, &cursor.shape)
        });
        if update.is_none() && !moved { return Ok(None); }
        let image = update.as_ref().or(self.previous.as_ref()).context("missing root image")?;
        let (width, height) = (image.width, image.height);
        let base = self.previous.as_ref().filter(|old| (old.width, old.height) == (width, height))
            .zip(self.cursor.as_ref());
        let full = base.is_none();
        let mut tiles = Vec::new();
        for y in (0..height).step_by(usize::from(TILE_SIDE)) {
            tokio::task::yield_now().await;
            for x in (0..width).step_by(usize::from(TILE_SIDE)) {
                let tile = Tile { x, y, width: TILE_SIDE.min(width - x), height: TILE_SIDE.min(height - y) };
                if let Some((old, pointer)) = base {
                    let cursor_affects = moved && (cursor.intersects(tile) || pointer.intersects(tile));
                    if !cursor_affects && (update.is_none()
                        || old.rows(tile, self.format.bytes).eq(image.rows(tile, self.format.bytes))) {
                        continue;
                    }
                }
                let rgb = image.render(tile, &self.format, &cursor);
                // Ignore changes to padding/unused bits or pixels covered by an opaque cursor.
                if let Some((old, pointer)) = base && rgb == old.render(tile, &self.format, pointer) {
                    continue;
                }
                tiles.push(encode(tile, rgb)?);
                // Allow lock, guard closure and peer loss to cancel a busy full frame.
                tokio::task::yield_now().await;
            }
        }
        if active(self.authority.guard.status()?)? != revision { return Ok(None); }
        if let Some(image) = update { self.previous = Some(image); }
        self.cursor = Some(cursor);
        self.base_revision = Some(revision);
        Ok((!tiles.is_empty()).then_some(ScreenFrame { revision, width, height, full, tiles }))
    }
}
