//! Small SDL2 video-only boundary. SDL runs on the viewer's main thread, never
//! in the mount service. The SDL2 Linux runtime works with Wayland and X11.
use anyhow::{Result, ensure};
use libloading::Library;
use std::{ffi::{CStr, c_char, c_void}, ptr};

type Handle = *mut c_void;
#[derive(Clone, Copy, Default)]
#[repr(C)]
struct Rect { x: i32, y: i32, w: i32, h: i32 }

// SDL2's public Linux SDL_Event union has a 56-byte ABI. Read only the fixed
// prefix of the selected variant (SDL_events.h), including on older SDL2.
#[repr(C, align(8))]
struct RawEvent([u8; 56]);

macro_rules! video_api {
    ($($field:ident : $symbol:ident ($($param:ty),*) -> $ret:ty;)*) => {
        struct Video {
            $($field: unsafe extern "C" fn($($param),*) -> $ret,)*
            _library: Library,
        }
        impl Video {
            fn load() -> Result<Self> {
                // SAFETY: only SDL2's stable C ABI below. Keep the library
                // mapped until after the last resource and SDL_Quit.
                unsafe {
                    let library = Library::new("libSDL2-2.0.so.0")?;
                    Ok(Self {
                        $($field: *library.get::<unsafe extern "C" fn($($param),*) -> $ret>(
                            concat!(stringify!($symbol), "\0").as_bytes())?,)*
                        _library: library,
                    })
                }
            }
        }
    };
}
video_api! {
    init: SDL_Init(u32) -> i32;
    quit: SDL_Quit() -> ();
    driver: SDL_GetCurrentVideoDriver() -> *const c_char;
    window: SDL_CreateWindow(*const c_char, i32, i32, i32, i32, u32) -> Handle;
    destroy_window: SDL_DestroyWindow(Handle) -> ();
    title: SDL_SetWindowTitle(Handle, *const c_char) -> ();
    size: SDL_GetWindowSize(Handle, *mut i32, *mut i32) -> ();
    flags: SDL_GetWindowFlags(Handle) -> u32;
    renderer: SDL_CreateRenderer(Handle, i32, u32) -> Handle;
    destroy_renderer: SDL_DestroyRenderer(Handle) -> ();
    clear: SDL_RenderClear(Handle) -> i32;
    texture: SDL_CreateTexture(Handle, u32, i32, i32, i32) -> Handle;
    destroy_texture: SDL_DestroyTexture(Handle) -> ();
    update: SDL_UpdateTexture(Handle, *const Rect, *const c_void, i32) -> i32;
    copy: SDL_RenderCopy(Handle, Handle, *const Rect, *const Rect) -> i32;
    present: SDL_RenderPresent(Handle) -> ();
    poll: SDL_PollEvent(*mut RawEvent) -> i32;
    mouse: SDL_GetMouseState(*mut i32, *mut i32) -> u32;
    event_state: SDL_EventState(u32, i32) -> u8;
}

pub enum Event {
    Quit,
    Redraw,
    Release,
    Move(i32, i32),
    Button(bool, u8, i32, i32),
    Key(bool, u8),
    Wheel(u8, u8, i32, i32),
}

pub struct Window {
    api: Video,
    window: Handle,
    renderer: Handle,
    texture: Handle,
    width: u16,
    height: u16,
    image: Rect,
}

impl Window {
    pub fn new() -> Result<Self> {
        let api = Video::load()?;
        // SAFETY: initialize video on the main thread. All handles start
        // empty so failures clean up just the resources created so far.
        unsafe {
            ensure!((api.init)(0x20) == 0, "SDL video unavailable");
            let mut this = Self { api, window: ptr::null_mut(), renderer: ptr::null_mut(),
                texture: ptr::null_mut(), width: 0, height: 0, image: Rect::default() };
            let api = &this.api;
            let driver = (api.driver)();
            ensure!(!driver.is_null() && matches!(CStr::from_ptr(driver).to_bytes(), b"x11" | b"wayland"));
            // File/text drops are never a remote clipboard or file channel.
            (api.event_state)(0x1000, 0);
            (api.event_state)(0x1001, 0);
            const CENTERED: i32 = 0x2fff0000;
            this.window = (api.window)(c"Gnoppix - Signing in".as_ptr(), CENTERED, CENTERED, 960, 540, 0x20);
            ensure!(!this.window.is_null());
            this.renderer = (api.renderer)(this.window, -1, 0);
            ensure!(!this.renderer.is_null());
            this.blank()?;
            Ok(this)
        }
    }

    pub fn title(&self, label: &CStr) {
        // SAFETY: SDL copies this NUL-terminated title for a live window.
        unsafe { (self.api.title)(self.window, label.as_ptr()) }
    }

    pub fn blank(&mut self) -> Result<()> {
        // SAFETY: the renderer owns the texture, which is invalidated here.
        unsafe {
            if !self.texture.is_null() {
                (self.api.destroy_texture)(self.texture);
                self.texture = ptr::null_mut();
            }
            self.image = Rect::default();
            ensure!((self.api.clear)(self.renderer) == 0);
            (self.api.present)(self.renderer);
        }
        Ok(())
    }

    pub fn begin(&mut self, width: u16, height: u16) -> Result<()> {
        self.blank()?;
        // SAFETY: SDL_PIXELFORMAT_RGB24, streaming access, validated geometry.
        self.texture = unsafe { (self.api.texture)(self.renderer, 0x17101803, 1, width.into(), height.into()) };
        ensure!(!self.texture.is_null());
        self.width = width;
        self.height = height;
        Ok(())
    }

    pub fn tile(&self, x: u16, y: u16, w: u16, h: u16, pixels: &[u8]) -> Result<()> {
        let rect = Rect { x: x.into(), y: y.into(), w: w.into(), h: h.into() };
        ensure!(!self.texture.is_null() && pixels.len() == usize::from(w) * usize::from(h) * 3);
        // SAFETY: tightly packed RGB24 with the exact source length; SDL
        // copies the tile synchronously. No partial frame is presented.
        ensure!(unsafe { (self.api.update)(self.texture, &rect, pixels.as_ptr().cast(), rect.w * 3) } == 0);
        Ok(())
    }

    pub fn paint(&mut self) -> Result<()> {
        ensure!(!self.texture.is_null());
        let (mut width, mut height) = (0, 0);
        // SAFETY: handles are owned by this window, dimensions are writable.
        unsafe { (self.api.size)(self.window, &mut width, &mut height) };
        ensure!(width > 0 && height > 0);
        let scale = (f64::from(width) / f64::from(self.width)).min(f64::from(height) / f64::from(self.height));
        let w = (f64::from(self.width) * scale).round().max(1.0) as i32;
        let h = (f64::from(self.height) * scale).round().max(1.0) as i32;
        self.image = Rect { x: (width - w) / 2, y: (height - h) / 2, w, h };
        // SAFETY: no source rectangle means the complete texture. Window
        // coordinates match renderer units (no high-DPI drawable flag).
        unsafe {
            ensure!((self.api.clear)(self.renderer) == 0);
            ensure!((self.api.copy)(self.renderer, self.texture, ptr::null(), &self.image) == 0);
            (self.api.present)(self.renderer);
        }
        Ok(())
    }

    pub fn point(&self, x: i32, y: i32) -> Option<(u16, u16)> {
        let Rect { x: left, y: top, w, h } = self.image;
        if !(left..left + w).contains(&x) || !(top..top + h).contains(&y) { return None; }
        let map = |p, extent, size| (i64::from(p) * i64::from(extent) / i64::from(size)) as u16;
        Some((map(x - left, self.width, w), map(y - top, self.height, h)))
    }

    pub fn focused(&self) -> bool {
        // SAFETY: live handle; require keyboard focus and a visible window.
        unsafe { (self.api.flags)(self.window) & (0x200 | 0x40 | 0x8) == 0x200 }
    }

    pub fn poll(&self) -> Option<Event> {
        let mut raw = RawEvent([0; 56]);
        // SAFETY: storage is aligned for SDL_Event. The initialized prefix is
        // decoded with native-endian integers and no unaligned pointer reads.
        while unsafe { (self.api.poll)(&mut raw) } != 0 {
            let data = &raw.0;
            let int = |i: usize| i32::from_ne_bytes([data[i], data[i + 1], data[i + 2], data[i + 3]]);
            return Some(match int(0) {
                0x100 => Event::Quit,
                0x200 => match data[12] {
                    14 => Event::Quit,
                    3 | 5 | 6 | 9 => Event::Redraw,
                    2 | 7 | 11 | 13 => Event::Release,
                    _ => continue,
                },
                0x300 | 0x301 if data[13] == 0 => {
                    let down = int(0) == 0x300;
                    // SDL scancodes for this subset are USB keyboard usages.
                    match int(16) {
                        0x29 if down => Event::Release,
                        key @ (0x04..=0x28 | 0x2a..=0x31 | 0x33..=0x45 | 0x49..=0x64 | 0xe0..=0xe7) => Event::Key(down, key as u8),
                        _ => continue,
                    }
                }
                0x400 => Event::Move(int(20), int(24)),
                0x401 | 0x402 if (1..=3).contains(&data[16]) => Event::Button(int(0) == 0x401, data[16], int(20), int(24)),
                0x403 => {
                    let (mut x, mut y) = (0, 0);
                    // SAFETY: both coordinates are writable for the call.
                    unsafe { (self.api.mouse)(&mut x, &mut y) };
                    let (axis, positive) = if int(20) != 0 { (int(20), 6) } else { (int(16), 9) };
                    if axis == 0 { continue; }
                    let kind = if (axis > 0) != (int(24) == 1) { positive } else { positive ^ 1 };
                    Event::Wheel(kind, axis.unsigned_abs().min(16) as u8, x, y)
                }
                // SDL's render targets/device have been reset. Never reuse
                // the partially preserved texture as a delta base.
                0x2000 | 0x2001 => Event::Quit,
                _ => continue,
            });
        }
        None
    }
}

impl Drop for Window {
    fn drop(&mut self) {
        // SAFETY: each handle was created by this SDL instance and outlives
        // its dependencies. Destruction occurs on the same thread as creation.
        unsafe {
            if !self.texture.is_null() { (self.api.destroy_texture)(self.texture); }
            if !self.renderer.is_null() { (self.api.destroy_renderer)(self.renderer); }
            if !self.window.is_null() { (self.api.destroy_window)(self.window); }
            (self.api.quit)();
        }
    }
}
