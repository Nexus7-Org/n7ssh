//! CRT desktop window powered by winit + softbuffer (zero GPU/OpenGL required).
use super::{DisplayHost, Waker};
use crate::{
    config::Config,
    input::{Button, Event, Key, KeyEv, Mods, Pointer},
    render::{icon, raster::{PxRect, Raster}},
    theme::Theme,
};
use anyhow::{Context, Result};
use ratatui::{Frame, Terminal};
use std::{
    num::NonZeroU32,
    path::PathBuf,
    rc::Rc,
    sync::{
        Arc,
        atomic::{AtomicBool, Ordering},
    },
    time::Duration,
};
use winit::{
    application::ApplicationHandler,
    dpi::PhysicalSize,
    event::{ElementState, MouseButton, MouseScrollDelta, WindowEvent},
    event_loop::{ActiveEventLoop, EventLoop},
    keyboard::{Key as WKey, NamedKey},
    platform::pump_events::{EventLoopExtPumpEvents, PumpStatus},
    window::Window,
};

type Surface = softbuffer::Surface<Rc<Window>, Rc<Window>>;

enum Raw {
    Key(KeyEv),
    MovePx(usize, usize),
    Button(Button, bool),
    Wheel(i32),
    HoveredFile(PathBuf),
    HoveredFileCancelled,
    DroppedFile(PathBuf),
    Wake,
    Resized,
    Exposed,
    Quit,
}

struct State {
    want: (u32, u32),
    window: Option<Rc<Window>>,
    surface: Option<Surface>,
    surface_size: (usize, usize),
    size: (usize, usize),
    mods: Mods,
    events: Vec<Raw>,
    scroll: f64,
    error: Option<anyhow::Error>,
}

pub struct WindowHost {
    event_loop: EventLoop<()>,
    state: State,
    term: Terminal<Raster>,
    pointer: Pointer,
    theme: Theme,
    cfg: Config,
    wake_pending: Arc<AtomicBool>,
}

impl WindowHost {
    pub fn new(theme: &Theme, cfg: &Config) -> Result<Self> {
        let want = (cfg.window_width.max(640), cfg.window_height.max(400));
        let mut event_loop = EventLoop::new().context("no Wayland or X11 display available (try --tui)")?;
        let mut state = State {
            want,
            window: None,
            surface: None,
            surface_size: (0, 0),
            size: (want.0 as usize, want.1 as usize),
            mods: Mods::default(),
            events: vec![],
            scroll: 0.0,
            error: None,
        };
        for _ in 0..20 {
            if let PumpStatus::Exit(_) = event_loop.pump_app_events(Some(Duration::from_millis(15)), &mut state) {
                anyhow::bail!("window exited during startup");
            }
            if let Some(e) = state.error.take() {
                return Err(e);
            }
            if state.window.is_some() && state.events.iter().any(|e| matches!(e, Raw::Resized)) {
                break;
            }
        }
        let raster = Raster::new(state.size.0, state.size.1, theme, cfg);
        let term = Terminal::new(raster)?;
        Ok(Self {
            event_loop,
            state,
            term,
            pointer: Pointer::default(),
            theme: theme.clone(),
            cfg: cfg.clone(),
            wake_pending: Arc::new(AtomicBool::new(false)),
        })
    }

    fn pump(&mut self, timeout: Duration) -> Result<()> {
        if let PumpStatus::Exit(_) = self.event_loop.pump_app_events(Some(timeout), &mut self.state) {
            self.state.events.push(Raw::Quit);
        }
        self.state.error.take().map_or(Ok(()), Err)
    }

    fn present(&mut self, rects: &[PxRect]) -> Result<()> {
        let Some(surface) = &mut self.state.surface else { return Ok(()) };
        let b = self.term.backend();
        let (w, h) = (b.w, b.h);
        let (Some(nw), Some(nh)) = (NonZeroU32::new(w as u32), NonZeroU32::new(h as u32)) else {
            return Ok(());
        };
        let err = |e: softbuffer::SoftBufferError| anyhow::anyhow!("{e}");
        if self.state.surface_size != (w, h) {
            surface.resize(nw, nh).map_err(err)?;
            self.state.surface_size = (w, h);
        }
        let mut buf = surface.buffer_mut().map_err(err)?;
        if buf.age() == 1 && !rects.is_empty() {
            // Buffer still holds the exact previous frame: copy only the damaged rectangles
            for r in rects {
                let x0 = r.x0.min(w);
                let x1 = r.x1.min(w);
                if x0 >= x1 {
                    continue;
                }
                for y in r.y0.min(h)..r.y1.min(h) {
                    let row = y * w;
                    buf[row + x0..row + x1].copy_from_slice(&b.out[row + x0..row + x1]);
                }
            }
        } else {
            buf.copy_from_slice(&b.out);
        }

        let sb_rects: Vec<softbuffer::Rect> = rects
            .iter()
            .filter_map(|r| {
                let x0 = r.x0.min(w);
                let y0 = r.y0.min(h);
                let x1 = r.x1.min(w);
                let y1 = r.y1.min(h);
                let rw = NonZeroU32::new(x1.saturating_sub(x0) as u32)?;
                let rh = NonZeroU32::new(y1.saturating_sub(y0) as u32)?;
                Some(softbuffer::Rect {
                    x: x0 as u32,
                    y: y0 as u32,
                    width: rw,
                    height: rh,
                })
            })
            .collect();

        if sb_rects.is_empty() || buf.age() == 0 {
            buf.present().map_err(err)
        } else {
            buf.present_with_damage(&sb_rects).map_err(err)
        }
    }
}

impl State {
    fn open(&mut self, el: &ActiveEventLoop) -> Result<()> {
        let mut attrs = Window::default_attributes()
            .with_title("N7-SSH // Retro CRT SSH & SFTP Manager")
            .with_inner_size(PhysicalSize::new(self.want.0, self.want.1))
            .with_window_icon(icon::window_icon());
        #[cfg(target_os = "linux")]
        {
            use winit::platform::wayland::WindowAttributesExtWayland;
            use winit::platform::x11::WindowAttributesExtX11;
            attrs = WindowAttributesExtX11::with_name(attrs, "n7ssh", "n7ssh");
            attrs = WindowAttributesExtWayland::with_name(attrs, "n7ssh", "n7ssh");
        }
        let window = Rc::new(el.create_window(attrs)?);
        let err = |e: softbuffer::SoftBufferError| anyhow::anyhow!("{e}");
        let ctx = softbuffer::Context::new(window.clone()).map_err(err)?;
        self.surface = Some(softbuffer::Surface::new(&ctx, window.clone()).map_err(err)?);
        self.surface_size = (0, 0);
        self.window = Some(window);
        Ok(())
    }
}

impl ApplicationHandler for State {
    fn resumed(&mut self, el: &ActiveEventLoop) {
        if self.window.is_none()
            && let Err(e) = self.open(el)
        {
            self.error = Some(e);
        }
    }

    fn user_event(&mut self, _: &ActiveEventLoop, _: ()) {
        // Wakes the main loop immediately whenever SSH/SFTP/Git background tasks produce output
        self.events.push(Raw::Wake);
    }

    fn window_event(&mut self, _: &ActiveEventLoop, _: winit::window::WindowId, ev: WindowEvent) {
        match ev {
            WindowEvent::CloseRequested => self.events.push(Raw::Quit),
            WindowEvent::Resized(s) => {
                self.size = (s.width.max(320) as usize, s.height.max(200) as usize);
                self.events.push(Raw::Resized);
            }
            WindowEvent::RedrawRequested => self.events.push(Raw::Exposed),
            WindowEvent::ModifiersChanged(m) => {
                let s = m.state();
                self.mods = Mods {
                    ctrl: s.control_key(),
                    alt: s.alt_key(),
                    shift: s.shift_key(),
                    logo: s.super_key(),
                };
            }
            WindowEvent::CursorMoved { position: p, .. } => {
                self.events.push(Raw::MovePx(p.x.max(0.0) as usize, p.y.max(0.0) as usize));
            }
            WindowEvent::MouseInput { state, button, .. } => {
                let b = match button {
                    MouseButton::Left => Button::Left,
                    MouseButton::Right => Button::Right,
                    MouseButton::Middle => Button::Middle,
                    _ => return,
                };
                self.events.push(Raw::Button(b, state == ElementState::Pressed));
            }
            WindowEvent::MouseWheel { delta, .. } => {
                self.scroll += match delta {
                    MouseScrollDelta::LineDelta(_, y) => -y as f64,
                    MouseScrollDelta::PixelDelta(p) => -p.y / 20.0,
                };
                let whole = self.scroll.trunc();
                self.scroll -= whole;
                if whole != 0.0 {
                    self.events.push(Raw::Wheel(whole as i32));
                }
            }
            WindowEvent::HoveredFile(path) => self.events.push(Raw::HoveredFile(path)),
            WindowEvent::HoveredFileCancelled => self.events.push(Raw::HoveredFileCancelled),
            WindowEvent::DroppedFile(path) => self.events.push(Raw::DroppedFile(path)),
            WindowEvent::KeyboardInput { event, .. } if event.state == ElementState::Pressed => {
                if let Some(key) = translate(&event.logical_key, self.mods) {
                    self.events.push(Raw::Key(KeyEv { key, mods: self.mods }));
                }
            }
            _ => {}
        }
    }
}

fn translate(k: &WKey, mods: Mods) -> Option<Key> {
    Some(match k {
        WKey::Character(s) => {
            let c = s.chars().next()?;
            // Some X11/xkb layouts emit ASCII control codes 0x01..=0x1a when Ctrl is held.
            if mods.ctrl && ('\u{01}'..='\u{1a}').contains(&c) {
                let letter = ((c as u8) - 1 + b'a') as char;
                Key::Char(if mods.shift { letter.to_ascii_uppercase() } else { letter })
            } else {
                Key::Char(c)
            }
        }
        WKey::Named(n) => match n {
            NamedKey::Space => Key::Char(' '),
            NamedKey::Enter => Key::Enter,
            NamedKey::Escape => Key::Esc,
            NamedKey::Backspace => Key::Backspace,
            NamedKey::Tab if mods.shift => Key::BackTab,
            NamedKey::Tab => Key::Tab,
            NamedKey::ArrowUp => Key::Up,
            NamedKey::ArrowDown => Key::Down,
            NamedKey::ArrowLeft => Key::Left,
            NamedKey::ArrowRight => Key::Right,
            NamedKey::Home => Key::Home,
            NamedKey::End => Key::End,
            NamedKey::PageUp => Key::PageUp,
            NamedKey::PageDown => Key::PageDown,
            NamedKey::Insert => Key::Insert,
            NamedKey::Delete => Key::Delete,
            NamedKey::F1 => Key::F(1),
            NamedKey::F2 => Key::F(2),
            NamedKey::F3 => Key::F(3),
            NamedKey::F4 => Key::F(4),
            NamedKey::F5 => Key::F(5),
            NamedKey::F6 => Key::F(6),
            NamedKey::F7 => Key::F(7),
            NamedKey::F8 => Key::F(8),
            NamedKey::F9 => Key::F(9),
            NamedKey::F10 => Key::F(10),
            NamedKey::F11 => Key::F(11),
            NamedKey::F12 => Key::F(12),
            _ => return None,
        },
        _ => return None,
    })
}

impl DisplayHost for WindowHost {
    fn waker(&self) -> Waker {
        let proxy = std::sync::Mutex::new(self.event_loop.create_proxy());
        let pending = self.wake_pending.clone();
        Arc::new(move || {
            // Coalesce rapid SSH output bursts into one event-loop wake without dropping updates
            if !pending.swap(true, Ordering::AcqRel)
                && let Ok(p) = proxy.lock()
            {
                let _ = p.send_event(());
            }
        })
    }

    fn size(&self) -> (u16, u16) {
        (self.term.backend().cols(), self.term.backend().rows())
    }

    fn configure(&mut self, theme: &Theme, cfg: &Config) -> Result<()> {
        self.theme = theme.clone();
        self.cfg = cfg.clone();
        let (w, h) = self.state.size;
        self.term.backend_mut().configure(w, h, theme, cfg);
        self.term.clear()?;
        Ok(())
    }

    fn poll(&mut self, timeout: Duration) -> Result<Vec<Event>> {
        if self.state.events.is_empty() {
            self.pump(timeout)?;
        }
        // Clear wake coalescing BEFORE draining and before the main loop ticks/draws,
        // so any SSH output arriving concurrently with draw() is guaranteed to schedule a fresh wake.
        self.wake_pending.store(false, Ordering::Release);
        let _ = self.pump(Duration::ZERO);

        let raw = std::mem::take(&mut self.state.events);
        let mut out = Vec::with_capacity(raw.len());
        let mut saw_redraw = false;
        let mods = self.state.mods;
        for r in raw {
            match r {
                Raw::Quit => out.push(Event::Quit),
                Raw::Key(k) => out.push(Event::Key(k)),
                Raw::Wake => {
                    if !saw_redraw {
                        saw_redraw = true;
                        out.push(Event::Redraw);
                    }
                }
                Raw::Resized => {
                    let (w, h) = self.state.size;
                    self.term.backend_mut().configure(w, h, &self.theme, &self.cfg);
                    self.term.clear()?;
                    if !saw_redraw {
                        saw_redraw = true;
                        out.push(Event::Redraw);
                    }
                }
                Raw::Exposed => {
                    self.term.backend_mut().damage_all();
                    if !saw_redraw {
                        saw_redraw = true;
                        out.push(Event::Redraw);
                    }
                }
                Raw::MovePx(x, y) => {
                    let (cx, cy) = self.term.backend().cell_at(x, y);
                    if let Some(m) = self.pointer.motion(cx, cy, mods) {
                        out.push(Event::Mouse(m));
                    }
                }
                Raw::Button(b, down) => {
                    out.push(Event::Mouse(self.pointer.button(b, down, mods)));
                }
                Raw::Wheel(d) => {
                    out.push(Event::Mouse(self.pointer.wheel(d, mods)));
                }
                Raw::HoveredFile(p) => out.push(Event::HoveredFile(p)),
                Raw::HoveredFileCancelled => out.push(Event::HoveredFileCancelled),
                Raw::DroppedFile(p) => out.push(Event::DroppedFile(p)),
            }
        }
        Ok(out)
    }

    fn draw(&mut self, f: &mut dyn FnMut(&mut Frame)) -> Result<()> {
        self.term.draw(f)?;
        let rects = self.term.backend_mut().compose();
        if !rects.is_empty() {
            self.present(&rects)?;
        }
        Ok(())
    }

    fn is_crt(&self) -> bool {
        true
    }
}
