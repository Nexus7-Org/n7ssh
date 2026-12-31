use std::{path::PathBuf, time::Instant};

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Key {
    Char(char),
    Enter,
    Esc,
    Backspace,
    Tab,
    BackTab,
    Up,
    Down,
    Left,
    Right,
    Home,
    End,
    PageUp,
    PageDown,
    Insert,
    Delete,
    F(u8),
}

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Mods {
    pub ctrl: bool,
    pub alt: bool,
    pub shift: bool,
    pub logo: bool,
}

#[derive(Clone, Copy, Debug)]
pub struct KeyEv {
    pub key: Key,
    pub mods: Mods,
}

impl KeyEv {
    pub fn ctrl(&self, c: char) -> bool {
        self.mods.ctrl
            && !self.mods.alt
            && matches!(self.key, Key::Char(ch) if ch.eq_ignore_ascii_case(&c))
    }

    pub fn ctrl_shift(&self, c: char) -> bool {
        self.mods.ctrl
            && self.mods.shift
            && !self.mods.alt
            && matches!(self.key, Key::Char(ch) if ch.eq_ignore_ascii_case(&c))
    }

    /// Copy shortcut for inputs/modals (Ctrl+C, Ctrl+Shift+C, or Ctrl+Insert).
    pub fn is_modal_copy(&self) -> bool {
        self.ctrl('c') || (self.mods.ctrl && !self.mods.alt && self.key == Key::Insert)
    }

    /// Paste shortcut for inputs/modals (Ctrl+V, Ctrl+Shift+V, or Shift+Insert).
    pub fn is_modal_paste(&self) -> bool {
        self.ctrl('v') || (self.mods.shift && !self.mods.ctrl && !self.mods.alt && self.key == Key::Insert)
    }

    /// Terminal copy shortcut (Ctrl+Shift+C or Ctrl+Insert; preserves plain Ctrl+C for SIGINT).
    pub fn is_term_copy(&self) -> bool {
        self.ctrl_shift('c') || (self.mods.ctrl && !self.mods.alt && self.key == Key::Insert)
    }

    /// Terminal paste shortcut (Ctrl+Shift+V or Shift+Insert; preserves plain Ctrl+V for shell).
    pub fn is_term_paste(&self) -> bool {
        self.ctrl_shift('v') || (self.mods.shift && !self.mods.ctrl && !self.mods.alt && self.key == Key::Insert)
    }

    pub fn text(&self) -> Option<char> {
        match self.key {
            Key::Char(c) if !self.mods.ctrl && !self.mods.alt && !self.mods.logo => Some(c),
            _ => None,
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Button {
    Left,
    Right,
    Middle,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum MouseKind {
    Down(Button),
    Up(Button),
    Drag(Button),
    Wheel(i32),
}

#[derive(Clone, Copy, Debug)]
pub struct MouseEv {
    pub kind: MouseKind,
    pub x: u16,
    pub y: u16,
    pub double: bool,
    #[allow(dead_code)]
    pub mods: Mods,
}

#[derive(Clone, Debug)]
pub enum Event {
    Key(KeyEv),
    Mouse(MouseEv),
    Paste(String),
    HoveredFile(PathBuf),
    HoveredFileCancelled,
    DroppedFile(PathBuf),
    Redraw,
    Quit,
}

#[derive(Default)]
pub struct Pointer {
    held: Option<Button>,
    pos: (u16, u16),
    last: Option<(Instant, Button, (u16, u16))>,
}

impl Pointer {
    pub fn motion(&mut self, x: u16, y: u16, mods: Mods) -> Option<MouseEv> {
        if self.pos == (x, y) {
            return None;
        }
        self.pos = (x, y);
        let b = self.held?;
        Some(MouseEv { kind: MouseKind::Drag(b), x, y, double: false, mods })
    }

    pub fn button(&mut self, b: Button, down: bool, mods: Mods) -> MouseEv {
        let (x, y) = self.pos;
        if !down {
            self.held = None;
            return MouseEv { kind: MouseKind::Up(b), x, y, double: false, mods };
        }
        self.held = Some(b);
        let now = Instant::now();
        let double = self
            .last
            .is_some_and(|(t, lb, lp)| lb == b && lp == self.pos && now.duration_since(t).as_millis() < 400);
        self.last = (!double).then_some((now, b, self.pos));
        MouseEv { kind: MouseKind::Down(b), x, y, double, mods }
    }

    pub fn wheel(&self, delta: i32, mods: Mods) -> MouseEv {
        MouseEv { kind: MouseKind::Wheel(delta), x: self.pos.0, y: self.pos.1, double: false, mods }
    }
}
