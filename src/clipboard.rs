//! System clipboard integration (pure-Rust X11/Wayland/macOS/Windows via arboard,
//! plus OSC 52 copy emission in --tui mode and an in-process fallback).
use base64::{Engine, engine::general_purpose::STANDARD};
use std::io::Write;

#[derive(Default)]
pub struct Clipboard {
    inner: Option<arboard::Clipboard>,
    fallback: String,
}

impl Clipboard {
    pub fn new() -> Self {
        Self {
            inner: arboard::Clipboard::new().ok(),
            fallback: String::new(),
        }
    }

    fn ensure(&mut self) -> Option<&mut arboard::Clipboard> {
        if self.inner.is_none() {
            self.inner = arboard::Clipboard::new().ok();
        }
        self.inner.as_mut()
    }

    pub fn copy(&mut self, text: &str, emit_osc52: bool) -> bool {
        self.fallback = text.to_string();
        let mut ok = false;
        if let Some(cb) = self.ensure()
            && cb.set_text(text.to_string()).is_ok()
        {
            ok = true;
        }
        if emit_osc52 {
            // OSC 52 lets outer terminals (tmux/Alacritty/Kitty/iTerm2/etc.) receive copied text over SSH
            let encoded = STANDARD.encode(text.as_bytes());
            let mut out = std::io::stdout().lock();
            if write!(out, "\x1b]52;c;{encoded}\x07").is_ok() {
                let _ = out.flush();
                ok = true;
            }
        }
        ok || !self.fallback.is_empty()
    }

    pub fn paste(&mut self) -> Option<String> {
        if let Some(cb) = self.ensure()
            && let Ok(t) = cb.get_text()
            && !t.is_empty()
        {
            self.fallback = t.clone();
            return Some(t);
        }
        (!self.fallback.is_empty()).then(|| self.fallback.clone())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn fallback_roundtrip_works_without_display() {
        let mut cb = Clipboard { inner: None, fallback: String::new() };
        assert!(cb.copy("hello-n7ssh", false));
        assert_eq!(cb.fallback, "hello-n7ssh");
    }
}
