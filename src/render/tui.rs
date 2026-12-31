//! Plain-terminal fallback backend using ratatui + crossterm (--tui).
use super::{DisplayHost, Waker};
use crate::{
    config::Config,
    input::{Button, Event, Key, KeyEv, Mods, Pointer},
    theme::Theme,
};
use anyhow::Result;
use ratatui::{
    Frame, Terminal,
    backend::CrosstermBackend,
    crossterm::{
        self,
        event::{self as ct, KeyCode, KeyModifiers, MouseButton, MouseEventKind},
        execute,
        terminal::{self, EnterAlternateScreen, LeaveAlternateScreen},
    },
};
use std::{
    io::{Stdout, stdout},
    sync::{Arc, mpsc},
    time::Duration,
};

enum Msg {
    Input(ct::Event),
    Wake,
}

pub struct TuiHost {
    term: Terminal<CrosstermBackend<Stdout>>,
    tx: mpsc::Sender<Msg>,
    rx: mpsc::Receiver<Msg>,
    pointer: Pointer,
}

fn enter() -> Result<()> {
    terminal::enable_raw_mode()?;
    execute!(
        stdout(),
        EnterAlternateScreen,
        ct::EnableMouseCapture,
        ct::EnableBracketedPaste,
        crossterm::cursor::Hide
    )?;
    Ok(())
}

fn leave() {
    let _ = execute!(
        stdout(),
        ct::DisableBracketedPaste,
        ct::DisableMouseCapture,
        LeaveAlternateScreen,
        crossterm::cursor::Show
    );
    let _ = terminal::disable_raw_mode();
}

impl TuiHost {
    pub fn new() -> Result<Self> {
        enter()?;
        let (tx, rx) = mpsc::channel();
        let input = tx.clone();
        std::thread::spawn(move || {
            while let Ok(ev) = ct::read() {
                if input.send(Msg::Input(ev)).is_err() {
                    break;
                }
            }
        });
        let term = Terminal::new(CrosstermBackend::new(stdout()))?;
        Ok(Self { term, tx, rx, pointer: Pointer::default() })
    }
}

impl Drop for TuiHost {
    fn drop(&mut self) {
        leave();
    }
}

fn translate_mods(m: KeyModifiers) -> Mods {
    Mods {
        ctrl: m.contains(KeyModifiers::CONTROL),
        alt: m.contains(KeyModifiers::ALT),
        shift: m.contains(KeyModifiers::SHIFT),
        logo: m.contains(KeyModifiers::SUPER),
    }
}

fn translate_key(code: KeyCode, mods: Mods) -> Option<Key> {
    Some(match code {
        KeyCode::Char(c) => Key::Char(c),
        KeyCode::Enter => Key::Enter,
        KeyCode::Esc => Key::Esc,
        KeyCode::Backspace => Key::Backspace,
        KeyCode::Tab if mods.shift => Key::BackTab,
        KeyCode::Tab => Key::Tab,
        KeyCode::BackTab => Key::BackTab,
        KeyCode::Up => Key::Up,
        KeyCode::Down => Key::Down,
        KeyCode::Left => Key::Left,
        KeyCode::Right => Key::Right,
        KeyCode::Home => Key::Home,
        KeyCode::End => Key::End,
        KeyCode::PageUp => Key::PageUp,
        KeyCode::PageDown => Key::PageDown,
        KeyCode::Insert => Key::Insert,
        KeyCode::Delete => Key::Delete,
        KeyCode::F(n) => Key::F(n),
        _ => return None,
    })
}

fn translate_btn(b: MouseButton) -> Button {
    match b {
        MouseButton::Left => Button::Left,
        MouseButton::Right => Button::Right,
        MouseButton::Middle => Button::Middle,
    }
}

impl DisplayHost for TuiHost {
    fn waker(&self) -> Waker {
        let tx = self.tx.clone();
        Arc::new(move || {
            let _ = tx.send(Msg::Wake);
        })
    }

    fn size(&self) -> (u16, u16) {
        let s = self.term.size().unwrap_or_default();
        (s.width, s.height)
    }

    fn configure(&mut self, _: &Theme, _: &Config) -> Result<()> {
        self.term.clear()?;
        Ok(())
    }

    fn poll(&mut self, timeout: Duration) -> Result<Vec<Event>> {
        let mut out = Vec::new();
        let first = match self.rx.recv_timeout(timeout) {
            Ok(m) => Some(m),
            Err(mpsc::RecvTimeoutError::Timeout) => None,
            Err(mpsc::RecvTimeoutError::Disconnected) => return Ok(vec![Event::Quit]),
        };
        for msg in first.into_iter().chain(self.rx.try_iter()) {
            match msg {
                Msg::Wake => out.push(Event::Redraw),
                Msg::Input(ct::Event::Resize(_, _)) => out.push(Event::Redraw),
                Msg::Input(ct::Event::Paste(s)) => out.push(Event::Paste(s)),
                Msg::Input(ct::Event::Key(k)) => {
                    let mods = translate_mods(k.modifiers);
                    if let Some(key) = translate_key(k.code, mods) {
                        out.push(Event::Key(KeyEv { key, mods }));
                    }
                }
                Msg::Input(ct::Event::Mouse(m)) => {
                    let mods = translate_mods(m.modifiers);
                    if let Some(mv) = self.pointer.motion(m.column, m.row, mods) {
                        out.push(Event::Mouse(mv));
                    }
                    match m.kind {
                        MouseEventKind::Down(b) => {
                            out.push(Event::Mouse(self.pointer.button(translate_btn(b), true, mods)));
                        }
                        MouseEventKind::Up(b) => {
                            out.push(Event::Mouse(self.pointer.button(translate_btn(b), false, mods)));
                        }
                        MouseEventKind::ScrollUp => {
                            out.push(Event::Mouse(self.pointer.wheel(-3, mods)));
                        }
                        MouseEventKind::ScrollDown => {
                            out.push(Event::Mouse(self.pointer.wheel(3, mods)));
                        }
                        _ => {}
                    }
                }
                _ => {}
            }
        }
        Ok(out)
    }

    fn draw(&mut self, f: &mut dyn FnMut(&mut Frame)) -> Result<()> {
        self.term.draw(f)?;
        Ok(())
    }

    fn is_crt(&self) -> bool {
        false
    }
}
