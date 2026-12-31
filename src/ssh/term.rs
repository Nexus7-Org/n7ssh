//! Pure-Rust VT100/xterm terminal screen powered by alacritty_terminal's grid & VTE parser
//! (no local PTY spawned — bytes stream directly from russh SSH channels).
use crate::{
    input::{Key, KeyEv},
    theme::Theme,
};
use alacritty_terminal::{
    event::{Event as TermEvent, EventListener},
    grid::{Dimensions, Scroll},
    index::{Column, Line, Point},
    term::{self, Term, TermMode, cell::Flags},
    vte::ansi::{Color as AnsiColor, CursorShape, NamedColor, Processor},
};
use ratatui::{
    buffer::Buffer,
    layout::Rect,
    style::{Color, Modifier, Style},
};
use std::sync::{
    Arc, Mutex,
    atomic::{AtomicBool, Ordering},
};

#[derive(Clone, Default)]
struct NullListener;

impl EventListener for NullListener {
    fn send_event(&self, _: TermEvent) {}
}

#[derive(Clone, Copy, PartialEq, Eq)]
struct GridSize {
    cols: usize,
    rows: usize,
}

impl Dimensions for GridSize {
    fn total_lines(&self) -> usize {
        self.rows
    }
    fn screen_lines(&self) -> usize {
        self.rows
    }
    fn columns(&self) -> usize {
        self.cols
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
struct SelPoint {
    line: i32,
    col: usize,
}

struct Inner {
    term: Term<NullListener>,
    processor: Processor,
    size: GridSize,
    osc7_buf: Vec<u8>,
    in_osc7: bool,
    last_cwd: Option<String>,
    selection: Option<(SelPoint, SelPoint, bool)>,
}

#[derive(Clone)]
pub struct VteScreen {
    inner: Arc<Mutex<Inner>>,
    dirty: Arc<AtomicBool>,
}

impl VteScreen {
    pub fn new(cols: u16, rows: u16) -> Self {
        let size = GridSize { cols: cols.max(10) as usize, rows: rows.max(4) as usize };
        let conf = term::Config { scrolling_history: 5000, ..term::Config::default() };
        let term = Term::new(conf, &size, NullListener);
        Self {
            inner: Arc::new(Mutex::new(Inner {
                term,
                processor: Processor::new(),
                size,
                osc7_buf: Vec::new(),
                in_osc7: false,
                last_cwd: None,
                selection: None,
            })),
            dirty: Arc::new(AtomicBool::new(true)),
        }
    }

    pub fn take_dirty(&self) -> bool {
        self.dirty.swap(false, Ordering::AcqRel)
    }

    /// Feeds bytes received from SSH stdout/stderr into the VT100 state machine.
    /// Returns a newly observed remote working directory if an OSC 7 sequence completed.
    pub fn feed(&self, bytes: &[u8]) -> Option<String> {
        let mut g = self.inner.lock().unwrap();
        let Inner { term, processor, osc7_buf, in_osc7, last_cwd, .. } = &mut *g;
        processor.advance(term, bytes);
        self.dirty.store(true, Ordering::Release);
        extract_osc7(bytes, osc7_buf, in_osc7, last_cwd)
    }

    pub fn write_local_banner(&self, text: &str) {
        self.feed(text.as_bytes());
    }

    pub fn resize(&self, cols: u16, rows: u16) -> bool {
        let size = GridSize { cols: cols.max(10) as usize, rows: rows.max(4) as usize };
        let mut g = self.inner.lock().unwrap();
        if g.size == size {
            return false;
        }
        g.size = size;
        g.term.resize(size);
        true
    }

    pub fn scroll_lines(&self, delta: i32) {
        let mut g = self.inner.lock().unwrap();
        g.term.scroll_display(Scroll::Delta(-delta));
        self.dirty.store(true, Ordering::Release);
    }

    pub fn scroll_bottom(&self) {
        let mut g = self.inner.lock().unwrap();
        if g.term.grid().display_offset() != 0 {
            g.term.scroll_display(Scroll::Bottom);
            self.dirty.store(true, Ordering::Release);
        }
    }

    pub fn app_cursor(&self) -> bool {
        self.inner.lock().unwrap().term.mode().contains(TermMode::APP_CURSOR)
    }

    pub fn bracketed_paste(&self) -> bool {
        self.inner.lock().unwrap().term.mode().contains(TermMode::BRACKETED_PASTE)
    }

    pub fn start_selection(&self, col: usize, row: usize) {
        let mut g = self.inner.lock().unwrap();
        let offset = g.term.grid().display_offset() as i32;
        let pt = SelPoint {
            line: row as i32 - offset,
            col: col.min(g.size.cols.saturating_sub(1)),
        };
        g.selection = Some((pt, pt, false));
    }

    pub fn update_selection(&self, col: usize, row: usize) {
        let mut g = self.inner.lock().unwrap();
        let offset = g.term.grid().display_offset() as i32;
        let max_col = g.size.cols.saturating_sub(1);
        if let Some((anchor, head, active)) = &mut g.selection {
            let next = SelPoint { line: row as i32 - offset, col: col.min(max_col) };
            if next != *anchor {
                *active = true;
            }
            *head = next;
        }
    }

    pub fn select_word(&self, col: usize, row: usize) {
        let mut g = self.inner.lock().unwrap();
        let offset = g.term.grid().display_offset() as i32;
        let line_idx = row as i32 - offset;
        let cols = g.size.cols;
        if cols == 0 {
            return;
        }
        let col = col.min(cols - 1);
        let grid = g.term.grid();
        let target_line = Line(line_idx);
        if target_line < grid.topmost_line() || target_line > grid.bottommost_line() {
            return;
        }
        let row_cells = &grid[target_line];
        let is_word = |c: char| !c.is_whitespace() && !matches!(c, '│' | '┌' | '┐' | '└' | '┘' | '─');
        let cur = row_cells[Column(col)].c;
        let match_word = is_word(cur);
        let mut start = col;
        while start > 0 && is_word(row_cells[Column(start - 1)].c) == match_word {
            start -= 1;
        }
        let mut end = col;
        while end + 1 < cols && is_word(row_cells[Column(end + 1)].c) == match_word {
            end += 1;
        }
        g.selection = Some((
            SelPoint { line: line_idx, col: start },
            SelPoint { line: line_idx, col: end },
            true,
        ));
    }

    pub fn clear_selection(&self) {
        self.inner.lock().unwrap().selection = None;
    }

    #[cfg(test)]
    pub fn has_selection(&self) -> bool {
        matches!(self.inner.lock().unwrap().selection, Some((_, _, true)))
    }

    pub fn selected_text(&self) -> Option<String> {
        let g = self.inner.lock().unwrap();
        let (a, b, active) = g.selection?;
        if !active {
            return None;
        }
        let (start, end) = if a <= b { (a, b) } else { (b, a) };
        let grid = g.term.grid();
        let top = grid.topmost_line().0;
        let bot = grid.bottommost_line().0;
        let cols = g.size.cols;
        if cols == 0 {
            return None;
        }
        let mut out_lines = Vec::new();
        for l in start.line.max(top)..=end.line.min(bot) {
            let row = &grid[Line(l)];
            let c_start = if l == start.line { start.col.min(cols - 1) } else { 0 };
            let c_end = if l == end.line { end.col.min(cols - 1) } else { cols - 1 };
            let mut s = String::new();
            for c in c_start..=c_end {
                let cell = &row[Column(c)];
                if !cell.flags.contains(Flags::WIDE_CHAR_SPACER) {
                    s.push(cell.c);
                }
            }
            out_lines.push(s.trim_end().to_string());
        }
        let text = out_lines.join("
");
        (!text.is_empty()).then_some(text)
    }

    pub fn render(&self, area: Rect, buf: &mut Buffer, theme: &Theme, focused: bool, tint_ansi: bool) {
        let g = self.inner.lock().unwrap();
        let sel_range = g.selection.and_then(|(a, b, active)| {
            active.then(|| if a <= b { (a, b) } else { (b, a) })
        });
        let content = g.term.renderable_content();
        let offset = content.display_offset as i32;
        let base_fg: Color = theme.text.into();
        let base_bg: Color = theme.surface.into();

        // Fill background first
        for y in area.y..area.y + area.height {
            for x in area.x..area.x + area.width {
                if let Some(cell) = buf.cell_mut((x, y)) {
                    cell.set_char(' ').set_style(Style::new().fg(base_fg).bg(base_bg));
                }
            }
        }

        for indexed in content.display_iter {
            let row = indexed.point.line.0 + offset;
            let col = indexed.point.column.0;
            if row < 0 || row >= area.height as i32 || col >= area.width as usize {
                continue;
            }
            let x = area.x + col as u16;
            let y = area.y + row as u16;
            let c = indexed.cell;
            if c.flags.contains(Flags::WIDE_CHAR_SPACER) {
                continue;
            }
            let mut fg = map_color(c.fg, theme, true, tint_ansi);
            let mut bg = map_color(c.bg, theme, false, tint_ansi);
            if c.flags.contains(Flags::INVERSE) {
                std::mem::swap(&mut fg, &mut bg);
            }
            let mut style = Style::new().fg(fg).bg(bg);
            if c.flags.contains(Flags::BOLD) {
                style = style.add_modifier(Modifier::BOLD);
            }
            if c.flags.contains(Flags::DIM) {
                style = style.add_modifier(Modifier::DIM);
            }
            if c.flags.contains(Flags::UNDERLINE) {
                style = style.add_modifier(Modifier::UNDERLINED);
            }
            if c.flags.contains(Flags::STRIKEOUT) {
                style = style.add_modifier(Modifier::CROSSED_OUT);
            }
            if let Some((s_start, s_end)) = sel_range {
                let pt = SelPoint { line: indexed.point.line.0, col };
                if pt >= s_start && pt <= s_end {
                    style = theme.selected();
                }
            }
            if let Some(dst) = buf.cell_mut((x, y)) {
                dst.set_char(c.c).set_style(style);
            }
        }

        // Draw cursor when live (not scrolled back) and visible
        if offset == 0 && content.cursor.shape != CursorShape::Hidden {
            let Point { line: Line(cy), column: Column(cx) } = content.cursor.point;
            if cy >= 0 && cy < area.height as i32 && cx < area.width as usize {
                let x = area.x + cx as u16;
                let y = area.y + cy as u16;
                if let Some(dst) = buf.cell_mut((x, y)) {
                    if focused {
                        dst.set_style(
                            Style::new()
                                .fg(theme.background.into())
                                .bg(theme.accent.into())
                                .add_modifier(Modifier::BOLD),
                        );
                    } else {
                        dst.set_style(
                            Style::new()
                                .fg(theme.text.into())
                                .bg(theme.surface.mix(theme.accent, 0.35).into()),
                        );
                    }
                }
            }
        }
    }
}

fn map_color(c: AnsiColor, theme: &Theme, is_fg: bool, tint_ansi: bool) -> Color {
    match c {
        AnsiColor::Named(NamedColor::Foreground) | AnsiColor::Named(NamedColor::BrightForeground) => {
            theme.text.into()
        }
        AnsiColor::Named(NamedColor::Background) => theme.surface.into(),
        AnsiColor::Named(NamedColor::DimForeground) => theme.dim.into(),
        AnsiColor::Named(n) => {
            let idx = (n as usize).min(15);
            theme.ansi[idx].into()
        }
        AnsiColor::Indexed(i) if (i as usize) < 16 => theme.ansi[i as usize].into(),
        AnsiColor::Indexed(i) => {
            let rgb = indexed_to_rgb(i);
            if tint_ansi && is_fg {
                crate::theme::Rgb(rgb).mix(theme.text, 0.35).into()
            } else {
                Color::Rgb((rgb >> 16 & 255) as u8, (rgb >> 8 & 255) as u8, (rgb & 255) as u8)
            }
        }
        AnsiColor::Spec(rgb) => {
            let packed = (rgb.r as u32) << 16 | (rgb.g as u32) << 8 | rgb.b as u32;
            if tint_ansi && is_fg {
                crate::theme::Rgb(packed).mix(theme.text, 0.25).into()
            } else {
                Color::Rgb(rgb.r, rgb.g, rgb.b)
            }
        }
    }
}

fn indexed_to_rgb(idx: u8) -> u32 {
    if idx >= 232 {
        let g = 8 + (idx - 232) as u32 * 10;
        return g << 16 | g << 8 | g;
    }
    let i = idx.saturating_sub(16);
    let r = i / 36;
    let g = (i % 36) / 6;
    let b = i % 6;
    let map = |v: u8| if v == 0 { 0u32 } else { 55 + v as u32 * 40 };
    map(r) << 16 | map(g) << 8 | map(b)
}

/// Scans for OSC 7 (`ESC ] 7 ; file://host/path BEL` or `ST`) to let SFTP follow shell `cd`.
fn extract_osc7(
    bytes: &[u8],
    buf: &mut Vec<u8>,
    in_osc7: &mut bool,
    last_cwd: &mut Option<String>,
) -> Option<String> {
    let mut found = None;
    let mut i = 0;
    while i < bytes.len() {
        let b = bytes[i];
        if *in_osc7 {
            if b == 0x07 || (b == b'\\' && buf.last() == Some(&0x1b)) {
                if b == b'\\' {
                    buf.pop();
                }
                if let Ok(raw) = std::str::from_utf8(buf)
                    && let Some(path) = parse_file_uri(raw)
                {
                    if last_cwd.as_deref() != Some(path.as_str()) {
                        *last_cwd = Some(path.clone());
                        found = Some(path);
                    }
                }
                buf.clear();
                *in_osc7 = false;
            } else if buf.len() < 1024 {
                buf.push(b);
            } else {
                buf.clear();
                *in_osc7 = false;
            }
        } else if b == 0x1b && i + 3 < bytes.len() && bytes[i + 1] == b']' && bytes[i + 2] == b'7' && bytes[i + 3] == b';' {
            *in_osc7 = true;
            buf.clear();
            i += 3;
        }
        i += 1;
    }
    found
}

fn parse_file_uri(uri: &str) -> Option<String> {
    let rest = uri.strip_prefix("file://")?;
    let slash = rest.find('/')?;
    let path = &rest[slash..];
    // Minimal percent-decoding for spaces and common UTF-8 bytes
    let mut out = Vec::with_capacity(path.len());
    let b = path.as_bytes();
    let mut i = 0;
    while i < b.len() {
        if b[i] == b'%' && i + 2 < b.len() {
            if let Ok(hex) = std::str::from_utf8(&b[i + 1..i + 3])
                && let Ok(v) = u8::from_str_radix(hex, 16)
            {
                out.push(v);
                i += 3;
                continue;
            }
        }
        out.push(b[i]);
        i += 1;
    }
    String::from_utf8(out).ok()
}

/// Encodes a key event into standard xterm byte sequences for the remote PTY.
pub fn encode_key(k: &KeyEv, app_cursor: bool) -> Option<Vec<u8>> {
    let m = k.mods;
    let code = 1 + u8::from(m.shift) + 2 * u8::from(m.alt) + 4 * u8::from(m.ctrl);
    let letter = |c: char| {
        if code > 1 {
            format!("\x1b[1;{code}{c}")
        } else if app_cursor {
            format!("\x1bO{c}")
        } else {
            format!("\x1b[{c}")
        }
    };
    let tilde = |n: u8| if code > 1 { format!("\x1b[{n};{code}~") } else { format!("\x1b[{n}~") };
    let seq = match k.key {
        Key::Char(c) => {
            let mut out = Vec::new();
            if m.alt {
                out.push(0x1b);
            }
            if m.ctrl {
                out.push(match c.to_ascii_lowercase() {
                    c @ 'a'..='z' => c as u8 - b'a' + 1,
                    ' ' | '2' | '@' => 0,
                    '[' | '3' => 27,
                    '\\' | '4' => 28,
                    ']' | '5' => 29,
                    '^' | '6' => 30,
                    '_' | '/' | '7' | '-' => 31,
                    '?' | '8' => 127,
                    _ => return None,
                });
            } else {
                out.extend_from_slice(c.encode_utf8(&mut [0; 4]).as_bytes());
            }
            return Some(out);
        }
        Key::Enter if m.alt => "\x1b\r".into(),
        Key::Enter => "\r".into(),
        Key::Esc => "\x1b".into(),
        Key::Backspace if m.ctrl => "\x08".into(),
        Key::Backspace if m.alt => "\x1b\x7f".into(),
        Key::Backspace => "\x7f".into(),
        Key::Tab => "\t".into(),
        Key::BackTab => "\x1b[Z".into(),
        Key::Up => letter('A'),
        Key::Down => letter('B'),
        Key::Right => letter('C'),
        Key::Left => letter('D'),
        Key::Home => letter('H'),
        Key::End => letter('F'),
        Key::Insert => tilde(2),
        Key::Delete => tilde(3),
        Key::PageUp => tilde(5),
        Key::PageDown => tilde(6),
        Key::F(n @ 1..=4) => {
            let c = (b'P' + n - 1) as char;
            if code > 1 { format!("\x1b[1;{code}{c}") } else { format!("\x1bO{c}") }
        }
        Key::F(n @ 5..=12) => {
            const CODES: [u8; 8] = [15, 17, 18, 19, 20, 21, 23, 24];
            tilde(CODES[(n - 5) as usize])
        }
        Key::F(_) => return None,
    };
    Some(seq.into_bytes())
}
