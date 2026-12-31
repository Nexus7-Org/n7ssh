use crate::{
    ssh::{SessionStatus, SessionTab},
    theme::Theme,
    ui::HitAction,
};
use ratatui::{
    Frame,
    layout::{Alignment, Rect},
    text::{Line, Span},
    widgets::{Block, Borders, Paragraph},
};

const LOGO: &[&str] = &[
    r" _   _ ______   _____ _____ _   _ ",
    r"| \ | |____  | / ____/ ____| | | |",
    r"|  \| |   / / | (___| (___ | |_| |",
    r"| . ` |  / /   \___ \\___ \|  _  |",
    r"| |\  | / /    ____) |___) | | | |",
    r"|_| \_|/_/    |_____/_____/|_| |_|",
];

#[allow(clippy::too_many_arguments)]
pub fn render_terminal_pane(
    f: &mut Frame,
    area: Rect,
    tab: Option<&SessionTab>,
    focused: bool,
    theme: &Theme,
    tint_ansi: bool,
    host_count: usize,
    hits: &mut Vec<(Rect, HitAction)>,
) -> Rect {
    let title = match tab {
        Some(t) => {
            let st = match t.status {
                SessionStatus::Connecting => "CONNECTING",
                SessionStatus::Connected => "CONNECTED",
                SessionStatus::Disconnected => "DISCONNECTED",
                SessionStatus::Error => "ERROR",
            };
            format!(" {}@{} ({st}) ", t.spec.user, t.spec.addr)
        }
        None => " N7-SSH TERMINAL ".into(),
    };
    let block = Block::default()
        .title(title)
        .title_style(theme.title(focused))
        .borders(Borders::ALL)
        .border_style(theme.border(focused))
        .style(theme.base());
    let inner = block.inner(area);
    f.render_widget(block, area);

    if let Some(tab) = tab {
        tab.resize(inner.width.max(10), inner.height.max(4));
        tab.screen.render(inner, f.buffer_mut(), theme, focused, tint_ansi);
    } else {
        let mut lines = vec![Line::from(""), Line::from("")];
        for row in LOGO {
            lines.push(Line::from(Span::styled(*row, theme.accent())));
        }
        lines.push(Line::from(""));
        lines.push(Line::from(Span::styled(
            "NEXUS-7 INSPIRED RETRO CRT SSH & SFTP MANAGER",
            theme.base(),
        )));
        lines.push(Line::from(Span::styled(
            format!("{host_count} host(s) in Git inventory  |  Pure-Rust SSH + Multiplexed SFTP"),
            theme.dimmed(),
        )));
        lines.push(Line::from(""));

        let row1_y = inner.y + lines.len() as u16;
        let row1_items = [
            ("[Enter] Connect Host", HitAction::ConnectSelectedHost),
            ("[a] Add Host", HitAction::HostAdd),
            ("[k] Vault Secrets", HitAction::OpenSecrets),
        ];
        lines.push(build_centered_action_line(inner, row1_y, &row1_items, theme, hits));

        let row2_y = inner.y + lines.len() as u16;
        let row2_items = [
            ("[i] Import ~/.ssh/config", HitAction::ImportSshConfig),
            ("[F5] Git Sync", HitAction::GitSync),
            ("[F6] CRT / Theme", HitAction::OpenSettings),
        ];
        lines.push(build_centered_action_line(inner, row2_y, &row2_items, theme, hits));

        f.render_widget(Paragraph::new(lines).alignment(Alignment::Center), inner);
    }
    inner
}

fn build_centered_action_line<'a>(
    inner: Rect,
    row_y: u16,
    items: &[(&'a str, HitAction)],
    theme: &Theme,
    hits: &mut Vec<(Rect, HitAction)>,
) -> Line<'a> {
    let sep = "   ";
    let total_w: usize = items.iter().map(|(s, _)| s.chars().count()).sum::<usize>()
        + sep.len() * items.len().saturating_sub(1);
    let start_x = inner.x + inner.width.saturating_sub(total_w as u16) / 2;

    let mut spans = Vec::new();
    let mut x = start_x;
    for (idx, (label, act)) in items.iter().enumerate() {
        if idx > 0 {
            spans.push(Span::styled(sep, theme.base()));
            x = x.saturating_add(sep.len() as u16);
        }
        let w = label.chars().count() as u16;
        if row_y < inner.y + inner.height && x < inner.x + inner.width {
            hits.push((Rect::new(x, row_y, w.min((inner.x + inner.width) - x), 1), *act));
        }
        if let Some(split) = label.find(']') {
            spans.push(Span::styled(&label[..=split], theme.accent()));
            spans.push(Span::styled(&label[split + 1..], theme.base()));
        } else {
            spans.push(Span::styled(*label, theme.base()));
        }
        x = x.saturating_add(w);
    }
    Line::from(spans)
}
