use crate::{
    ssh::{
        SftpState,
        sftp::{TransferDir, format_size},
    },
    theme::Theme,
    ui::HitAction,
};
use ratatui::{
    Frame,
    layout::{Constraint, Direction, Layout, Rect},
    style::Modifier,
    text::{Line, Span},
    widgets::{Block, Borders, List, ListItem, Paragraph},
};

pub fn render_remote_sftp_pane(
    f: &mut Frame,
    area: Rect,
    sftp: Option<&SftpState>,
    focused: bool,
    theme: &Theme,
    hits: &mut Vec<(Rect, HitAction)>,
) {
    let sync_badge = match sftp {
        Some(s) if s.follow_cwd => " [CWD:ON]",
        Some(_) => " [CWD:OFF]",
        None => "",
    };
    let title = format!(" SFTP{sync_badge} ");
    if sftp.is_some() && area.width > 12 {
        let badge_x = area.x + 6;
        let badge_w = sync_badge.chars().count() as u16;
        if badge_x + badge_w <= area.x + area.width {
            hits.push((Rect::new(badge_x, area.y, badge_w, 1), HitAction::SftpToggleCwd));
        }
    }
    let block = Block::default()
        .title(title)
        .title_style(theme.title(focused))
        .borders(Borders::ALL)
        .border_style(theme.border(focused))
        .style(theme.base());
    let inner = block.inner(area);
    f.render_widget(block, area);

    let Some(sftp) = sftp else {
        f.render_widget(
            Paragraph::new(vec![
                Line::from(""),
                Line::from(Span::styled(" No active SSH session.", theme.dimmed())),
                Line::from(Span::styled(" Connect a host to browse", theme.dimmed())),
                Line::from(Span::styled(" remote files or drag & drop", theme.dimmed())),
                Line::from(Span::styled(" files/folders to upload.", theme.dimmed())),
            ]),
            inner,
        );
        return;
    };

    let has_xfer = sftp.active_transfer.is_some();
    let chunks = Layout::default()
        .direction(Direction::Vertical)
        .constraints([
            Constraint::Length(1),
            Constraint::Min(1),
            Constraint::Length(if has_xfer { 2 } else { 1 }),
        ])
        .split(inner);

    // Clickable path header -> Go to Path
    hits.push((chunks[0], HitAction::SftpGoPath));
    let path_str = truncate_left(&sftp.remote_dir, chunks[0].width.saturating_sub(1) as usize);
    f.render_widget(Paragraph::new(Span::styled(path_str, theme.accent())), chunks[0]);

    if sftp.tx.is_none() {
        f.render_widget(
            Paragraph::new(Span::styled(" Connecting SFTP subsystem...", theme.dimmed())),
            chunks[1],
        );
    } else {
        let visible = sftp.visible_remote();
        let total_rows = visible.len() + 1;
        let sel = sftp.remote_selected.min(total_rows.saturating_sub(1));
        let list_h = chunks[1].height as usize;
        let scroll = if sel >= list_h && list_h > 0 { sel + 1 - list_h } else { 0 };
        let w = chunks[1].width as usize;

        let mut items = Vec::with_capacity(list_h);
        for (vis_i, row_idx) in (scroll..(scroll + list_h).min(total_rows)).enumerate() {
            hits.push((
                Rect::new(chunks[1].x, chunks[1].y + vis_i as u16, chunks[1].width, 1),
                HitAction::SftpRemoteRow(row_idx),
            ));
            let is_sel = row_idx == sel;
            let st = if is_sel && focused {
                theme.selected()
            } else if is_sel {
                theme.soft_selected()
            } else {
                theme.base()
            };
            if row_idx == 0 {
                items.push(ListItem::new(Span::styled(" ..", st)));
            } else {
                let e = visible[row_idx - 1];
                let size_s = if e.is_dir { "DIR".into() } else { format_size(e.size) };
                let name_w = w.saturating_sub(9);
                let prefix = if e.is_dir { "/" } else if e.is_symlink { "@" } else { " " };
                let line = format!("{}{:<name_w$} {:>6}", prefix, truncate_right(&e.name, name_w), size_s);
                items.push(ListItem::new(Span::styled(line, st)));
            }
        }
        f.render_widget(List::new(items).style(theme.base()), chunks[1]);
    }

    // Footer: optional transfer progress bar + clickable action strip
    let mut footer_lines = Vec::new();
    let btn_row_y = if has_xfer { chunks[2].y + 1 } else { chunks[2].y };
    if let Some(xfer) = &sftp.active_transfer {
        let arrow = match xfer.dir {
            TransferDir::Upload => "↑",
            TransferDir::Download => "↓",
        };
        if let Some(err) = &xfer.error {
            footer_lines.push(Line::from(Span::styled(format!("{arrow} ERR: {err}"), theme.error())));
        } else {
            let pct = if xfer.total > 0 {
                ((xfer.done * 100) / xfer.total).min(100)
            } else if xfer.finished {
                100
            } else {
                0
            };
            let bar_w = 8usize;
            let filled = ((pct as usize) * bar_w) / 100;
            let bar = format!("{}{}", "█".repeat(filled), "░".repeat(bar_w - filled));
            let speed = format!("{}/s", format_size(xfer.bytes_per_sec));
            let cancel_lbl = "[×]";
            let cancel_w = cancel_lbl.chars().count() as u16;
            let row_w = chunks[2].width as usize;
            let suffix = if !xfer.finished && row_w > cancel_w as usize + 8 {
                let max_info = row_w.saturating_sub(cancel_w as usize + 1);
                let info = truncate_right(
                    &format!("{arrow} {} {bar} {pct}% {speed}", truncate_right(&xfer.name, 9)),
                    max_info,
                );
                let cancel_x = chunks[2].x + info.chars().count() as u16 + 1;
                hits.push((
                    Rect::new(cancel_x.min(chunks[2].x + chunks[2].width.saturating_sub(cancel_w)), chunks[2].y, cancel_w, 1),
                    HitAction::SftpCancelTransfer,
                ));
                Some(info)
            } else {
                None
            };
            if let Some(info) = suffix {
                footer_lines.push(Line::from(vec![
                    Span::styled(info, theme.accent()),
                    Span::styled(" ", theme.base()),
                    Span::styled(cancel_lbl, theme.error().add_modifier(Modifier::BOLD)),
                ]));
            } else {
                let label = format!("{arrow} {} {bar} {pct}% {speed}", truncate_right(&xfer.name, 10));
                footer_lines.push(Line::from(Span::styled(label, theme.accent())));
            }
        }
    }

    let btns: &[(&str, HitAction)] = &[
        ("[u]Up", HitAction::SftpUpload),
        ("[d]Dn", HitAction::SftpDownload),
        ("[n]Mk", HitAction::SftpMkdir),
        ("[e]Ed", HitAction::SftpEdit),
        ("[r]Rn", HitAction::SftpRename),
        ("[x]Rm", HitAction::SftpDelete),
    ];
    let mut btn_spans = Vec::new();
    let mut x = chunks[2].x;
    let right = chunks[2].x + chunks[2].width;
    for (idx, (lbl, act)) in btns.iter().enumerate() {
        if idx > 0 {
            btn_spans.push(Span::styled(" ", theme.dimmed()));
            x = x.saturating_add(1);
        }
        let w = lbl.chars().count() as u16;
        if x < right && btn_row_y < chunks[2].y + chunks[2].height {
            hits.push((Rect::new(x, btn_row_y, w.min(right - x), 1), *act));
        }
        btn_spans.push(Span::styled(*lbl, theme.dimmed()));
        x = x.saturating_add(w);
    }
    footer_lines.push(Line::from(btn_spans));
    f.render_widget(Paragraph::new(footer_lines), chunks[2]);
}

fn truncate_left(s: &str, max: usize) -> String {
    let chars: Vec<char> = s.chars().collect();
    if chars.len() <= max || max < 4 {
        return s.to_string();
    }
    format!("...{}", chars[chars.len() - (max - 3)..].iter().collect::<String>())
}

fn truncate_right(s: &str, max: usize) -> String {
    let chars: Vec<char> = s.chars().collect();
    if chars.len() <= max || max < 2 {
        return s.to_string();
    }
    format!("{}~", chars[..max - 1].iter().collect::<String>())
}
