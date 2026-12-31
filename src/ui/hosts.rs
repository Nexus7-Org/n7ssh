use crate::{
    ssh::{SessionStatus, SessionTab},
    theme::Theme,
    ui::HitAction,
    vault::store::Host,
};
use ratatui::{
    Frame,
    layout::{Constraint, Direction, Layout, Rect},
    text::{Line, Span},
    widgets::{Block, Borders, List, ListItem, Paragraph},
};

#[derive(Clone, Debug)]
pub enum HostRow {
    Group(String),
    Host(usize), // index into VaultManager::hosts
}

pub fn build_host_rows(hosts: &[Host], filter: &str) -> Vec<HostRow> {
    let q = filter.trim().to_lowercase();
    let mut rows = Vec::new();
    let mut last_group: Option<&str> = None;
    for (idx, h) in hosts.iter().enumerate() {
        if !q.is_empty() {
            let matches = h.name.to_lowercase().contains(&q)
                || h.host.to_lowercase().contains(&q)
                || h.group.to_lowercase().contains(&q)
                || h.user.to_lowercase().contains(&q)
                || h.tags.iter().any(|t| t.to_lowercase().contains(&q));
            if !matches {
                continue;
            }
        }
        if last_group != Some(h.group.as_str()) {
            rows.push(HostRow::Group(h.group.clone()));
            last_group = Some(h.group.as_str());
        }
        rows.push(HostRow::Host(idx));
    }
    rows
}

#[allow(clippy::too_many_arguments)]
pub fn render_hosts_pane(
    f: &mut Frame,
    area: Rect,
    hosts: &[Host],
    tabs: &[SessionTab],
    filter: &str,
    filtering: bool,
    selected: usize,
    focused: bool,
    theme: &Theme,
    hits: &mut Vec<(Rect, HitAction)>,
) -> Vec<HostRow> {
    let block = Block::default()
        .title(" HOSTS ")
        .title_style(theme.title(focused))
        .borders(Borders::ALL)
        .border_style(theme.border(focused))
        .style(theme.base());
    let inner = block.inner(area);
    f.render_widget(block, area);

    let chunks = Layout::default()
        .direction(Direction::Vertical)
        .constraints([Constraint::Length(1), Constraint::Min(1), Constraint::Length(1)])
        .split(inner);

    // Clickable filter bar
    hits.push((chunks[0], HitAction::HostFilterFocus));
    let filter_line = if filtering {
        Line::from(vec![
            Span::styled("/ ", theme.accent()),
            Span::styled(filter, theme.base()),
            Span::styled("_", theme.accent()),
        ])
    } else if !filter.is_empty() {
        Line::from(vec![
            Span::styled("filter: ", theme.dimmed()),
            Span::styled(filter, theme.accent()),
        ])
    } else {
        Line::from(Span::styled("[/] filter hosts", theme.dimmed()))
    };
    f.render_widget(Paragraph::new(filter_line), chunks[0]);

    let rows = build_host_rows(hosts, filter);
    let list_h = chunks[1].height as usize;
    let scroll = if selected >= list_h && list_h > 0 {
        selected + 1 - list_h
    } else {
        0
    };

    let items: Vec<ListItem> = if rows.is_empty() {
        if chunks[1].height >= 2 {
            hits.push((Rect::new(chunks[1].x, chunks[1].y + 1, chunks[1].width, 1), HitAction::HostAdd));
        }
        if chunks[1].height >= 3 {
            hits.push((Rect::new(chunks[1].x, chunks[1].y + 2, chunks[1].width, 1), HitAction::ImportSshConfig));
        }
        vec![
            ListItem::new(Span::styled(" (no hosts)", theme.dimmed())),
            ListItem::new(Span::styled(" [a] add host", theme.accent())),
            ListItem::new(Span::styled(" [i] import ssh", theme.dimmed())),
        ]
    } else {
        rows.iter()
            .enumerate()
            .skip(scroll)
            .take(list_h.max(1))
            .enumerate()
            .map(|(vis_i, (row_i, row))| {
                hits.push((
                    Rect::new(chunks[1].x, chunks[1].y + vis_i as u16, chunks[1].width, 1),
                    HitAction::HostRow(row_i),
                ));
                match row {
                    HostRow::Group(g) => ListItem::new(Line::from(Span::styled(
                        format!("▾ {g}/"),
                        theme.dimmed(),
                    ))),
                    HostRow::Host(h_idx) => {
                        let h = &hosts[*h_idx];
                        let tab_status = tabs
                            .iter()
                            .find(|t| t.host_id == h.id)
                            .map(|t| t.status);
                        let dot = match tab_status {
                            Some(SessionStatus::Connected) => "●",
                            Some(SessionStatus::Connecting) => "~",
                            Some(SessionStatus::Error) => "!",
                            _ => "○",
                        };
                        let is_sel = row_i == selected;
                        let st = if is_sel && focused {
                            theme.selected()
                        } else if is_sel {
                            theme.soft_selected()
                        } else {
                            theme.base()
                        };
                        ListItem::new(Line::from(Span::styled(
                            format!("  {dot} {}", h.name),
                            st,
                        )))
                    }
                }
            })
            .collect()
    };
    f.render_widget(List::new(items).style(theme.base()), chunks[1]);

    // Clickable footer action buttons
    let footer_btns = [
        ("[a]dd", HitAction::HostAdd),
        ("[e]dt", HitAction::HostEdit),
        ("[d]el", HitAction::HostDelete),
        ("[k]ey", HitAction::OpenSecrets),
    ];
    let mut spans = Vec::new();
    let mut x = chunks[2].x;
    let right = chunks[2].x + chunks[2].width;
    for (idx, (lbl, act)) in footer_btns.iter().enumerate() {
        if idx > 0 {
            spans.push(Span::styled(" ", theme.dimmed()));
            x = x.saturating_add(1);
        }
        let w = lbl.chars().count() as u16;
        if x < right {
            hits.push((Rect::new(x, chunks[2].y, w.min(right - x), 1), *act));
        }
        spans.push(Span::styled(*lbl, theme.dimmed()));
        x = x.saturating_add(w);
    }
    f.render_widget(Paragraph::new(Line::from(spans)), chunks[2]);

    rows
}
