use ratatui::Frame;
use ratatui::layout::{Constraint, Direction, Layout, Rect};
use ratatui::style::{Color, Modifier, Style};
use ratatui::text::{Line, Span};
use ratatui::widgets::{Block, Borders, Clear, List, ListItem, Paragraph, Tabs, Wrap};

use crate::tui::state::{App, FieldId, Modal, PayloadMode, ResultState, Tab, UiRegions};

const SPINNER: [&str; 4] = ["|", "/", "-", "\\"];

pub fn render(frame: &mut Frame, app: &App) -> UiRegions {
    let area = frame.area();
    let root = Layout::default()
        .direction(Direction::Vertical)
        .constraints([
            Constraint::Length(3),
            Constraint::Min(8),
            Constraint::Length(1),
        ])
        .split(area);

    let mut regions = UiRegions {
        tab_bar: root[0],
        ..UiRegions::default()
    };

    render_tabs(frame, app, root[0], &mut regions);
    render_main(frame, app, root[1], &mut regions);
    render_footer(frame, app, root[2]);

    if let Some(modal) = &app.modal {
        match modal {
            Modal::FilePicker(picker) => render_file_picker(frame, area, picker, &mut regions),
            Modal::Help => render_help_modal(frame, area),
        }
    }
    regions
}

fn render_tabs(frame: &mut Frame, app: &App, area: Rect, regions: &mut UiRegions) {
    let mut x_cursor = area.x.saturating_add(1);
    let titles: Vec<Line> = Tab::ALL
        .iter()
        .enumerate()
        .map(|(i, t)| {
            let text = format!(" {} {} ", i + 1, t.label());
            let width = u16::try_from(text.len()).unwrap_or(0);
            regions
                .tab_spans
                .push((x_cursor, x_cursor.saturating_add(width), *t));
            x_cursor = x_cursor.saturating_add(width).saturating_add(3);
            Line::from(text)
        })
        .collect();
    let tabs = Tabs::new(titles)
        .block(Block::default().borders(Borders::ALL).title(Span::styled(
            " whisperbit ",
            Style::default().add_modifier(Modifier::BOLD),
        )))
        .select(app.tab.index())
        .style(Style::default())
        .highlight_style(
            Style::default()
                .fg(Color::Cyan)
                .add_modifier(Modifier::BOLD | Modifier::REVERSED),
        );
    frame.render_widget(tabs, area);
}

fn render_main(frame: &mut Frame, app: &App, area: Rect, regions: &mut UiRegions) {
    let (form_area, result_area) = if area.width >= 90 {
        let chunks = Layout::default()
            .direction(Direction::Horizontal)
            .constraints([Constraint::Percentage(54), Constraint::Percentage(46)])
            .split(area);
        (chunks[0], chunks[1])
    } else {
        let chunks = Layout::default()
            .direction(Direction::Vertical)
            .constraints([Constraint::Percentage(62), Constraint::Percentage(38)])
            .split(area);
        (chunks[0], chunks[1])
    };

    regions.form_area = form_area;
    regions.result_area = result_area;
    render_form(frame, app, form_area, regions);
    render_result(frame, app, result_area);
}

/// Wrap a labeled text field deterministically to `fields_area.width` characters so
/// the hardware cursor coordinates and mouse hit-testing rows always match what is drawn.
#[allow(clippy::too_many_arguments)]
fn push_wrapped_field(
    lines: &mut Vec<Line<'static>>,
    field_rows: &mut Vec<(u16, FieldId)>,
    field: FieldId,
    fields_area: Rect,
    label: String,
    label_style: Style,
    value: &str,
    placeholder: &str,
    hint: &str,
    cursor_idx: usize,
    show_cursor: bool,
) -> Option<(u16, u16)> {
    let w = usize::from(fields_area.width).max(1);
    let label_w = label.chars().count();
    let start_row_offset = lines.len();
    let start_y = fields_area
        .y
        .saturating_add(u16::try_from(start_row_offset).unwrap_or(0));

    let cursor_pos = if show_cursor {
        let total_col = label_w.saturating_add(cursor_idx);
        let line_offset = total_col / w;
        let col_offset = total_col % w;
        let cx = fields_area
            .x
            .saturating_add(u16::try_from(col_offset).unwrap_or(0))
            .min(fields_area.right().saturating_sub(1));
        let cy = start_y
            .saturating_add(u16::try_from(line_offset).unwrap_or(0))
            .min(fields_area.bottom().saturating_sub(1));
        Some((cx, cy))
    } else {
        None
    };

    if value.is_empty() {
        field_rows.push((start_y, field));
        let avail = w.saturating_sub(label_w);
        let ph: String = placeholder.chars().take(avail).collect();
        let ph_len = ph.chars().count();
        let hint_trim: String = hint.chars().take(avail.saturating_sub(ph_len)).collect();
        lines.push(Line::from(vec![
            Span::styled(label, label_style),
            Span::styled(ph, Style::default().add_modifier(Modifier::DIM)),
            Span::styled(hint_trim, Style::default().add_modifier(Modifier::DIM)),
        ]));
        return cursor_pos;
    }

    let chars: Vec<char> = value.chars().collect();
    let first_cap = w.saturating_sub(label_w);
    let first_end = chars.len().min(first_cap);
    let first_chunk: String = chars[..first_end].iter().collect();

    if first_end == chars.len() {
        field_rows.push((start_y, field));
        let avail = first_cap.saturating_sub(first_end);
        let hint_trim: String = hint.chars().take(avail).collect();
        lines.push(Line::from(vec![
            Span::styled(label, label_style),
            Span::raw(first_chunk),
            Span::styled(hint_trim, Style::default().add_modifier(Modifier::DIM)),
        ]));
        return cursor_pos;
    }

    field_rows.push((start_y, field));
    lines.push(Line::from(vec![
        Span::styled(label, label_style),
        Span::raw(first_chunk),
    ]));

    let mut pos = first_end;
    let mut row_idx = start_row_offset.saturating_add(1);
    while pos < chars.len() {
        let end = (pos + w).min(chars.len());
        let chunk: String = chars[pos..end].iter().collect();
        let y = fields_area
            .y
            .saturating_add(u16::try_from(row_idx).unwrap_or(0));
        field_rows.push((y, field));
        if end == chars.len() && !hint.is_empty() {
            let avail = w.saturating_sub(end - pos);
            let hint_trim: String = hint.chars().take(avail).collect();
            lines.push(Line::from(vec![
                Span::raw(chunk),
                Span::styled(hint_trim, Style::default().add_modifier(Modifier::DIM)),
            ]));
        } else {
            lines.push(Line::from(Span::raw(chunk)));
        }
        pos = end;
        row_idx = row_idx.saturating_add(1);
    }

    // When cursor sits exactly at the start of a fresh wrapped row, ensure that row exists.
    if show_cursor
        && (label_w.saturating_add(cursor_idx)).is_multiple_of(w)
        && cursor_idx == chars.len()
    {
        let y = fields_area
            .y
            .saturating_add(u16::try_from(row_idx).unwrap_or(0));
        field_rows.push((y, field));
        lines.push(Line::from(""));
    }

    cursor_pos
}

fn format_bytes(bytes: usize) -> String {
    if bytes >= 1024 * 1024 {
        format!("{:.1} MiB", bytes as f64 / (1024.0 * 1024.0))
    } else if bytes >= 1024 {
        format!("{:.1} KiB", bytes as f64 / 1024.0)
    } else {
        format!("{bytes} B")
    }
}

fn render_form(frame: &mut Frame, app: &App, area: Rect, regions: &mut UiRegions) {
    let block = Block::default()
        .borders(Borders::ALL)
        .title(format!(" {} ", app.tab.label()));
    let inner = block.inner(area);
    frame.render_widget(block, area);

    let show_cap_bar = app.cover_probe.usable_bytes.is_some();
    let cap_height = if show_cap_bar { 1 } else { 0 };
    let sections = Layout::default()
        .direction(Direction::Vertical)
        .constraints([
            Constraint::Min(4),
            Constraint::Length(cap_height),
            Constraint::Length(3),
        ])
        .split(inner);
    let fields_area = sections[0];
    let cap_area = sections[1];
    let tip_area = sections[2];

    let fields = app.current_fields();
    let focused = app.focused_field();
    let mut lines: Vec<Line> = Vec::new();
    let mut cursor_pos: Option<(u16, u16)> = None;

    for &field in &fields {
        let is_focused = field == focused;
        let prefix = if is_focused { "> " } else { "  " };
        let label_style = if is_focused {
            Style::default()
                .fg(Color::Cyan)
                .add_modifier(Modifier::BOLD)
        } else {
            Style::default()
        };

        let row_y = fields_area
            .y
            .saturating_add(u16::try_from(lines.len()).unwrap_or(0));

        match field {
            FieldId::RunButton => {
                let text = if app.is_busy() {
                    "[ Working... ]"
                } else {
                    match app.tab {
                        Tab::Embed => "[ Run embed ]",
                        Tab::Extract => "[ Run extract ]",
                        Tab::Capacity => "[ Check capacity ]",
                        Tab::Detect => "[ Run detection ]",
                    }
                };
                lines.push(Line::from(""));
                let btn_y = fields_area
                    .y
                    .saturating_add(u16::try_from(lines.len()).unwrap_or(0));
                regions.field_rows.push((btn_y, field));
                lines.push(Line::from(vec![
                    Span::styled(prefix, label_style),
                    Span::styled(
                        text,
                        if is_focused {
                            Style::default()
                                .fg(Color::Cyan)
                                .add_modifier(Modifier::BOLD | Modifier::REVERSED)
                        } else {
                            Style::default().add_modifier(Modifier::BOLD)
                        },
                    ),
                ]));
            }
            FieldId::PayloadMode => {
                regions.field_rows.push((row_y, field));
                let display = match app.payload_mode {
                    PayloadMode::File => "< file | message >  (file active)",
                    PayloadMode::Message => "< file | message >  (message active)",
                };
                lines.push(Line::from(vec![
                    Span::styled(
                        format!("{prefix}{}: ", field.label(app.tab, app.payload_mode)),
                        label_style,
                    ),
                    Span::styled(
                        display,
                        if is_focused {
                            Style::default().add_modifier(Modifier::BOLD)
                        } else {
                            Style::default()
                        },
                    ),
                ]));
            }
            FieldId::Format => {
                regions.field_rows.push((row_y, field));
                lines.push(Line::from(vec![
                    Span::styled(
                        format!("{prefix}{}: ", field.label(app.tab, app.payload_mode)),
                        label_style,
                    ),
                    Span::styled(
                        format!("< {} >", app.format.label()),
                        if is_focused {
                            Style::default().add_modifier(Modifier::BOLD)
                        } else {
                            Style::default()
                        },
                    ),
                ]));
            }
            FieldId::Adaptive => {
                regions.field_rows.push((row_y, field));
                let mark = if app.adaptive { "[x] on" } else { "[ ] off" };
                lines.push(Line::from(vec![
                    Span::styled(
                        format!("{prefix}{}: ", field.label(app.tab, app.payload_mode)),
                        label_style,
                    ),
                    Span::styled(
                        mark,
                        if is_focused {
                            Style::default().add_modifier(Modifier::BOLD)
                        } else {
                            Style::default()
                        },
                    ),
                ]));
            }
            FieldId::PdfMethod => {
                regions.field_rows.push((row_y, field));
                lines.push(Line::from(vec![
                    Span::styled(
                        format!("{prefix}{}: ", field.label(app.tab, app.payload_mode)),
                        label_style,
                    ),
                    Span::styled(
                        format!("< {} >", app.pdf_method.label()),
                        if is_focused {
                            Style::default().add_modifier(Modifier::BOLD)
                        } else {
                            Style::default()
                        },
                    ),
                ]));
            }
            FieldId::Overwrite => {
                regions.field_rows.push((row_y, field));
                let mark = if app.overwrite { "[x] yes" } else { "[ ] no" };
                lines.push(Line::from(vec![
                    Span::styled(
                        format!("{prefix}{}: ", field.label(app.tab, app.payload_mode)),
                        label_style,
                    ),
                    Span::styled(
                        mark,
                        if is_focused {
                            Style::default().add_modifier(Modifier::BOLD)
                        } else {
                            Style::default()
                        },
                    ),
                ]));
            }
            FieldId::Passphrase | FieldId::ConfirmPassphrase => {
                let raw_len = app.field_text(field).chars().count();
                let masked = "*".repeat(raw_len);
                let label = format!("{prefix}{}: ", field.label(app.tab, app.payload_mode));
                if let Some(pos) = push_wrapped_field(
                    &mut lines,
                    &mut regions.field_rows,
                    field,
                    fields_area,
                    label,
                    label_style,
                    &masked,
                    field.placeholder(app.tab, app.payload_mode),
                    "",
                    app.field_cursor(field),
                    is_focused && app.modal.is_none(),
                ) {
                    cursor_pos = Some(pos);
                }
            }
            text_field => {
                let value = app.field_text(text_field);
                let hint = if text_field.is_path_field(app.payload_mode) && is_focused {
                    match app.external_finder {
                        Some(ext) => format!(" (F2 {} | F3 dir)", ext.display_name()),
                        None => " (F2 browse)".to_owned(),
                    }
                } else {
                    String::new()
                };
                let label = format!("{prefix}{}: ", text_field.label(app.tab, app.payload_mode));
                if let Some(pos) = push_wrapped_field(
                    &mut lines,
                    &mut regions.field_rows,
                    text_field,
                    fields_area,
                    label,
                    label_style,
                    value,
                    text_field.placeholder(app.tab, app.payload_mode),
                    &hint,
                    app.field_cursor(text_field),
                    is_focused && app.modal.is_none(),
                ) {
                    cursor_pos = Some(pos);
                }
            }
        }
    }

    frame.render_widget(Paragraph::new(lines), fields_area);

    if show_cap_bar && let Some(usable) = app.cover_probe.usable_bytes {
        let fmt_label = app.cover_probe.format_label.as_deref().unwrap_or("unknown");
        let (text, style) = match app.embed_payload_size_hint() {
            Some(plen) if usable > 0 => {
                let pct = (plen as f64 / usable as f64) * 100.0;
                if plen <= usable {
                    (
                        format!(
                            "Live: {fmt_label} | Usable {} | Payload {} ({pct:.1}%) [FITS]",
                            format_bytes(usable),
                            format_bytes(plen)
                        ),
                        Style::default().fg(Color::Green),
                    )
                } else {
                    (
                        format!(
                            "Live: {fmt_label} | Usable {} | Payload {} [TOO SMALL]",
                            format_bytes(usable),
                            format_bytes(plen)
                        ),
                        Style::default().fg(Color::Red),
                    )
                }
            }
            _ => (
                format!("Live: {fmt_label} | Usable {}", format_bytes(usable)),
                Style::default().add_modifier(Modifier::DIM),
            ),
        };
        frame.render_widget(Paragraph::new(Span::styled(text, style)), cap_area);
    }

    let tip_text = focused.hint(app.tab, app.payload_mode);
    let tip = Paragraph::new(Line::from(vec![
        Span::styled(
            "Tip: ",
            Style::default()
                .fg(Color::Cyan)
                .add_modifier(Modifier::BOLD),
        ),
        Span::raw(tip_text),
    ]))
    .block(Block::default().borders(Borders::TOP))
    .wrap(Wrap { trim: false });
    frame.render_widget(tip, tip_area);

    if let Some((cx, cy)) = cursor_pos {
        frame.set_cursor_position((cx, cy));
    }
}

fn render_result(frame: &mut Frame, app: &App, area: Rect) {
    let block = Block::default().borders(Borders::ALL).title(" Results ");
    let inner = block.inner(area);
    frame.render_widget(block, area);

    let lines: Vec<Line> = match &app.result {
        ResultState::Idle => {
            let browse_line = match app.external_finder {
                Some(ext) => format!(
                    "3. On any path field: F2 opens {}, F3 opens built-in dir browser.",
                    ext.display_name()
                ),
                None => {
                    "3. On any path field: F2 opens the built-in fuzzy file browser.".to_owned()
                }
            };
            vec![
                Line::from("Ready. No job has run yet."),
                Line::from(""),
                Line::from("Quick navigation:"),
                Line::from("1. Switch tabs with Alt+1..4 or click a tab."),
                Line::from("2. Move between fields with Tab, Shift+Tab, or Up/Down arrows."),
                Line::from(browse_line),
                Line::from("4. Toggle options with Space or Left/Right arrows."),
                Line::from("5. Press Ctrl+R or click the Run button to execute."),
                Line::from("6. Press F1 anytime for full keybindings."),
            ]
        }
        ResultState::Running { label, tick } => {
            let spin = SPINNER[*tick % SPINNER.len()];
            vec![
                Line::from(Span::styled(
                    format!("[WORKING] {spin} {label}"),
                    Style::default()
                        .fg(Color::Yellow)
                        .add_modifier(Modifier::BOLD),
                )),
                Line::from(""),
                Line::from("Encryption uses Argon2id and may take a second."),
            ]
        }
        ResultState::Done {
            is_error,
            title,
            lines: body,
            warnings,
        } => {
            let mut out = Vec::new();
            let (badge, color) = if *is_error {
                ("[ERR]", Color::Red)
            } else {
                ("[OK]", Color::Green)
            };
            out.push(Line::from(Span::styled(
                format!("{badge} {title}"),
                Style::default().fg(color).add_modifier(Modifier::BOLD),
            )));
            out.push(Line::from(""));
            for l in body {
                let style = if l.contains("[ELEVATED]") || l.starts_with("[ERR]") {
                    Style::default().fg(Color::Red)
                } else if l.contains("[MOD]") || l.contains("[TOO SMALL]") {
                    Style::default().fg(Color::Yellow)
                } else if l.contains("[LOW]") || l.contains("[FITS]") {
                    Style::default().fg(Color::Green)
                } else {
                    Style::default()
                };
                out.push(Line::from(Span::styled(l.clone(), style)));
            }
            if let Some(preview) = &app.extracted_preview {
                out.push(Line::from(""));
                if app.show_extracted_preview {
                    out.push(Line::from(Span::styled(
                        "[Ctrl+P] Recovered text preview (press Ctrl+P to hide):",
                        Style::default()
                            .fg(Color::Cyan)
                            .add_modifier(Modifier::BOLD),
                    )));
                    for line in preview.as_str().lines() {
                        out.push(Line::from(line.to_owned()));
                    }
                } else {
                    out.push(Line::from(Span::styled(
                        "[Ctrl+P] Text preview hidden (press Ctrl+P to reveal).",
                        Style::default().fg(Color::Cyan),
                    )));
                }
            }
            if !warnings.is_empty() {
                out.push(Line::from(""));
                for w in warnings {
                    out.push(Line::from(Span::styled(
                        format!("[WARN] {w}"),
                        Style::default().fg(Color::Yellow),
                    )));
                }
            }
            out
        }
    };

    let scroll = u16::try_from(app.result_scroll).unwrap_or(u16::MAX);
    let para = Paragraph::new(lines)
        .wrap(Wrap { trim: false })
        .scroll((scroll, 0));
    frame.render_widget(para, inner);
}

fn render_footer(frame: &mut Frame, app: &App, area: Rect) {
    let hints = if app.modal.is_some() {
        " Enter/Right Open | Left Up | Type Filter | ~ Home | Space Pick Dir | Ctrl+A Hidden | Esc Close "
    } else if app.external_finder.is_some() {
        " Tab/Click Move | F2 Fuzzy | F3 Dir | Ctrl+U/W Edit | Ctrl+R Run | F1 Help | Ctrl+Q Quit "
    } else {
        " Tab/Click Move | F2 Browse | Ctrl+U/W Edit | Ctrl+R Run | Alt+1..4 Tab | F1 Help | Ctrl+Q Quit "
    };
    let footer = Paragraph::new(hints).style(Style::default().add_modifier(Modifier::REVERSED));
    frame.render_widget(footer, area);
}

fn centered_rect(percent_x: u16, percent_y: u16, area: Rect) -> Rect {
    let vert = Layout::default()
        .direction(Direction::Vertical)
        .constraints([
            Constraint::Percentage((100 - percent_y) / 2),
            Constraint::Percentage(percent_y),
            Constraint::Percentage((100 - percent_y) / 2),
        ])
        .split(area);
    Layout::default()
        .direction(Direction::Horizontal)
        .constraints([
            Constraint::Percentage((100 - percent_x) / 2),
            Constraint::Percentage(percent_x),
            Constraint::Percentage((100 - percent_x) / 2),
        ])
        .split(vert[1])[1]
}

fn render_file_picker(
    frame: &mut Frame,
    area: Rect,
    picker: &crate::tui::state::FilePicker,
    regions: &mut UiRegions,
) {
    let popup = centered_rect(78, 76, area);
    frame.render_widget(Clear, popup);

    let title = format!(" Browse: {} ", picker.current_dir.display());
    let block = Block::default().borders(Borders::ALL).title(title);
    let inner = block.inner(popup);
    frame.render_widget(block, popup);

    let sections = Layout::default()
        .direction(Direction::Vertical)
        .constraints([Constraint::Length(1), Constraint::Min(1)])
        .split(inner);
    regions.picker_list = Some(sections[1]);

    let hidden_label = if picker.show_hidden { "on" } else { "off" };
    let filter_text = if picker.filter.is_empty() {
        format!("Filter: (type to fuzzy-filter)  [hidden: {hidden_label}]")
    } else {
        format!("Filter: {}  [hidden: {hidden_label}]", picker.filter)
    };
    frame.render_widget(
        Paragraph::new(filter_text).style(Style::default().add_modifier(Modifier::BOLD)),
        sections[0],
    );

    if let Some(err) = &picker.error {
        let p = Paragraph::new(format!("[ERR] {err}")).style(Style::default().fg(Color::Red));
        frame.render_widget(p, sections[1]);
        return;
    }

    if picker.entries.is_empty() {
        let msg = if picker.filter.is_empty() {
            "Directory is empty. Press Space to pick this directory or Left/Backspace to go up."
        } else {
            "No matching files or directories. Press Esc or Backspace to clear filter."
        };
        frame.render_widget(Paragraph::new(msg).wrap(Wrap { trim: false }), sections[1]);
        return;
    }

    let visible_height = usize::from(sections[1].height);
    let start = if picker.selected >= visible_height {
        picker.selected + 1 - visible_height
    } else {
        0
    };
    regions.picker_scroll_offset = start;

    let items: Vec<ListItem> = picker
        .entries
        .iter()
        .enumerate()
        .skip(start)
        .take(visible_height)
        .map(|(i, e)| {
            let line = if e.is_parent {
                "[UP]   ../ (parent directory)".to_owned()
            } else if e.is_dir {
                format!("[DIR]  {}/", e.name)
            } else {
                format!("[FILE] {} ({} B)", e.name, e.size)
            };
            let style = if i == picker.selected {
                Style::default()
                    .fg(Color::Cyan)
                    .add_modifier(Modifier::BOLD | Modifier::REVERSED)
            } else {
                Style::default()
            };
            ListItem::new(line).style(style)
        })
        .collect();

    frame.render_widget(List::new(items), sections[1]);
}

fn render_help_modal(frame: &mut Frame, area: Rect) {
    let popup = centered_rect(78, 82, area);
    frame.render_widget(Clear, popup);

    let block = Block::default()
        .borders(Borders::ALL)
        .title(" Help & Keybindings ");
    let inner = block.inner(popup);
    frame.render_widget(block, popup);

    let lines = vec![
        Line::from(Span::styled(
            "Navigation & Mouse",
            Style::default().add_modifier(Modifier::BOLD),
        )),
        Line::from("  Alt+1..4            Switch tab (or click a tab)"),
        Line::from("  Tab / Shift+Tab     Move focus between fields (or click a field)"),
        Line::from("  Up / Down           Move focus between fields"),
        Line::from("  PageUp / PageDown   Scroll results pane (or mouse wheel)"),
        Line::from(""),
        Line::from(Span::styled(
            "Text Editing",
            Style::default().add_modifier(Modifier::BOLD),
        )),
        Line::from("  Left / Right        Move cursor inside field"),
        Line::from("  Home / End          Jump to start / end of field"),
        Line::from("  Ctrl+W              Delete previous path segment or word"),
        Line::from("  Ctrl+U              Clear the entire field"),
        Line::from(""),
        Line::from(Span::styled(
            "File & Directory Browsing",
            Style::default().add_modifier(Modifier::BOLD),
        )),
        Line::from("  F2 or Ctrl+O        Fuzzy-find (uses fzf or sk if installed, else built-in)"),
        Line::from("  F3                  Always open the built-in directory browser"),
        Line::from("  Enter / Right       Open directory (or ../ to go up) / select file"),
        Line::from("  Left / Backspace    Go to parent directory (Backspace edits filter first)"),
        Line::from("  ~ or Ctrl+H         Jump to home directory"),
        Line::from("  Space or Ctrl+D     Pick current directory (useful for Git repos)"),
        Line::from("  Ctrl+A              Toggle hidden dotfiles"),
        Line::from(""),
        Line::from(Span::styled(
            "Actions",
            Style::default().add_modifier(Modifier::BOLD),
        )),
        Line::from("  Space / Left/Right  Toggle payload source, format, adaptive, PDF method"),
        Line::from("  Ctrl+P              Show/hide recovered UTF-8 text preview on Extract"),
        Line::from("  Ctrl+R              Run the active tab"),
        Line::from("  F1                  Toggle this help screen"),
        Line::from("  Ctrl+Q / Ctrl+C     Clear secrets and quit"),
        Line::from("Press Esc or F1 to close."),
    ];

    frame.render_widget(Paragraph::new(lines).wrap(Wrap { trim: false }), inner);
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]
mod tests {
    use super::*;
    use ratatui::Terminal;
    use ratatui::backend::TestBackend;
    use zeroize::Zeroizing;

    fn buffer_text(terminal: &Terminal<TestBackend>) -> String {
        let buf = terminal.backend().buffer();
        let mut out = String::new();
        for y in 0..buf.area.height {
            for x in 0..buf.area.width {
                out.push_str(buf[(x, y)].symbol());
            }
            out.push('\n');
        }
        out
    }

    #[test]
    fn passphrase_is_masked_in_rendered_output() {
        let mut app = App::new();
        for c in "super-secret-value".chars() {
            app.passphrase.insert_char(c);
            app.confirm_passphrase.insert_char(c);
        }

        let backend = TestBackend::new(110, 32);
        let mut terminal = Terminal::new(backend).unwrap();
        terminal
            .draw(|f| {
                let _ = render(f, &app);
            })
            .unwrap();

        let text = buffer_text(&terminal);
        assert!(!text.contains("super-secret-value"));
        assert!(text.contains(&"*".repeat("super-secret-value".len())));
    }

    #[test]
    fn renders_all_tabs_and_modals_on_wide_and_narrow_terminals() {
        for (w, h) in [(120u16, 36u16), (72u16, 24u16)] {
            let backend = TestBackend::new(w, h);
            let mut terminal = Terminal::new(backend).unwrap();
            let mut app = App::new();

            for tab in Tab::ALL {
                app.switch_tab(tab);
                terminal
                    .draw(|f| {
                        let _ = render(f, &app);
                    })
                    .unwrap();
                assert!(buffer_text(&terminal).contains("whisperbit"));
            }

            app.modal = Some(Modal::Help);
            terminal
                .draw(|f| {
                    let _ = render(f, &app);
                })
                .unwrap();
            let help_txt = buffer_text(&terminal);
            assert!(help_txt.contains("Keybindings"));
            assert!(help_txt.contains("Text Editing"));

            app.modal = Some(Modal::FilePicker(crate::tui::state::FilePicker::open(
                FieldId::Carrier,
                std::path::PathBuf::from("."),
            )));
            terminal
                .draw(|f| {
                    let _ = render(f, &app);
                })
                .unwrap();
            let picker_txt = buffer_text(&terminal);
            assert!(picker_txt.contains("Browse:"));
            assert!(picker_txt.contains("Filter:"));
        }
    }

    #[test]
    fn extract_tab_renders_placeholders_tips_and_masked_preview() {
        let backend = TestBackend::new(110, 32);
        let mut terminal = Terminal::new(backend).unwrap();
        let mut app = App::new();
        app.switch_tab(Tab::Extract);

        terminal
            .draw(|f| {
                let _ = render(f, &app);
            })
            .unwrap();
        let carrier_txt = buffer_text(&terminal);
        assert!(carrier_txt.contains("recovered.txt"));
        assert!(carrier_txt.contains("Tip:"));
        assert!(carrier_txt.contains("stego file"));

        app.result = ResultState::Done {
            is_error: false,
            title: "Extracted".to_owned(),
            lines: vec!["recovered bytes: 11".to_owned()],
            warnings: vec![],
        };
        app.extracted_preview = Some(Zeroizing::new("meet at 5pm".to_owned()));
        terminal
            .draw(|f| {
                let _ = render(f, &app);
            })
            .unwrap();
        assert!(!buffer_text(&terminal).contains("meet at 5pm"));
        assert!(buffer_text(&terminal).contains("Ctrl+P"));

        app.show_extracted_preview = true;
        terminal
            .draw(|f| {
                let _ = render(f, &app);
            })
            .unwrap();
        assert!(buffer_text(&terminal).contains("meet at 5pm"));
    }

    #[test]
    fn embed_renders_payload_mode_and_live_capacity_bar() {
        let backend = TestBackend::new(110, 32);
        let mut terminal = Terminal::new(backend).unwrap();
        let mut app = App::new();
        app.payload_mode = PayloadMode::Message;
        for c in "hi".chars() {
            app.secret_message.insert_char(c);
        }
        app.cover_probe = crate::tui::ops::CoverProbe {
            kind: crate::tui::ops::CoverKind::ImageLsb,
            format_label: Some("png".to_owned()),
            raw_bytes: Some(2048),
            usable_bytes: Some(1995),
        };
        terminal
            .draw(|f| {
                let _ = render(f, &app);
            })
            .unwrap();
        let txt = buffer_text(&terminal);
        assert!(txt.contains("Secret message"));
        assert!(txt.contains("Live: png"));
        assert!(txt.contains("[FITS]"));
    }

    #[test]
    fn wrapped_secret_message_positions_cursor_on_continuation_line() {
        let backend = TestBackend::new(80, 30);
        let mut terminal = Terminal::new(backend).unwrap();
        let mut app = App::new();
        app.payload_mode = PayloadMode::Message;
        let msg =
            "hi this is walter, i need you to meet me at jason park near 38B street make it fast";
        for c in msg.chars() {
            app.secret_message.insert_char(c);
        }
        // Focus Secret message (index 2 on Embed: Carrier, PayloadMode, Payload)
        app.focus_idx = 2;

        terminal
            .draw(|f| {
                let _ = render(f, &app);
            })
            .unwrap();
        let pos = terminal.get_cursor_position().unwrap();
        // On an 80-col narrow stack, row 0 = Carrier, row 1 = PayloadMode, row 2 = Secret message start.
        // Message length (83) + label ("> Secret message: ".len() == 18) = 101 > width (78).
        // So cursor MUST be on line 3 (row index > start row 6), not stuck at the right border!
        assert!(
            pos.x < 40,
            "cursor should wrap to continuation line near left margin, got {pos:?}"
        );
        assert!(
            pos.y > 6,
            "cursor should move onto continuation line, got {pos:?}"
        );
    }
}
