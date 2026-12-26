use ratatui::Frame;
use ratatui::layout::{Constraint, Direction, Layout, Rect};
use ratatui::style::{Color, Modifier, Style};
use ratatui::text::{Line, Span};
use ratatui::widgets::{Block, Borders, Clear, List, ListItem, Paragraph, Tabs, Wrap};

use crate::tui::state::{App, FieldId, Modal, ResultState, Tab};

const SPINNER: [&str; 4] = ["|", "/", "-", "\\"];

pub fn render(frame: &mut Frame, app: &App) {
    let area = frame.area();
    let root = Layout::default()
        .direction(Direction::Vertical)
        .constraints([
            Constraint::Length(3), // Tab bar
            Constraint::Min(8),    // Main content
            Constraint::Length(1), // Footer key hints
        ])
        .split(area);

    render_tabs(frame, app, root[0]);
    render_main(frame, app, root[1]);
    render_footer(frame, app, root[2]);

    if let Some(modal) = &app.modal {
        match modal {
            Modal::FilePicker(picker) => render_file_picker(frame, area, picker),
            Modal::Help => render_help_modal(frame, area),
        }
    }
}

fn render_tabs(frame: &mut Frame, app: &App, area: Rect) {
    let titles: Vec<Line> = Tab::ALL
        .iter()
        .enumerate()
        .map(|(i, t)| Line::from(format!(" {} {} ", i + 1, t.label())))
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

fn render_main(frame: &mut Frame, app: &App, area: Rect) {
    let (form_area, result_area) = if area.width >= 90 {
        let chunks = Layout::default()
            .direction(Direction::Horizontal)
            .constraints([Constraint::Percentage(52), Constraint::Percentage(48)])
            .split(area);
        (chunks[0], chunks[1])
    } else {
        let chunks = Layout::default()
            .direction(Direction::Vertical)
            .constraints([Constraint::Percentage(62), Constraint::Percentage(38)])
            .split(area);
        (chunks[0], chunks[1])
    };

    render_form(frame, app, form_area);
    render_result(frame, app, result_area);
}

fn render_form(frame: &mut Frame, app: &App, area: Rect) {
    let block = Block::default()
        .borders(Borders::ALL)
        .title(format!(" {} ", app.tab.label()));
    let inner = block.inner(area);
    frame.render_widget(block, area);

    let sections = Layout::default()
        .direction(Direction::Vertical)
        .constraints([Constraint::Min(4), Constraint::Length(3)])
        .split(inner);
    let fields_area = sections[0];
    let tip_area = sections[1];

    let fields = app.current_fields();
    let focused = app.focused_field();
    let mut lines: Vec<Line> = Vec::new();
    let mut cursor_pos: Option<(u16, u16)> = None;

    for &field in fields {
        let is_focused = field == focused;
        let prefix = if is_focused { "> " } else { "  " };
        let label_style = if is_focused {
            Style::default()
                .fg(Color::Cyan)
                .add_modifier(Modifier::BOLD)
        } else {
            Style::default()
        };

        let y = fields_area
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
            FieldId::Format => {
                lines.push(Line::from(vec![
                    Span::styled(format!("{prefix}{}: ", field.label(app.tab)), label_style),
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
            FieldId::PdfMethod => {
                lines.push(Line::from(vec![
                    Span::styled(format!("{prefix}{}: ", field.label(app.tab)), label_style),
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
            FieldId::Adaptive => {
                let mark = if app.adaptive { "[x] on" } else { "[ ] off" };
                lines.push(Line::from(vec![
                    Span::styled(format!("{prefix}{}: ", field.label(app.tab)), label_style),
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
            FieldId::Overwrite => {
                let mark = if app.overwrite { "[x] yes" } else { "[ ] no" };
                lines.push(Line::from(vec![
                    Span::styled(format!("{prefix}{}: ", field.label(app.tab)), label_style),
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
                let label = format!("{prefix}{}: ", field.label(app.tab));
                if is_focused && app.modal.is_none() {
                    let cx = fields_area
                        .x
                        .saturating_add(u16::try_from(label.len() + masked.len()).unwrap_or(0))
                        .min(fields_area.right().saturating_sub(1));
                    let cy = y.min(fields_area.bottom().saturating_sub(1));
                    cursor_pos = Some((cx, cy));
                }
                if raw_len == 0 {
                    lines.push(Line::from(vec![
                        Span::styled(label, label_style),
                        Span::styled(
                            field.placeholder(app.tab),
                            Style::default().add_modifier(Modifier::DIM),
                        ),
                    ]));
                } else {
                    lines.push(Line::from(vec![
                        Span::styled(label, label_style),
                        Span::raw(masked),
                    ]));
                }
            }
            text_field => {
                let value = app.field_text(text_field);
                let hint = if text_field.is_path_field() && is_focused {
                    match app.external_finder {
                        Some(ext) => format!(" (F2 {} | F3 dir)", ext.display_name()),
                        None => " (F2 browse)".to_owned(),
                    }
                } else {
                    String::new()
                };
                let label = format!("{prefix}{}: ", text_field.label(app.tab));
                if is_focused && app.modal.is_none() {
                    let cx = fields_area
                        .x
                        .saturating_add(
                            u16::try_from(label.len() + value.chars().count()).unwrap_or(0),
                        )
                        .min(fields_area.right().saturating_sub(1));
                    let cy = y.min(fields_area.bottom().saturating_sub(1));
                    cursor_pos = Some((cx, cy));
                }
                if value.is_empty() {
                    lines.push(Line::from(vec![
                        Span::styled(label, label_style),
                        Span::styled(
                            text_field.placeholder(app.tab),
                            Style::default().add_modifier(Modifier::DIM),
                        ),
                        Span::styled(hint, Style::default().add_modifier(Modifier::DIM)),
                    ]));
                } else {
                    lines.push(Line::from(vec![
                        Span::styled(label, label_style),
                        Span::raw(value.to_owned()),
                        Span::styled(hint, Style::default().add_modifier(Modifier::DIM)),
                    ]));
                }
            }
        }
    }

    let para = Paragraph::new(lines).wrap(Wrap { trim: false });
    frame.render_widget(para, fields_area);

    let tip_text = focused.hint(app.tab);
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
                Line::from("1. Switch tabs with Alt+1..4 (Embed, Extract, Capacity, Detect)."),
                Line::from("2. Move between fields with Tab, Shift+Tab, or Up/Down arrows."),
                Line::from(browse_line),
                Line::from("4. Toggle options with Space or Left/Right arrows."),
                Line::from("5. Press Ctrl+R or select the Run button to execute."),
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
        " Tab/Arrows Move | F2 Fuzzy | F3 Dir | Ctrl+R Run | Alt+1..4 Tab | F1 Help | Ctrl+Q Quit "
    } else {
        " Tab/Arrows Move | F2 Browse | Ctrl+R Run | Alt+1..4 Tab | PgUp/PgDn Scroll | F1 Help | Ctrl+Q Quit "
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

fn render_file_picker(frame: &mut Frame, area: Rect, picker: &crate::tui::state::FilePicker) {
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

    let list = List::new(items);
    frame.render_widget(list, sections[1]);
}

fn render_help_modal(frame: &mut Frame, area: Rect) {
    let popup = centered_rect(76, 78, area);
    frame.render_widget(Clear, popup);

    let block = Block::default()
        .borders(Borders::ALL)
        .title(" Help & Keybindings ");
    let inner = block.inner(popup);
    frame.render_widget(block, popup);

    let lines = vec![
        Line::from(Span::styled(
            "Navigation",
            Style::default().add_modifier(Modifier::BOLD),
        )),
        Line::from("  Alt+1..4            Switch tab (Embed, Extract, Capacity, Detect)"),
        Line::from("  Tab / Shift+Tab     Move focus between fields"),
        Line::from("  Up / Down           Move focus between fields"),
        Line::from("  PageUp / PageDown   Scroll the results pane"),
        Line::from(""),
        Line::from(Span::styled(
            "File & Directory Browsing",
            Style::default().add_modifier(Modifier::BOLD),
        )),
        Line::from("  F2 or Ctrl+O        Fuzzy-find (uses fzf or sk if installed, else built-in)"),
        Line::from("  F3                  Always open the built-in directory browser"),
        Line::from("  Enter / Right       Open directory (or ../ to go up) / select file"),
        Line::from("  Left / Backspace    Go to parent directory (Backspace edits filter first)"),
        Line::from("  Type any text       Live fuzzy-filter entries in current directory"),
        Line::from("  ~ or Ctrl+H         Jump to home directory"),
        Line::from("  Space or Ctrl+D     Pick current directory (useful for Git repos)"),
        Line::from("  Ctrl+A              Toggle hidden dotfiles"),
        Line::from(""),
        Line::from(Span::styled(
            "Actions",
            Style::default().add_modifier(Modifier::BOLD),
        )),
        Line::from("  Space / Left/Right  Toggle format, PDF method, or overwrite"),
        Line::from("  Ctrl+R              Run the active tab"),
        Line::from("  F1                  Toggle this help screen"),
        Line::from("  Ctrl+Q / Ctrl+C     Clear passphrases and quit"),
        Line::from(""),
        Line::from("Security note: passphrases are never echoed and are zeroized"),
        Line::from("in memory when submitted, when switching tabs, or on exit."),
        Line::from("Press Esc or F1 to close."),
    ];

    let p = Paragraph::new(lines).wrap(Wrap { trim: false });
    frame.render_widget(p, inner);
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
        app.passphrase = Zeroizing::new("super-secret-value".to_owned());
        app.confirm_passphrase = Zeroizing::new("super-secret-value".to_owned());

        let backend = TestBackend::new(110, 32);
        let mut terminal = Terminal::new(backend).unwrap();
        terminal.draw(|f| render(f, &app)).unwrap();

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
                terminal.draw(|f| render(f, &app)).unwrap();
                let txt = buffer_text(&terminal);
                assert!(txt.contains("whisperbit"));
            }

            app.modal = Some(Modal::Help);
            terminal.draw(|f| render(f, &app)).unwrap();
            let help_txt = buffer_text(&terminal);
            assert!(help_txt.contains("Keybindings"));
            assert!(help_txt.contains("Browsing"));

            app.modal = Some(Modal::FilePicker(crate::tui::state::FilePicker::open(
                FieldId::Carrier,
                std::path::PathBuf::from("."),
            )));
            terminal.draw(|f| render(f, &app)).unwrap();
            let picker_txt = buffer_text(&terminal);
            assert!(picker_txt.contains("Browse:"));
            assert!(picker_txt.contains("Filter:"));
        }
    }

    #[test]
    fn extract_tab_renders_placeholders_and_contextual_tips() {
        let backend = TestBackend::new(110, 32);
        let mut terminal = Terminal::new(backend).unwrap();
        let mut app = App::new();
        app.switch_tab(Tab::Extract);

        terminal.draw(|f| render(f, &app)).unwrap();
        let carrier_txt = buffer_text(&terminal);
        assert!(carrier_txt.contains("recovered.txt"));
        assert!(carrier_txt.contains("Tip:"));
        assert!(carrier_txt.contains("stego file"));

        app.focus_idx = 1; // Output field
        terminal.draw(|f| render(f, &app)).unwrap();
        let out_txt = buffer_text(&terminal);
        assert!(out_txt.contains("recovered secret"));
    }
}
