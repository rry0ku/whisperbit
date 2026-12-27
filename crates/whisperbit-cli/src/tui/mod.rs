mod finder;
mod ops;
mod state;
mod ui;

use std::io::stdout;
use std::time::Duration;

use crossterm::event::{self, DisableMouseCapture, EnableMouseCapture, Event, KeyEventKind};
use crossterm::execute;

use crate::tui::state::App;

struct TerminalGuard;

impl Drop for TerminalGuard {
    fn drop(&mut self) {
        let _ = execute!(stdout(), DisableMouseCapture);
        ratatui::restore();
    }
}

pub fn run() -> anyhow::Result<()> {
    let mut terminal = ratatui::init();
    let _guard = TerminalGuard;
    let _ = execute!(stdout(), EnableMouseCapture);
    let mut app = App::new();

    while !app.should_quit {
        app.on_tick();
        let mut regions = state::UiRegions::default();
        terminal.draw(|frame| {
            regions = ui::render(frame, &app);
        })?;

        if event::poll(Duration::from_millis(50))? {
            match event::read()? {
                Event::Key(key) if key.kind == KeyEventKind::Press => {
                    app.handle_key(key);
                }
                Event::Mouse(mouse) => {
                    app.handle_mouse(mouse, &regions);
                }
                _ => {}
            }
        }

        if let Some(target) = app.pending_external_browse.take()
            && let Some(ext) = app.external_finder
        {
            let start_dir = app.browse_start_dir(target);
            let _ = execute!(stdout(), DisableMouseCapture);
            ratatui::restore();
            let result = finder::run_external_finder(ext, &start_dir);
            terminal = ratatui::init();
            let _ = execute!(stdout(), EnableMouseCapture);
            match result {
                Ok(Some(path)) => app.apply_picked_path(target, &path.to_string_lossy()),
                Ok(None) => {}
                Err(_) => app.open_file_picker(target),
            }
        }
    }

    app.clear_secrets();
    Ok(())
}
