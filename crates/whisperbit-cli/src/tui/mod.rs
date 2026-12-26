mod finder;
mod ops;
mod state;
mod ui;

use std::time::Duration;

use crossterm::event::{self, Event, KeyEventKind};

use crate::tui::state::App;

struct TerminalGuard;

impl Drop for TerminalGuard {
    fn drop(&mut self) {
        ratatui::restore();
    }
}

pub fn run() -> anyhow::Result<()> {
    let mut terminal = ratatui::init();
    let _guard = TerminalGuard;
    let mut app = App::new();

    while !app.should_quit {
        app.on_tick();
        terminal.draw(|frame| ui::render(frame, &app))?;

        if event::poll(Duration::from_millis(50))?
            && let Event::Key(key) = event::read()?
            && key.kind == KeyEventKind::Press
        {
            app.handle_key(key);
        }

        if let Some(target) = app.pending_external_browse.take()
            && let Some(ext) = app.external_finder
        {
            let start_dir = app.browse_start_dir(target);
            ratatui::restore();
            let result = finder::run_external_finder(ext, &start_dir);
            terminal = ratatui::init();
            match result {
                Ok(Some(path)) => app.apply_picked_path(target, &path.to_string_lossy()),
                Ok(None) => {}
                Err(_) => app.open_file_picker(target),
            }
        }
    }

    app.clear_passphrases();
    Ok(())
}
