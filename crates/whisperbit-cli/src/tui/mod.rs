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
    }

    app.clear_passphrases();
    Ok(())
}
