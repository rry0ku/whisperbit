#![forbid(unsafe_code)]

mod cli;
mod io;

use clap::Parser;
use whisperbit_core::WhisperError;

use crate::cli::{Cli, Command};

fn main() -> anyhow::Result<()> {
    let cli = Cli::parse();

    match cli.command {
        Command::Embed { .. }
        | Command::Extract { .. }
        | Command::Capacity { .. }
        | Command::Detect { .. } => Err(WhisperError::UnsupportedFormat.into()),
    }
}
