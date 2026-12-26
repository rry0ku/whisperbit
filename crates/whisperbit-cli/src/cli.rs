use std::path::PathBuf;

use clap::{Parser, Subcommand, ValueEnum};
use whisperbit_core::PdfMethod;

/// Optional explicit carrier format override.
#[derive(Debug, Clone, Copy, PartialEq, Eq, ValueEnum)]
pub enum CliFormat {
    Auto,
    Qr,
}

/// Selectable embedding/extraction method for PDF carriers.
#[derive(Debug, Clone, Copy, PartialEq, Eq, ValueEnum)]
pub enum CliPdfMethod {
    Metadata,
    InvisibleText,
    WordSpacing,
}

impl From<CliPdfMethod> for PdfMethod {
    fn from(value: CliPdfMethod) -> Self {
        match value {
            CliPdfMethod::Metadata => PdfMethod::Metadata,
            CliPdfMethod::InvisibleText => PdfMethod::InvisibleText,
            CliPdfMethod::WordSpacing => PdfMethod::WordSpacing,
        }
    }
}

/// Multi-format steganography toolkit that hides encrypted data in files.
#[derive(Debug, Parser)]
#[command(name = "whisperbit", version, about)]
pub struct Cli {
    #[command(subcommand)]
    pub command: Option<Command>,
}

#[derive(Debug, Subcommand)]
pub enum Command {
    /// Launch the interactive terminal user interface.
    Tui,
    /// Embed an encrypted payload into a carrier file or Git repository.
    Embed {
        /// Path to the input carrier file (or Git repository directory).
        #[arg(long = "in")]
        input: PathBuf,
        /// Path to the secret payload file.
        #[arg(long)]
        payload: PathBuf,
        /// Output carrier file path, or new branch name for Git repositories.
        #[arg(long)]
        out: PathBuf,
        /// Source branch/ref for Git repositories (defaults to HEAD).
        #[arg(long)]
        branch: Option<String>,
        /// Embedding method for PDF carriers (defaults to metadata).
        #[arg(long, value_enum)]
        method: Option<CliPdfMethod>,
        /// Override auto-detected format (use `qr` for QR code RS steganography).
        #[arg(long, value_enum)]
        format: Option<CliFormat>,
        /// Use content-adaptive S-UNIWARD + STC embedding (PNG/BMP only).
        #[arg(long)]
        adaptive: bool,
        /// Allow overwriting an existing output file (never overwrites Git branches).
        #[arg(long)]
        force: bool,
    },
    /// Extract and decrypt hidden payload(s) from carrier file(s) or a Git repository.
    Extract {
        /// Path(s) to carrier file(s) (or a single Git repository directory).
        #[arg(long = "in", required = true)]
        input: Vec<PathBuf>,
        /// Output file path (single input) or output directory (multiple inputs).
        #[arg(long)]
        out: PathBuf,
        /// Branch/ref to read for Git repositories (defaults to HEAD).
        #[arg(long)]
        branch: Option<String>,
        /// Extraction method for PDF carriers (defaults to metadata).
        #[arg(long, value_enum)]
        method: Option<CliPdfMethod>,
        /// Override auto-detected format (use `qr` for QR code RS steganography).
        #[arg(long, value_enum)]
        format: Option<CliFormat>,
        /// Extract using content-adaptive S-UNIWARD + STC decoding (PNG/BMP only).
        #[arg(long)]
        adaptive: bool,
        /// Allow overwriting existing output file(s).
        #[arg(long)]
        force: bool,
    },
    /// Inspect embedding capacity of one or more carrier files or Git repositories.
    Capacity {
        /// Carrier files (or Git repository directories) to inspect.
        #[arg(required = true)]
        files: Vec<PathBuf>,
        /// Optional payload file used to recommend the best-fitting carrier.
        #[arg(long)]
        payload: Option<PathBuf>,
        /// Branch/ref to inspect for Git repositories (defaults to HEAD).
        #[arg(long)]
        branch: Option<String>,
        /// Method to inspect for PDF carriers (defaults to metadata).
        #[arg(long, value_enum)]
        method: Option<CliPdfMethod>,
        /// Override auto-detected format (use `qr` for QR code RS steganography).
        #[arg(long, value_enum)]
        format: Option<CliFormat>,
        /// Measure capacity for content-adaptive S-UNIWARD + STC mode (PNG/BMP only).
        #[arg(long)]
        adaptive: bool,
        /// Emit machine-readable JSON output.
        #[arg(long)]
        json: bool,
    },
    /// Run heuristic steganography detection on one or more files or Git repositories.
    Detect {
        /// Files (or Git repository directories) to analyze.
        #[arg(required = true)]
        files: Vec<PathBuf>,
        /// Branch/ref to inspect for Git repositories (defaults to HEAD).
        #[arg(long)]
        branch: Option<String>,
        /// Override auto-detected format (use `qr` for QR code RS analysis).
        #[arg(long, value_enum)]
        format: Option<CliFormat>,
        /// Emit machine-readable JSON output.
        #[arg(long)]
        json: bool,
    },
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]
mod tests {
    use super::*;
    use clap::CommandFactory;

    #[test]
    fn verify_cli_definition() {
        Cli::command().debug_assert();
    }

    #[test]
    fn parse_embed_command() {
        let cli = Cli::try_parse_from([
            "whisperbit",
            "embed",
            "--in",
            "cover.png",
            "--payload",
            "secret.bin",
            "--out",
            "stego.png",
            "--force",
        ])
        .unwrap();
        match cli.command {
            Some(Command::Embed {
                input,
                payload,
                out,
                force,
                ..
            }) => {
                assert_eq!(input, PathBuf::from("cover.png"));
                assert_eq!(payload, PathBuf::from("secret.bin"));
                assert_eq!(out, PathBuf::from("stego.png"));
                assert!(force);
            }
            _ => panic!("expected Embed command"),
        }
    }

    #[test]
    fn parse_extract_command() {
        let cli = Cli::try_parse_from([
            "whisperbit",
            "extract",
            "--in",
            "stego.png",
            "--out",
            "recovered.bin",
        ])
        .unwrap();
        match cli.command {
            Some(Command::Extract {
                input, out, force, ..
            }) => {
                assert_eq!(input, vec![PathBuf::from("stego.png")]);
                assert_eq!(out, PathBuf::from("recovered.bin"));
                assert!(!force);
            }
            _ => panic!("expected Extract command"),
        }
    }

    #[test]
    fn parse_capacity_command() {
        let cli = Cli::try_parse_from([
            "whisperbit",
            "capacity",
            "a.png",
            "b.wav",
            "--payload",
            "msg.txt",
            "--json",
        ])
        .unwrap();
        match cli.command {
            Some(Command::Capacity {
                files,
                payload,
                json,
                ..
            }) => {
                assert_eq!(files.len(), 2);
                assert_eq!(payload, Some(PathBuf::from("msg.txt")));
                assert!(json);
            }
            _ => panic!("expected Capacity command"),
        }
    }

    #[test]
    fn parse_detect_command() {
        let cli = Cli::try_parse_from(["whisperbit", "detect", "sample.png", "--json"]).unwrap();
        match cli.command {
            Some(Command::Detect { files, json, .. }) => {
                assert_eq!(files, vec![PathBuf::from("sample.png")]);
                assert!(json);
            }
            _ => panic!("expected Detect command"),
        }
    }

    #[test]
    fn passphrase_flag_is_not_accepted() {
        let res = Cli::try_parse_from([
            "whisperbit",
            "embed",
            "--in",
            "cover.png",
            "--payload",
            "secret.bin",
            "--out",
            "stego.png",
            "--passphrase",
            "nope",
        ]);
        assert!(res.is_err());
    }

    #[test]
    fn no_subcommand_parses_as_none() {
        let cli = Cli::try_parse_from(["whisperbit"]).unwrap();
        assert!(cli.command.is_none());
    }

    #[test]
    fn parse_tui_command() {
        let cli = Cli::try_parse_from(["whisperbit", "tui"]).unwrap();
        assert!(matches!(cli.command, Some(Command::Tui)));
    }
}
