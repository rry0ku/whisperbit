use std::path::PathBuf;

use clap::{Parser, Subcommand};

/// Multi-format steganography toolkit that hides encrypted data in files.
#[derive(Debug, Parser)]
#[command(name = "whisperbit", version, about)]
pub struct Cli {
    #[command(subcommand)]
    pub command: Command,
}

#[derive(Debug, Subcommand)]
pub enum Command {
    /// Embed an encrypted payload into a carrier file.
    Embed {
        /// Path to the input carrier file.
        #[arg(long = "in")]
        input: PathBuf,
        /// Path to the secret payload file.
        #[arg(long)]
        payload: PathBuf,
        /// Path to write the output carrier file.
        #[arg(long)]
        out: PathBuf,
        /// Allow overwriting an existing output file.
        #[arg(long)]
        force: bool,
    },
    /// Extract and decrypt a hidden payload from a carrier file.
    Extract {
        /// Path to the carrier file.
        #[arg(long = "in")]
        input: PathBuf,
        /// Path to write the extracted payload.
        #[arg(long)]
        out: PathBuf,
        /// Allow overwriting an existing output file.
        #[arg(long)]
        force: bool,
    },
    /// Inspect embedding capacity of one or more carrier files.
    Capacity {
        /// Carrier files to inspect.
        #[arg(required = true)]
        files: Vec<PathBuf>,
        /// Optional payload file used to recommend the best-fitting carrier.
        #[arg(long)]
        payload: Option<PathBuf>,
        /// Emit machine-readable JSON output.
        #[arg(long)]
        json: bool,
    },
    /// Run heuristic steganography detection on a file.
    Detect {
        /// File to analyze.
        file: PathBuf,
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
            Command::Embed {
                input,
                payload,
                out,
                force,
            } => {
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
            Command::Extract { input, out, force } => {
                assert_eq!(input, PathBuf::from("stego.png"));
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
            Command::Capacity {
                files,
                payload,
                json,
            } => {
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
            Command::Detect { file, json } => {
                assert_eq!(file, PathBuf::from("sample.png"));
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
}
