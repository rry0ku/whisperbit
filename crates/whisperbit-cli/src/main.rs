#![forbid(unsafe_code)]

mod cli;
mod io;

use std::path::PathBuf;

use anyhow::{Context, bail};
use clap::Parser;
use serde::Serialize;
use whisperbit_core::{
    Carrier, DEFAULT_MAX_PAYLOAD_BYTES, Format, GitCarrier, Limits, PdfCarrier, PdfMethod,
    QrCarrier, WhisperError, detect_pdf, is_git_repo, open_carrier,
};

use crate::cli::{Cli, CliFormat, Command};
use crate::io::{prompt_passphrase, read_file_bounded, write_file_safe};

const MAX_CARRIER_FILE_BYTES: u64 = 256 * 1024 * 1024;
const MAX_PAYLOAD_FILE_BYTES: u64 = DEFAULT_MAX_PAYLOAD_BYTES as u64;

#[derive(Debug, Serialize)]
struct CapacityEntry {
    file: PathBuf,
    format: Option<Format>,
    raw_bytes: Option<usize>,
    usable_bytes: Option<usize>,
    fits: Option<bool>,
    recommended: bool,
    error: Option<String>,
}

fn main() -> anyhow::Result<()> {
    let cli = Cli::parse();

    match cli.command {
        Command::Embed {
            input,
            payload,
            out,
            branch,
            method,
            format,
            force,
        } => {
            let payload_bytes = read_file_bounded(&payload, MAX_PAYLOAD_FILE_BYTES)?;
            if is_git_repo(&input) {
                let target_branch = out
                    .to_str()
                    .context("target Git branch name must be valid UTF-8")?
                    .to_owned();
                let carrier = GitCarrier::open(&input)
                    .with_source_ref(branch)
                    .with_target_branch(target_branch.clone());
                let passphrase = prompt_passphrase(true)?;
                let output = carrier.embed(&payload_bytes, &passphrase)?;
                for warning in &output.warnings {
                    eprintln!("warning: {warning}");
                }
                let tip = String::from_utf8_lossy(&output.bytes);
                println!("created branch '{target_branch}' at {}", tip.trim());
                return Ok(());
            }

            let carrier_bytes = read_file_bounded(&input, MAX_CARRIER_FILE_BYTES)?;
            let carrier: Box<dyn Carrier> = if format == Some(CliFormat::Qr) {
                Box::new(QrCarrier::from_bytes(&carrier_bytes)?)
            } else if detect_pdf(&carrier_bytes) {
                let m: PdfMethod = method.map(Into::into).unwrap_or_default();
                Box::new(PdfCarrier::from_bytes_with_method(
                    &carrier_bytes,
                    m,
                    Limits::default(),
                )?)
            } else {
                if method.is_some() {
                    bail!("--method is only supported for PDF carriers");
                }
                open_carrier(&carrier_bytes)?
            };
            let passphrase = prompt_passphrase(true)?;
            let output = carrier.embed(&payload_bytes, &passphrase)?;
            for warning in &output.warnings {
                eprintln!("warning: {warning}");
            }
            write_file_safe(&out, &output.bytes, force)?;
            Ok(())
        }
        Command::Extract {
            input,
            out,
            branch,
            method,
            format,
            force,
        } => {
            let passphrase = prompt_passphrase(false)?;
            let plaintext = if is_git_repo(&input) {
                GitCarrier::open(&input)
                    .with_source_ref(branch)
                    .extract(&passphrase)?
            } else {
                let carrier_bytes = read_file_bounded(&input, MAX_CARRIER_FILE_BYTES)?;
                let carrier: Box<dyn Carrier> = if format == Some(CliFormat::Qr) {
                    Box::new(QrCarrier::from_bytes(&carrier_bytes)?)
                } else if detect_pdf(&carrier_bytes) {
                    let m: PdfMethod = method.map(Into::into).unwrap_or_default();
                    Box::new(PdfCarrier::from_bytes_with_method(
                        &carrier_bytes,
                        m,
                        Limits::default(),
                    )?)
                } else {
                    if method.is_some() {
                        bail!("--method is only supported for PDF carriers");
                    }
                    open_carrier(&carrier_bytes)?
                };
                carrier.extract(&passphrase)?
            };
            write_file_safe(&out, plaintext.as_slice(), force)?;
            Ok(())
        }
        Command::Capacity {
            files,
            payload,
            branch,
            method,
            format,
            json,
        } => {
            let payload_len: Option<usize> = match payload {
                Some(path) => {
                    let meta = std::fs::metadata(&path).with_context(|| {
                        format!("failed to read metadata for {}", path.display())
                    })?;
                    let len = usize::try_from(meta.len()).context("payload file size overflow")?;
                    Some(len)
                }
                None => None,
            };

            let mut entries = Vec::with_capacity(files.len());
            for path in files {
                let result = if is_git_repo(&path) {
                    GitCarrier::open(&path)
                        .with_source_ref(branch.clone())
                        .capacity()
                        .map_err(anyhow::Error::from)
                } else {
                    read_file_bounded(&path, MAX_CARRIER_FILE_BYTES)
                        .and_then(|bytes| {
                            if format == Some(CliFormat::Qr) {
                                QrCarrier::from_bytes(&bytes)
                                    .map(|c| Box::new(c) as Box<dyn Carrier>)
                                    .map_err(anyhow::Error::from)
                            } else if detect_pdf(&bytes) {
                                let m: PdfMethod = method.map(Into::into).unwrap_or_default();
                                PdfCarrier::from_bytes_with_method(&bytes, m, Limits::default())
                                    .map(|c| Box::new(c) as Box<dyn Carrier>)
                                    .map_err(anyhow::Error::from)
                            } else {
                                open_carrier(&bytes).map_err(anyhow::Error::from)
                            }
                        })
                        .and_then(|carrier| carrier.capacity().map_err(anyhow::Error::from))
                };

                match result {
                    Ok(info) => {
                        let fits = payload_len.map(|len| info.usable_bytes >= len);
                        entries.push(CapacityEntry {
                            file: path,
                            format: Some(info.format),
                            raw_bytes: Some(info.raw_bytes),
                            usable_bytes: Some(info.usable_bytes),
                            fits,
                            recommended: false,
                            error: None,
                        });
                    }
                    Err(e) => entries.push(CapacityEntry {
                        file: path,
                        format: None,
                        raw_bytes: None,
                        usable_bytes: None,
                        fits: None,
                        recommended: false,
                        error: Some(e.to_string()),
                    }),
                }
            }

            if payload_len.is_some() {
                let best_idx = entries
                    .iter()
                    .enumerate()
                    .filter(|(_, e)| e.fits == Some(true))
                    .min_by_key(|(_, e)| e.usable_bytes.unwrap_or(usize::MAX))
                    .map(|(idx, _)| idx);
                if let Some(idx) = best_idx
                    && let Some(entry) = entries.get_mut(idx)
                {
                    entry.recommended = true;
                }
            }

            if json {
                let serialized =
                    serde_json::to_string_pretty(&entries).context("failed to serialize JSON")?;
                println!("{serialized}");
            } else {
                for entry in &entries {
                    if let Some(err) = &entry.error {
                        println!("{}: error: {err}", entry.file.display());
                        continue;
                    }
                    let fmt = entry
                        .format
                        .map(|f| f.to_string())
                        .unwrap_or_else(|| "unknown".to_owned());
                    let raw = entry.raw_bytes.unwrap_or(0);
                    let usable = entry.usable_bytes.unwrap_or(0);
                    let status = match (entry.fits, entry.recommended) {
                        (Some(true), true) => " [fits, recommended]",
                        (Some(true), false) => " [fits]",
                        (Some(false), _) => " [too small]",
                        (None, _) => "",
                    };
                    println!(
                        "{}: format={fmt} raw={raw}B usable={usable}B{status}",
                        entry.file.display()
                    );
                }
            }

            if entries.iter().any(|e| e.error.is_some()) && entries.len() == 1 {
                bail!("failed to inspect carrier capacity");
            }
            Ok(())
        }
        Command::Detect { .. } => Err(WhisperError::UnsupportedFormat.into()),
    }
}
