#![forbid(unsafe_code)]

mod cli;
mod io;
mod tui;

use std::collections::HashSet;
use std::io::IsTerminal;
use std::path::{Path, PathBuf};

use anyhow::{Context, bail};
use clap::{CommandFactory, Parser};
use indicatif::{ProgressBar, ProgressStyle};
use rayon::prelude::*;
use serde::Serialize;
use whisperbit_core::{
    Carrier, DEFAULT_MAX_PAYLOAD_BYTES, DetectionReport, Format, GitCarrier, Limits, PdfCarrier,
    PdfMethod, QrCarrier, detect_bytes, detect_git_repo, detect_pdf, is_git_repo, open_carrier,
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

#[derive(Debug, Serialize)]
struct DetectEntry {
    file: PathBuf,
    report: Option<DetectionReport>,
    error: Option<String>,
}

fn plan_batch_extract_outputs(
    inputs: &[PathBuf],
    out_dir: &Path,
) -> anyhow::Result<Vec<(PathBuf, PathBuf)>> {
    let mut seen = HashSet::with_capacity(inputs.len());
    let mut plan = Vec::with_capacity(inputs.len());
    for path in inputs {
        let name = path
            .file_name()
            .and_then(|n| n.to_str())
            .unwrap_or("payload");
        let dest = out_dir.join(format!("{name}.extracted"));
        if !seen.insert(dest.clone()) {
            bail!(
                "batch output filename collision: multiple inputs map to {}",
                dest.display()
            );
        }
        plan.push((path.clone(), dest));
    }
    Ok(plan)
}

fn make_progress_bar(len: usize, suppress: bool) -> ProgressBar {
    if suppress || len <= 1 || !std::io::stderr().is_terminal() {
        return ProgressBar::hidden();
    }
    let pb = ProgressBar::new(len as u64);
    if let Ok(style) = ProgressStyle::with_template("[{pos}/{len}] {bar:30} {msg}") {
        pb.set_style(style);
    }
    pb
}

fn main() -> anyhow::Result<()> {
    let cli = Cli::parse();

    let command = match cli.command {
        Some(Command::Tui) => return tui::run(),
        None => {
            if std::io::stdin().is_terminal() && std::io::stdout().is_terminal() {
                return tui::run();
            }
            Cli::command().print_help()?;
            println!();
            return Ok(());
        }
        Some(cmd) => cmd,
    };

    match command {
        Command::Tui => tui::run(),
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
            for path in &input {
                if !path.exists() {
                    bail!("input path does not exist: {}", path.display());
                }
            }
            if input.len() == 1 {
                let passphrase = prompt_passphrase(false)?;
                let single = &input[0];
                let plaintext = if is_git_repo(single) {
                    GitCarrier::open(single)
                        .with_source_ref(branch)
                        .extract(&passphrase)?
                } else {
                    let carrier_bytes = read_file_bounded(single, MAX_CARRIER_FILE_BYTES)?;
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
                return Ok(());
            }

            // Batch extract: plan non-colliding destinations before prompting or spawning workers
            let batch_plan = plan_batch_extract_outputs(&input, &out)?;
            let passphrase = prompt_passphrase(false)?;
            std::fs::create_dir_all(&out)
                .with_context(|| format!("failed to create output directory {}", out.display()))?;
            let pb = make_progress_bar(batch_plan.len(), false);
            let results: Vec<(PathBuf, anyhow::Result<PathBuf>)> = batch_plan
                .par_iter()
                .map(|(path, dest)| {
                    let res = (|| -> anyhow::Result<PathBuf> {
                        let plaintext = if is_git_repo(path) {
                            GitCarrier::open(path)
                                .with_source_ref(branch.clone())
                                .extract(&passphrase)?
                        } else {
                            let bytes = read_file_bounded(path, MAX_CARRIER_FILE_BYTES)?;
                            let carrier: Box<dyn Carrier> = if format == Some(CliFormat::Qr) {
                                Box::new(QrCarrier::from_bytes(&bytes)?)
                            } else if detect_pdf(&bytes) {
                                let m: PdfMethod = method.map(Into::into).unwrap_or_default();
                                Box::new(PdfCarrier::from_bytes_with_method(
                                    &bytes,
                                    m,
                                    Limits::default(),
                                )?)
                            } else {
                                if method.is_some() {
                                    bail!("--method is only supported for PDF carriers");
                                }
                                open_carrier(&bytes)?
                            };
                            carrier.extract(&passphrase)?
                        };
                        write_file_safe(dest, plaintext.as_slice(), force)?;
                        Ok(dest.clone())
                    })();
                    pb.inc(1);
                    (path.clone(), res)
                })
                .collect();
            pb.finish_and_clear();

            let mut failures = 0usize;
            for (path, res) in results {
                match res {
                    Ok(dest) => println!("{} -> {}", path.display(), dest.display()),
                    Err(e) => {
                        failures += 1;
                        eprintln!("{}: error: {e}", path.display());
                    }
                }
            }
            if failures > 0 {
                bail!("{failures} file(s) failed to extract");
            }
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

            let pb = make_progress_bar(files.len(), json);
            let mut entries: Vec<CapacityEntry> = files
                .par_iter()
                .map(|path| {
                    let result = if is_git_repo(path) {
                        GitCarrier::open(path)
                            .with_source_ref(branch.clone())
                            .capacity()
                            .map_err(anyhow::Error::from)
                    } else {
                        read_file_bounded(path, MAX_CARRIER_FILE_BYTES)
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
                    pb.inc(1);

                    match result {
                        Ok(info) => {
                            let fits = payload_len.map(|len| info.usable_bytes >= len);
                            CapacityEntry {
                                file: path.clone(),
                                format: Some(info.format),
                                raw_bytes: Some(info.raw_bytes),
                                usable_bytes: Some(info.usable_bytes),
                                fits,
                                recommended: false,
                                error: None,
                            }
                        }
                        Err(e) => CapacityEntry {
                            file: path.clone(),
                            format: None,
                            raw_bytes: None,
                            usable_bytes: None,
                            fits: None,
                            recommended: false,
                            error: Some(e.to_string()),
                        },
                    }
                })
                .collect();
            pb.finish_and_clear();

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
        Command::Detect {
            files,
            branch,
            format,
            json,
        } => {
            let force_qr = format == Some(CliFormat::Qr);
            let pb = make_progress_bar(files.len(), json);
            let entries: Vec<DetectEntry> = files
                .par_iter()
                .map(|path| {
                    let result = if is_git_repo(path) {
                        detect_git_repo(path, branch.as_deref(), Limits::default())
                            .map_err(anyhow::Error::from)
                    } else {
                        read_file_bounded(path, MAX_CARRIER_FILE_BYTES).and_then(|bytes| {
                            detect_bytes(&bytes, force_qr, Limits::default())
                                .map_err(anyhow::Error::from)
                        })
                    };
                    pb.inc(1);
                    match result {
                        Ok(report) => DetectEntry {
                            file: path.clone(),
                            report: Some(report),
                            error: None,
                        },
                        Err(e) => DetectEntry {
                            file: path.clone(),
                            report: None,
                            error: Some(e.to_string()),
                        },
                    }
                })
                .collect();
            pb.finish_and_clear();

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
                    if let Some(report) = &entry.report {
                        println!("{}: {}", entry.file.display(), report.summary);
                        for f in &report.findings {
                            println!("  - {}: {}", f.name, f.detail);
                        }
                        for c in &report.caveats {
                            println!("  note: {c}");
                        }
                    }
                }
            }

            if entries.iter().any(|e| e.error.is_some()) && entries.len() == 1 {
                bail!("failed to run detection");
            }
            Ok(())
        }
    }
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]
mod tests {
    use super::*;

    #[test]
    fn batch_extract_plan_rejects_colliding_basenames() {
        let out_dir = Path::new("/tmp/out");
        let distinct = vec![PathBuf::from("dir1/a.png"), PathBuf::from("dir2/b.png")];
        let plan = plan_batch_extract_outputs(&distinct, out_dir).unwrap();
        assert_eq!(plan.len(), 2);
        assert_eq!(plan[0].1, out_dir.join("a.png.extracted"));
        assert_eq!(plan[1].1, out_dir.join("b.png.extracted"));

        let colliding = vec![PathBuf::from("dir1/a.png"), PathBuf::from("dir2/a.png")];
        let err = plan_batch_extract_outputs(&colliding, out_dir).unwrap_err();
        assert!(err.to_string().contains("collision"));
    }
}
