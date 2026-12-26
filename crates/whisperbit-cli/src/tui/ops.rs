use std::path::PathBuf;
use std::sync::mpsc::{self, Receiver};
use std::thread;

use anyhow::{Context, bail};
use whisperbit_core::{
    Carrier, DEFAULT_MAX_PAYLOAD_BYTES, GitCarrier, Likelihood, Limits, Passphrase, PdfCarrier,
    PdfMethod, QrCarrier, detect_bytes, detect_git_repo, detect_pdf, is_git_repo, open_carrier,
};

use crate::io::{read_file_bounded, write_file_safe};

const MAX_CARRIER_FILE_BYTES: u64 = 256 * 1024 * 1024;
const MAX_PAYLOAD_FILE_BYTES: u64 = DEFAULT_MAX_PAYLOAD_BYTES as u64;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum FormatChoice {
    Auto,
    Qr,
}

impl FormatChoice {
    pub fn label(self) -> &'static str {
        match self {
            FormatChoice::Auto => "auto",
            FormatChoice::Qr => "qr",
        }
    }

    pub fn next(self) -> Self {
        match self {
            FormatChoice::Auto => FormatChoice::Qr,
            FormatChoice::Qr => FormatChoice::Auto,
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PdfMethodChoice {
    Metadata,
    InvisibleText,
    WordSpacing,
}

impl PdfMethodChoice {
    pub fn label(self) -> &'static str {
        match self {
            PdfMethodChoice::Metadata => "metadata",
            PdfMethodChoice::InvisibleText => "invisible-text",
            PdfMethodChoice::WordSpacing => "word-spacing",
        }
    }

    pub fn next(self) -> Self {
        match self {
            PdfMethodChoice::Metadata => PdfMethodChoice::InvisibleText,
            PdfMethodChoice::InvisibleText => PdfMethodChoice::WordSpacing,
            PdfMethodChoice::WordSpacing => PdfMethodChoice::Metadata,
        }
    }

    pub fn prev(self) -> Self {
        match self {
            PdfMethodChoice::Metadata => PdfMethodChoice::WordSpacing,
            PdfMethodChoice::InvisibleText => PdfMethodChoice::Metadata,
            PdfMethodChoice::WordSpacing => PdfMethodChoice::InvisibleText,
        }
    }

    pub fn to_core(self) -> PdfMethod {
        match self {
            PdfMethodChoice::Metadata => PdfMethod::Metadata,
            PdfMethodChoice::InvisibleText => PdfMethod::InvisibleText,
            PdfMethodChoice::WordSpacing => PdfMethod::WordSpacing,
        }
    }
}

#[derive(Debug)]
pub enum JobRequest {
    Embed {
        carrier_path: PathBuf,
        payload_path: PathBuf,
        out_path: PathBuf,
        branch: Option<String>,
        pdf_method: PdfMethodChoice,
        format: FormatChoice,
        force: bool,
        passphrase: Passphrase,
    },
    Extract {
        carrier_path: PathBuf,
        out_path: PathBuf,
        branch: Option<String>,
        pdf_method: PdfMethodChoice,
        format: FormatChoice,
        force: bool,
        passphrase: Passphrase,
    },
    Capacity {
        carrier_paths: Vec<PathBuf>,
        payload_path: Option<PathBuf>,
        branch: Option<String>,
        pdf_method: PdfMethodChoice,
        format: FormatChoice,
    },
    Detect {
        paths: Vec<PathBuf>,
        branch: Option<String>,
        format: FormatChoice,
    },
}

#[derive(Debug, Clone)]
pub struct JobOutcome {
    pub title: String,
    pub lines: Vec<String>,
    pub warnings: Vec<String>,
    /// On successful Embed, `(stego_path_or_repo, optional_git_branch)` so the
    /// TUI can pre-fill the Extract tab's source field automatically.
    pub embed_output_hint: Option<(PathBuf, Option<String>)>,
}

pub type JobResult = Result<JobOutcome, String>;

pub fn spawn_job(request: JobRequest) -> Receiver<JobResult> {
    let (tx, rx) = mpsc::channel();
    thread::spawn(move || {
        let res = execute_job(request).map_err(|e| format!("{e:#}"));
        let _ = tx.send(res);
    });
    rx
}

fn execute_job(request: JobRequest) -> anyhow::Result<JobOutcome> {
    match request {
        JobRequest::Embed {
            carrier_path,
            payload_path,
            out_path,
            branch,
            pdf_method,
            format,
            force,
            passphrase,
        } => {
            let payload_bytes = read_file_bounded(&payload_path, MAX_PAYLOAD_FILE_BYTES)?;
            if is_git_repo(&carrier_path) {
                let target_branch = out_path
                    .to_str()
                    .context("target Git branch name must be valid UTF-8")?
                    .to_owned();
                let carrier = GitCarrier::open(&carrier_path)
                    .with_source_ref(branch)
                    .with_target_branch(target_branch.clone());
                let output = carrier.embed(&payload_bytes, &passphrase)?;
                let tip = String::from_utf8_lossy(&output.bytes).trim().to_owned();
                return Ok(JobOutcome {
                    title: format!("Embedded into Git branch '{target_branch}'"),
                    lines: vec![
                        format!("repo: {}", carrier_path.display()),
                        format!("branch: {target_branch}"),
                        format!("commit: {tip}"),
                        format!("payload bytes: {}", payload_bytes.len()),
                    ],
                    warnings: output.warnings,
                    embed_output_hint: Some((carrier_path, Some(target_branch))),
                });
            }

            let carrier_bytes = read_file_bounded(&carrier_path, MAX_CARRIER_FILE_BYTES)?;
            let carrier: Box<dyn Carrier> = if format == FormatChoice::Qr {
                Box::new(QrCarrier::from_bytes(&carrier_bytes)?)
            } else if detect_pdf(&carrier_bytes) {
                Box::new(PdfCarrier::from_bytes_with_method(
                    &carrier_bytes,
                    pdf_method.to_core(),
                    Limits::default(),
                )?)
            } else {
                open_carrier(&carrier_bytes)?
            };
            let output = carrier.embed(&payload_bytes, &passphrase)?;
            write_file_safe(&out_path, &output.bytes, force)?;
            Ok(JobOutcome {
                title: format!("Embedded into {}", out_path.display()),
                lines: vec![
                    format!("format: {}", carrier.format()),
                    format!("carrier: {}", carrier_path.display()),
                    format!("output: {}", out_path.display()),
                    format!("payload bytes: {}", payload_bytes.len()),
                    format!("output bytes: {}", output.bytes.len()),
                ],
                warnings: output.warnings,
                embed_output_hint: Some((out_path, None)),
            })
        }
        JobRequest::Extract {
            carrier_path,
            out_path,
            branch,
            pdf_method,
            format,
            force,
            passphrase,
        } => {
            let plaintext = if is_git_repo(&carrier_path) {
                GitCarrier::open(&carrier_path)
                    .with_source_ref(branch)
                    .extract(&passphrase)?
            } else {
                let carrier_bytes = read_file_bounded(&carrier_path, MAX_CARRIER_FILE_BYTES)?;
                let carrier: Box<dyn Carrier> = if format == FormatChoice::Qr {
                    Box::new(QrCarrier::from_bytes(&carrier_bytes)?)
                } else if detect_pdf(&carrier_bytes) {
                    Box::new(PdfCarrier::from_bytes_with_method(
                        &carrier_bytes,
                        pdf_method.to_core(),
                        Limits::default(),
                    )?)
                } else {
                    open_carrier(&carrier_bytes)?
                };
                carrier.extract(&passphrase)?
            };
            write_file_safe(&out_path, plaintext.as_slice(), force)?;
            Ok(JobOutcome {
                title: format!("Extracted to {}", out_path.display()),
                lines: vec![
                    format!("source: {}", carrier_path.display()),
                    format!("output: {}", out_path.display()),
                    format!("recovered bytes: {}", plaintext.len()),
                ],
                warnings: Vec::new(),
                embed_output_hint: None,
            })
        }
        JobRequest::Capacity {
            carrier_paths,
            payload_path,
            branch,
            pdf_method,
            format,
        } => {
            if carrier_paths.is_empty() {
                bail!("enter at least one carrier path");
            }
            let payload_len: Option<usize> = match payload_path {
                Some(path) => {
                    let meta = std::fs::metadata(&path).with_context(|| {
                        format!("failed to read metadata for {}", path.display())
                    })?;
                    let len = usize::try_from(meta.len()).context("payload file size overflow")?;
                    Some(len)
                }
                None => None,
            };

            struct Row {
                path: PathBuf,
                fmt: String,
                usable: usize,
                raw: usize,
                fits: Option<bool>,
                recommended: bool,
                err: Option<String>,
            }

            let mut rows = Vec::with_capacity(carrier_paths.len());
            for path in carrier_paths {
                let result = if is_git_repo(&path) {
                    GitCarrier::open(&path)
                        .with_source_ref(branch.clone())
                        .capacity()
                        .map_err(anyhow::Error::from)
                } else {
                    read_file_bounded(&path, MAX_CARRIER_FILE_BYTES)
                        .and_then(|bytes| {
                            if format == FormatChoice::Qr {
                                QrCarrier::from_bytes(&bytes)
                                    .map(|c| Box::new(c) as Box<dyn Carrier>)
                                    .map_err(anyhow::Error::from)
                            } else if detect_pdf(&bytes) {
                                PdfCarrier::from_bytes_with_method(
                                    &bytes,
                                    pdf_method.to_core(),
                                    Limits::default(),
                                )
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
                        rows.push(Row {
                            path,
                            fmt: info.format.to_string(),
                            usable: info.usable_bytes,
                            raw: info.raw_bytes,
                            fits,
                            recommended: false,
                            err: None,
                        });
                    }
                    Err(e) => rows.push(Row {
                        path,
                        fmt: String::new(),
                        usable: 0,
                        raw: 0,
                        fits: None,
                        recommended: false,
                        err: Some(e.to_string()),
                    }),
                }
            }

            if payload_len.is_some()
                && let Some(best_idx) = rows
                    .iter()
                    .enumerate()
                    .filter(|(_, r)| r.fits == Some(true))
                    .min_by_key(|(_, r)| r.usable)
                    .map(|(idx, _)| idx)
            {
                rows[best_idx].recommended = true;
            }

            let mut lines = Vec::new();
            if let Some(len) = payload_len {
                lines.push(format!("payload size: {len} bytes"));
            }
            for r in &rows {
                if let Some(err) = &r.err {
                    lines.push(format!("[ERR] {}: {err}", r.path.display()));
                } else {
                    let badge = match (r.fits, r.recommended) {
                        (Some(true), true) => " [FITS] [REC]",
                        (Some(true), false) => " [FITS]",
                        (Some(false), _) => " [TOO SMALL]",
                        (None, _) => "",
                    };
                    lines.push(format!(
                        "{}: {} | usable {} B (raw {} B){badge}",
                        r.path.display(),
                        r.fmt,
                        r.usable,
                        r.raw
                    ));
                }
            }

            Ok(JobOutcome {
                title: format!("Capacity checked ({} input(s))", rows.len()),
                lines,
                warnings: Vec::new(),
                embed_output_hint: None,
            })
        }
        JobRequest::Detect {
            paths,
            branch,
            format,
        } => {
            if paths.is_empty() {
                bail!("enter at least one file or repo path");
            }
            let mut lines = Vec::new();
            let mut warnings = Vec::new();
            for path in &paths {
                let res = if is_git_repo(path) {
                    detect_git_repo(path, branch.as_deref(), Limits::default())
                        .map_err(anyhow::Error::from)
                } else {
                    read_file_bounded(path, MAX_CARRIER_FILE_BYTES).and_then(|bytes| {
                        detect_bytes(&bytes, format == FormatChoice::Qr, Limits::default())
                            .map_err(anyhow::Error::from)
                    })
                };

                match res {
                    Ok(report) => {
                        let badge = match report.likelihood {
                            Likelihood::Low => "[LOW]",
                            Likelihood::Moderate => "[MOD]",
                            Likelihood::Elevated => "[ELEVATED]",
                        };
                        lines.push(format!("{badge} {}: {}", path.display(), report.summary));
                        for f in &report.findings {
                            lines.push(format!("  - {}: {}", f.name, f.detail));
                        }
                        for c in &report.caveats {
                            warnings.push(format!("{}: {c}", path.display()));
                        }
                    }
                    Err(e) => {
                        lines.push(format!("[ERR] {}: {e}", path.display()));
                    }
                }
            }

            Ok(JobOutcome {
                title: format!("Detection finished ({} input(s))", paths.len()),
                lines,
                warnings,
                embed_output_hint: None,
            })
        }
    }
}
