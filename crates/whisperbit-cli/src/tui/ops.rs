use std::fs::File;
use std::io::Read;
use std::path::{Path, PathBuf};
use std::sync::mpsc::{self, Receiver};
use std::thread;

use anyhow::{Context, bail};
use whisperbit_core::{
    Carrier, DEFAULT_MAX_PAYLOAD_BYTES, GitCarrier, ImageCarrier, ImageMethod, Likelihood, Limits,
    Passphrase, PdfCarrier, PdfMethod, QrCarrier, detect_bytes, detect_flac, detect_git_repo,
    detect_image_format, detect_jpeg, detect_mp3, detect_pdf, detect_wav, detect_webp, is_git_repo,
    open_carrier,
};
use zeroize::Zeroizing;

use crate::io::{read_file_bounded, write_file_safe};

const MAX_CARRIER_FILE_BYTES: u64 = 256 * 1024 * 1024;
const MAX_PAYLOAD_FILE_BYTES: u64 = DEFAULT_MAX_PAYLOAD_BYTES as u64;
const MAX_PROBE_FILE_BYTES: u64 = 32 * 1024 * 1024;
const MAX_PREVIEW_BYTES: usize = 4096;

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

/// Source for the secret payload on Embed: either a file on disk or text typed directly.
#[derive(Debug)]
pub enum PayloadSource {
    File(PathBuf),
    Inline(Zeroizing<Vec<u8>>),
}

/// Coarse carrier category used to hide irrelevant TUI options dynamically.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum CoverKind {
    #[default]
    Unknown,
    ImageLsb,
    Pdf,
    Git,
    Qr,
    Other,
}

/// Lightweight metadata and capacity probe for live TUI previews.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct CoverProbe {
    pub kind: CoverKind,
    pub format_label: Option<String>,
    pub raw_bytes: Option<usize>,
    pub usable_bytes: Option<usize>,
}

fn kind_from_magic(magic: &[u8], format: FormatChoice) -> CoverKind {
    if format == FormatChoice::Qr {
        return CoverKind::Qr;
    }
    if detect_image_format(magic).is_some() {
        CoverKind::ImageLsb
    } else if detect_pdf(magic) {
        CoverKind::Pdf
    } else if detect_jpeg(magic)
        || detect_webp(magic)
        || detect_wav(magic)
        || detect_flac(magic)
        || detect_mp3(magic)
    {
        CoverKind::Other
    } else {
        CoverKind::Unknown
    }
}

pub fn probe_cover(
    path: &Path,
    format: FormatChoice,
    pdf_method: PdfMethodChoice,
    adaptive: bool,
    branch: Option<&str>,
) -> CoverProbe {
    let trimmed = path.as_os_str();
    if trimmed.is_empty() || !path.exists() {
        return CoverProbe::default();
    }

    if is_git_repo(path) {
        let cap = GitCarrier::open(path)
            .with_source_ref(branch.map(str::to_owned))
            .capacity()
            .ok();
        return CoverProbe {
            kind: CoverKind::Git,
            format_label: Some("git".to_owned()),
            raw_bytes: cap.map(|c| c.raw_bytes),
            usable_bytes: cap.map(|c| c.usable_bytes),
        };
    }

    let Ok(meta) = std::fs::metadata(path) else {
        return CoverProbe::default();
    };
    if !meta.is_file() {
        return CoverProbe::default();
    }

    // Read a short magic header first so large files still hide irrelevant fields immediately.
    let mut magic = [0u8; 16];
    let magic_len = File::open(path)
        .and_then(|mut f| f.read(&mut magic))
        .unwrap_or(0);
    let kind = kind_from_magic(&magic[..magic_len], format);

    if meta.len() > MAX_PROBE_FILE_BYTES {
        return CoverProbe {
            kind,
            format_label: None,
            raw_bytes: None,
            usable_bytes: None,
        };
    }

    let Ok(bytes) = read_file_bounded(path, MAX_PROBE_FILE_BYTES) else {
        return CoverProbe {
            kind,
            ..CoverProbe::default()
        };
    };

    let Ok(carrier) = open_tui_carrier(&bytes, format, pdf_method, adaptive) else {
        return CoverProbe {
            kind,
            ..CoverProbe::default()
        };
    };

    match carrier.capacity() {
        Ok(info) => CoverProbe {
            kind: if kind == CoverKind::Unknown {
                CoverKind::Other
            } else {
                kind
            },
            format_label: Some(info.format.to_string()),
            raw_bytes: Some(info.raw_bytes),
            usable_bytes: Some(info.usable_bytes),
        },
        Err(_) => CoverProbe {
            kind,
            ..CoverProbe::default()
        },
    }
}

#[derive(Debug)]
pub enum JobRequest {
    Embed {
        carrier_path: PathBuf,
        payload_source: PayloadSource,
        out_path: PathBuf,
        branch: Option<String>,
        pdf_method: PdfMethodChoice,
        format: FormatChoice,
        adaptive: bool,
        force: bool,
        passphrase: Passphrase,
    },
    Extract {
        carrier_path: PathBuf,
        out_path: PathBuf,
        branch: Option<String>,
        pdf_method: PdfMethodChoice,
        format: FormatChoice,
        adaptive: bool,
        force: bool,
        passphrase: Passphrase,
    },
    Capacity {
        carrier_paths: Vec<PathBuf>,
        payload_path: Option<PathBuf>,
        branch: Option<String>,
        pdf_method: PdfMethodChoice,
        format: FormatChoice,
        adaptive: bool,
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
    /// On successful Extract of short UTF-8 text (<= 4 KiB), held for optional
    /// masked-by-default preview via Ctrl+P.
    pub extracted_text_preview: Option<Zeroizing<String>>,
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

fn open_tui_carrier(
    bytes: &[u8],
    format: FormatChoice,
    pdf_method: PdfMethodChoice,
    adaptive: bool,
) -> anyhow::Result<Box<dyn Carrier>> {
    if format == FormatChoice::Qr {
        if adaptive {
            bail!("Adaptive mode is only supported for PNG/BMP image carriers");
        }
        return Ok(Box::new(QrCarrier::from_bytes(bytes)?));
    }
    if detect_pdf(bytes) {
        if adaptive {
            bail!("Adaptive mode is only supported for PNG/BMP image carriers");
        }
        return Ok(Box::new(PdfCarrier::from_bytes_with_method(
            bytes,
            pdf_method.to_core(),
            Limits::default(),
        )?));
    }
    if adaptive {
        if detect_image_format(bytes).is_some() {
            return Ok(Box::new(
                ImageCarrier::from_bytes(bytes)?.with_method(ImageMethod::Adaptive),
            ));
        }
        bail!("Adaptive mode is only supported for PNG/BMP image carriers");
    }
    Ok(open_carrier(bytes)?)
}

fn execute_job(request: JobRequest) -> anyhow::Result<JobOutcome> {
    match request {
        JobRequest::Embed {
            carrier_path,
            payload_source,
            out_path,
            branch,
            pdf_method,
            format,
            adaptive,
            force,
            passphrase,
        } => {
            let payload_bytes: Zeroizing<Vec<u8>> = match payload_source {
                PayloadSource::File(path) => {
                    Zeroizing::new(read_file_bounded(&path, MAX_PAYLOAD_FILE_BYTES)?)
                }
                PayloadSource::Inline(bytes) => bytes,
            };
            if is_git_repo(&carrier_path) {
                let target_branch = out_path
                    .to_str()
                    .context("target Git branch name must be valid UTF-8")?
                    .to_owned();
                let carrier = GitCarrier::open(&carrier_path)
                    .with_source_ref(branch)
                    .with_target_branch(target_branch.clone());
                let output = carrier.embed(payload_bytes.as_slice(), &passphrase)?;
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
                    extracted_text_preview: None,
                });
            }

            let carrier_bytes = read_file_bounded(&carrier_path, MAX_CARRIER_FILE_BYTES)?;
            let carrier = open_tui_carrier(&carrier_bytes, format, pdf_method, adaptive)?;
            let output = carrier.embed(payload_bytes.as_slice(), &passphrase)?;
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
                extracted_text_preview: None,
            })
        }
        JobRequest::Extract {
            carrier_path,
            out_path,
            branch,
            pdf_method,
            format,
            adaptive,
            force,
            passphrase,
        } => {
            let plaintext = if is_git_repo(&carrier_path) {
                GitCarrier::open(&carrier_path)
                    .with_source_ref(branch)
                    .extract(&passphrase)?
            } else {
                let carrier_bytes = read_file_bounded(&carrier_path, MAX_CARRIER_FILE_BYTES)?;
                let carrier = open_tui_carrier(&carrier_bytes, format, pdf_method, adaptive)?;
                carrier.extract(&passphrase)?
            };
            write_file_safe(&out_path, plaintext.as_slice(), force)?;
            let preview = if plaintext.len() <= MAX_PREVIEW_BYTES {
                std::str::from_utf8(plaintext.as_slice())
                    .ok()
                    .map(|s| Zeroizing::new(s.to_owned()))
            } else {
                None
            };
            Ok(JobOutcome {
                title: format!("Extracted to {}", out_path.display()),
                lines: vec![
                    format!("source: {}", carrier_path.display()),
                    format!("output: {}", out_path.display()),
                    format!("recovered bytes: {}", plaintext.len()),
                ],
                warnings: Vec::new(),
                embed_output_hint: None,
                extracted_text_preview: preview,
            })
        }
        JobRequest::Capacity {
            carrier_paths,
            payload_path,
            branch,
            pdf_method,
            format,
            adaptive,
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
                        .and_then(|bytes| open_tui_carrier(&bytes, format, pdf_method, adaptive))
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
                extracted_text_preview: None,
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
                extracted_text_preview: None,
            })
        }
    }
}
