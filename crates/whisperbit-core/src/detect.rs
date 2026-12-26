//! Heuristic steganography detection reporting likelihood (never certainty).
//!
//! ## PoV Chi-Square Thresholds
//! For PNG/BMP and WAV/FLAC LSB checks, we use Westfeld & Pfitzmann's
//! Pairs-of-Values `(2k, 2k+1)` chi-square test with the Wilson-Hilferty upper-tail
//! p-value `p = P(χ²_df >= χ²_obs)`:
//! - `p >= 0.95` → [`Likelihood::Elevated`]
//! - `0.50 <= p < 0.95` → [`Likelihood::Moderate`]
//! - `p < 0.50` → [`Likelihood::Low`]
//!
//! Justification: under sequential or high-fill LSB replacement, adjacent
//! `(2k, 2k+1)` counts equalize so `χ²_obs` drops sharply toward `0` (`p -> 1`).
//! Natural smooth gradients and active audio rarely exhibit `p >= 0.95`.
//! However, **dithered/high-noise images and lossy-re-encoded audio can produce
//! false positives**, and **low-fill scattered LSB embedding easily evades PoV**.

use std::path::Path;

use serde::Serialize;

use crate::carrier::{Carrier, Format};
use crate::crypto::ENVELOPE_OVERHEAD;
use crate::error::WhisperError;
use crate::formats::flac::{FlacCarrier, detect_flac};
use crate::formats::git::GitCarrier;
use crate::formats::image::{ImageCarrier, detect_image_format};
use crate::formats::jpeg::{JpegCarrier, detect_jpeg};
use crate::formats::mp3::{Mp3Carrier, detect_mp3};
use crate::formats::pdf::{PdfCarrier, PdfMethod, detect_pdf};
use crate::formats::qr::QrCarrier;
use crate::formats::wav::{WavCarrier, detect_wav};
use crate::formats::webp::{WebpCarrier, detect_webp};
use crate::formats::zwtext::{ZeroWidthTextCarrier, detect_zwtext};
use crate::limits::Limits;

/// Upper-tail PoV chi-square p-value threshold for [`Likelihood::Elevated`].
pub const POV_ELEVATED_P_THRESHOLD: f64 = 0.95;

/// Upper-tail PoV chi-square p-value threshold for [`Likelihood::Moderate`].
pub const POV_MODERATE_P_THRESHOLD: f64 = 0.50;

/// Qualitative heuristic likelihood reported by `whisperbit detect`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "lowercase")]
pub enum Likelihood {
    Low,
    Moderate,
    Elevated,
}

impl std::fmt::Display for Likelihood {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Likelihood::Low => f.write_str("low"),
            Likelihood::Moderate => f.write_str("moderate"),
            Likelihood::Elevated => f.write_str("elevated"),
        }
    }
}

/// Individual numeric heuristic signal measured on a carrier.
#[derive(Debug, Clone, Serialize)]
pub struct DetectionFinding {
    pub name: String,
    pub score: f64,
    pub detail: String,
}

/// Heuristic detection report for a single file or Git repository.
#[derive(Debug, Clone, Serialize)]
pub struct DetectionReport {
    pub format: Format,
    pub likelihood: Likelihood,
    pub summary: String,
    pub findings: Vec<DetectionFinding>,
    pub caveats: Vec<String>,
}

/// Complementary error function approximation (Abramowitz & Stegun 7.1.26).
fn erfc_approx(x: f64) -> f64 {
    let t = 1.0 / (1.0 + 0.3275911 * x.abs());
    let poly = t
        * (0.254829592
            + t * (-0.284496736 + t * (1.421413741 + t * (-1.453152027 + t * 1.061405429))));
    let v = poly * (-x * x).exp();
    if x >= 0.0 { v } else { 2.0 - v }
}

/// Upper-tail p-value `P(χ²_df >= x)` using the Wilson-Hilferty normal approximation.
fn chi_square_upper_tail_p(chi2: f64, df: usize) -> f64 {
    if df == 0 {
        return 0.0;
    }
    let k = df as f64;
    let term = 2.0 / (9.0 * k);
    let z = ((chi2 / k).cbrt() - (1.0 - term)) / term.sqrt();
    0.5 * erfc_approx(z / std::f64::consts::SQRT_2)
}

/// Compute Westfeld & Pfitzmann Pairs-of-Values `(2k, 2k+1)` chi-square statistic.
///
/// Returns `Some((chi2, df, p_value))` when at least 5 non-empty pairs exist, else `None`.
fn pov_chi_square(bytes: &[u8]) -> Option<(f64, usize, f64)> {
    let mut counts = [0u64; 256];
    for &b in bytes {
        counts[usize::from(b)] += 1;
    }

    let mut chi2 = 0.0f64;
    let mut df = 0usize;
    for k in 0..128usize {
        let even = counts[2 * k] as f64;
        let odd = counts[2 * k + 1] as f64;
        let pair_sum = even + odd;
        if pair_sum >= 2.0 {
            let expected = pair_sum * 0.5;
            let diff = even - expected;
            chi2 += (diff * diff) / expected;
            df += 1;
        }
    }

    if df < 5 {
        return None;
    }

    let p = chi_square_upper_tail_p(chi2, df);
    Some((chi2, df, p))
}

fn lsb_ones_ratio(bytes: &[u8]) -> f64 {
    if bytes.is_empty() {
        return 0.0;
    }
    let ones = bytes.iter().filter(|&&b| (b & 1) == 1).count();
    ones as f64 / bytes.len() as f64
}

fn likelihood_from_p(p: f64) -> Likelihood {
    if p >= POV_ELEVATED_P_THRESHOLD {
        Likelihood::Elevated
    } else if p >= POV_MODERATE_P_THRESHOLD {
        Likelihood::Moderate
    } else {
        Likelihood::Low
    }
}

/// RS Analysis (Fridrich, Goljan & Du 2001) asymmetry threshold for [`Likelihood::Elevated`].
pub const RS_ELEVATED_DELTA_THRESHOLD: f64 = 0.08;

/// RS Analysis asymmetry threshold for [`Likelihood::Moderate`].
pub const RS_MODERATE_DELTA_THRESHOLD: f64 = 0.03;

#[inline]
fn rs_flip_pos(x: u8) -> u8 {
    x ^ 1
}

#[inline]
fn rs_flip_neg(x: u8) -> u8 {
    match x {
        0 => 255,
        255 => 0,
        v if v.is_multiple_of(2) => v - 1,
        v => v + 1,
    }
}

#[inline]
fn rs_discrim(g: [u8; 4]) -> u32 {
    u32::from(g[0].abs_diff(g[1])) + u32::from(g[1].abs_diff(g[2])) + u32::from(g[2].abs_diff(g[3]))
}

/// Compute RS Analysis `(r_m, s_m, r_neg_m, s_neg_m, delta)` over 4-byte groups
/// with masks `M = [0, 1, 1, 0]` and `-M = [0, -1, -1, 0]`.
///
/// Returns `None` if fewer than 16 groups are available.
fn rs_analysis(bytes: &[u8]) -> Option<(f64, f64, f64, f64, f64)> {
    let groups = bytes.as_chunks::<4>().0;
    if groups.len() < 16 {
        return None;
    }

    let mut r_m = 0u64;
    let mut s_m = 0u64;
    let mut r_neg_m = 0u64;
    let mut s_neg_m = 0u64;

    for &g in groups {
        let base = rs_discrim(g);
        let fp = rs_discrim([g[0], rs_flip_pos(g[1]), rs_flip_pos(g[2]), g[3]]);
        match fp.cmp(&base) {
            std::cmp::Ordering::Greater => r_m += 1,
            std::cmp::Ordering::Less => s_m += 1,
            std::cmp::Ordering::Equal => {}
        }
        let fn_ = rs_discrim([g[0], rs_flip_neg(g[1]), rs_flip_neg(g[2]), g[3]]);
        match fn_.cmp(&base) {
            std::cmp::Ordering::Greater => r_neg_m += 1,
            std::cmp::Ordering::Less => s_neg_m += 1,
            std::cmp::Ordering::Equal => {}
        }
    }

    let total = groups.len() as f64;
    let rm = r_m as f64 / total;
    let sm = s_m as f64 / total;
    let rnm = r_neg_m as f64 / total;
    let snm = s_neg_m as f64 / total;
    let delta = (rm - rnm).abs() + (sm - snm).abs();
    Some((rm, sm, rnm, snm, delta))
}

fn detect_image(bytes: &[u8], limits: Limits) -> Result<DetectionReport, WhisperError> {
    let carrier = ImageCarrier::from_bytes_with_limits(bytes, limits)?;
    let low_bytes = carrier.embeddable_low_bytes();
    let mut findings = Vec::new();
    let mut caveats = vec![
        "heuristic only: PoV chi-square and RS analysis target LSB replacement; ±1 LSB matching and adaptive S-UNIWARD+STC evade both".to_owned(),
    ];

    let mut likelihood = match pov_chi_square(&low_bytes) {
        Some((chi2, df, p)) => {
            findings.push(DetectionFinding {
                name: "pov_chi_square".to_owned(),
                score: p,
                detail: format!("chi2={chi2:.2}, df={df}, p={p:.4} (thresholds: elevated>={POV_ELEVATED_P_THRESHOLD}, moderate>={POV_MODERATE_P_THRESHOLD})"),
            });
            likelihood_from_p(p)
        }
        None => {
            caveats.push(
                "insufficient non-empty (2k, 2k+1) value pairs (df < 5) for chi-square analysis"
                    .to_owned(),
            );
            Likelihood::Low
        }
    };

    if let Some((rm, sm, rnm, snm, delta)) = rs_analysis(&low_bytes) {
        findings.push(DetectionFinding {
            name: "rs_analysis".to_owned(),
            score: delta,
            detail: format!(
                "R_M={rm:.3}, S_M={sm:.3}, R_-M={rnm:.3}, S_-M={snm:.3}, asymmetry={delta:.3} (thresholds: elevated>={RS_ELEVATED_DELTA_THRESHOLD}, moderate>={RS_MODERATE_DELTA_THRESHOLD})"
            ),
        });
        if delta >= RS_ELEVATED_DELTA_THRESHOLD {
            likelihood = Likelihood::Elevated;
        } else if delta >= RS_MODERATE_DELTA_THRESHOLD && likelihood == Likelihood::Low {
            likelihood = Likelihood::Moderate;
        }
    }

    let prefix_len = low_bytes.len().min(128);
    let prefix_ratio = lsb_ones_ratio(&low_bytes[..prefix_len]);
    findings.push(DetectionFinding {
        name: "salt_prefix_lsb_ratio".to_owned(),
        score: prefix_ratio,
        detail: format!(
            "first {prefix_len} slots have {:.1}% ones (encrypted salt is ~50%)",
            prefix_ratio * 100.0
        ),
    });

    let summary = format!(
        "{} heuristic likelihood: {likelihood} (PoV chi-square across {} channel samples)",
        carrier.format(),
        low_bytes.len()
    );
    Ok(DetectionReport {
        format: carrier.format(),
        likelihood,
        summary,
        findings,
        caveats,
    })
}

fn count_silence_isolated_flips(samples: &[i32]) -> usize {
    let mut flips = 0usize;
    for win in samples.windows(3) {
        if win[0] == 0 && win[2] == 0 && (win[1] == 1 || win[1] == -1) {
            flips += 1;
        }
    }
    flips
}

fn detect_audio(format: Format, samples: &[i32]) -> DetectionReport {
    let low_bytes: Vec<u8> = samples.iter().map(|&s| (s & 0xFF) as u8).collect();
    let mut findings = Vec::new();
    let mut caveats = vec![
        "heuristic only: PoV chi-square can false-positive on noisy or lossy-re-encoded audio and miss low-fill scattered LSB payloads".to_owned(),
    ];

    let mut likelihood = match pov_chi_square(&low_bytes) {
        Some((chi2, df, p)) => {
            findings.push(DetectionFinding {
                name: "pov_chi_square".to_owned(),
                score: p,
                detail: format!("chi2={chi2:.2}, df={df}, p={p:.4} (thresholds: elevated>={POV_ELEVATED_P_THRESHOLD}, moderate>={POV_MODERATE_P_THRESHOLD})"),
            });
            likelihood_from_p(p)
        }
        None => {
            caveats.push(
                "insufficient non-empty (2k, 2k+1) value pairs (df < 5) for chi-square analysis"
                    .to_owned(),
            );
            Likelihood::Low
        }
    };

    let silence_flips = count_silence_isolated_flips(samples);
    if silence_flips > 0 {
        findings.push(DetectionFinding {
            name: "silence_isolated_pm1".to_owned(),
            score: silence_flips as f64,
            detail: format!("{silence_flips} isolated ±1 samples flanked by exact zeros"),
        });
        if silence_flips >= 64 {
            likelihood = Likelihood::Elevated;
        } else if silence_flips >= 16 && likelihood == Likelihood::Low {
            likelihood = Likelihood::Moderate;
        }
    }

    let summary = format!(
        "{format} heuristic likelihood: {likelihood} ({} PCM samples analyzed)",
        samples.len()
    );
    DetectionReport {
        format,
        likelihood,
        summary,
        findings,
        caveats,
    }
}

fn detect_zwtext_report(bytes: &[u8], limits: Limits) -> Result<DetectionReport, WhisperError> {
    let carrier = ZeroWidthTextCarrier::from_bytes_with_limits(bytes, limits)?;
    let (occupied, total_gaps) = carrier.count_gap_zw_chars();
    let likelihood = if occupied >= 16 {
        Likelihood::Elevated
    } else if occupied >= 1 {
        Likelihood::Moderate
    } else {
        Likelihood::Low
    };
    let findings = vec![DetectionFinding {
        name: "gap_zero_width_chars".to_owned(),
        score: occupied as f64,
        detail: format!("{occupied} of {total_gaps} embeddable gaps contain U+200B/U+200C/U+200D"),
    }];
    let caveats = vec![
        "ZWJ emoji and joining scripts outside embeddable gaps are excluded, but non-whisperbit invisible characters can still appear in pasted text".to_owned(),
    ];
    let summary = format!("text heuristic likelihood: {likelihood} ({occupied} gap ZW chars)");
    Ok(DetectionReport {
        format: Format::ZeroWidthText,
        likelihood,
        summary,
        findings,
        caveats,
    })
}

fn detect_pdf_report(bytes: &[u8], limits: Limits) -> Result<DetectionReport, WhisperError> {
    let carrier = PdfCarrier::from_bytes_with_method(bytes, PdfMethod::Metadata, limits)?;
    let (kw_hex, inv_hex, tj_pm1) = carrier.detection_signals();
    let mut findings = Vec::new();
    let mut likelihood = Likelihood::Low;

    if kw_hex > 0 {
        findings.push(DetectionFinding {
            name: "metadata_keywords_hex".to_owned(),
            score: kw_hex as f64,
            detail: format!("/Info /Keywords contains {kw_hex}-char hex string"),
        });
        likelihood = Likelihood::Elevated;
    }
    if inv_hex > 0 {
        findings.push(DetectionFinding {
            name: "invisible_text_3tr_hex".to_owned(),
            score: inv_hex as f64,
            detail: format!("Page 1 contains {inv_hex}-char hex string under 3 Tr invisible mode"),
        });
        likelihood = Likelihood::Elevated;
    }
    if tj_pm1 > 0 {
        findings.push(DetectionFinding {
            name: "word_spacing_tj_pm1".to_owned(),
            score: tj_pm1 as f64,
            detail: format!("{tj_pm1} TJ ±1 adjustments immediately following ASCII spaces"),
        });
        if tj_pm1 >= 424 {
            likelihood = Likelihood::Elevated;
        } else if tj_pm1 >= 32 && likelihood == Likelihood::Low {
            likelihood = Likelihood::Moderate;
        }
    }

    let caveats = vec![
        "normal PDFs can legitimately contain /Keywords strings or kerning TJ adjustments"
            .to_owned(),
    ];
    let summary = format!("pdf heuristic likelihood: {likelihood}");
    Ok(DetectionReport {
        format: Format::Pdf,
        likelihood,
        summary,
        findings,
        caveats,
    })
}

fn detect_qr_report(bytes: &[u8], limits: Limits) -> Result<DetectionReport, WhisperError> {
    let carrier = QrCarrier::from_bytes_with_limits(bytes, limits)?;
    let (bad_blocks, total_blocks) = carrier.rs_syndrome_stats();
    let likelihood = if bad_blocks > 0 {
        Likelihood::Elevated
    } else {
        Likelihood::Low
    };
    let findings = vec![DetectionFinding {
        name: "rs_nonzero_syndromes".to_owned(),
        score: if total_blocks > 0 {
            bad_blocks as f64 / total_blocks as f64
        } else {
            0.0
        },
        detail: format!("{bad_blocks} of {total_blocks} RS blocks have non-zero GF(256) syndromes"),
    }];
    let caveats = vec![
        "physical camera blur, print damage, glare, or occlusion also produce non-zero Reed-Solomon syndromes".to_owned(),
    ];
    let summary = format!(
        "qr heuristic likelihood: {likelihood} ({bad_blocks}/{total_blocks} bad RS blocks)"
    );
    Ok(DetectionReport {
        format: Format::Qr,
        likelihood,
        summary,
        findings,
        caveats,
    })
}

fn shannon_entropy(bytes: &[u8]) -> f64 {
    if bytes.is_empty() {
        return 0.0;
    }
    let mut counts = [0u64; 256];
    for &b in bytes {
        counts[usize::from(b)] += 1;
    }
    let total = bytes.len() as f64;
    let mut entropy = 0.0f64;
    for &c in &counts {
        if c > 0 {
            let p = c as f64 / total;
            entropy -= p * p.log2();
        }
    }
    entropy
}

fn detect_jpeg_report(bytes: &[u8], limits: Limits) -> Result<DetectionReport, WhisperError> {
    let carrier = JpegCarrier::from_bytes_with_limits(bytes, limits)?;
    let com = carrier.comment_bytes();
    let mut findings = Vec::new();
    let mut likelihood = Likelihood::Low;

    if !com.is_empty() {
        let entropy = shannon_entropy(com);
        let non_text_bytes = com
            .iter()
            .filter(|&&b| !matches!(b, b'\t' | b'\n' | b'\r' | 0x20..=0x7E))
            .count();
        findings.push(DetectionFinding {
            name: "jpeg_com_segment".to_owned(),
            score: entropy,
            detail: format!(
                "{} bytes in COM segment(s), entropy={entropy:.2} bits/byte, {non_text_bytes} non-ASCII byte(s)",
                com.len()
            ),
        });
        if com.len() >= ENVELOPE_OVERHEAD && (entropy >= 5.2 || non_text_bytes >= 8) {
            likelihood = Likelihood::Elevated;
        } else if non_text_bytes > 0 {
            likelihood = Likelihood::Moderate;
        }
    }

    let caveats = vec![
        "heuristic only: cameras and editors sometimes store ASCII or vendor data inside JPEG COM segments".to_owned(),
    ];
    let summary = format!(
        "jpeg heuristic likelihood: {likelihood} ({} COM bytes analyzed)",
        com.len()
    );
    Ok(DetectionReport {
        format: Format::Jpeg,
        likelihood,
        summary,
        findings,
        caveats,
    })
}

fn detect_webp_report(bytes: &[u8], limits: Limits) -> Result<DetectionReport, WhisperError> {
    let carrier = WebpCarrier::from_bytes_with_limits(bytes, limits)?;
    let xmp = carrier.xmp_bytes();
    let mut findings = Vec::new();
    let mut likelihood = Likelihood::Low;

    if !xmp.is_empty() {
        let entropy = shannon_entropy(xmp);
        let non_text_bytes = xmp
            .iter()
            .filter(|&&b| !matches!(b, b'\t' | b'\n' | b'\r' | 0x20..=0x7E))
            .count();
        findings.push(DetectionFinding {
            name: "webp_xmp_chunk".to_owned(),
            score: entropy,
            detail: format!(
                "{} bytes in XMP chunk, entropy={entropy:.2} bits/byte, {non_text_bytes} non-ASCII byte(s)",
                xmp.len()
            ),
        });
        if xmp.len() >= ENVELOPE_OVERHEAD && (entropy >= 5.2 || non_text_bytes >= 8) {
            likelihood = Likelihood::Elevated;
        } else if non_text_bytes > 0 {
            likelihood = Likelihood::Moderate;
        }
    }

    let caveats = vec![
        "heuristic only: photo editors normally store XML text in WebP XMP chunks, not high-entropy binary data".to_owned(),
    ];
    let summary = format!(
        "webp heuristic likelihood: {likelihood} ({} XMP bytes analyzed)",
        xmp.len()
    );
    Ok(DetectionReport {
        format: Format::Webp,
        likelihood,
        summary,
        findings,
        caveats,
    })
}

fn detect_mp3_report(bytes: &[u8], limits: Limits) -> Result<DetectionReport, WhisperError> {
    let carrier = Mp3Carrier::from_bytes_with_limits(bytes, limits)?;
    let payloads = carrier.priv_payloads();
    let mut findings = Vec::new();
    let mut likelihood = Likelihood::Low;

    for (idx, p) in payloads.iter().enumerate() {
        if p.is_empty() {
            continue;
        }
        let entropy = shannon_entropy(p);
        let non_text_bytes = p
            .iter()
            .filter(|&&b| !matches!(b, b'\t' | b'\n' | b'\r' | 0x20..=0x7E))
            .count();
        findings.push(DetectionFinding {
            name: format!("mp3_id3_priv_{idx}"),
            score: entropy,
            detail: format!(
                "{} bytes in PRIV frame, entropy={entropy:.2} bits/byte, {non_text_bytes} non-ASCII byte(s)",
                p.len()
            ),
        });
        if p.len() >= ENVELOPE_OVERHEAD && (entropy >= 5.2 || non_text_bytes >= 8) {
            likelihood = Likelihood::Elevated;
        } else if non_text_bytes > 0 && likelihood == Likelihood::Low {
            likelihood = Likelihood::Moderate;
        }
    }

    let caveats = vec![
        "heuristic only: some media players and streaming tools store binary data in ID3v2 PRIV frames".to_owned(),
    ];
    let summary = format!(
        "mp3 heuristic likelihood: {likelihood} ({} PRIV frame(s) analyzed)",
        payloads.len()
    );
    Ok(DetectionReport {
        format: Format::Mp3,
        likelihood,
        summary,
        findings,
        caveats,
    })
}

/// Run heuristic detection on raw file bytes (auto-detects format, or forces QR when `force_qr`).
pub fn detect_bytes(
    bytes: &[u8],
    force_qr: bool,
    limits: Limits,
) -> Result<DetectionReport, WhisperError> {
    if force_qr {
        return detect_qr_report(bytes, limits);
    }
    if detect_image_format(bytes).is_some() {
        return detect_image(bytes, limits);
    }
    if detect_jpeg(bytes) {
        return detect_jpeg_report(bytes, limits);
    }
    if detect_webp(bytes) {
        return detect_webp_report(bytes, limits);
    }
    if detect_wav(bytes) {
        let wav = WavCarrier::from_bytes_with_limits(bytes, limits)?;
        return Ok(detect_audio(Format::Wav, wav.samples()));
    }
    if detect_flac(bytes) {
        let flac = FlacCarrier::from_bytes_with_limits(bytes, limits)?;
        return Ok(detect_audio(Format::Flac, flac.samples()));
    }
    if detect_mp3(bytes) {
        return detect_mp3_report(bytes, limits);
    }
    if detect_pdf(bytes) {
        return detect_pdf_report(bytes, limits);
    }
    if detect_zwtext(bytes) {
        return detect_zwtext_report(bytes, limits);
    }
    if let Some(desc) = crate::identify_unsupported_magic(bytes) {
        return Err(WhisperError::InvalidInput(format!(
            "unsupported carrier format: detected {desc}"
        )));
    }
    Err(WhisperError::UnsupportedFormat)
}

/// Run heuristic detection on a Git repository branch (defaults to `HEAD`).
pub fn detect_git_repo(
    path: &Path,
    branch: Option<&str>,
    limits: Limits,
) -> Result<DetectionReport, WhisperError> {
    let carrier = GitCarrier::open(path)
        .with_source_ref(branch.map(str::to_owned))
        .with_limits(limits);
    let pairs = carrier.commit_timestamp_pairs()?;
    let total = pairs.len();
    let mut same_min_mismatch = 0usize;
    let mut sec_28_31 = 0usize;

    for &(author_s, committer_s) in &pairs {
        if author_s != committer_s && author_s.abs_diff(committer_s) < 60 {
            same_min_mismatch += 1;
        }
        let sec = author_s.rem_euclid(60);
        if (28..=31).contains(&sec) {
            sec_28_31 += 1;
        }
    }

    let mismatch_ratio = if total > 0 {
        same_min_mismatch as f64 / total as f64
    } else {
        0.0
    };
    let bias_ratio = if total > 0 {
        sec_28_31 as f64 / total as f64
    } else {
        0.0
    };

    let likelihood = if same_min_mismatch >= 20 && mismatch_ratio >= 0.40 {
        Likelihood::Elevated
    } else if same_min_mismatch >= 5 && mismatch_ratio >= 0.15 {
        Likelihood::Moderate
    } else {
        Likelihood::Low
    };

    let findings = vec![
        DetectionFinding {
            name: "same_minute_author_committer_mismatch".to_owned(),
            score: mismatch_ratio,
            detail: format!(
                "{same_min_mismatch}/{total} commits ({:.1}%) differ by <60s between author and committer",
                mismatch_ratio * 100.0
            ),
        },
        DetectionFinding {
            name: "author_seconds_28_31_ratio".to_owned(),
            score: bias_ratio,
            detail: format!(
                "{sec_28_31}/{total} commits ({:.1}%; uniform baseline 6.7%, embedded ~12.5%)",
                bias_ratio * 100.0
            ),
        },
    ];
    let caveats = vec![
        "legitimate git operations (amend, rebase, cherry-pick, squash-merge) also create author/committer timestamp mismatches, so this is not a clean signal on its own".to_owned(),
    ];
    let summary = format!(
        "git heuristic likelihood: {likelihood} ({same_min_mismatch}/{total} same-minute mismatches)"
    );
    Ok(DetectionReport {
        format: Format::Git,
        likelihood,
        summary,
        findings,
        caveats,
    })
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]
mod tests {
    use super::*;

    #[test]
    fn rs_analysis_flags_lsb_replacement_but_not_clean_or_lsb_matching() {
        // Smooth gradient cover
        let clean: Vec<u8> = (0..4096usize).map(|i| ((i * 3) / 48 % 256) as u8).collect();
        let (_, _, _, _, clean_delta) = rs_analysis(&clean).unwrap();

        // Simulate naive LSB replacement (bit = deterministic pseudo-random)
        let mut lsb_rep = clean.clone();
        let mut lsb_match = clean.clone();
        let mut seed = 0x1234_5678u32;
        for i in 0..clean.len() {
            seed = seed.wrapping_mul(1_664_525).wrapping_add(1_013_904_223);
            let bit = (seed >> 31) as u8;
            let coin = ((seed >> 30) & 1) != 0;
            lsb_rep[i] = (lsb_rep[i] & !1) | bit;
            lsb_match[i] = crate::lsb::lsb_match_u8(lsb_match[i], bit, coin);
        }

        let (_, _, _, _, rep_delta) = rs_analysis(&lsb_rep).unwrap();
        let (_, _, _, _, match_delta) = rs_analysis(&lsb_match).unwrap();

        assert!(
            rep_delta > clean_delta + RS_MODERATE_DELTA_THRESHOLD,
            "RS should flag LSB replacement (clean={clean_delta:.4}, rep={rep_delta:.4})"
        );
        assert!(
            match_delta < rep_delta * 0.5,
            "LSB matching should have far lower RS asymmetry than replacement (match={match_delta:.4}, rep={rep_delta:.4})"
        );
    }
}
