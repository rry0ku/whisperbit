use serde::Serialize;
use zeroize::Zeroizing;

use crate::crypto::{ENVELOPE_OVERHEAD, Passphrase};
use crate::error::WhisperError;

/// Supported carrier formats.
///
/// Formats are added honestly as each phase is implemented.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "lowercase")]
#[non_exhaustive]
pub enum Format {
    Png,
    Bmp,
    Jpeg,
    Webp,
    Wav,
    Flac,
    Mp3,
    #[serde(rename = "text")]
    ZeroWidthText,
    Git,
    Pdf,
    Qr,
}

impl std::fmt::Display for Format {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Format::Png => f.write_str("png"),
            Format::Bmp => f.write_str("bmp"),
            Format::Jpeg => f.write_str("jpeg"),
            Format::Webp => f.write_str("webp"),
            Format::Wav => f.write_str("wav"),
            Format::Flac => f.write_str("flac"),
            Format::Mp3 => f.write_str("mp3"),
            Format::ZeroWidthText => f.write_str("text"),
            Format::Git => f.write_str("git"),
            Format::Pdf => f.write_str("pdf"),
            Format::Qr => f.write_str("qr"),
        }
    }
}

/// Capacity information reported by a [`Carrier`].
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
pub struct CapacityInfo {
    /// Detected carrier format.
    pub format: Format,
    /// Raw steganographic storage capacity in bytes (before encryption overhead).
    pub raw_bytes: usize,
    /// Usable payload capacity in bytes (after subtracting [`ENVELOPE_OVERHEAD`]).
    pub usable_bytes: usize,
}

impl CapacityInfo {
    /// Compute usable payload capacity from raw capacity bytes.
    pub fn usable_from_raw(raw_bytes: usize) -> usize {
        raw_bytes.saturating_sub(ENVELOPE_OVERHEAD)
    }
}

/// Output produced by [`Carrier::embed`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct EmbedOutput {
    /// Serialized carrier bytes containing the hidden encrypted payload.
    pub bytes: Vec<u8>,
    /// Non-fatal warnings (for example, metadata chunks lost during re-encoding).
    pub warnings: Vec<String>,
}

/// Common interface implemented by every steganographic carrier format.
pub trait Carrier {
    /// Format identifier for this carrier.
    fn format(&self) -> Format;

    /// Compute the carrier's raw and usable payload capacity.
    fn capacity(&self) -> Result<CapacityInfo, WhisperError>;

    /// Embed an encrypted payload into this carrier and return the modified output bytes.
    fn embed(&self, payload: &[u8], passphrase: &Passphrase) -> Result<EmbedOutput, WhisperError>;

    /// Attempt to extract and decrypt a hidden payload from this carrier.
    fn extract(&self, passphrase: &Passphrase) -> Result<Zeroizing<Vec<u8>>, WhisperError>;
}
