#![forbid(unsafe_code)]

//! Core library for `whisperbit`, containing encryption, the [`Carrier`] trait,
//! configurable [`Limits`], hybrid LSB scattering, and format-specific
//! steganography implementations.
//!
//! This crate performs no terminal I/O.

pub mod adaptive;
pub mod carrier;
pub mod crypto;
pub mod detect;
pub mod error;
pub mod formats;
pub mod limits;
pub mod lsb;
pub mod stc;

pub use carrier::{CapacityInfo, Carrier, EmbedOutput, Format};
pub use crypto::{
    DEFAULT_MAX_PAYLOAD_BYTES, DerivedKeys, ENCRYPTED_HEADER_LEN, ENVELOPE_OVERHEAD,
    FORMAT_VERSION_V1, HEADER_PLAINTEXT_LEN, Header, KdfParams, Passphrase, SALT_LEN,
    SealedEnvelope, TAG_LEN, decrypt_header, decrypt_payload, derive_keys, open, seal,
    seal_with_keys,
};
pub use detect::{
    DetectionFinding, DetectionReport, Likelihood, POV_ELEVATED_P_THRESHOLD,
    POV_MODERATE_P_THRESHOLD, detect_bytes, detect_git_repo,
};
pub use error::WhisperError;
pub use formats::flac::{FlacCarrier, detect_flac};
pub use formats::git::{GitCarrier, MIN_GIT_COMMITS, is_git_repo};
pub use formats::image::{ImageCarrier, ImageMethod, detect_image_format};
pub use formats::jpeg::{JpegCarrier, detect_jpeg};
pub use formats::mp3::{Mp3Carrier, detect_mp3};
pub use formats::pdf::{PdfCarrier, PdfMethod, detect_pdf};
pub use formats::qr::QrCarrier;
pub use formats::wav::{WavCarrier, detect_wav};
pub use formats::webp::{WebpCarrier, detect_webp};
pub use formats::zwtext::{ZeroWidthTextCarrier, detect_zwtext};
pub use limits::Limits;

/// Auto-detect a carrier format strictly from file content bytes and construct
/// the corresponding [`Carrier`] implementation using default [`Limits`].
pub fn open_carrier(bytes: &[u8]) -> Result<Box<dyn Carrier>, WhisperError> {
    open_carrier_with_limits(bytes, Limits::default())
}

/// Identify common unsupported file formats by magic bytes for clearer error messages.
pub fn identify_unsupported_magic(bytes: &[u8]) -> Option<&'static str> {
    if bytes.starts_with(b"GIF87a") || bytes.starts_with(b"GIF89a") {
        return Some("GIF image (convert to PNG, BMP, JPEG, or WebP first)");
    }
    if bytes.len() >= 12 && &bytes[4..8] == b"ftyp" {
        return Some("AVIF/HEIC/MP4 container (not supported)");
    }
    if bytes.starts_with(b"OggS") {
        return Some("Ogg audio (convert to WAV, FLAC, or MP3 first)");
    }
    if bytes.starts_with(b"PK\x03\x04") {
        return Some("ZIP archive (not supported)");
    }
    None
}

/// Auto-detect a carrier format strictly from file content bytes and construct
/// the corresponding [`Carrier`] implementation using custom [`Limits`].
pub fn open_carrier_with_limits(
    bytes: &[u8],
    limits: Limits,
) -> Result<Box<dyn Carrier>, WhisperError> {
    if detect_image_format(bytes).is_some() {
        return Ok(Box::new(ImageCarrier::from_bytes_with_limits(
            bytes, limits,
        )?));
    }
    if detect_jpeg(bytes) {
        return Ok(Box::new(JpegCarrier::from_bytes_with_limits(
            bytes, limits,
        )?));
    }
    if detect_webp(bytes) {
        return Ok(Box::new(WebpCarrier::from_bytes_with_limits(
            bytes, limits,
        )?));
    }
    if detect_wav(bytes) {
        return Ok(Box::new(WavCarrier::from_bytes_with_limits(bytes, limits)?));
    }
    if detect_flac(bytes) {
        return Ok(Box::new(FlacCarrier::from_bytes_with_limits(
            bytes, limits,
        )?));
    }
    if detect_mp3(bytes) {
        return Ok(Box::new(Mp3Carrier::from_bytes_with_limits(bytes, limits)?));
    }
    if detect_pdf(bytes) {
        return Ok(Box::new(PdfCarrier::from_bytes_with_method(
            bytes,
            PdfMethod::default(),
            limits,
        )?));
    }
    if detect_zwtext(bytes) {
        return Ok(Box::new(ZeroWidthTextCarrier::from_bytes_with_limits(
            bytes, limits,
        )?));
    }
    if let Some(desc) = identify_unsupported_magic(bytes) {
        return Err(WhisperError::InvalidInput(format!(
            "unsupported carrier format: detected {desc}"
        )));
    }
    Err(WhisperError::UnsupportedFormat)
}
