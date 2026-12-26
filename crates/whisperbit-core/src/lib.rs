#![forbid(unsafe_code)]

//! Core library for `whisperbit`, containing encryption, the [`Carrier`] trait,
//! hybrid LSB scattering, and format-specific steganography implementations.
//!
//! This crate performs no terminal I/O.

pub mod carrier;
pub mod crypto;
pub mod error;
pub mod formats;
pub mod lsb;

pub use carrier::{CapacityInfo, Carrier, EmbedOutput, Format};
pub use crypto::{
    DEFAULT_MAX_PAYLOAD_BYTES, DerivedKeys, ENCRYPTED_HEADER_LEN, ENVELOPE_OVERHEAD,
    FORMAT_VERSION_V1, HEADER_PLAINTEXT_LEN, Header, KdfParams, Passphrase, SALT_LEN,
    SealedEnvelope, TAG_LEN, decrypt_header, decrypt_payload, derive_keys, open, seal,
    seal_with_keys,
};
pub use error::WhisperError;
pub use formats::image::{ImageCarrier, detect_image_format};

/// Auto-detect a carrier format strictly from file content bytes and construct
/// the corresponding [`Carrier`] implementation.
pub fn open_carrier(bytes: &[u8]) -> Result<Box<dyn Carrier>, WhisperError> {
    if detect_image_format(bytes).is_some() {
        return Ok(Box::new(ImageCarrier::from_bytes(bytes)?));
    }
    Err(WhisperError::UnsupportedFormat)
}
