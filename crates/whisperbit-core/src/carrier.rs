use serde::Serialize;
use zeroize::Zeroizing;

use crate::crypto::{ENVELOPE_OVERHEAD, Passphrase};
use crate::error::WhisperError;

/// Supported carrier formats.
///
/// Formats are added honestly as each phase is implemented.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[non_exhaustive]
pub enum Format {}

impl std::fmt::Display for Format {
    fn fmt(&self, _f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match *self {}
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

/// Common interface implemented by every steganographic carrier format.
pub trait Carrier {
    /// Format identifier for this carrier.
    fn format(&self) -> Format;

    /// Compute the carrier's raw and usable payload capacity.
    fn capacity(&self) -> Result<CapacityInfo, WhisperError>;

    /// Embed an encrypted payload into this carrier and return the modified output bytes.
    fn embed(&self, payload: &[u8], passphrase: &Passphrase) -> Result<Vec<u8>, WhisperError>;

    /// Attempt to extract and decrypt a hidden payload from this carrier.
    fn extract(&self, passphrase: &Passphrase) -> Result<Zeroizing<Vec<u8>>, WhisperError>;
}
