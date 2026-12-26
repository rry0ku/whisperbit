use thiserror::Error;

/// Errors produced by `whisperbit-core`.
///
/// Security invariant: wrong passphrases, tampered envelopes, unsupported
/// versions, truncated data, out-of-bounds lengths, and the absence of any
/// hidden payload all collapse into [`WhisperError::ExtractionFailed`] so that
/// callers cannot distinguish them.
#[derive(Debug, Error)]
pub enum WhisperError {
    /// Failed to extract or decrypt a hidden payload.
    ///
    /// Returned uniformly whether the passphrase is wrong, the carrier holds
    /// no hidden data, or the embedded envelope is corrupted.
    #[error("failed to extract hidden payload (wrong passphrase or no valid payload present)")]
    ExtractionFailed,

    /// The supplied payload exceeds the maximum permitted size.
    #[error("payload size ({payload_len} bytes) exceeds maximum allowed ({max_len} bytes)")]
    PayloadTooLarge { payload_len: usize, max_len: usize },

    /// The carrier does not have enough capacity for the encrypted envelope.
    #[error("insufficient carrier capacity: need {required} bytes, have {available} bytes")]
    InsufficientCapacity { required: usize, available: usize },

    /// A carrier or parameter failed validation.
    #[error("invalid input: {0}")]
    InvalidInput(String),

    /// The detected or requested carrier format is not supported yet.
    #[error("unsupported carrier format")]
    UnsupportedFormat,

    /// An internal cryptographic primitive failed unexpectedly.
    #[error("cryptographic operation failed")]
    CryptoFailure,
}
