#![forbid(unsafe_code)]

//! Core library for `whisperbit`, containing encryption, the [`Carrier`] trait,
//! and (in subsequent phases) format-specific steganography implementations.
//!
//! This crate performs no terminal I/O.

pub mod carrier;
pub mod crypto;
pub mod error;

pub use carrier::{CapacityInfo, Carrier, Format};
pub use crypto::{
    DEFAULT_MAX_PAYLOAD_BYTES, DerivedKeys, ENCRYPTED_HEADER_LEN, ENVELOPE_OVERHEAD,
    FORMAT_VERSION_V1, HEADER_PLAINTEXT_LEN, Header, KdfParams, Passphrase, SALT_LEN,
    SealedEnvelope, TAG_LEN, decrypt_header, decrypt_payload, derive_keys, open, seal,
};
pub use error::WhisperError;
