use aes_gcm::{
    Aes256Gcm, Key, Nonce,
    aead::{Aead, KeyInit, Payload},
};
use argon2::{Algorithm, Argon2, Params, Version};
use hkdf::Hkdf;
use rand::TryRng as _;
use rand::rngs::SysRng;
use rand_chacha::ChaCha20Rng;
use rand_chacha::rand_core::SeedableRng;
use sha2::Sha256;
use zeroize::{Zeroize, ZeroizeOnDrop, Zeroizing};

use crate::error::WhisperError;

/// Current envelope format version.
pub const FORMAT_VERSION_V1: u8 = 1;

/// Random salt length in bytes (128-bit).
pub const SALT_LEN: usize = 16;

/// Plaintext header length: 1-byte version + 4-byte big-endian payload length.
pub const HEADER_PLAINTEXT_LEN: usize = 5;

/// AES-256-GCM authentication tag length in bytes (128-bit).
pub const TAG_LEN: usize = 16;

/// Encrypted header length (plaintext header + GCM tag).
pub const ENCRYPTED_HEADER_LEN: usize = HEADER_PLAINTEXT_LEN + TAG_LEN;

/// Total fixed overhead added to any payload: salt + encrypted header + payload tag.
pub const ENVELOPE_OVERHEAD: usize = SALT_LEN + ENCRYPTED_HEADER_LEN + TAG_LEN;

/// Default maximum permitted payload size (64 MiB).
pub const DEFAULT_MAX_PAYLOAD_BYTES: usize = 64 * 1024 * 1024;

const KEY_LEN: usize = 32;
const NONCE_LEN: usize = 12;
const SCATTER_SEED_LEN: usize = 32;

const INFO_AEAD_KEY: &[u8] = b"whisperbit-v1-aead-key";
const INFO_HEADER_NONCE: &[u8] = b"whisperbit-v1-header-nonce";
const INFO_PAYLOAD_NONCE: &[u8] = b"whisperbit-v1-payload-nonce";
const INFO_SCATTER_SEED: &[u8] = b"whisperbit-v1-scatter-seed";

const DEFAULT_ARGON2_M_COST_KIB: u32 = 65_536;
const DEFAULT_ARGON2_T_COST: u32 = 3;
const DEFAULT_ARGON2_P_COST: u32 = 1;

/// A zeroized passphrase wrapper whose `Debug` output never reveals the secret.
#[derive(Clone, PartialEq, Eq)]
pub struct Passphrase(Zeroizing<String>);

impl Passphrase {
    /// Wrap a passphrase string so it is zeroized on drop.
    pub fn new(value: String) -> Self {
        Self(Zeroizing::new(value))
    }

    /// Wrap an already-[`Zeroizing`] passphrase string without allocating a second copy.
    pub fn from_zeroizing(value: Zeroizing<String>) -> Self {
        Self(value)
    }

    /// Borrow the passphrase bytes for key derivation.
    pub fn as_bytes(&self) -> &[u8] {
        self.0.as_bytes()
    }

    /// Return `true` if the passphrase is empty.
    pub fn is_empty(&self) -> bool {
        self.0.is_empty()
    }
}

impl std::fmt::Debug for Passphrase {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("Passphrase([REDACTED])")
    }
}

/// Argon2id cost parameters used for key derivation.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct KdfParams {
    m_cost_kib: u32,
    t_cost: u32,
    p_cost: u32,
}

impl Default for KdfParams {
    fn default() -> Self {
        Self {
            m_cost_kib: DEFAULT_ARGON2_M_COST_KIB,
            t_cost: DEFAULT_ARGON2_T_COST,
            p_cost: DEFAULT_ARGON2_P_COST,
        }
    }
}

impl KdfParams {
    /// Construct validated Argon2id cost parameters.
    pub fn new(m_cost_kib: u32, t_cost: u32, p_cost: u32) -> Result<Self, WhisperError> {
        Params::new(m_cost_kib, t_cost, p_cost, Some(KEY_LEN))
            .map_err(|e| WhisperError::InvalidInput(format!("invalid Argon2id parameters: {e}")))?;
        Ok(Self {
            m_cost_kib,
            t_cost,
            p_cost,
        })
    }

    fn to_argon2_params(self) -> Result<Params, WhisperError> {
        Params::new(self.m_cost_kib, self.t_cost, self.p_cost, Some(KEY_LEN))
            .map_err(|_| WhisperError::CryptoFailure)
    }

    /// Lightweight parameters strictly for unit/property tests.
    #[doc(hidden)]
    pub fn fast_for_testing() -> Self {
        Self {
            m_cost_kib: 1024,
            t_cost: 1,
            p_cost: 1,
        }
    }
}

/// Domain-separated cryptographic material derived from a passphrase and salt.
///
/// Zeroized automatically when dropped.
#[derive(Zeroize, ZeroizeOnDrop)]
pub struct DerivedKeys {
    aead_key: [u8; KEY_LEN],
    header_nonce: [u8; NONCE_LEN],
    payload_nonce: [u8; NONCE_LEN],
    scatter_seed: [u8; SCATTER_SEED_LEN],
}

impl DerivedKeys {
    /// Construct a deterministic [`ChaCha20Rng`] seeded from the derived scatter seed.
    pub fn scatter_rng(&self) -> ChaCha20Rng {
        ChaCha20Rng::from_seed(self.scatter_seed)
    }
}

/// Decoded envelope header.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Header {
    pub version: u8,
    pub payload_len: usize,
}

/// Encrypted envelope containing no plaintext magic bytes or length.
///
/// Serialized layout: `salt (16) || encrypted_header (21) || encrypted_payload (len + 16)`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SealedEnvelope {
    pub salt: [u8; SALT_LEN],
    pub encrypted_header: [u8; ENCRYPTED_HEADER_LEN],
    pub encrypted_payload: Vec<u8>,
}

impl SealedEnvelope {
    /// Total serialized byte length.
    pub fn total_len(&self) -> usize {
        SALT_LEN + ENCRYPTED_HEADER_LEN + self.encrypted_payload.len()
    }

    /// Serialize the envelope into a contiguous byte vector.
    pub fn to_bytes(&self) -> Vec<u8> {
        let mut out = Vec::with_capacity(self.total_len());
        out.extend_from_slice(&self.salt);
        out.extend_from_slice(&self.encrypted_header);
        out.extend_from_slice(&self.encrypted_payload);
        out
    }
}

/// Derive AES-256-GCM key, distinct header/payload nonces, and scatter PRNG seed.
pub fn derive_keys(
    passphrase: &Passphrase,
    salt: &[u8; SALT_LEN],
    kdf: &KdfParams,
) -> Result<DerivedKeys, WhisperError> {
    let params = kdf.to_argon2_params()?;
    let argon2 = Argon2::new(Algorithm::Argon2id, Version::V0x13, params);

    let mut master = Zeroizing::new([0u8; KEY_LEN]);
    argon2
        .hash_password_into(passphrase.as_bytes(), salt, master.as_mut())
        .map_err(|_| WhisperError::CryptoFailure)?;

    let hk = Hkdf::<Sha256>::new(Some(salt), master.as_ref());

    let mut aead_key = [0u8; KEY_LEN];
    let mut header_nonce = [0u8; NONCE_LEN];
    let mut payload_nonce = [0u8; NONCE_LEN];
    let mut scatter_seed = [0u8; SCATTER_SEED_LEN];

    hk.expand(INFO_AEAD_KEY, &mut aead_key)
        .map_err(|_| WhisperError::CryptoFailure)?;
    hk.expand(INFO_HEADER_NONCE, &mut header_nonce)
        .map_err(|_| WhisperError::CryptoFailure)?;
    hk.expand(INFO_PAYLOAD_NONCE, &mut payload_nonce)
        .map_err(|_| WhisperError::CryptoFailure)?;
    hk.expand(INFO_SCATTER_SEED, &mut scatter_seed)
        .map_err(|_| WhisperError::CryptoFailure)?;

    Ok(DerivedKeys {
        aead_key,
        header_nonce,
        payload_nonce,
        scatter_seed,
    })
}

fn payload_aad(
    salt: &[u8; SALT_LEN],
    encrypted_header: &[u8; ENCRYPTED_HEADER_LEN],
) -> [u8; SALT_LEN + ENCRYPTED_HEADER_LEN] {
    let mut aad = [0u8; SALT_LEN + ENCRYPTED_HEADER_LEN];
    aad[..SALT_LEN].copy_from_slice(salt);
    aad[SALT_LEN..].copy_from_slice(encrypted_header);
    aad
}

/// Encrypt `payload` with a fresh random salt, encrypted header, and distinct nonces.
pub fn seal(
    passphrase: &Passphrase,
    payload: &[u8],
    max_payload_bytes: usize,
    kdf: &KdfParams,
) -> Result<SealedEnvelope, WhisperError> {
    let (env, _keys) = seal_with_keys(passphrase, payload, max_payload_bytes, kdf)?;
    Ok(env)
}

/// Encrypt `payload` and also return the derived keys so scattered carriers can
/// seed their permutation RNG without running Argon2id twice.
pub fn seal_with_keys(
    passphrase: &Passphrase,
    payload: &[u8],
    max_payload_bytes: usize,
    kdf: &KdfParams,
) -> Result<(SealedEnvelope, DerivedKeys), WhisperError> {
    if payload.len() > max_payload_bytes {
        return Err(WhisperError::PayloadTooLarge {
            payload_len: payload.len(),
            max_len: max_payload_bytes,
        });
    }

    let len_u32 = u32::try_from(payload.len()).map_err(|_| WhisperError::PayloadTooLarge {
        payload_len: payload.len(),
        max_len: max_payload_bytes,
    })?;

    let mut salt = [0u8; SALT_LEN];
    let mut rng = SysRng;
    rng.try_fill_bytes(&mut salt)
        .map_err(|_| WhisperError::CryptoFailure)?;

    let keys = derive_keys(passphrase, &salt, kdf)?;
    let cipher = Aes256Gcm::new(&Key::<Aes256Gcm>::from(keys.aead_key));

    let mut header_plain = [0u8; HEADER_PLAINTEXT_LEN];
    header_plain[0] = FORMAT_VERSION_V1;
    header_plain[1..].copy_from_slice(&len_u32.to_be_bytes());

    let encrypted_header_vec = cipher
        .encrypt(
            &Nonce::from(keys.header_nonce),
            Payload {
                msg: &header_plain,
                aad: &salt,
            },
        )
        .map_err(|_| WhisperError::CryptoFailure)?;

    let encrypted_header: [u8; ENCRYPTED_HEADER_LEN] = encrypted_header_vec
        .try_into()
        .map_err(|_| WhisperError::CryptoFailure)?;

    let aad = payload_aad(&salt, &encrypted_header);
    let encrypted_payload = cipher
        .encrypt(
            &Nonce::from(keys.payload_nonce),
            Payload {
                msg: payload,
                aad: &aad,
            },
        )
        .map_err(|_| WhisperError::CryptoFailure)?;

    Ok((
        SealedEnvelope {
            salt,
            encrypted_header,
            encrypted_payload,
        },
        keys,
    ))
}

/// Phase 1 of two-phase decryption: decrypt and validate the fixed-size header.
///
/// The decoded `payload_len` is checked against both `available_payload_capacity`
/// and `max_payload_bytes` before callers allocate a buffer for the payload.
pub fn decrypt_header(
    keys: &DerivedKeys,
    salt: &[u8; SALT_LEN],
    encrypted_header: &[u8; ENCRYPTED_HEADER_LEN],
    available_payload_capacity: usize,
    max_payload_bytes: usize,
) -> Result<Header, WhisperError> {
    let cipher = Aes256Gcm::new(&Key::<Aes256Gcm>::from(keys.aead_key));
    let header_plain = Zeroizing::new(
        cipher
            .decrypt(
                &Nonce::from(keys.header_nonce),
                Payload {
                    msg: encrypted_header,
                    aad: salt,
                },
            )
            .map_err(|_| WhisperError::ExtractionFailed)?,
    );

    if header_plain.len() != HEADER_PLAINTEXT_LEN {
        return Err(WhisperError::ExtractionFailed);
    }

    let version = header_plain[0];
    if version != FORMAT_VERSION_V1 {
        return Err(WhisperError::ExtractionFailed);
    }

    let len_bytes: [u8; 4] = header_plain[1..HEADER_PLAINTEXT_LEN]
        .try_into()
        .map_err(|_| WhisperError::ExtractionFailed)?;
    let len_u32 = u32::from_be_bytes(len_bytes);
    let payload_len = usize::try_from(len_u32).map_err(|_| WhisperError::ExtractionFailed)?;

    if payload_len > available_payload_capacity || payload_len > max_payload_bytes {
        return Err(WhisperError::ExtractionFailed);
    }

    Ok(Header {
        version,
        payload_len,
    })
}

/// Phase 2 of two-phase decryption: decrypt and authenticate the payload.
pub fn decrypt_payload(
    keys: &DerivedKeys,
    salt: &[u8; SALT_LEN],
    encrypted_header: &[u8; ENCRYPTED_HEADER_LEN],
    encrypted_payload: &[u8],
    expected_payload_len: usize,
) -> Result<Zeroizing<Vec<u8>>, WhisperError> {
    let expected_ct_len = expected_payload_len
        .checked_add(TAG_LEN)
        .ok_or(WhisperError::ExtractionFailed)?;
    if encrypted_payload.len() != expected_ct_len {
        return Err(WhisperError::ExtractionFailed);
    }

    let cipher = Aes256Gcm::new(&Key::<Aes256Gcm>::from(keys.aead_key));
    let aad = payload_aad(salt, encrypted_header);
    let plaintext = cipher
        .decrypt(
            &Nonce::from(keys.payload_nonce),
            Payload {
                msg: encrypted_payload,
                aad: &aad,
            },
        )
        .map_err(|_| WhisperError::ExtractionFailed)?;

    Ok(Zeroizing::new(plaintext))
}

/// One-shot decryption for contiguous serialized envelopes.
pub fn open(
    passphrase: &Passphrase,
    envelope_bytes: &[u8],
    max_payload_bytes: usize,
    kdf: &KdfParams,
) -> Result<Zeroizing<Vec<u8>>, WhisperError> {
    if envelope_bytes.len() < ENVELOPE_OVERHEAD {
        return Err(WhisperError::ExtractionFailed);
    }

    let salt_slice = envelope_bytes
        .get(..SALT_LEN)
        .ok_or(WhisperError::ExtractionFailed)?;
    let header_slice = envelope_bytes
        .get(SALT_LEN..SALT_LEN + ENCRYPTED_HEADER_LEN)
        .ok_or(WhisperError::ExtractionFailed)?;
    let rest = envelope_bytes
        .get(SALT_LEN + ENCRYPTED_HEADER_LEN..)
        .ok_or(WhisperError::ExtractionFailed)?;

    let salt: [u8; SALT_LEN] = salt_slice
        .try_into()
        .map_err(|_| WhisperError::ExtractionFailed)?;
    let encrypted_header: [u8; ENCRYPTED_HEADER_LEN] = header_slice
        .try_into()
        .map_err(|_| WhisperError::ExtractionFailed)?;

    let available_payload_capacity = rest.len().saturating_sub(TAG_LEN);
    let keys = derive_keys(passphrase, &salt, kdf)?;
    let header = decrypt_header(
        &keys,
        &salt,
        &encrypted_header,
        available_payload_capacity,
        max_payload_bytes,
    )?;

    let ct_len = header
        .payload_len
        .checked_add(TAG_LEN)
        .ok_or(WhisperError::ExtractionFailed)?;
    let encrypted_payload = rest.get(..ct_len).ok_or(WhisperError::ExtractionFailed)?;

    decrypt_payload(
        &keys,
        &salt,
        &encrypted_header,
        encrypted_payload,
        header.payload_len,
    )
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]
mod tests {
    use super::*;
    use proptest::prelude::*;

    fn test_kdf() -> KdfParams {
        KdfParams::fast_for_testing()
    }

    #[test]
    fn round_trip_various_sizes() {
        let pass = Passphrase::new("correct horse battery staple".to_owned());
        let kdf = test_kdf();
        for size in [0usize, 1, 7, 32, 1024, 100 * 1024] {
            let payload: Vec<u8> = (0..size).map(|i| (i % 251) as u8).collect();
            let env = seal(&pass, &payload, DEFAULT_MAX_PAYLOAD_BYTES, &kdf).unwrap();
            assert_eq!(env.total_len(), payload.len() + ENVELOPE_OVERHEAD);
            let bytes = env.to_bytes();
            let recovered = open(&pass, &bytes, DEFAULT_MAX_PAYLOAD_BYTES, &kdf).unwrap();
            assert_eq!(recovered.as_slice(), payload.as_slice());
        }
    }

    #[test]
    fn round_trip_default_production_kdf() {
        let pass = Passphrase::new("production-kdf-test".to_owned());
        let payload = b"whisperbit default argon2id parameters";
        let kdf = KdfParams::default();
        let env = seal(&pass, payload, DEFAULT_MAX_PAYLOAD_BYTES, &kdf).unwrap();
        let recovered = open(&pass, &env.to_bytes(), DEFAULT_MAX_PAYLOAD_BYTES, &kdf).unwrap();
        assert_eq!(recovered.as_slice(), payload.as_slice());
    }

    #[test]
    fn wrong_passphrase_returns_extraction_failed() {
        let kdf = test_kdf();
        let env = seal(
            &Passphrase::new("right-pass".to_owned()),
            b"secret message",
            DEFAULT_MAX_PAYLOAD_BYTES,
            &kdf,
        )
        .unwrap();
        let err = open(
            &Passphrase::new("wrong-pass".to_owned()),
            &env.to_bytes(),
            DEFAULT_MAX_PAYLOAD_BYTES,
            &kdf,
        )
        .unwrap_err();
        assert!(matches!(err, WhisperError::ExtractionFailed));
    }

    #[test]
    fn bit_flip_anywhere_returns_extraction_failed() {
        let pass = Passphrase::new("tamper-test".to_owned());
        let kdf = test_kdf();
        let orig = seal(&pass, b"integrity matters", DEFAULT_MAX_PAYLOAD_BYTES, &kdf)
            .unwrap()
            .to_bytes();

        for idx in 0..orig.len() {
            let mut mutated = orig.clone();
            mutated[idx] ^= 0x01;
            let err = open(&pass, &mutated, DEFAULT_MAX_PAYLOAD_BYTES, &kdf).unwrap_err();
            assert!(
                matches!(err, WhisperError::ExtractionFailed),
                "expected ExtractionFailed for bit flip at index {idx}, got {err:?}"
            );
        }
    }

    #[test]
    fn truncated_envelopes_return_extraction_failed() {
        let pass = Passphrase::new("trunc-test".to_owned());
        let kdf = test_kdf();
        let orig = seal(&pass, b"hello world", DEFAULT_MAX_PAYLOAD_BYTES, &kdf)
            .unwrap()
            .to_bytes();

        for len in 0..orig.len() {
            let err = open(&pass, &orig[..len], DEFAULT_MAX_PAYLOAD_BYTES, &kdf).unwrap_err();
            assert!(matches!(err, WhisperError::ExtractionFailed));
        }
    }

    #[test]
    fn fresh_salt_and_distinct_ciphertexts_per_seal() {
        let pass = Passphrase::new("salt-uniqueness".to_owned());
        let kdf = test_kdf();
        let a = seal(&pass, b"same payload", DEFAULT_MAX_PAYLOAD_BYTES, &kdf).unwrap();
        let b = seal(&pass, b"same payload", DEFAULT_MAX_PAYLOAD_BYTES, &kdf).unwrap();
        assert_ne!(a.salt, b.salt);
        assert_ne!(a.encrypted_header, b.encrypted_header);
        assert_ne!(a.encrypted_payload, b.encrypted_payload);
    }

    #[test]
    fn two_phase_matches_one_shot() {
        let pass = Passphrase::new("two-phase-pass".to_owned());
        let kdf = test_kdf();
        let payload = b"scattered carrier simulation";
        let env = seal(&pass, payload, DEFAULT_MAX_PAYLOAD_BYTES, &kdf).unwrap();

        let keys = derive_keys(&pass, &env.salt, &kdf).unwrap();
        let header = decrypt_header(
            &keys,
            &env.salt,
            &env.encrypted_header,
            payload.len(),
            DEFAULT_MAX_PAYLOAD_BYTES,
        )
        .unwrap();
        assert_eq!(header.version, FORMAT_VERSION_V1);
        assert_eq!(header.payload_len, payload.len());

        let recovered = decrypt_payload(
            &keys,
            &env.salt,
            &env.encrypted_header,
            &env.encrypted_payload,
            header.payload_len,
        )
        .unwrap();
        assert_eq!(recovered.as_slice(), payload.as_slice());
    }

    #[test]
    fn header_length_checked_against_capacity_and_max_before_alloc() {
        let pass = Passphrase::new("bounds-pass".to_owned());
        let kdf = test_kdf();
        let payload = vec![0xAA; 64];
        let env = seal(&pass, &payload, DEFAULT_MAX_PAYLOAD_BYTES, &kdf).unwrap();
        let keys = derive_keys(&pass, &env.salt, &kdf).unwrap();

        // Smaller available capacity than decoded length -> ExtractionFailed
        let err = decrypt_header(
            &keys,
            &env.salt,
            &env.encrypted_header,
            63,
            DEFAULT_MAX_PAYLOAD_BYTES,
        )
        .unwrap_err();
        assert!(matches!(err, WhisperError::ExtractionFailed));

        // Smaller max_payload_bytes than decoded length -> ExtractionFailed
        let err = decrypt_header(&keys, &env.salt, &env.encrypted_header, 1024, 63).unwrap_err();
        assert!(matches!(err, WhisperError::ExtractionFailed));
    }

    #[test]
    fn seal_rejects_payload_exceeding_max() {
        let pass = Passphrase::new("max-test".to_owned());
        let kdf = test_kdf();
        let err = seal(&pass, &[0u8; 17], 16, &kdf).unwrap_err();
        assert!(matches!(
            err,
            WhisperError::PayloadTooLarge {
                payload_len: 17,
                max_len: 16
            }
        ));
    }

    #[test]
    fn passphrase_debug_is_redacted() {
        let pass = Passphrase::new("super-secret-value".to_owned());
        let dbg = format!("{pass:?}");
        assert!(!dbg.contains("super-secret-value"));
        assert!(dbg.contains("REDACTED"));
    }

    proptest! {
        #[test]
        fn prop_round_trip(
            payload in proptest::collection::vec(any::<u8>(), 0..512),
            pass in ".*",
        ) {
            let kdf = test_kdf();
            let p = Passphrase::new(pass);
            let env = seal(&p, &payload, DEFAULT_MAX_PAYLOAD_BYTES, &kdf).unwrap();
            let recovered = open(&p, &env.to_bytes(), DEFAULT_MAX_PAYLOAD_BYTES, &kdf).unwrap();
            prop_assert_eq!(recovered.as_slice(), payload.as_slice());
        }
    }
}
