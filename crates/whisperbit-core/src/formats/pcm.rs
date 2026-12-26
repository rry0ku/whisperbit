//! Shared integer PCM LSB embedding/extraction helpers for WAV and FLAC.
//!
//! Layout on interleaved signed integer PCM samples (`i32`):
//! - Slots `0..128`: fixed-position 16-byte random salt (MSB-first).
//! - Slots `128..samples.len()`: key-seeded scattered encrypted header and payload
//!   using [`crate::lsb::ScatterIter`].
//!
//! Modifying bit 0 in two's complement (`(s & !1) | bit`) never overflows any
//! signed integer sample width `b >= 2`.
//!
//! **Silence caveat:** Long runs of digital silence (exact `0` samples) are poor
//! cover material because flipping `0 -> ±1` introduces faint, statistically
//! obvious noise. [`detect_digital_silence_warning`] flags such runs as warnings.

use rand::TryRng as _;
use rand::rngs::SysRng;
use rand_chacha::ChaCha20Rng;
use rand_chacha::rand_core::{Rng as _, SeedableRng};
use zeroize::Zeroizing;

use crate::carrier::CapacityInfo;
use crate::crypto::{
    ENCRYPTED_HEADER_LEN, ENVELOPE_OVERHEAD, KdfParams, Passphrase, SALT_LEN, TAG_LEN,
    decrypt_header, decrypt_payload, derive_keys, seal_with_keys,
};
use crate::error::WhisperError;
use crate::limits::{Limits, PCM_BYTES_PER_SAMPLE_BUDGET};
use crate::lsb::{SALT_BITS, ScatterIter, bits_to_bytes, bytes_to_bits, lsb_match_i32};

const SILENCE_LONG_RUN_THRESHOLD: usize = 4_096;
const SILENCE_MEDIUM_RUN_THRESHOLD: usize = 1_024;
const SILENCE_RATIO_PERCENT_THRESHOLD: usize = 5;

/// Ensure `sample_count` fits within `limits.max_audio_memory_bytes`, budgeting
/// for all in-memory copies used during embedding and re-encoding.
pub fn check_sample_budget(sample_count: usize, limits: &Limits) -> Result<(), WhisperError> {
    let max_samples = limits.max_pcm_samples();
    if sample_count > max_samples {
        let estimated_bytes = sample_count.saturating_mul(PCM_BYTES_PER_SAMPLE_BUDGET);
        return Err(WhisperError::InvalidInput(format!(
            "audio has {sample_count} samples (estimated ~{estimated_bytes} bytes in memory), exceeding configured limit of {} bytes ({max_samples} samples)",
            limits.max_audio_memory_bytes
        )));
    }
    Ok(())
}

/// Inspect PCM samples for large runs of digital silence (`0`).
///
/// Returns a warning string if either:
/// - any contiguous run has at least 4,096 zero samples, or
/// - zero samples belonging to runs of at least 1,024 samples exceed 5% of the stream.
pub fn detect_digital_silence_warning(samples: &[i32]) -> Option<String> {
    if samples.is_empty() {
        return None;
    }

    let mut current_run: usize = 0;
    let mut max_run: usize = 0;
    let mut medium_run_zeros: usize = 0;

    for &s in samples {
        if s == 0 {
            current_run = current_run.saturating_add(1);
            if current_run > max_run {
                max_run = current_run;
            }
        } else {
            if current_run >= SILENCE_MEDIUM_RUN_THRESHOLD {
                medium_run_zeros = medium_run_zeros.saturating_add(current_run);
            }
            current_run = 0;
        }
    }
    if current_run >= SILENCE_MEDIUM_RUN_THRESHOLD {
        medium_run_zeros = medium_run_zeros.saturating_add(current_run);
    }

    let ratio_exceeded = medium_run_zeros.saturating_mul(100)
        > samples
            .len()
            .saturating_mul(SILENCE_RATIO_PERCENT_THRESHOLD);

    if max_run >= SILENCE_LONG_RUN_THRESHOLD || ratio_exceeded {
        let pct = medium_run_zeros.saturating_mul(100) / samples.len();
        Some(format!(
            "cover audio contains large runs of digital silence (longest run: {max_run} samples, ~{pct}% in silent runs); LSB changes in silence are easily detectable"
        ))
    } else {
        None
    }
}

fn signed_pcm_bounds(bits_per_sample: u16) -> (i32, i32) {
    let bits = u32::from(bits_per_sample.clamp(2, 32));
    if bits == 32 {
        (i32::MIN, i32::MAX)
    } else {
        let half = 1i32 << (bits - 1);
        (-half, half - 1)
    }
}

/// Embed an encrypted envelope into a cloned copy of `samples` using ±1 LSB matching.
pub fn embed_pcm_samples(
    samples: &[i32],
    payload: &[u8],
    passphrase: &Passphrase,
    kdf: &KdfParams,
    max_payload_bytes: usize,
    bits_per_sample: u16,
) -> Result<Vec<i32>, WhisperError> {
    let raw_bytes = samples.len() / 8;
    let required_bytes =
        payload
            .len()
            .checked_add(ENVELOPE_OVERHEAD)
            .ok_or(WhisperError::PayloadTooLarge {
                payload_len: payload.len(),
                max_len: max_payload_bytes,
            })?;
    if required_bytes > raw_bytes {
        return Err(WhisperError::InsufficientCapacity {
            required: required_bytes,
            available: raw_bytes,
        });
    }

    let scatter_slots_usize =
        samples
            .len()
            .checked_sub(SALT_BITS)
            .ok_or(WhisperError::InsufficientCapacity {
                required: required_bytes,
                available: raw_bytes,
            })?;
    let scatter_slots = u32::try_from(scatter_slots_usize).map_err(|_| {
        WhisperError::InvalidInput("audio has more than u32::MAX embeddable samples".to_owned())
    })?;
    let offset = u32::try_from(SALT_BITS).map_err(|_| WhisperError::CryptoFailure)?;

    let (envelope, keys) = seal_with_keys(passphrase, payload, max_payload_bytes, kdf)?;
    let (min_val, max_val) = signed_pcm_bounds(bits_per_sample);

    let mut coin_seed = [0u8; 32];
    SysRng
        .try_fill_bytes(&mut coin_seed)
        .map_err(|_| WhisperError::CryptoFailure)?;
    let mut coin_rng = ChaCha20Rng::from_seed(coin_seed);

    let mut out = samples.to_vec();

    // Fixed-position 16-byte salt (slots 0..128)
    for (slot, bit) in bytes_to_bits(&envelope.salt).enumerate() {
        let sample = out
            .get_mut(slot)
            .ok_or_else(|| WhisperError::InvalidInput("PCM slot out of bounds".to_owned()))?;
        let coin = (coin_rng.next_u32() & 1) != 0;
        *sample = lsb_match_i32(*sample, bit, min_val, max_val, coin);
    }

    let body_len = ENCRYPTED_HEADER_LEN
        .checked_add(envelope.encrypted_payload.len())
        .ok_or(WhisperError::CryptoFailure)?;
    let body_bits_count = body_len.checked_mul(8).ok_or(WhisperError::CryptoFailure)?;

    let mut scatter = ScatterIter::new(offset, scatter_slots, body_bits_count, keys.scatter_rng());
    let body_bits =
        bytes_to_bits(&envelope.encrypted_header).chain(bytes_to_bits(&envelope.encrypted_payload));
    for bit in body_bits {
        let slot = scatter.next().ok_or(WhisperError::InsufficientCapacity {
            required: required_bytes,
            available: raw_bytes,
        })?;
        let sample = out
            .get_mut(slot)
            .ok_or_else(|| WhisperError::InvalidInput("PCM slot out of bounds".to_owned()))?;
        let coin = (coin_rng.next_u32() & 1) != 0;
        *sample = lsb_match_i32(*sample, bit, min_val, max_val, coin);
    }

    Ok(out)
}

/// Two-phase extraction from interleaved signed integer PCM samples.
pub fn extract_pcm_samples(
    samples: &[i32],
    passphrase: &Passphrase,
    kdf: &KdfParams,
    max_payload_bytes: usize,
) -> Result<Zeroizing<Vec<u8>>, WhisperError> {
    if samples.len() < ENVELOPE_OVERHEAD * 8 {
        return Err(WhisperError::ExtractionFailed);
    }

    let raw_bytes = samples.len() / 8;
    let usable_bytes = CapacityInfo::usable_from_raw(raw_bytes);
    let scatter_slots_usize = samples
        .len()
        .checked_sub(SALT_BITS)
        .ok_or(WhisperError::ExtractionFailed)?;
    let scatter_slots =
        u32::try_from(scatter_slots_usize).map_err(|_| WhisperError::ExtractionFailed)?;
    let offset = u32::try_from(SALT_BITS).map_err(|_| WhisperError::ExtractionFailed)?;

    // Phase 1: fixed-position salt
    let mut salt_bits = [0u8; SALT_BITS];
    for (slot, out_bit) in salt_bits.iter_mut().enumerate() {
        let s = *samples.get(slot).ok_or(WhisperError::ExtractionFailed)?;
        *out_bit = (s & 1) as u8;
    }
    let salt_vec = bits_to_bytes(&salt_bits).map_err(|_| WhisperError::ExtractionFailed)?;
    let salt: [u8; SALT_LEN] = salt_vec
        .try_into()
        .map_err(|_| WhisperError::ExtractionFailed)?;

    let keys = derive_keys(passphrase, &salt, kdf)?;

    // Phase 2: encrypted header via key-seeded permutation
    let header_bits_len = ENCRYPTED_HEADER_LEN * 8;
    let mut scatter = ScatterIter::new(offset, scatter_slots, header_bits_len, keys.scatter_rng());

    let mut header_bits = [0u8; ENCRYPTED_HEADER_LEN * 8];
    for out_bit in &mut header_bits {
        let slot = scatter.next().ok_or(WhisperError::ExtractionFailed)?;
        let s = *samples.get(slot).ok_or(WhisperError::ExtractionFailed)?;
        *out_bit = (s & 1) as u8;
    }
    let header_vec = bits_to_bytes(&header_bits).map_err(|_| WhisperError::ExtractionFailed)?;
    let encrypted_header: [u8; ENCRYPTED_HEADER_LEN] = header_vec
        .try_into()
        .map_err(|_| WhisperError::ExtractionFailed)?;

    let header = decrypt_header(
        &keys,
        &salt,
        &encrypted_header,
        usable_bytes,
        max_payload_bytes,
    )?;

    // Phase 3: remaining encrypted payload + GCM tag
    let ct_len = header
        .payload_len
        .checked_add(TAG_LEN)
        .ok_or(WhisperError::ExtractionFailed)?;
    let ct_bits_len = ct_len
        .checked_mul(8)
        .ok_or(WhisperError::ExtractionFailed)?;

    let mut ct_bits = Vec::with_capacity(ct_bits_len);
    for _ in 0..ct_bits_len {
        let slot = scatter.next().ok_or(WhisperError::ExtractionFailed)?;
        let s = *samples.get(slot).ok_or(WhisperError::ExtractionFailed)?;
        ct_bits.push((s & 1) as u8);
    }
    let encrypted_payload = bits_to_bytes(&ct_bits).map_err(|_| WhisperError::ExtractionFailed)?;

    decrypt_payload(
        &keys,
        &salt,
        &encrypted_header,
        &encrypted_payload,
        header.payload_len,
    )
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]
mod tests {
    use super::*;

    #[test]
    fn silence_detector_flags_long_zero_runs() {
        let silent = vec![0i32; 5_000];
        assert!(detect_digital_silence_warning(&silent).is_some());

        let active: Vec<i32> = (0..5_000).map(|i| (i * 37 % 1000) - 500).collect();
        assert!(detect_digital_silence_warning(&active).is_none());
    }

    #[test]
    fn check_sample_budget_rejects_excess() {
        let limits = Limits {
            max_audio_memory_bytes: 120,
            ..Limits::default()
        };
        assert!(check_sample_budget(10, &limits).is_ok());
        assert!(matches!(
            check_sample_budget(11, &limits),
            Err(WhisperError::InvalidInput(_))
        ));
    }
}
