use std::collections::HashMap;

use rand_chacha::ChaCha20Rng;
use rand_chacha::rand_core::Rng as _;

use crate::crypto::SALT_LEN;
use crate::error::WhisperError;

/// Number of fixed prefix bit slots used to store the random salt.
pub const SALT_BITS: usize = SALT_LEN * 8;

/// Unbiased uniform integer in `0..bound` using fixed-width `u32` rejection sampling.
///
/// This algorithm is pinned explicitly (instead of relying on `rand`'s distribution
/// helpers) so that permutation indices remain identical across platforms, pointer
/// widths, and minor crate updates.
///
/// Precondition: `bound > 0`.
#[inline]
fn sample_u32_below(rng: &mut ChaCha20Rng, bound: u32) -> u32 {
    if bound <= 1 {
        return 0;
    }
    let threshold = bound.wrapping_neg() % bound;
    loop {
        let r = rng.next_u32();
        if r >= threshold {
            return r % bound;
        }
    }
}

enum ScatterBackend {
    Sparse { swaps: HashMap<u32, u32> },
    Dense { pool: Vec<u32> },
}

/// Deterministic, collision-free Fisher-Yates permutation iterator over
/// `offset..(offset + total_slots)`.
///
/// Automatically selects a sparse `HashMap`-backed Fisher-Yates shuffle when
/// only a small fraction of slots are requested, or a dense `Vec<u32>` when
/// `expected_bits` is at least 25% of `total_slots`. Both backends execute the
/// exact same `u32` random draws and produce the exact same sequence.
pub struct ScatterIter {
    offset: u32,
    total_slots: u32,
    cursor: u32,
    rng: ChaCha20Rng,
    backend: ScatterBackend,
}

impl ScatterIter {
    /// Create a new permutation iterator over `offset..(offset + total_slots)`.
    ///
    /// `expected_bits` hints how many indices will be consumed so the iterator
    /// can pick the sparse or dense backend for best memory/CPU efficiency.
    pub fn new(offset: u32, total_slots: u32, expected_bits: usize, rng: ChaCha20Rng) -> Self {
        let use_dense = expected_bits.saturating_mul(4) >= total_slots as usize;
        let backend = if use_dense {
            ScatterBackend::Dense {
                pool: (0..total_slots).collect(),
            }
        } else {
            ScatterBackend::Sparse {
                swaps: HashMap::with_capacity(expected_bits.min(total_slots as usize)),
            }
        };

        Self {
            offset,
            total_slots,
            cursor: 0,
            rng,
            backend,
        }
    }

    #[cfg(test)]
    pub(crate) fn new_sparse(offset: u32, total_slots: u32, rng: ChaCha20Rng) -> Self {
        Self {
            offset,
            total_slots,
            cursor: 0,
            rng,
            backend: ScatterBackend::Sparse {
                swaps: HashMap::new(),
            },
        }
    }

    #[cfg(test)]
    pub(crate) fn new_dense(offset: u32, total_slots: u32, rng: ChaCha20Rng) -> Self {
        Self {
            offset,
            total_slots,
            cursor: 0,
            rng,
            backend: ScatterBackend::Dense {
                pool: (0..total_slots).collect(),
            },
        }
    }
}

impl Iterator for ScatterIter {
    type Item = usize;

    fn next(&mut self) -> Option<Self::Item> {
        if self.cursor >= self.total_slots {
            return None;
        }

        let i = self.cursor;
        let remaining = self.total_slots.checked_sub(i)?;
        let delta = sample_u32_below(&mut self.rng, remaining);
        let j = i.checked_add(delta)?;
        self.cursor = i.checked_add(1)?;

        let picked = match &mut self.backend {
            ScatterBackend::Sparse { swaps } => {
                let val_i = swaps.remove(&i).unwrap_or(i);
                if j == i {
                    val_i
                } else {
                    swaps.insert(j, val_i).unwrap_or(j)
                }
            }
            ScatterBackend::Dense { pool } => {
                let i_idx = usize::try_from(i).ok()?;
                let j_idx = usize::try_from(j).ok()?;
                if i_idx >= pool.len() || j_idx >= pool.len() {
                    return None;
                }
                pool.swap(i_idx, j_idx);
                *pool.get(i_idx)?
            }
        };

        let absolute = self.offset.checked_add(picked)?;
        usize::try_from(absolute).ok()
    }
}

/// Expand bytes into individual bits (MSB-first within each byte).
pub fn bytes_to_bits(bytes: &[u8]) -> impl Iterator<Item = u8> + '_ {
    bytes
        .iter()
        .flat_map(|&b| (0u8..8u8).rev().map(move |shift| (b >> shift) & 1))
}

/// Pack MSB-first bits (each masked to its LSB) into bytes.
pub fn bits_to_bytes(bits: &[u8]) -> Result<Vec<u8>, WhisperError> {
    if !bits.len().is_multiple_of(8) {
        return Err(WhisperError::InvalidInput(
            "bit buffer length must be a multiple of 8".to_owned(),
        ));
    }

    let mut out = Vec::with_capacity(bits.len() / 8);
    for chunk in bits.as_chunks::<8>().0 {
        let mut byte = 0u8;
        for &bit in chunk {
            byte = (byte << 1) | (bit & 1);
        }
        out.push(byte);
    }
    Ok(out)
}

/// LSB matching (±1) for unsigned 8-bit samples.
///
/// When `(val & 1) != (bit & 1)`, randomly adds or subtracts 1 (clamped at
/// `0` and `255`), avoiding the Pairs-of-Values artifacts created by simple
/// LSB replacement. Extraction still reads only bit 0.
#[inline]
pub fn lsb_match_u8(val: u8, bit: u8, coin: bool) -> u8 {
    if (val & 1) == (bit & 1) {
        val
    } else if val == 0 {
        1
    } else if val == u8::MAX {
        u8::MAX - 1
    } else if coin {
        val + 1
    } else {
        val - 1
    }
}

/// LSB matching (±1) for unsigned 16-bit samples.
#[inline]
pub fn lsb_match_u16(val: u16, bit: u8, coin: bool) -> u16 {
    if (val & 1) == u16::from(bit & 1) {
        val
    } else if val == 0 {
        1
    } else if val == u16::MAX {
        u16::MAX - 1
    } else if coin {
        val + 1
    } else {
        val - 1
    }
}

/// LSB matching (±1) for signed integer PCM samples clamped to `min_val..=max_val`.
#[inline]
pub fn lsb_match_i32(val: i32, bit: u8, min_val: i32, max_val: i32, coin: bool) -> i32 {
    if (val & 1) == i32::from(bit & 1) {
        val
    } else if val <= min_val {
        val.saturating_add(1)
    } else if val >= max_val {
        val.saturating_sub(1)
    } else if coin {
        val.saturating_add(1)
    } else {
        val.saturating_sub(1)
    }
}

/// Emit a warning if payload + overhead exceeds 5% of raw carrier capacity.
pub fn fill_ratio_warning(required_bytes: usize, raw_bytes: usize) -> Option<String> {
    if raw_bytes > 0 && required_bytes.saturating_mul(20) > raw_bytes {
        let pct = required_bytes.saturating_mul(100) / raw_bytes;
        Some(format!(
            "fill ratio is ~{pct}% of capacity (> 5%); larger payloads are significantly easier for steganalysis tools to detect"
        ))
    } else {
        None
    }
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]
mod tests {
    use super::*;
    use rand_chacha::rand_core::SeedableRng;
    use std::collections::HashSet;

    #[test]
    fn sparse_and_dense_produce_identical_sequences() {
        for total_slots in [0u32, 1, 2, 10, 64, 128, 500, 1024] {
            for seed_byte in [0x00u8, 0x42, 0xFF] {
                let seed = [seed_byte; 32];
                let sparse: Vec<usize> =
                    ScatterIter::new_sparse(128, total_slots, ChaCha20Rng::from_seed(seed))
                        .collect();
                let dense: Vec<usize> =
                    ScatterIter::new_dense(128, total_slots, ChaCha20Rng::from_seed(seed))
                        .collect();
                assert_eq!(
                    sparse, dense,
                    "mismatch for total_slots={total_slots}, seed_byte={seed_byte:#x}"
                );
            }
        }
    }

    #[test]
    fn scatter_iter_yields_all_unique_indices_in_range() {
        let total = 256u32;
        let offset = 128u32;
        let rng = ChaCha20Rng::from_seed([0x77; 32]);
        let indices: Vec<usize> = ScatterIter::new(offset, total, 256, rng).collect();
        assert_eq!(indices.len(), total as usize);

        let unique: HashSet<usize> = indices.iter().copied().collect();
        assert_eq!(unique.len(), total as usize);
        for idx in indices {
            assert!((offset as usize..(offset + total) as usize).contains(&idx));
        }
    }

    #[test]
    fn golden_permutation_vector_sparse() {
        let seed: [u8; 32] = [
            0x00, 0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07, 0x08, 0x09, 0x0a, 0x0b, 0x0c, 0x0d,
            0x0e, 0x0f, 0x10, 0x11, 0x12, 0x13, 0x14, 0x15, 0x16, 0x17, 0x18, 0x19, 0x1a, 0x1b,
            0x1c, 0x1d, 0x1e, 0x1f,
        ];
        let first_16_sparse: Vec<usize> =
            ScatterIter::new(128, 10_000, 16, ChaCha20Rng::from_seed(seed))
                .take(16)
                .collect();
        let first_16_dense: Vec<usize> =
            ScatterIter::new_dense(128, 10_000, ChaCha20Rng::from_seed(seed))
                .take(16)
                .collect();
        assert_eq!(first_16_sparse, first_16_dense);
        assert_eq!(
            first_16_sparse,
            vec![
                5001, 2099, 3393, 2070, 1466, 1668, 3400, 614, 8995, 8991, 3619, 2814, 6317, 7361,
                9778, 8808
            ]
        );
    }

    #[test]
    fn bits_bytes_round_trip() {
        let data = [0xDE, 0xAD, 0xBE, 0xEF, 0x00, 0xFF, 0x5A];
        let bits: Vec<u8> = bytes_to_bits(&data).collect();
        assert_eq!(bits.len(), data.len() * 8);
        let recovered = bits_to_bytes(&bits).unwrap();
        assert_eq!(recovered, data);
    }

    #[test]
    fn bits_to_bytes_rejects_non_multiple_of_8() {
        assert!(bits_to_bytes(&[0, 1, 0]).is_err());
    }
}
