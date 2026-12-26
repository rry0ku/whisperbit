//! Syndrome-Trellis Codes (STCs) for distortion-minimizing steganography.
//!
//! Implements the classic rate-`1/2` binary STC (`h = 7`, `w = 2`) from
//! Filler, Judas & Fridrich (2011), *Minimizing Additive Distortion in
//! Steganography Using Syndrome-Trellis Codes*, IEEE TIFS.
//!
//! Given a cover bit vector `x` of length `>= 2 * m`, per-bit embedding costs
//! `rho`, and a message bit vector `m` of length `m`, [`stc_embed`] runs the
//! exact Viterbi forward pass over `2^h = 128` trellis states to find a stego
//! vector `y` satisfying `H * y = m (mod 2)` with minimum additive distortion
//! `sum_{i: x_i != y_i} rho_i`.

use crate::error::WhisperError;

/// Constraint height `h` of the parity-check submatrix (`2^h = 128` states).
pub const STC_H: usize = 7;

/// Expansion factor `w`: each message bit consumes `w` cover bits.
pub const STC_W: usize = 2;

/// Number of trellis states (`1 << STC_H`).
const NUM_STATES: usize = 1 << STC_H;

/// Mask keeping the lower `STC_H` state bits.
const STATE_MASK: usize = NUM_STATES - 1;

/// Submatrix columns `H_hat` for `h = 7, w = 2` (Filler, Judas & Fridrich 2011).
pub const STC_H_HAT: [usize; STC_W] = [71, 109];

/// Embed `message_bits` into `cover_bits` minimizing additive `costs`.
///
/// Requires `cover_bits.len() == costs.len()` and `cover_bits.len() >= message_bits.len() * STC_W`.
/// Returns a vector of length `message_bits.len() * STC_W` containing the stego bits `y`.
pub fn stc_embed(
    cover_bits: &[u8],
    costs: &[f64],
    message_bits: &[u8],
) -> Result<Vec<u8>, WhisperError> {
    let m_len = message_bits.len();
    let n_len = m_len
        .checked_mul(STC_W)
        .ok_or(WhisperError::CryptoFailure)?;
    if cover_bits.len() < n_len || costs.len() < n_len {
        return Err(WhisperError::InsufficientCapacity {
            required: n_len,
            available: cover_bits.len().min(costs.len()),
        });
    }

    // Track minimum cumulative cost per state and backtracking decisions.
    let mut prev_cost = vec![f64::INFINITY; NUM_STATES];
    let mut curr_cost = vec![f64::INFINITY; NUM_STATES];
    prev_cost[0] = 0.0;

    // For each column t in 0..n_len, store whether choosing bit 1 gave the best path into state s,
    // and whether we shifted out state MSB on row transitions.
    let mut path_bit = vec![0u8; n_len * NUM_STATES];
    let mut path_prev = vec![0u8; n_len * NUM_STATES];

    let mut col_idx = 0usize;
    for &msg_bit_raw in message_bits {
        let msg_bit = msg_bit_raw & 1;

        for (w_idx, &h_col) in STC_H_HAT.iter().enumerate() {
            let x_i = cover_bits[col_idx] & 1;
            let rho_i = if costs[col_idx].is_finite() && costs[col_idx] >= 0.0 {
                costs[col_idx]
            } else {
                0.0
            };

            curr_cost.fill(f64::INFINITY);
            let row_base = col_idx * NUM_STATES;

            for (s, &base_c) in prev_cost.iter().enumerate() {
                if !base_c.is_finite() {
                    continue;
                }
                // Option 0: y_i = 0
                let c0 = base_c + if x_i != 0 { rho_i } else { 0.0 };
                let s0 = s;
                if c0 < curr_cost[s0] {
                    curr_cost[s0] = c0;
                    path_bit[row_base + s0] = 0;
                    path_prev[row_base + s0] = s as u8;
                }
                // Option 1: y_i = 1
                let c1 = base_c + if x_i != 1 { rho_i } else { 0.0 };
                let s1 = s ^ h_col;
                if c1 < curr_cost[s1] {
                    curr_cost[s1] = c1;
                    path_bit[row_base + s1] = 1;
                    path_prev[row_base + s1] = s as u8;
                }
            }

            std::mem::swap(&mut prev_cost, &mut curr_cost);

            // After the last column of a message-bit block, constrain LSB == msg_bit and shift right.
            if w_idx + 1 == STC_W {
                curr_cost.fill(f64::INFINITY);
                for (s, &c) in prev_cost.iter().enumerate() {
                    if (s & 1) == usize::from(msg_bit) && c < curr_cost[s >> 1] {
                        curr_cost[s >> 1] = c;
                    }
                }
                std::mem::swap(&mut prev_cost, &mut curr_cost);
            }

            col_idx += 1;
        }
    }

    // Pick minimum-cost final state.
    let mut best_state = 0usize;
    let mut best_cost = f64::INFINITY;
    for (s, &c) in prev_cost.iter().enumerate() {
        if c < best_cost {
            best_cost = c;
            best_state = s;
        }
    }
    if !best_cost.is_finite() {
        return Err(WhisperError::CryptoFailure);
    }

    // Backtrack from final state to recover stego bits y.
    let mut stego = vec![0u8; n_len];
    let mut state = best_state;
    let mut t = n_len;
    for msg_idx in (0..m_len).rev() {
        let msg_bit = usize::from(message_bits[msg_idx] & 1);
        state = ((state << 1) | msg_bit) & STATE_MASK;
        for _ in (0..STC_W).rev() {
            t -= 1;
            let row_base = t * NUM_STATES;
            let b = path_bit[row_base + state];
            stego[t] = b;
            state = usize::from(path_prev[row_base + state]);
        }
    }

    Ok(stego)
}

/// Extract `message_len` bits from `stego_bits` by computing `m = H * y (mod 2)`.
pub fn stc_extract(stego_bits: &[u8], message_len: usize) -> Result<Vec<u8>, WhisperError> {
    let n_len = message_len
        .checked_mul(STC_W)
        .ok_or(WhisperError::ExtractionFailed)?;
    if stego_bits.len() < n_len {
        return Err(WhisperError::ExtractionFailed);
    }

    let mut message = Vec::with_capacity(message_len);
    let mut state = 0usize;
    let mut col_idx = 0usize;
    for _ in 0..message_len {
        for &h_col in &STC_H_HAT {
            if (stego_bits[col_idx] & 1) != 0 {
                state ^= h_col;
            }
            col_idx += 1;
        }
        message.push((state & 1) as u8);
        state >>= 1;
    }

    Ok(message)
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]
mod tests {
    use super::*;

    #[test]
    fn stc_round_trip_various_lengths() {
        for m_len in [1usize, 7, 32, 168, 256] {
            let n_len = m_len * STC_W;
            let cover: Vec<u8> = (0..n_len).map(|i| ((i * 7 + 3) % 2) as u8).collect();
            let costs: Vec<f64> = (0..n_len).map(|i| 1.0 + (i % 5) as f64).collect();
            let msg: Vec<u8> = (0..m_len).map(|i| ((i * 11 + 1) % 2) as u8).collect();

            let stego = stc_embed(&cover, &costs, &msg).unwrap();
            assert_eq!(stego.len(), n_len);
            let extracted = stc_extract(&stego, m_len).unwrap();
            assert_eq!(extracted, msg, "STC mismatch at m_len={m_len}");
        }
    }

    #[test]
    fn stc_avoids_high_cost_wet_pixels() {
        let m_len = 32;
        let n_len = m_len * STC_W;
        let cover = vec![0u8; n_len];
        let mut costs = vec![1.0f64; n_len];
        // Make even columns very expensive ("wet")
        for i in (0..n_len).step_by(2) {
            costs[i] = 1_000.0;
        }
        let msg: Vec<u8> = (0..m_len).map(|i| (i % 2) as u8).collect();

        let stego = stc_embed(&cover, &costs, &msg).unwrap();
        assert_eq!(stc_extract(&stego, m_len).unwrap(), msg);

        let wet_flips: usize = (0..n_len)
            .step_by(2)
            .filter(|&i| stego[i] != cover[i])
            .count();
        let dry_flips: usize = (1..n_len)
            .step_by(2)
            .filter(|&i| stego[i] != cover[i])
            .count();
        assert!(
            wet_flips < dry_flips,
            "expected STC to prefer low-cost bits (wet={wet_flips}, dry={dry_flips})"
        );
    }
}
