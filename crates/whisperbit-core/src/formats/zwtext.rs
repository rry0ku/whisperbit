//! Zero-width Unicode steganography using `U+200B`, `U+200C`, and `U+200D`.
//!
//! Encoding:
//! - Uses a big-int-style radix-256 <-> radix-3 conversion in 32-byte blocks
//!   (`162` trits per 32-byte block, since $3^{162} > 2^{256}$), achieving
//!   ~99.7% of theoretical base-3 efficiency without external bigint crates.
//! - Salt (`16` bytes -> `81` trits) is placed at evenly-spaced deterministic
//!   slot indices across the cover.
//! - Encrypted header (`21` bytes -> `106` trits) and encrypted payload are
//!   placed into the remaining slots using key-seeded [`ScatterIter`].
//!
//! Coexistence:
//! - Splits cover text on UAX #29 extended grapheme cluster boundaries so
//!   combining marks and ZWJ emoji (e.g., `👨‍👩‍👧‍👦`) are never broken.
//! - Existing zero-width characters inside *embeddable* gaps are rejected on
//!   `embed` with [`WhisperError::InvalidInput`], while ZWJ emoji and joining
//!   scripts are skipped and preserved untouched.
//!
//! **Steganalysis caveat:** Zero-width steganalysis is trivial — any script
//! that counts Unicode `Cf` format characters or `U+200B`/`U+200C`/`U+200D`
//! detects this carrier immediately. This format is for capacity and format
//! demonstrations, not evading inspection.

use unicode_segmentation::UnicodeSegmentation;
use zeroize::Zeroizing;

use crate::carrier::{CapacityInfo, Carrier, EmbedOutput, Format};
use crate::crypto::{
    ENCRYPTED_HEADER_LEN, KdfParams, Passphrase, SALT_LEN, TAG_LEN, decrypt_header,
    decrypt_payload, derive_keys, seal_with_keys,
};
use crate::error::WhisperError;
use crate::limits::Limits;
use crate::lsb::ScatterIter;

pub const ZW_SPACE: char = '\u{200B}'; // trit 0
pub const ZW_NON_JOINER: char = '\u{200C}'; // trit 1
pub const ZW_JOINER: char = '\u{200D}'; // trit 2

const BLOCK_BYTES: usize = 32;
const BLOCK_TRITS: usize = 162;

/// Exact minimum number of base-3 trits required to represent `n` bytes (`0..=32`).
/// Satisfies `3^TRITS_FOR_BYTES[n] >= 2^(8*n)` and `3^(TRITS_FOR_BYTES[n]-1) < 2^(8*n)`.
const TRITS_FOR_BYTES: [usize; 33] = [
    0, 6, 11, 16, 21, 26, 31, 36, 41, 46, 51, 56, 61, 66, 71, 76, 81, 86, 91, 96, 101, 106, 112,
    117, 122, 127, 132, 137, 142, 147, 152, 157, 162,
];

/// Fixed trit count for the 16-byte salt (`3^81 > 2^128`).
pub const SALT_TRITS: usize = TRITS_FOR_BYTES[SALT_LEN];

/// Fixed trit count for the 21-byte encrypted header (`3^106 > 2^168`).
pub const HEADER_TRITS: usize = TRITS_FOR_BYTES[ENCRYPTED_HEADER_LEN];

/// Fixed trit count for the 16-byte GCM tag (when payload is empty).
const EMPTY_PAYLOAD_CT_TRITS: usize = TRITS_FOR_BYTES[TAG_LEN];

/// Minimum total slots needed to hold salt + encrypted header + empty payload tag.
pub const MIN_ZW_SLOTS: usize = SALT_TRITS + HEADER_TRITS + EMPTY_PAYLOAD_CT_TRITS;

fn trit_to_char(trit: u8) -> Result<char, WhisperError> {
    match trit {
        0 => Ok(ZW_SPACE),
        1 => Ok(ZW_NON_JOINER),
        2 => Ok(ZW_JOINER),
        _ => Err(WhisperError::CryptoFailure),
    }
}

fn char_to_trit(ch: char) -> Option<u8> {
    match ch {
        ZW_SPACE => Some(0),
        ZW_NON_JOINER => Some(1),
        ZW_JOINER => Some(2),
        _ => None,
    }
}

fn is_zw(ch: char) -> bool {
    matches!(ch, ZW_SPACE | ZW_NON_JOINER | ZW_JOINER)
}

/// Detect whether `bytes` looks like a valid UTF-8 plain-text carrier.
///
/// Called by `open_carrier` **after** binary magic-byte checks (PNG, BMP, WAV, FLAC).
pub fn detect_zwtext(bytes: &[u8]) -> bool {
    if bytes.is_empty() {
        return false;
    }
    let Ok(s) = std::str::from_utf8(bytes) else {
        return false;
    };
    !s.chars()
        .any(|c| c == '\0' || (c.is_ascii_control() && !matches!(c, '\t' | '\n' | '\r')))
}

/// Minimum number of trits required to encode `byte_len` bytes using 32-byte blocks.
pub fn trits_for_bytes(byte_len: usize) -> usize {
    let full_blocks = byte_len / BLOCK_BYTES;
    let rem = byte_len % BLOCK_BYTES;
    full_blocks
        .saturating_mul(BLOCK_TRITS)
        .saturating_add(TRITS_FOR_BYTES[rem])
}

/// Convert a single block (`<= 32` bytes) to `num_trits` MSB-first base-3 trits.
fn bytes_to_trits_block(bytes: &[u8], num_trits: usize) -> Vec<u8> {
    let mut num = bytes.to_vec();
    let mut trits = vec![0u8; num_trits];

    for out in trits.iter_mut().rev() {
        let mut rem: u16 = 0;
        for b in &mut num {
            let cur = (rem << 8) | u16::from(*b);
            *b = (cur / 3) as u8;
            rem = cur % 3;
        }
        *out = rem as u8;
    }

    trits
}

/// Convert `trits` (MSB-first base-3) back into exactly `num_bytes` big-endian bytes.
/// Returns `ExtractionFailed` on any invalid trit (`>= 3`) or overflow past `256^num_bytes`.
fn trits_to_bytes_block(trits: &[u8], num_bytes: usize) -> Result<Vec<u8>, WhisperError> {
    let mut out = vec![0u8; num_bytes];

    for &t in trits {
        if t >= 3 {
            return Err(WhisperError::ExtractionFailed);
        }
        let mut carry = u16::from(t);
        for b in out.iter_mut().rev() {
            let cur = u16::from(*b) * 3 + carry;
            *b = (cur & 0xFF) as u8;
            carry = cur >> 8;
        }
        if carry != 0 {
            return Err(WhisperError::ExtractionFailed);
        }
    }

    Ok(out)
}

/// Encode an arbitrary byte slice into base-3 trits using 32-byte blocks.
pub fn encode_bytes_to_trits(bytes: &[u8]) -> Vec<u8> {
    let total = trits_for_bytes(bytes.len());
    let mut out = Vec::with_capacity(total);
    for chunk in bytes.chunks(BLOCK_BYTES) {
        let t_len = TRITS_FOR_BYTES[chunk.len()];
        out.extend_from_slice(&bytes_to_trits_block(chunk, t_len));
    }
    out
}

/// Decode base-3 trits into exactly `expected_bytes` bytes using 32-byte blocks.
pub fn decode_trits_to_bytes(trits: &[u8], expected_bytes: usize) -> Result<Vec<u8>, WhisperError> {
    let expected_trits = trits_for_bytes(expected_bytes);
    if trits.len() != expected_trits {
        return Err(WhisperError::ExtractionFailed);
    }

    let mut out = Vec::with_capacity(expected_bytes);
    let mut t_pos = 0usize;
    let mut remaining = expected_bytes;

    while remaining > 0 {
        let b_len = remaining.min(BLOCK_BYTES);
        let t_len = TRITS_FOR_BYTES[b_len];
        let slice = trits
            .get(t_pos..t_pos.saturating_add(t_len))
            .ok_or(WhisperError::ExtractionFailed)?;
        let decoded = trits_to_bytes_block(slice, b_len)?;
        out.extend_from_slice(&decoded);
        t_pos = t_pos.saturating_add(t_len);
        remaining -= b_len;
    }

    Ok(out)
}

/// Approximate maximum raw bytes (before 53-byte overhead) that fit in `total_slots` trits.
fn max_raw_bytes_for_slots(total_slots: usize) -> usize {
    if total_slots < MIN_ZW_SLOTS {
        return SALT_LEN
            .saturating_add(ENCRYPTED_HEADER_LEN)
            .min(total_slots / 6);
    }
    let usable = max_payload_bytes_for_slots(total_slots);
    usable.saturating_add(SALT_LEN + ENCRYPTED_HEADER_LEN + TAG_LEN)
}

/// Exact maximum plaintext payload byte count that fits in `total_slots` trits.
fn max_payload_bytes_for_slots(total_slots: usize) -> usize {
    let Some(body_slots) = total_slots.checked_sub(SALT_TRITS + HEADER_TRITS) else {
        return 0;
    };
    if body_slots < EMPTY_PAYLOAD_CT_TRITS {
        return 0;
    }
    let full_blocks = body_slots / BLOCK_TRITS;
    let rem_trits = body_slots % BLOCK_TRITS;
    let rem_bytes = TRITS_FOR_BYTES
        .iter()
        .rposition(|&t| t <= rem_trits)
        .unwrap_or(0);
    let max_ct_bytes = full_blocks
        .saturating_mul(BLOCK_BYTES)
        .saturating_add(rem_bytes);
    max_ct_bytes.saturating_sub(TAG_LEN)
}

/// Return `true` if `g` is safe to use as an endpoint of an embeddable gap.
///
/// Skips whitespace, control chars, emoji/pictographs, ZW-bearing clusters (such
/// as ZWJ emoji `👨‍👩‍👧‍👦`), and Arabic/Syriac/Indic scripts where inserting
/// `U+200C`/`U+200D` could change visual shaping.
fn is_safe_base_cluster(g: &str) -> bool {
    if g.is_empty() {
        return false;
    }
    let mut chars = g.chars();
    let Some(first) = chars.next() else {
        return false;
    };
    if !is_safe_base_char(first) {
        return false;
    }
    for c in chars {
        if c.is_whitespace() || c.is_control() || is_zw(c) {
            return false;
        }
        // Reject emoji modifiers / variation selectors / regional indicators
        let cp = c as u32;
        if (0xFE00..=0xFE0F).contains(&cp)
            || (0x1F3FB..=0x1F3FF).contains(&cp)
            || (0xE0100..=0xE01EF).contains(&cp)
        {
            return false;
        }
    }
    true
}

fn is_safe_base_char(c: char) -> bool {
    if c.is_whitespace() || c.is_control() || is_zw(c) {
        return false;
    }
    let cp = c as u32;
    // Allow printable ASCII, Latin, Greek, Cyrillic, general punctuation, CJK, etc.
    // Skip Arabic/Syriac/Thaana (joining scripts), Indic blocks (virama/ZWJ shaping),
    // and common emoji/pictograph ranges.
    !((0x0600..=0x077F).contains(&cp)
        || (0x08A0..=0x08FF).contains(&cp)
        || (0x0900..=0x0DFF).contains(&cp)
        || (0x2000..=0x206F).contains(&cp)
        || (0x2190..=0x27BF).contains(&cp)
        || (0xFE00..=0xFE0F).contains(&cp)
        || (0x1F000..=0x1FAFF).contains(&cp))
}

/// Evenly-spaced deterministic slot indices for the 81-trit salt.
fn salt_slot_indices(num_slots: usize) -> [usize; SALT_TRITS] {
    let mut indices = [0usize; SALT_TRITS];
    for (k, out) in indices.iter_mut().enumerate() {
        *out = k.saturating_mul(num_slots) / SALT_TRITS;
    }
    indices
}

/// Map `num_slots` into `(salt_indices, scatter_pool)` where `scatter_pool`
/// contains every slot index not reserved for the salt, in ascending order.
fn partition_slots(num_slots: usize) -> ([usize; SALT_TRITS], Vec<usize>) {
    let salt_idx = salt_slot_indices(num_slots);
    let mut is_salt = vec![false; num_slots];
    for &s in &salt_idx {
        if let Some(flag) = is_salt.get_mut(s) {
            *flag = true;
        }
    }
    let scatter_pool: Vec<usize> = is_salt
        .iter()
        .enumerate()
        .filter_map(|(i, &used)| if !used { Some(i) } else { None })
        .collect();
    (salt_idx, scatter_pool)
}

/// Parsed representation of text separating immutable base segments from
/// embeddable inter-cluster gaps.
struct ParsedText {
    /// Text fragments rendered verbatim. There are `slots.len() + 1` or more
    /// segments; each slot sits immediately after `segments[slot.after_seg]`.
    segments: Vec<String>,
    /// `(segment_index_after_which_to_insert, existing_trit_if_any)`.
    slots: Vec<(usize, Option<u8>)>,
}

fn parse_text_slots(text: &str) -> ParsedText {
    // Raw grapheme clusters with trailing single ZW (U+200C/U+200D) peeled off
    // when it sits on an otherwise-safe base cluster.
    let mut pieces: Vec<(String, bool, Option<u8>)> = Vec::new(); // (text, is_safe_base, standalone_zw)

    for g in text.graphemes(true) {
        if g.chars().count() == 1
            && let Some(ch) = g.chars().next()
            && let Some(t) = char_to_trit(ch)
        {
            pieces.push((String::new(), false, Some(t)));
            continue;
        }

        // Check if g ends with a single U+200C or U+200D attached to a safe base cluster
        if let Some(last) = g.chars().last()
            && matches!(last, ZW_NON_JOINER | ZW_JOINER)
        {
            let prefix = &g[..g.len() - last.len_utf8()];
            if is_safe_base_cluster(prefix) {
                pieces.push((prefix.to_owned(), true, None));
                pieces.push((String::new(), false, char_to_trit(last)));
                continue;
            }
        }

        let safe = is_safe_base_cluster(g);
        pieces.push((g.to_owned(), safe, None));
    }

    let mut segments: Vec<String> = Vec::new();
    let mut slots: Vec<(usize, Option<u8>)> = Vec::new();

    let mut i = 0usize;
    while i < pieces.len() {
        let (ref text_part, is_safe, standalone_zw) = pieces[i];
        if standalone_zw.is_some() {
            // Unattached ZW outside an embeddable gap — preserve verbatim!
            let ch = standalone_zw.and_then(|t| trit_to_char(t).ok());
            if let Some(c) = ch {
                if let Some(last) = segments.last_mut() {
                    last.push(c);
                } else {
                    segments.push(c.to_string());
                }
            }
            i += 1;
            continue;
        }

        segments.push(text_part.clone());
        let seg_idx = segments.len() - 1;

        if is_safe {
            // Case A: next piece is directly another safe base cluster -> empty slot
            if let Some(&(_, true, None)) = pieces.get(i + 1) {
                slots.push((seg_idx, None));
                i += 1;
                continue;
            }
            // Case B: next piece is a single ZW char followed by a safe base cluster -> occupied slot
            if let Some(&(_, false, Some(trit))) = pieces.get(i + 1)
                && let Some(&(_, true, None)) = pieces.get(i + 2)
            {
                slots.push((seg_idx, Some(trit)));
                i += 2;
                continue;
            }
        }

        i += 1;
    }

    ParsedText { segments, slots }
}

/// Zero-width Unicode text carrier using `U+200B`, `U+200C`, and `U+200D`.
///
/// **Warning:** Zero-width steganalysis is trivial — any script counting Unicode
/// `Cf` format characters flags embedded text immediately. Do not rely on this
/// format to evade inspection.
pub struct ZeroWidthTextCarrier {
    text: String,
    kdf: KdfParams,
    limits: Limits,
}

impl ZeroWidthTextCarrier {
    /// Parse and validate a UTF-8 plain-text carrier using production KDF and default limits.
    pub fn from_bytes(bytes: &[u8]) -> Result<Self, WhisperError> {
        Self::from_bytes_with_config(bytes, KdfParams::default(), Limits::default())
    }

    /// Parse and validate a UTF-8 plain-text carrier with custom limits.
    pub fn from_bytes_with_limits(bytes: &[u8], limits: Limits) -> Result<Self, WhisperError> {
        Self::from_bytes_with_config(bytes, KdfParams::default(), limits)
    }

    /// Parse and validate a UTF-8 plain-text carrier with custom KDF and limits (for tests/fuzzing).
    #[doc(hidden)]
    pub fn from_bytes_with_config(
        bytes: &[u8],
        kdf: KdfParams,
        limits: Limits,
    ) -> Result<Self, WhisperError> {
        if bytes.len() > limits.max_text_bytes {
            return Err(WhisperError::InvalidInput(format!(
                "text carrier size ({} bytes) exceeds limit ({} bytes)",
                bytes.len(),
                limits.max_text_bytes
            )));
        }
        let text = std::str::from_utf8(bytes)
            .map_err(|_| WhisperError::InvalidInput("text carrier is not valid UTF-8".to_owned()))?
            .to_owned();
        if text.contains('\0') {
            return Err(WhisperError::InvalidInput(
                "text carrier contains NUL bytes".to_owned(),
            ));
        }

        Ok(Self { text, kdf, limits })
    }

    /// Count `(occupied_zw_gaps, total_embeddable_gaps)` for heuristic detection.
    pub(crate) fn count_gap_zw_chars(&self) -> (usize, usize) {
        let parsed = parse_text_slots(&self.text);
        let occupied = parsed.slots.iter().filter(|&&(_, t)| t.is_some()).count();
        (occupied, parsed.slots.len())
    }
}

impl Carrier for ZeroWidthTextCarrier {
    fn format(&self) -> Format {
        Format::ZeroWidthText
    }

    fn capacity(&self) -> Result<CapacityInfo, WhisperError> {
        let parsed = parse_text_slots(&self.text);
        let total_slots = parsed.slots.len();
        let usable_bytes = max_payload_bytes_for_slots(total_slots);
        let raw_bytes = max_raw_bytes_for_slots(total_slots);
        Ok(CapacityInfo {
            format: Format::ZeroWidthText,
            raw_bytes,
            usable_bytes,
        })
    }

    fn embed(&self, payload: &[u8], passphrase: &Passphrase) -> Result<EmbedOutput, WhisperError> {
        let parsed = parse_text_slots(&self.text);
        let total_slots = parsed.slots.len();

        // Reject existing zero-width characters ONLY inside embeddable gaps;
        // ZWJ emoji outside embeddable gaps are preserved untouched.
        if parsed.slots.iter().any(|&(_, existing)| existing.is_some()) {
            return Err(WhisperError::InvalidInput(
                "cover text already contains zero-width characters inside embeddable gaps"
                    .to_owned(),
            ));
        }

        let needed_trits = SALT_TRITS
            .saturating_add(HEADER_TRITS)
            .saturating_add(trits_for_bytes(payload.len().checked_add(TAG_LEN).ok_or(
                WhisperError::PayloadTooLarge {
                    payload_len: payload.len(),
                    max_len: self.limits.max_payload_bytes,
                },
            )?));

        if needed_trits > total_slots {
            return Err(WhisperError::InsufficientCapacity {
                required: payload.len().saturating_add(53),
                available: max_raw_bytes_for_slots(total_slots),
            });
        }

        let (envelope, keys) = seal_with_keys(
            passphrase,
            payload,
            self.limits.max_payload_bytes,
            &self.kdf,
        )?;

        let salt_trits = encode_bytes_to_trits(&envelope.salt);
        let header_trits = encode_bytes_to_trits(&envelope.encrypted_header);
        let payload_trits = encode_bytes_to_trits(&envelope.encrypted_payload);

        let (salt_indices, scatter_pool) = partition_slots(total_slots);
        let scatter_len = u32::try_from(scatter_pool.len()).map_err(|_| {
            WhisperError::InvalidInput("text carrier has more than u32::MAX gaps".to_owned())
        })?;

        let mut assigned: Vec<Option<u8>> = vec![None; total_slots];
        for (&slot_idx, &trit) in salt_indices.iter().zip(salt_trits.iter()) {
            if let Some(cell) = assigned.get_mut(slot_idx) {
                *cell = Some(trit);
            }
        }

        let body_count = header_trits.len().saturating_add(payload_trits.len());
        let mut scatter = ScatterIter::new(0, scatter_len, body_count, keys.scatter_rng());
        for trit in header_trits.into_iter().chain(payload_trits) {
            let pool_idx = scatter.next().ok_or(WhisperError::InsufficientCapacity {
                required: payload.len().saturating_add(53),
                available: max_raw_bytes_for_slots(total_slots),
            })?;
            let &slot_idx = scatter_pool
                .get(pool_idx)
                .ok_or(WhisperError::CryptoFailure)?;
            if let Some(cell) = assigned.get_mut(slot_idx) {
                *cell = Some(trit);
            }
        }

        // Map segment index -> inserted char
        let mut insert_after: std::collections::HashMap<usize, char> =
            std::collections::HashMap::with_capacity(needed_trits);
        for (slot_pos, &(seg_idx, _)) in parsed.slots.iter().enumerate() {
            if let Some(Some(trit)) = assigned.get(slot_pos) {
                insert_after.insert(seg_idx, trit_to_char(*trit)?);
            }
        }

        let mut out = String::with_capacity(self.text.len().saturating_add(needed_trits * 3));
        for (seg_idx, seg) in parsed.segments.iter().enumerate() {
            out.push_str(seg);
            if let Some(&zw) = insert_after.get(&seg_idx) {
                out.push(zw);
            }
        }

        Ok(EmbedOutput {
            bytes: out.into_bytes(),
            warnings: vec![
                "zero-width steganalysis is trivial (counting U+200B/U+200C/U+200D detects this immediately); messaging platforms may also strip these characters".to_owned(),
            ],
        })
    }

    fn extract(&self, passphrase: &Passphrase) -> Result<Zeroizing<Vec<u8>>, WhisperError> {
        let parsed = parse_text_slots(&self.text);
        let total_slots = parsed.slots.len();
        if total_slots < MIN_ZW_SLOTS {
            return Err(WhisperError::ExtractionFailed);
        }

        let (salt_indices, scatter_pool) = partition_slots(total_slots);
        let scatter_len =
            u32::try_from(scatter_pool.len()).map_err(|_| WhisperError::ExtractionFailed)?;

        // Phase 1: read evenly-spaced salt trits
        let mut salt_trits = [0u8; SALT_TRITS];
        for (k, &slot_idx) in salt_indices.iter().enumerate() {
            let Some(&(_, Some(t))) = parsed.slots.get(slot_idx) else {
                return Err(WhisperError::ExtractionFailed);
            };
            salt_trits[k] = t;
        }
        let salt_vec = decode_trits_to_bytes(&salt_trits, SALT_LEN)?;
        let salt: [u8; SALT_LEN] = salt_vec
            .try_into()
            .map_err(|_| WhisperError::ExtractionFailed)?;

        let keys = derive_keys(passphrase, &salt, &self.kdf)?;

        // Phase 2: read scattered encrypted header trits
        let mut scatter = ScatterIter::new(0, scatter_len, HEADER_TRITS, keys.scatter_rng());
        let mut header_trits = [0u8; HEADER_TRITS];
        for out_t in &mut header_trits {
            let pool_idx = scatter.next().ok_or(WhisperError::ExtractionFailed)?;
            let &slot_idx = scatter_pool
                .get(pool_idx)
                .ok_or(WhisperError::ExtractionFailed)?;
            let Some(&(_, Some(t))) = parsed.slots.get(slot_idx) else {
                return Err(WhisperError::ExtractionFailed);
            };
            *out_t = t;
        }
        let header_vec = decode_trits_to_bytes(&header_trits, ENCRYPTED_HEADER_LEN)?;
        let encrypted_header: [u8; ENCRYPTED_HEADER_LEN] = header_vec
            .try_into()
            .map_err(|_| WhisperError::ExtractionFailed)?;

        let usable_bytes = max_payload_bytes_for_slots(total_slots);
        let header = decrypt_header(
            &keys,
            &salt,
            &encrypted_header,
            usable_bytes,
            self.limits.max_payload_bytes,
        )?;

        // Phase 3: read remaining scattered payload + GCM tag trits
        let ct_bytes = header
            .payload_len
            .checked_add(TAG_LEN)
            .ok_or(WhisperError::ExtractionFailed)?;
        let ct_trits_len = trits_for_bytes(ct_bytes);

        let mut ct_trits = Vec::with_capacity(ct_trits_len);
        for _ in 0..ct_trits_len {
            let pool_idx = scatter.next().ok_or(WhisperError::ExtractionFailed)?;
            let &slot_idx = scatter_pool
                .get(pool_idx)
                .ok_or(WhisperError::ExtractionFailed)?;
            let Some(&(_, Some(t))) = parsed.slots.get(slot_idx) else {
                return Err(WhisperError::ExtractionFailed);
            };
            ct_trits.push(t);
        }
        let encrypted_payload = decode_trits_to_bytes(&ct_trits, ct_bytes)?;

        decrypt_payload(
            &keys,
            &salt,
            &encrypted_header,
            &encrypted_payload,
            header.payload_len,
        )
    }
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]
mod tests {
    use super::*;

    fn test_kdf() -> KdfParams {
        KdfParams::fast_for_testing()
    }

    fn cover_text(len: usize) -> String {
        "The quick brown fox jumps over the lazy dog and explores steganography in plain text. "
            .repeat((len / 80) + 2)
    }

    #[test]
    fn trits_for_bytes_table_is_exact() {
        // Verify 3^k >= 256^n and 3^(k-1) < 256^n using simple Vec<u8> big-int arithmetic
        fn pow3_ge_pow256(k: usize, n: usize) -> bool {
            let mut v = vec![0u8; n + 2];
            if let Some(last) = v.last_mut() {
                *last = 1;
            }
            for _ in 0..k {
                let mut carry: u16 = 0;
                for b in v.iter_mut().rev() {
                    let cur = u16::from(*b) * 3 + carry;
                    *b = (cur & 0xFF) as u8;
                    carry = cur >> 8;
                }
            }
            // Value >= 256^n iff any byte at index <= 1 is non-zero
            v[0] != 0 || v[1] != 0
        }

        for (n, &k) in TRITS_FOR_BYTES.iter().enumerate().skip(1) {
            assert!(pow3_ge_pow256(k, n), "3^{k} < 256^{n}");
            assert!(!pow3_ge_pow256(k - 1, n), "3^{} >= 256^{n}", k - 1);
        }
    }

    #[test]
    fn radix3_round_trip_various_sizes() {
        for len in [0usize, 1, 2, 16, 21, 31, 32, 33, 64, 100] {
            let data: Vec<u8> = (0..len).map(|i| (i * 37 + 13) as u8).collect();
            let trits = encode_bytes_to_trits(&data);
            assert_eq!(trits.len(), trits_for_bytes(len));
            let decoded = decode_trits_to_bytes(&trits, len).unwrap();
            assert_eq!(decoded, data);
        }
    }

    #[test]
    fn round_trip_with_zwj_emoji_and_combining_marks() {
        let cover = format!("Family 👨‍👩‍👧‍👦 and cafe\u{0301} coder 👩‍💻! {}", cover_text(600));
        let kdf = test_kdf();
        let pass = Passphrase::new("zw-secret".to_owned());
        let payload = b"coexists with zwj emoji!";

        let carrier =
            ZeroWidthTextCarrier::from_bytes_with_config(cover.as_bytes(), kdf, Limits::default())
                .unwrap();
        let stego = carrier.embed(payload, &pass).unwrap();
        let stego_str = std::str::from_utf8(&stego.bytes).unwrap();

        // ZWJ emoji and combining marks remain intact (ZW chars may appear between `c`/`a`/`f`/`e\u{0301}`
        // but never inside the grapheme cluster `e\u{0301}`)
        assert!(stego_str.contains("👨‍👩‍👧‍👦"));
        assert!(stego_str.contains("👩‍💻"));
        assert!(stego_str.contains("e\u{0301}"));
        assert!(!stego.warnings.is_empty());

        let out_carrier =
            ZeroWidthTextCarrier::from_bytes_with_config(&stego.bytes, kdf, Limits::default())
                .unwrap();
        let recovered = out_carrier.extract(&pass).unwrap();
        assert_eq!(recovered.as_slice(), payload.as_slice());

        // Line-ending normalization (\n -> \r\n) preserves extraction
        let crlf = stego_str.replace('\n', "\r\n");
        let crlf_recovered =
            ZeroWidthTextCarrier::from_bytes_with_config(crlf.as_bytes(), kdf, Limits::default())
                .unwrap()
                .extract(&pass)
                .unwrap();
        assert_eq!(crlf_recovered.as_slice(), payload.as_slice());

        // Simulated sanitizer stripping U+200B breaks extraction cleanly
        let stripped = stego_str.replace(ZW_SPACE, "");
        let err = ZeroWidthTextCarrier::from_bytes_with_config(
            stripped.as_bytes(),
            kdf,
            Limits::default(),
        )
        .unwrap()
        .extract(&pass)
        .unwrap_err();
        assert!(matches!(err, WhisperError::ExtractionFailed));
    }

    #[test]
    fn embedded_zw_chars_are_spread_across_cover_not_sequential() {
        let cover = cover_text(1_200);
        let carrier = ZeroWidthTextCarrier::from_bytes_with_config(
            cover.as_bytes(),
            test_kdf(),
            Limits::default(),
        )
        .unwrap();
        let stego = carrier
            .embed(b"hi", &Passphrase::new("spread".to_owned()))
            .unwrap();
        let stego_str = std::str::from_utf8(&stego.bytes).unwrap();
        let parsed = parse_text_slots(stego_str);
        let occupied: Vec<usize> = parsed
            .slots
            .iter()
            .enumerate()
            .filter_map(|(idx, &(_, t))| t.map(|_| idx))
            .collect();
        assert!(!occupied.is_empty());
        // Should reach well into the second half of the cover text
        let max_idx = *occupied.iter().max().unwrap();
        assert!(
            max_idx > parsed.slots.len() / 2,
            "expected scattered slots past midpoint, got max_idx={max_idx} / {}",
            parsed.slots.len()
        );
    }

    #[test]
    fn rejects_existing_zw_in_embeddable_gap() {
        let cover = format!("hello{ZW_SPACE}world {}", cover_text(600));
        let carrier = ZeroWidthTextCarrier::from_bytes_with_config(
            cover.as_bytes(),
            test_kdf(),
            Limits::default(),
        )
        .unwrap();
        let err = carrier.embed(b"nope", &Passphrase::new("pw".to_owned()));
        assert!(matches!(err, Err(WhisperError::InvalidInput(_))));
    }

    #[test]
    fn wrong_pass_over_capacity_and_max_capacity() {
        let cover = cover_text(500);
        let kdf = test_kdf();
        let pass = Passphrase::new("ok".to_owned());
        let carrier =
            ZeroWidthTextCarrier::from_bytes_with_config(cover.as_bytes(), kdf, Limits::default())
                .unwrap();
        let cap = carrier.capacity().unwrap();
        assert!(cap.usable_bytes > 0);

        // Clean cover and wrong passphrase both return ExtractionFailed
        assert!(matches!(
            carrier.extract(&pass),
            Err(WhisperError::ExtractionFailed)
        ));

        let exact = vec![0x42; cap.usable_bytes];
        let stego = carrier.embed(&exact, &pass).unwrap();
        let out_carrier =
            ZeroWidthTextCarrier::from_bytes_with_config(&stego.bytes, kdf, Limits::default())
                .unwrap();
        assert_eq!(
            out_carrier.extract(&pass).unwrap().as_slice(),
            exact.as_slice()
        );
        assert!(matches!(
            out_carrier.extract(&Passphrase::new("wrong".to_owned())),
            Err(WhisperError::ExtractionFailed)
        ));

        assert!(matches!(
            carrier.embed(&vec![0x42; cap.usable_bytes + 1], &pass),
            Err(WhisperError::InsufficientCapacity { .. })
        ));
    }

    #[test]
    fn rejects_invalid_utf8_nul_and_oversized() {
        assert!(ZeroWidthTextCarrier::from_bytes(&[0xFF, 0xFE]).is_err());
        assert!(ZeroWidthTextCarrier::from_bytes(b"hello\0world").is_err());
        let tight = Limits {
            max_text_bytes: 10,
            ..Limits::default()
        };
        assert!(ZeroWidthTextCarrier::from_bytes_with_limits(b"0123456789a", tight).is_err());
    }
}
