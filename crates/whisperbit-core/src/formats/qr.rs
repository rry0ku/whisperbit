//! QR code Reed-Solomon codeword steganography (ISO/IEC 18004, Versions 1..=40).
//!
//! Alters at most `m = (ec_per_block / 2) / 2` error-correction codewords at the
//! tail of each Reed-Solomon block (a 50% safety margin of each block's byte
//! correction capacity `t = ec_per_block / 2`), keeping all finder patterns,
//! timing patterns, alignment patterns, dark modules, and format/version info
//! untouched.
//!
//! **Limitations & detection:**
//! - The `rqrr` re-scan check performed on every `embed` validates the **lossless
//!   PNG output only** — it does **not** guarantee camera or print scan robustness
//!   (where `m = t / 4` would leave a larger margin).
//! - Detection is straightforward: recomputing the expected Reed-Solomon EC
//!   codewords from the decoded data and comparing against the raw EC codewords
//!   flags any QR code containing modified EC bytes.

use std::io::Cursor;

use image::codecs::png::PngEncoder;
use image::{DynamicImage, ImageEncoder, ImageReader, Limits as ImageLimits};
use rqrr::{BitGrid, MetaData, PreparedImage};
use zeroize::Zeroizing;

use crate::carrier::{CapacityInfo, Carrier, EmbedOutput, Format};
use crate::crypto::{ENVELOPE_OVERHEAD, KdfParams, Passphrase, open, seal};
use crate::error::WhisperError;
use crate::formats::qr_tables::VERSION_TABLE;
use crate::limits::Limits;

const QUIET_ZONE_MODULES: u32 = 4;
const MODULE_SCALE_PX: u32 = 4;

fn gf256_mul(mut a: u8, mut b: u8) -> u8 {
    let mut prod = 0u8;
    for _ in 0..8 {
        if (b & 1) != 0 {
            prod ^= a;
        }
        let hi = (a & 0x80) != 0;
        a <<= 1;
        if hi {
            a ^= 0x1D; // primitive poly x^8 + x^4 + x^3 + x^2 + 1 (0x11D)
        }
        b >>= 1;
    }
    prod
}

fn gf256_pow2(exp: usize) -> u8 {
    let mut r = 1u8;
    for _ in 0..exp {
        r = gf256_mul(r, 2);
    }
    r
}

/// Evaluate Reed-Solomon syndromes `S_k = poly(2^k)` for `k = 0..ec_per_block`.
fn has_nonzero_rs_syndrome(block: &[u8], ec_per_block: usize) -> bool {
    for k in 0..ec_per_block {
        let alpha = gf256_pow2(k);
        let mut acc = 0u8;
        for &coeff in block {
            acc = gf256_mul(acc, alpha) ^ coeff;
        }
        if acc != 0 {
            return true;
        }
    }
    false
}

fn mask_bit(mask: u16, y: usize, x: usize) -> bool {
    match mask {
        0 => (y + x).is_multiple_of(2),
        1 => y.is_multiple_of(2),
        2 => x.is_multiple_of(3),
        3 => (y + x).is_multiple_of(3),
        4 => ((y / 2) + (x / 3)).is_multiple_of(2),
        5 => ((y * x) % 2 + (y * x) % 3) == 0,
        6 => ((y * x) % 2 + (y * x) % 3).is_multiple_of(2),
        7 => ((y * x) % 3 + (y + x) % 2).is_multiple_of(2),
        _ => false,
    }
}

/// Exact ISO/IEC 18004 reserved/function module predicate (`(row, col)` = `(y, x)`).
pub fn is_function_module(version: usize, y: usize, x: usize) -> bool {
    let Some(ver) = VERSION_TABLE.get(version) else {
        return true;
    };
    let size = version * 4 + 17;

    // Finder + separator + format info: top-left, bottom-left, top-right
    if y < 9 && x < 9 {
        return true;
    }
    if y + 8 >= size && x < 9 {
        return true;
    }
    if y < 9 && x + 8 >= size {
        return true;
    }

    // Timing patterns
    if y == 6 || x == 6 {
        return true;
    }

    // Version info blocks (version >= 7)
    if version >= 7 && ((y < 6 && x + 11 >= size) || (y + 11 >= size && x < 6)) {
        return true;
    }

    // Alignment patterns (skip the 3 corners overlapping finder patterns)
    let mut ai = None;
    let mut aj = None;
    let mut len = 0usize;
    for (idx, &pattern) in ver.apat.iter().take_while(|&&p| p != 0).enumerate() {
        len = idx;
        if pattern.abs_diff(y) < 3 {
            ai = Some(idx);
        }
        if pattern.abs_diff(x) < 3 {
            aj = Some(idx);
        }
    }

    matches!(
        (ai, aj),
        (Some(ry), Some(rx)) if (ry == len && rx == len) || (ry > 0 && ry < len) || (rx > 0 && rx < len)
    )
}

/// Generate the exact ISO/IEC 18004 zigzag bit coordinate stream as `(y, x)` pairs,
/// matching `rqrr`'s `read_data` order (right-to-left 2-column strips, skipping
/// column 6, alternating upward/downward, skipping function modules).
fn codeword_bit_coords(version: usize) -> Vec<(usize, usize)> {
    let size = version * 4 + 17;
    let mut coords = Vec::with_capacity(size * size);
    let mut col = size;
    let mut upward = true;

    while col >= 2 {
        let mut x_right = col - 1;
        if x_right == 6 {
            x_right = 5;
        }
        if x_right == 0 {
            break;
        }
        let x_left = x_right - 1;

        for step in 0..size {
            let y = if upward { size - 1 - step } else { step };
            for x in [x_right, x_left] {
                if !is_function_module(version, y, x) {
                    coords.push((y, x));
                }
            }
        }

        upward = !upward;
        col = x_left;
    }

    coords
}

/// Computed RS block geometry and target EC codeword stream indices for a QR code.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct RsLayout {
    /// Total RS blocks (`Group 1 + Group 2`).
    total_blocks: usize,
    /// Number of EC codewords per block.
    ec_per_block: usize,
    /// Index in the interleaved codeword stream where EC codewords begin.
    ecc_offset: usize,
    /// Maximum altered codewords per RS block (`t / 2`, where `t = ec_per_block / 2`).
    budget_per_block: usize,
}

impl RsLayout {
    fn from_meta(version: usize, ecc_level: u16) -> Result<Self, WhisperError> {
        if !(1..=40).contains(&version) || ecc_level >= 4 {
            return Err(WhisperError::InvalidInput(
                "unsupported QR version or EC level".to_owned(),
            ));
        }
        let ver = &VERSION_TABLE[version];
        let sb = &ver.ecc[usize::from(ecc_level)];
        let ec_per_block = sb
            .bs
            .checked_sub(sb.dw)
            .ok_or(WhisperError::CryptoFailure)?;
        let g1_total = sb
            .bs
            .checked_mul(sb.ns)
            .ok_or(WhisperError::CryptoFailure)?;
        let lb_count = ver
            .data_bytes
            .checked_sub(g1_total)
            .ok_or(WhisperError::CryptoFailure)?
            / (sb.bs + 1);
        let total_blocks = sb
            .ns
            .checked_add(lb_count)
            .ok_or(WhisperError::CryptoFailure)?;
        let ecc_offset = sb
            .dw
            .checked_mul(total_blocks)
            .and_then(|v| v.checked_add(lb_count))
            .ok_or(WhisperError::CryptoFailure)?;

        let t = ec_per_block / 2;
        let budget_per_block = t / 2; // 50% safety margin

        Ok(Self {
            total_blocks,
            ec_per_block,
            ecc_offset,
            budget_per_block,
        })
    }

    fn raw_capacity_bytes(&self) -> usize {
        self.budget_per_block.saturating_mul(self.total_blocks)
    }

    /// Return the interleaved codeword stream indices of the last `m` EC codewords
    /// in each RS block (ISO/IEC 18004: data interleaved first, then EC interleaved).
    fn target_ec_indices(&self) -> Vec<usize> {
        let mut out = Vec::with_capacity(self.raw_capacity_bytes());
        let start_j = self.ec_per_block.saturating_sub(self.budget_per_block);
        for j in start_j..self.ec_per_block {
            for b in 0..self.total_blocks {
                out.push(self.ecc_offset + j * self.total_blocks + b);
            }
        }
        out
    }
}

/// Render a `size × size` boolean module matrix (`true` = dark) into a grayscale PNG.
fn render_matrix_png(size: usize, modules: &[bool]) -> Result<Vec<u8>, WhisperError> {
    let total_mod = u32::try_from(size)
        .map_err(|_| WhisperError::InvalidInput("QR size overflow".to_owned()))?
        .checked_add(QUIET_ZONE_MODULES * 2)
        .ok_or_else(|| WhisperError::InvalidInput("QR size overflow".to_owned()))?;
    let img_px = total_mod
        .checked_mul(MODULE_SCALE_PX)
        .ok_or_else(|| WhisperError::InvalidInput("QR render size overflow".to_owned()))?;

    let mut pixels = vec![255u8; (img_px as usize) * (img_px as usize)];
    for y in 0..size {
        for x in 0..size {
            if modules[y * size + x] {
                let px_y0 = (y as u32 + QUIET_ZONE_MODULES) * MODULE_SCALE_PX;
                let px_x0 = (x as u32 + QUIET_ZONE_MODULES) * MODULE_SCALE_PX;
                for dy in 0..MODULE_SCALE_PX {
                    let row_off = ((px_y0 + dy) as usize) * (img_px as usize);
                    for dx in 0..MODULE_SCALE_PX {
                        pixels[row_off + (px_x0 + dx) as usize] = 0;
                    }
                }
            }
        }
    }

    let mut out = Vec::new();
    let encoder = PngEncoder::new(&mut out);
    encoder
        .write_image(&pixels, img_px, img_px, image::ExtendedColorType::L8)
        .map_err(|e| WhisperError::InvalidInput(format!("QR PNG encode failed: {e}")))?;
    Ok(out)
}

/// Decode a single QR code from an image byte slice and return `(meta, public_text, size, modules)`.
fn scan_qr_image(
    bytes: &[u8],
    limits: &Limits,
) -> Result<(MetaData, String, usize, Vec<bool>), WhisperError> {
    let mut reader = ImageReader::new(Cursor::new(bytes))
        .with_guessed_format()
        .map_err(|e| WhisperError::InvalidInput(format!("failed to read QR image: {e}")))?;
    let mut img_limits = ImageLimits::default();
    img_limits.max_image_width = Some(limits.max_image_width);
    img_limits.max_image_height = Some(limits.max_image_height);
    img_limits.max_alloc = Some(limits.max_image_decode_alloc_bytes);
    reader.limits(img_limits);

    let dyn_img: DynamicImage = reader
        .decode()
        .map_err(|e| WhisperError::InvalidInput(format!("failed to decode QR image: {e}")))?;
    let luma = dyn_img.to_luma8();

    let mut prepared = PreparedImage::prepare(luma);
    let grids = prepared.detect_grids();
    let Some(grid) = grids.into_iter().next() else {
        return Err(WhisperError::InvalidInput(
            "no QR code detected in image".to_owned(),
        ));
    };

    let (meta, content) = grid
        .decode()
        .map_err(|e| WhisperError::InvalidInput(format!("QR code failed to decode: {e:?}")))?;

    let version = meta.version.0;
    if !(1..=40).contains(&version) {
        return Err(WhisperError::InvalidInput(format!(
            "unsupported QR version {version}"
        )));
    }
    let size = version * 4 + 17;
    let grid_img = &grid.grid;
    if grid_img.size() != size {
        return Err(WhisperError::InvalidInput(
            "detected QR grid size does not match version".to_owned(),
        ));
    }

    let mut modules = vec![false; size * size];
    for y in 0..size {
        for x in 0..size {
            modules[y * size + x] = grid_img.bit(y, x);
        }
    }

    Ok((meta, content, size, modules))
}

/// QR code steganographic carrier perturbing EC-tail codewords within RS limits.
pub struct QrCarrier {
    meta: MetaData,
    public_content: String,
    size: usize,
    modules: Vec<bool>,
    layout: RsLayout,
    kdf: KdfParams,
    limits: Limits,
}

impl QrCarrier {
    /// Decode a QR code from a PNG/BMP image using production KDF and default limits.
    pub fn from_bytes(bytes: &[u8]) -> Result<Self, WhisperError> {
        Self::from_bytes_with_limits(bytes, Limits::default())
    }

    /// Decode a QR code from a PNG/BMP image using production KDF and custom [`Limits`].
    pub fn from_bytes_with_limits(bytes: &[u8], limits: Limits) -> Result<Self, WhisperError> {
        Self::from_bytes_with_config(bytes, KdfParams::default(), limits)
    }

    /// Decode a QR code from a PNG/BMP image with custom KDF and limits (for tests/fuzzing).
    #[doc(hidden)]
    pub fn from_bytes_with_config(
        bytes: &[u8],
        kdf: KdfParams,
        limits: Limits,
    ) -> Result<Self, WhisperError> {
        let (meta, public_content, size, modules) = scan_qr_image(bytes, &limits)?;
        let layout = RsLayout::from_meta(meta.version.0, meta.ecc_level)?;
        Ok(Self {
            meta,
            public_content,
            size,
            modules,
            layout,
            kdf,
            limits,
        })
    }

    /// Public text decoded from the QR code.
    pub fn public_content(&self) -> &str {
        &self.public_content
    }

    /// Raw `size × size` module matrix (`true` = dark).
    pub fn modules(&self) -> &[bool] {
        &self.modules
    }

    /// Module width/height (`4 * version + 17`).
    pub fn size(&self) -> usize {
        self.size
    }

    /// Decoded QR metadata (version, ecc_level, mask).
    pub fn meta(&self) -> &MetaData {
        &self.meta
    }

    /// Maximum altered EC codewords per RS block under the 50% safety margin.
    pub fn budget_per_block(&self) -> usize {
        self.layout.budget_per_block
    }

    /// Count `(blocks_with_nonzero_syndrome, total_blocks)` across every RS block
    /// using GF(256) with primitive polynomial `0x11D` (ISO/IEC 18004).
    pub(crate) fn rs_syndrome_stats(&self) -> (usize, usize) {
        let version = self.meta.version.0;
        let ver = &VERSION_TABLE[version];
        let sb = &ver.ecc[usize::from(self.meta.ecc_level)];
        let coords = codeword_bit_coords(version);

        // Read all raw unmasked codewords from the module matrix
        let total_cw = ver.data_bytes;
        let mut ds = vec![0u8; total_cw];
        for (cw_idx, out_byte) in ds.iter_mut().enumerate() {
            let mut b = 0u8;
            for bit_pos in 0..8usize {
                if let Some(&(y, x)) = coords.get(cw_idx * 8 + bit_pos) {
                    let unmasked = self.modules[y * self.size + x] ^ mask_bit(self.meta.mask, y, x);
                    b = (b << 1) | u8::from(unmasked);
                }
            }
            *out_byte = b;
        }

        let bc = self.layout.total_blocks;
        let ec_per_block = self.layout.ec_per_block;
        let ecc_offset = self.layout.ecc_offset;

        let mut bad_blocks = 0usize;
        for i in 0..bc {
            let is_long = i >= sb.ns;
            let dw = if is_long { sb.dw + 1 } else { sb.dw };
            let mut block = Vec::with_capacity(dw + ec_per_block);
            for j in 0..sb.dw {
                block.push(ds[j * bc + i]);
            }
            if is_long {
                block.push(ds[sb.dw * bc + (i - sb.ns)]);
            }
            for j in 0..ec_per_block {
                block.push(ds[ecc_offset + j * bc + i]);
            }
            if has_nonzero_rs_syndrome(&block, ec_per_block) {
                bad_blocks += 1;
            }
        }

        (bad_blocks, bc)
    }
}

impl Carrier for QrCarrier {
    fn format(&self) -> Format {
        Format::Qr
    }

    fn capacity(&self) -> Result<CapacityInfo, WhisperError> {
        let raw_bytes = self.layout.raw_capacity_bytes();
        let usable_bytes = CapacityInfo::usable_from_raw(raw_bytes);
        Ok(CapacityInfo {
            format: Format::Qr,
            raw_bytes,
            usable_bytes,
        })
    }

    fn embed(&self, payload: &[u8], passphrase: &Passphrase) -> Result<EmbedOutput, WhisperError> {
        let raw_bytes = self.layout.raw_capacity_bytes();
        let required =
            payload
                .len()
                .checked_add(ENVELOPE_OVERHEAD)
                .ok_or(WhisperError::PayloadTooLarge {
                    payload_len: payload.len(),
                    max_len: self.limits.max_payload_bytes,
                })?;
        if required > raw_bytes {
            return Err(WhisperError::InsufficientCapacity {
                required,
                available: raw_bytes,
            });
        }

        let env = seal(
            passphrase,
            payload,
            self.limits.max_payload_bytes,
            &self.kdf,
        )?;
        let env_bytes = env.to_bytes();

        let coords = codeword_bit_coords(self.meta.version.0);
        let targets = self.layout.target_ec_indices();
        let mut modified = self.modules.clone();

        for (&byte, &cw_idx) in env_bytes.iter().zip(targets.iter()) {
            let bit_base = cw_idx.checked_mul(8).ok_or(WhisperError::CryptoFailure)?;
            for bit_pos in 0..8usize {
                let &(y, x) = coords
                    .get(bit_base + bit_pos)
                    .ok_or(WhisperError::InvalidInput(
                        "QR codeword coordinate out of bounds".to_owned(),
                    ))?;
                let data_bit = ((byte >> (7 - bit_pos)) & 1) == 1;
                let masked = data_bit ^ mask_bit(self.meta.mask, y, x);
                modified[y * self.size + x] = masked;
            }
        }

        let png_bytes = render_matrix_png(self.size, &modified)?;

        // Mandatory scan verification on lossless rendered PNG
        let (ver_meta, ver_content, _, _) = scan_qr_image(&png_bytes, &self.limits)?;
        if ver_content != self.public_content
            || ver_meta.version != self.meta.version
            || ver_meta.ecc_level != self.meta.ecc_level
            || ver_meta.mask != self.meta.mask
        {
            return Err(WhisperError::InvalidInput(
                "modified QR code failed rqrr scan verification".to_owned(),
            ));
        }

        Ok(EmbedOutput {
            bytes: png_bytes,
            warnings: vec![
                "rqrr verification validates lossless PNG scanning only, not camera/print robustness (consider m=t/4 for physical codes)".to_owned(),
                "recomputing expected Reed-Solomon EC codewords from the decoded data trivially detects non-standard EC bytes".to_owned(),
            ],
        })
    }

    fn extract(&self, passphrase: &Passphrase) -> Result<Zeroizing<Vec<u8>>, WhisperError> {
        let raw_bytes = self.layout.raw_capacity_bytes();
        if raw_bytes < ENVELOPE_OVERHEAD {
            return Err(WhisperError::ExtractionFailed);
        }

        let coords = codeword_bit_coords(self.meta.version.0);
        let targets = self.layout.target_ec_indices();
        let mut raw_env = Vec::with_capacity(targets.len());

        for &cw_idx in &targets {
            let bit_base = cw_idx
                .checked_mul(8)
                .ok_or(WhisperError::ExtractionFailed)?;
            let mut byte = 0u8;
            for bit_pos in 0..8usize {
                let &(y, x) = coords
                    .get(bit_base + bit_pos)
                    .ok_or(WhisperError::ExtractionFailed)?;
                let unmasked = self.modules[y * self.size + x] ^ mask_bit(self.meta.mask, y, x);
                byte = (byte << 1) | u8::from(unmasked);
            }
            raw_env.push(byte);
        }

        open(
            passphrase,
            &raw_env,
            self.limits.max_payload_bytes,
            &self.kdf,
        )
    }
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]
mod tests {
    use super::*;
    use qrcode::{Color, EcLevel, QrCode, Version};

    fn test_kdf() -> KdfParams {
        KdfParams::fast_for_testing()
    }

    fn generate_qr_png(text: &[u8], version: i16, ec: EcLevel) -> Vec<u8> {
        let code = QrCode::with_version(text, Version::Normal(version), ec).unwrap();
        let size = code.width();
        let colors = code.to_colors();
        let modules: Vec<bool> = colors.into_iter().map(|c| c == Color::Dark).collect();
        render_matrix_png(size, &modules).unwrap()
    }

    #[test]
    fn round_trip_versions_and_function_patterns_unchanged() {
        let kdf = test_kdf();
        let pass = Passphrase::new("qr-secret".to_owned());
        let public = b"https://example.com/whisperbit-demo";

        for (version, ec, payload) in [
            (10i16, EcLevel::H, b"hi" as &[u8]),
            (15i16, EcLevel::H, b"hidden inside QR RS EC tail!"),
            (20i16, EcLevel::Q, b"version 20 Q test payload"),
        ] {
            let cover = generate_qr_png(public, version, ec);
            let carrier =
                QrCarrier::from_bytes_with_config(&cover, kdf, Limits::default()).unwrap();
            let orig_modules = carrier.modules().to_vec();
            let size = carrier.size();

            // Clean QR returns ExtractionFailed
            assert!(matches!(
                carrier.extract(&pass),
                Err(WhisperError::ExtractionFailed)
            ));

            let stego = carrier.embed(payload, &pass).unwrap();
            assert!(!stego.warnings.is_empty());

            let out =
                QrCarrier::from_bytes_with_config(&stego.bytes, kdf, Limits::default()).unwrap();
            assert_eq!(out.public_content().as_bytes(), public);
            assert_eq!(out.size(), size);

            // Assert every function pattern (finders, separators, timing, alignment,
            // format info, version info) is 100% identical before and after embedding.
            for y in 0..size {
                for x in 0..size {
                    if is_function_module(version as usize, y, x) {
                        assert_eq!(
                            orig_modules[y * size + x],
                            out.modules()[y * size + x],
                            "function module ({y},{x}) changed on v{version}"
                        );
                    }
                }
            }

            // Extract secret payload
            let recovered = out.extract(&pass).unwrap();
            assert_eq!(recovered.as_slice(), payload);

            // Wrong passphrase returns ExtractionFailed
            assert!(matches!(
                out.extract(&Passphrase::new("wrong".to_owned())),
                Err(WhisperError::ExtractionFailed)
            ));
        }
    }

    #[test]
    fn too_small_qr_and_corrupted_inputs() {
        let kdf = test_kdf();
        let pass = Passphrase::new("ok".to_owned());
        let small = generate_qr_png(b"tiny", 2, EcLevel::H);
        let carrier = QrCarrier::from_bytes_with_config(&small, kdf, Limits::default()).unwrap();
        assert_eq!(carrier.capacity().unwrap().usable_bytes, 0);
        assert!(matches!(
            carrier.embed(b"x", &pass),
            Err(WhisperError::InsufficientCapacity { .. })
        ));

        // Non-QR and garbage bytes
        for bad in [&b""[..], &b"not an image"[..]] {
            assert!(QrCarrier::from_bytes_with_config(bad, kdf, Limits::default()).is_err());
        }
    }
}
