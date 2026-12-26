//! Lossless WebP steganography via the RIFF `XMP ` chunk.
//!
//! Stores the encrypted envelope inside an `XMP ` metadata chunk without
//! re-compressing image frames (works on lossy `VP8 `, lossless `VP8L`, and
//! extended `VP8X` WebP files). For simple `VP8 ` or `VP8L` inputs, a
//! spec-compliant 10-byte `VP8X` chunk is synthesized with the XMP flag
//! (`0x04`) set so decoders recognize the extended container.
//!
//! Limitations & detection:
//! - Social media platforms, messaging apps, and re-encoders commonly strip
//!   WebP metadata chunks (`XMP `, `EXIF`, `ICCP`).
//! - High-entropy binary data in `XMP ` is easy to spot with any RIFF chunk
//!   inspector.

use zeroize::Zeroizing;

use crate::carrier::{CapacityInfo, Carrier, EmbedOutput, Format};
use crate::crypto::{ENVELOPE_OVERHEAD, KdfParams, Passphrase, open, seal};
use crate::error::WhisperError;
use crate::limits::Limits;

const RIFF_MAGIC: &[u8; 4] = b"RIFF";
const WEBP_MAGIC: &[u8; 4] = b"WEBP";
const CHUNK_VP8X: [u8; 4] = *b"VP8X";
const CHUNK_VP8: [u8; 4] = *b"VP8 ";
const CHUNK_VP8L: [u8; 4] = *b"VP8L";
const CHUNK_XMP: [u8; 4] = *b"XMP ";

const VP8X_FLAG_XMP: u8 = 0x04;
const VP8X_FLAG_ALPHA: u8 = 0x10;

/// Detect whether `bytes` starts with RIFF/WEBP magic bytes.
pub fn detect_webp(bytes: &[u8]) -> bool {
    bytes.len() >= 12 && &bytes[0..4] == RIFF_MAGIC && &bytes[8..12] == WEBP_MAGIC
}

#[derive(Debug, Clone)]
struct RiffChunk {
    id: [u8; 4],
    data: Vec<u8>,
}

#[derive(Debug)]
struct ParsedWebp {
    vp8x_data: Option<[u8; 10]>,
    preserved_chunks: Vec<RiffChunk>,
    xmp_bytes: Vec<u8>,
    xmp_count: usize,
}

fn write_u24_le(dst: &mut [u8], value: u32) {
    let b = value.to_le_bytes();
    dst[0] = b[0];
    dst[1] = b[1];
    dst[2] = b[2];
}

fn synthesize_vp8x_from_vp8(data: &[u8]) -> Result<[u8; 10], WhisperError> {
    // Keyframe header (3 bytes) + start code 9D 01 2A + width (2 bytes) + height (2 bytes)
    if data.len() < 10 || (data[0] & 0x01) != 0 || data[3..6] != [0x9D, 0x01, 0x2A] {
        return Err(WhisperError::InvalidInput(
            "invalid WebP VP8 bitstream header".to_owned(),
        ));
    }
    let width = u32::from(u16::from_le_bytes([data[6], data[7]]) & 0x3FFF);
    let height = u32::from(u16::from_le_bytes([data[8], data[9]]) & 0x3FFF);
    if width == 0 || height == 0 {
        return Err(WhisperError::InvalidInput(
            "WebP VP8 image has zero width or height".to_owned(),
        ));
    }
    let mut vp8x = [0u8; 10];
    vp8x[0] = VP8X_FLAG_XMP;
    write_u24_le(&mut vp8x[4..7], width - 1);
    write_u24_le(&mut vp8x[7..10], height - 1);
    Ok(vp8x)
}

fn synthesize_vp8x_from_vp8l(data: &[u8]) -> Result<[u8; 10], WhisperError> {
    // Signature 0x2F + 4 packed bytes (14-bit width-1, 14-bit height-1, 1-bit alpha)
    if data.len() < 5 || data[0] != 0x2F {
        return Err(WhisperError::InvalidInput(
            "invalid WebP VP8L bitstream header".to_owned(),
        ));
    }
    let bits = u32::from_le_bytes([data[1], data[2], data[3], data[4]]);
    let width_m1 = bits & 0x3FFF;
    let height_m1 = (bits >> 14) & 0x3FFF;
    let has_alpha = ((bits >> 28) & 1) != 0;
    let mut vp8x = [0u8; 10];
    vp8x[0] = VP8X_FLAG_XMP | if has_alpha { VP8X_FLAG_ALPHA } else { 0 };
    write_u24_le(&mut vp8x[4..7], width_m1);
    write_u24_le(&mut vp8x[7..10], height_m1);
    Ok(vp8x)
}

fn parse_webp(bytes: &[u8], max_bytes: usize) -> Result<ParsedWebp, WhisperError> {
    if bytes.len() > max_bytes {
        return Err(WhisperError::InvalidInput(format!(
            "WebP file size ({} bytes) exceeds limit ({max_bytes} bytes)",
            bytes.len()
        )));
    }
    if !detect_webp(bytes) {
        return Err(WhisperError::UnsupportedFormat);
    }

    let riff_size = u32::from_le_bytes([bytes[4], bytes[5], bytes[6], bytes[7]]);
    let expected_end = usize::try_from(riff_size)
        .ok()
        .and_then(|n| n.checked_add(8))
        .ok_or_else(|| WhisperError::InvalidInput("WebP RIFF size overflow".to_owned()))?;
    if expected_end > bytes.len() || expected_end < 12 {
        return Err(WhisperError::InvalidInput(
            "truncated WebP RIFF container".to_owned(),
        ));
    }

    let mut pos: usize = 12;
    let mut vp8x_data: Option<[u8; 10]> = None;
    let mut preserved_chunks = Vec::new();
    let mut xmp_bytes = Vec::new();
    let mut xmp_count = 0usize;

    while pos < expected_end {
        let hdr_end = pos
            .checked_add(8)
            .ok_or_else(|| WhisperError::InvalidInput("WebP chunk offset overflow".to_owned()))?;
        let Some(hdr) = bytes.get(pos..hdr_end) else {
            return Err(WhisperError::InvalidInput(
                "truncated WebP chunk header".to_owned(),
            ));
        };
        let id: [u8; 4] = [hdr[0], hdr[1], hdr[2], hdr[3]];
        let chunk_len = usize::try_from(u32::from_le_bytes([hdr[4], hdr[5], hdr[6], hdr[7]]))
            .map_err(|_| WhisperError::InvalidInput("WebP chunk size overflow".to_owned()))?;
        let data_end = hdr_end
            .checked_add(chunk_len)
            .ok_or_else(|| WhisperError::InvalidInput("WebP chunk end overflow".to_owned()))?;
        let padded_end = data_end
            .checked_add(chunk_len & 1)
            .ok_or_else(|| WhisperError::InvalidInput("WebP chunk pad overflow".to_owned()))?;
        if padded_end > expected_end {
            return Err(WhisperError::InvalidInput(
                "truncated WebP chunk payload".to_owned(),
            ));
        }

        let payload = &bytes[hdr_end..data_end];
        if id == CHUNK_VP8X {
            if payload.len() != 10 {
                return Err(WhisperError::InvalidInput(
                    "invalid WebP VP8X chunk length (expected 10 bytes)".to_owned(),
                ));
            }
            let mut arr = [0u8; 10];
            arr.copy_from_slice(payload);
            vp8x_data = Some(arr);
        } else if id == CHUNK_XMP {
            xmp_count = xmp_count.saturating_add(1);
            xmp_bytes.extend_from_slice(payload);
        } else {
            preserved_chunks.push(RiffChunk {
                id,
                data: payload.to_vec(),
            });
        }
        pos = padded_end;
    }

    if preserved_chunks.is_empty() && vp8x_data.is_none() {
        return Err(WhisperError::InvalidInput(
            "WebP container has no image chunks".to_owned(),
        ));
    }

    Ok(ParsedWebp {
        vp8x_data,
        preserved_chunks,
        xmp_bytes,
        xmp_count,
    })
}

fn push_chunk(out: &mut Vec<u8>, id: &[u8; 4], data: &[u8]) -> Result<(), WhisperError> {
    let len_u32 = u32::try_from(data.len())
        .map_err(|_| WhisperError::InvalidInput("WebP chunk exceeds u32 length".to_owned()))?;
    out.extend_from_slice(id);
    out.extend_from_slice(&len_u32.to_le_bytes());
    out.extend_from_slice(data);
    if !data.len().is_multiple_of(2) {
        out.push(0);
    }
    Ok(())
}

/// Lossless WebP steganographic carrier storing an encrypted envelope in `XMP `.
pub struct WebpCarrier {
    parsed: ParsedWebp,
    kdf: KdfParams,
    limits: Limits,
}

impl WebpCarrier {
    /// Parse and validate a WebP image using production KDF settings and default limits.
    pub fn from_bytes(bytes: &[u8]) -> Result<Self, WhisperError> {
        Self::from_bytes_with_config(bytes, KdfParams::default(), Limits::default())
    }

    /// Parse and validate a WebP image using custom [`Limits`].
    pub fn from_bytes_with_limits(bytes: &[u8], limits: Limits) -> Result<Self, WhisperError> {
        Self::from_bytes_with_config(bytes, KdfParams::default(), limits)
    }

    /// Parse and validate a WebP image with custom KDF and [`Limits`] (for tests/fuzzing).
    #[doc(hidden)]
    pub fn from_bytes_with_config(
        bytes: &[u8],
        kdf: KdfParams,
        limits: Limits,
    ) -> Result<Self, WhisperError> {
        let parsed = parse_webp(bytes, limits.max_webp_bytes)?;
        Ok(Self {
            parsed,
            kdf,
            limits,
        })
    }

    /// Borrow raw `XMP ` chunk bytes for heuristic detection.
    pub(crate) fn xmp_bytes(&self) -> &[u8] {
        &self.parsed.xmp_bytes
    }
}

impl Carrier for WebpCarrier {
    fn format(&self) -> Format {
        Format::Webp
    }

    fn capacity(&self) -> Result<CapacityInfo, WhisperError> {
        let raw_bytes = self.limits.max_webp_chunk_bytes;
        Ok(CapacityInfo {
            format: Format::Webp,
            raw_bytes,
            usable_bytes: CapacityInfo::usable_from_raw(raw_bytes),
        })
    }

    fn embed(&self, payload: &[u8], passphrase: &Passphrase) -> Result<EmbedOutput, WhisperError> {
        let max_raw = self.limits.max_webp_chunk_bytes;
        let required =
            payload
                .len()
                .checked_add(ENVELOPE_OVERHEAD)
                .ok_or(WhisperError::PayloadTooLarge {
                    payload_len: payload.len(),
                    max_len: self.limits.max_payload_bytes,
                })?;
        if required > max_raw {
            return Err(WhisperError::InsufficientCapacity {
                required,
                available: max_raw,
            });
        }

        let mut vp8x = match self.parsed.vp8x_data {
            Some(mut existing) => {
                existing[0] |= VP8X_FLAG_XMP;
                existing
            }
            None => {
                let first = self
                    .parsed
                    .preserved_chunks
                    .iter()
                    .find(|c| c.id == CHUNK_VP8 || c.id == CHUNK_VP8L)
                    .ok_or_else(|| {
                        WhisperError::InvalidInput(
                            "WebP file missing VP8/VP8L bitstream chunk".to_owned(),
                        )
                    })?;
                if first.id == CHUNK_VP8 {
                    synthesize_vp8x_from_vp8(&first.data)?
                } else {
                    synthesize_vp8x_from_vp8l(&first.data)?
                }
            }
        };
        vp8x[0] |= VP8X_FLAG_XMP;

        let env = seal(
            passphrase,
            payload,
            self.limits.max_payload_bytes,
            &self.kdf,
        )?;
        let env_bytes = env.to_bytes();

        let mut out = Vec::with_capacity(
            32 + self
                .parsed
                .preserved_chunks
                .iter()
                .map(|c| c.data.len() + 9)
                .sum::<usize>()
                + env_bytes.len(),
        );
        out.extend_from_slice(RIFF_MAGIC);
        out.extend_from_slice(&[0u8; 4]); // placeholder for RIFF size
        out.extend_from_slice(WEBP_MAGIC);
        push_chunk(&mut out, &CHUNK_VP8X, &vp8x)?;
        for chunk in &self.parsed.preserved_chunks {
            push_chunk(&mut out, &chunk.id, &chunk.data)?;
        }
        push_chunk(&mut out, &CHUNK_XMP, &env_bytes)?;

        let riff_size = u32::try_from(out.len().saturating_sub(8)).map_err(|_| {
            WhisperError::InvalidInput("WebP output exceeds 4 GiB RIFF limit".to_owned())
        })?;
        out[4..8].copy_from_slice(&riff_size.to_le_bytes());

        let mut warnings = vec![
            "WebP XMP metadata chunks are stripped by many social media platforms and re-encoders, and binary data in XMP is easy to inspect".to_owned(),
        ];
        if self.parsed.xmp_count > 0 {
            warnings.push(format!(
                "replaced {} existing WebP XMP chunk(s)",
                self.parsed.xmp_count
            ));
        }

        Ok(EmbedOutput {
            bytes: out,
            warnings,
        })
    }

    fn extract(&self, passphrase: &Passphrase) -> Result<Zeroizing<Vec<u8>>, WhisperError> {
        if self.parsed.xmp_bytes.len() < ENVELOPE_OVERHEAD {
            return Err(WhisperError::ExtractionFailed);
        }
        open(
            passphrase,
            &self.parsed.xmp_bytes,
            self.limits.max_payload_bytes,
            &self.kdf,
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

    fn wrap_riff(chunks: &[(&[u8; 4], &[u8])]) -> Vec<u8> {
        let mut out = Vec::new();
        out.extend_from_slice(RIFF_MAGIC);
        out.extend_from_slice(&[0u8; 4]);
        out.extend_from_slice(WEBP_MAGIC);
        for (id, data) in chunks {
            push_chunk(&mut out, id, data).unwrap();
        }
        let riff_size = (out.len() - 8) as u32;
        out[4..8].copy_from_slice(&riff_size.to_le_bytes());
        out
    }

    fn minimal_vp8_webp() -> Vec<u8> {
        // Keyframe bit 0, start code 9D 01 2A, width 16, height 12
        let vp8 = [0x00, 0x00, 0x00, 0x9D, 0x01, 0x2A, 16, 0, 12, 0];
        wrap_riff(&[(&CHUNK_VP8, &vp8)])
    }

    fn minimal_vp8l_webp() -> Vec<u8> {
        // Signature 0x2F, width-1=15, height-1=11, alpha=1
        let bits: u32 = 15 | (11 << 14) | (1 << 28);
        let b = bits.to_le_bytes();
        let vp8l = [0x2F, b[0], b[1], b[2], b[3]];
        wrap_riff(&[(&CHUNK_VP8L, &vp8l)])
    }

    fn minimal_vp8x_webp(xmp: &[u8]) -> Vec<u8> {
        let mut vp8x = [0u8; 10];
        vp8x[0] = VP8X_FLAG_XMP;
        write_u24_le(&mut vp8x[4..7], 15);
        write_u24_le(&mut vp8x[7..10], 11);
        let vp8 = [0x00, 0x00, 0x00, 0x9D, 0x01, 0x2A, 16, 0, 12, 0];
        wrap_riff(&[(&CHUNK_VP8X, &vp8x), (&CHUNK_VP8, &vp8), (&CHUNK_XMP, xmp)])
    }

    #[test]
    fn round_trip_vp8_vp8l_and_vp8x_with_existing_xmp() {
        let pass = Passphrase::new("webp-pw".to_owned());
        for (cover, expect_replace_warn) in [
            (minimal_vp8_webp(), false),
            (minimal_vp8l_webp(), false),
            (minimal_vp8x_webp(b"old xmp"), true),
        ] {
            let carrier =
                WebpCarrier::from_bytes_with_config(&cover, test_kdf(), Limits::default()).unwrap();
            assert_eq!(carrier.format(), Format::Webp);

            // Test odd-length payload to exercise RIFF 1-byte padding
            let payload = b"odd-len webp payload!";
            let stego = carrier.embed(payload, &pass).unwrap();
            assert_eq!(
                stego.warnings.iter().any(|w| w.contains("replaced 1")),
                expect_replace_warn
            );

            let extracted =
                WebpCarrier::from_bytes_with_config(&stego.bytes, test_kdf(), Limits::default())
                    .unwrap()
                    .extract(&pass)
                    .unwrap();
            assert_eq!(extracted.as_slice(), payload);
        }
    }

    #[test]
    fn wrong_passphrase_clean_cover_over_capacity_and_corrupted() {
        let cover = minimal_vp8_webp();
        let pass = Passphrase::new("right".to_owned());
        let wrong = Passphrase::new("wrong".to_owned());

        let carrier =
            WebpCarrier::from_bytes_with_config(&cover, test_kdf(), Limits::default()).unwrap();
        assert!(matches!(
            carrier.extract(&pass),
            Err(WhisperError::ExtractionFailed)
        ));

        let stego = carrier.embed(b"abc", &pass).unwrap();
        assert!(matches!(
            WebpCarrier::from_bytes_with_config(&stego.bytes, test_kdf(), Limits::default())
                .unwrap()
                .extract(&wrong),
            Err(WhisperError::ExtractionFailed)
        ));

        let tight = Limits {
            max_webp_chunk_bytes: 32,
            ..Limits::default()
        };
        assert!(matches!(
            WebpCarrier::from_bytes_with_config(&cover, test_kdf(), tight)
                .unwrap()
                .embed(b"too big", &pass),
            Err(WhisperError::InsufficientCapacity { .. })
        ));

        for bad in [
            &b""[..],
            &b"RIFF\x04\x00\x00\x00WEBP"[..],
            &b"RIFF\xFF\x00\x00\x00WEBPXXXX"[..],
        ] {
            assert!(WebpCarrier::from_bytes(bad).is_err());
        }
    }
}
