//! Lossless JPEG steganography via ISO/IEC 10918-1 `COM` (`0xFF 0xFE`) segments.
//!
//! Stores the encrypted envelope across one or more `COM` segments immediately
//! before `SOS` (`0xFF 0xDA`), keeping all image scan data, quantization tables,
//! Huffman tables, and `APPn` (EXIF/ICC/JFIF) metadata byte-for-byte identical.
//! Zero re-compression occurs and visual quality is completely untouched.
//!
//! Limitations & detection:
//! - Social media platforms, messaging apps, and image re-encoders commonly strip
//!   `COM` segments.
//! - Binary high-entropy bytes inside `COM` segments are easy to spot with any
//!   JPEG marker inspector.

use zeroize::Zeroizing;

use crate::carrier::{CapacityInfo, Carrier, EmbedOutput, Format};
use crate::crypto::{ENVELOPE_OVERHEAD, KdfParams, Passphrase, open, seal};
use crate::error::WhisperError;
use crate::limits::Limits;

const JPEG_SOI: [u8; 2] = [0xFF, 0xD8];
const MARKER_PREFIX: u8 = 0xFF;
const MARKER_SOS: u8 = 0xDA;
const MARKER_EOI: u8 = 0xD9;
const MARKER_TEM: u8 = 0x01;
const MARKER_COM: u8 = 0xFE;

/// Maximum payload bytes stored in a single JPEG `COM` segment (`u16::MAX - 2`).
const MAX_COM_CHUNK_BYTES: usize = 65_533;

/// Detect whether `bytes` starts with JPEG magic bytes (`FF D8 FF`).
pub fn detect_jpeg(bytes: &[u8]) -> bool {
    bytes.len() >= 3 && bytes[0] == 0xFF && bytes[1] == 0xD8 && bytes[2] == 0xFF
}

fn is_standalone_marker(marker: u8) -> bool {
    marker == MARKER_TEM || (0xD0..=0xD9).contains(&marker)
}

#[derive(Debug)]
struct ParsedJpeg {
    /// Raw pre-`SOS` segments excluding `COM` (`0xFF 0xFE`) and excluding leading `SOI`.
    preserved_segments: Vec<Vec<u8>>,
    /// Concatenated payload bytes of all pre-`SOS` `COM` segments.
    comment_bytes: Vec<u8>,
    /// Number of `COM` segments found before `SOS`.
    com_segment_count: usize,
    /// Raw bytes starting at `SOS` (`0xFF 0xDA`) through end of file.
    scan_data: Vec<u8>,
}

fn parse_jpeg(bytes: &[u8], max_bytes: usize) -> Result<ParsedJpeg, WhisperError> {
    if bytes.len() > max_bytes {
        return Err(WhisperError::InvalidInput(format!(
            "JPEG file size ({} bytes) exceeds limit ({max_bytes} bytes)",
            bytes.len()
        )));
    }
    if bytes.len() < 4 || bytes[0..2] != JPEG_SOI {
        return Err(WhisperError::InvalidInput(
            "invalid JPEG header (missing SOI marker)".to_owned(),
        ));
    }

    let mut pos: usize = 2;
    let mut preserved_segments = Vec::new();
    let mut comment_bytes = Vec::new();
    let mut com_segment_count = 0usize;

    while pos < bytes.len() {
        if bytes[pos] != MARKER_PREFIX {
            return Err(WhisperError::InvalidInput(
                "malformed JPEG marker stream (expected 0xFF prefix)".to_owned(),
            ));
        }

        let marker_start = pos;
        while pos < bytes.len() && bytes[pos] == MARKER_PREFIX {
            pos += 1;
        }
        let Some(&marker) = bytes.get(pos) else {
            return Err(WhisperError::InvalidInput(
                "truncated JPEG marker byte".to_owned(),
            ));
        };
        pos += 1;

        if marker == 0x00 {
            return Err(WhisperError::InvalidInput(
                "unexpected byte-stuffed 0xFF00 outside JPEG scan data".to_owned(),
            ));
        }

        if marker == MARKER_SOS {
            return Ok(ParsedJpeg {
                preserved_segments,
                comment_bytes,
                com_segment_count,
                scan_data: bytes[marker_start..].to_vec(),
            });
        }

        if marker == MARKER_EOI {
            return Err(WhisperError::InvalidInput(
                "JPEG ended before Start of Scan (SOS) marker".to_owned(),
            ));
        }

        if is_standalone_marker(marker) {
            preserved_segments.push(bytes[marker_start..pos].to_vec());
            continue;
        }

        let len_end = pos
            .checked_add(2)
            .ok_or_else(|| WhisperError::InvalidInput("JPEG offset overflow".to_owned()))?;
        let Some(len_slice) = bytes.get(pos..len_end) else {
            return Err(WhisperError::InvalidInput(
                "truncated JPEG segment length".to_owned(),
            ));
        };
        let seg_len = usize::from(u16::from_be_bytes([len_slice[0], len_slice[1]]));
        if seg_len < 2 {
            return Err(WhisperError::InvalidInput(
                "invalid JPEG segment length (< 2)".to_owned(),
            ));
        }

        let seg_end = pos
            .checked_add(seg_len)
            .ok_or_else(|| WhisperError::InvalidInput("JPEG segment overflow".to_owned()))?;
        if seg_end > bytes.len() {
            return Err(WhisperError::InvalidInput(
                "truncated JPEG segment payload".to_owned(),
            ));
        }

        if marker == MARKER_COM {
            com_segment_count = com_segment_count.saturating_add(1);
            comment_bytes.extend_from_slice(&bytes[len_end..seg_end]);
        } else {
            preserved_segments.push(bytes[marker_start..seg_end].to_vec());
        }
        pos = seg_end;
    }

    Err(WhisperError::InvalidInput(
        "JPEG missing Start of Scan (SOS) marker".to_owned(),
    ))
}

/// Lossless JPEG steganographic carrier using `COM` (`0xFF 0xFE`) segments.
pub struct JpegCarrier {
    parsed: ParsedJpeg,
    kdf: KdfParams,
    limits: Limits,
}

impl JpegCarrier {
    /// Parse and validate a JPEG image using production KDF settings and default limits.
    pub fn from_bytes(bytes: &[u8]) -> Result<Self, WhisperError> {
        Self::from_bytes_with_config(bytes, KdfParams::default(), Limits::default())
    }

    /// Parse and validate a JPEG image using custom [`Limits`].
    pub fn from_bytes_with_limits(bytes: &[u8], limits: Limits) -> Result<Self, WhisperError> {
        Self::from_bytes_with_config(bytes, KdfParams::default(), limits)
    }

    /// Parse and validate a JPEG image with custom KDF and [`Limits`] (for tests/fuzzing).
    #[doc(hidden)]
    pub fn from_bytes_with_config(
        bytes: &[u8],
        kdf: KdfParams,
        limits: Limits,
    ) -> Result<Self, WhisperError> {
        if !detect_jpeg(bytes) {
            return Err(WhisperError::UnsupportedFormat);
        }
        let parsed = parse_jpeg(bytes, limits.max_jpeg_bytes)?;
        Ok(Self {
            parsed,
            kdf,
            limits,
        })
    }

    /// Borrow concatenated `COM` segment bytes for heuristic detection.
    pub(crate) fn comment_bytes(&self) -> &[u8] {
        &self.parsed.comment_bytes
    }
}

impl Carrier for JpegCarrier {
    fn format(&self) -> Format {
        Format::Jpeg
    }

    fn capacity(&self) -> Result<CapacityInfo, WhisperError> {
        let raw_bytes = self.limits.max_jpeg_comment_bytes;
        Ok(CapacityInfo {
            format: Format::Jpeg,
            raw_bytes,
            usable_bytes: CapacityInfo::usable_from_raw(raw_bytes),
        })
    }

    fn embed(&self, payload: &[u8], passphrase: &Passphrase) -> Result<EmbedOutput, WhisperError> {
        let max_raw = self.limits.max_jpeg_comment_bytes;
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

        let env = seal(
            passphrase,
            payload,
            self.limits.max_payload_bytes,
            &self.kdf,
        )?;
        let env_bytes = env.to_bytes();

        let mut out = Vec::with_capacity(
            2 + self
                .parsed
                .preserved_segments
                .iter()
                .map(Vec::len)
                .sum::<usize>()
                + env_bytes.len()
                + 64
                + self.parsed.scan_data.len(),
        );
        out.extend_from_slice(&JPEG_SOI);
        for seg in &self.parsed.preserved_segments {
            out.extend_from_slice(seg);
        }
        for chunk in env_bytes.chunks(MAX_COM_CHUNK_BYTES) {
            let seg_len = u16::try_from(
                chunk
                    .len()
                    .checked_add(2)
                    .ok_or(WhisperError::CryptoFailure)?,
            )
            .map_err(|_| WhisperError::CryptoFailure)?;
            out.extend_from_slice(&[MARKER_PREFIX, MARKER_COM]);
            out.extend_from_slice(&seg_len.to_be_bytes());
            out.extend_from_slice(chunk);
        }
        out.extend_from_slice(&self.parsed.scan_data);

        let mut warnings = vec![
            "JPEG COM segments are stripped by many social media platforms and re-encoders, and binary data in COM is easy to inspect".to_owned(),
        ];
        if self.parsed.com_segment_count > 0 {
            warnings.push(format!(
                "replaced {} existing JPEG COM segment(s)",
                self.parsed.com_segment_count
            ));
        }

        Ok(EmbedOutput {
            bytes: out,
            warnings,
        })
    }

    fn extract(&self, passphrase: &Passphrase) -> Result<Zeroizing<Vec<u8>>, WhisperError> {
        if self.parsed.comment_bytes.len() < ENVELOPE_OVERHEAD {
            return Err(WhisperError::ExtractionFailed);
        }
        open(
            passphrase,
            &self.parsed.comment_bytes,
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

    /// Build a minimal syntactically valid JPEG with an APP0 segment and optional COM segment.
    fn minimal_jpeg(existing_com: Option<&[u8]>) -> Vec<u8> {
        let mut out = Vec::new();
        out.extend_from_slice(&JPEG_SOI);
        // APP0 JFIF segment
        out.extend_from_slice(&[0xFF, 0xE0, 0x00, 0x07, b'J', b'F', b'I', b'F', 0x00]);
        if let Some(com) = existing_com {
            let len = (com.len() + 2) as u16;
            out.extend_from_slice(&[0xFF, 0xFE]);
            out.extend_from_slice(&len.to_be_bytes());
            out.extend_from_slice(com);
        }
        // SOS + dummy entropy-coded scan data + EOI
        out.extend_from_slice(&[0xFF, 0xDA, 0x00, 0x04, 0x01, 0x00, 0x12, 0x34, 0xFF, 0xD9]);
        out
    }

    #[test]
    fn round_trip_small_and_preserves_scan_data() {
        let cover = minimal_jpeg(Some(b"old comment"));
        let pass = Passphrase::new("jpeg-secret".to_owned());
        let payload = b"hidden inside lossless jpeg com segment";

        let carrier =
            JpegCarrier::from_bytes_with_config(&cover, test_kdf(), Limits::default()).unwrap();
        assert_eq!(carrier.format(), Format::Jpeg);
        let stego = carrier.embed(payload, &pass).unwrap();
        assert!(stego.warnings.iter().any(|w| w.contains("replaced 1")));

        // Scan data (SOS..EOI) is preserved byte-for-byte
        let orig_sos = [0xFF, 0xDA, 0x00, 0x04, 0x01, 0x00, 0x12, 0x34, 0xFF, 0xD9];
        assert!(stego.bytes.ends_with(&orig_sos));

        let extracted =
            JpegCarrier::from_bytes_with_config(&stego.bytes, test_kdf(), Limits::default())
                .unwrap()
                .extract(&pass)
                .unwrap();
        assert_eq!(extracted.as_slice(), payload);
    }

    #[test]
    fn round_trip_multi_segment_payload() {
        let cover = minimal_jpeg(None);
        let pass = Passphrase::new("multi-seg".to_owned());
        let payload: Vec<u8> = (0..80_000usize).map(|i| (i % 251) as u8).collect();

        let carrier =
            JpegCarrier::from_bytes_with_config(&cover, test_kdf(), Limits::default()).unwrap();
        let stego = carrier.embed(&payload, &pass).unwrap();

        let extracted =
            JpegCarrier::from_bytes_with_config(&stego.bytes, test_kdf(), Limits::default())
                .unwrap()
                .extract(&pass)
                .unwrap();
        assert_eq!(extracted.as_slice(), payload.as_slice());
    }

    #[test]
    fn wrong_passphrase_clean_cover_over_capacity_and_corrupted() {
        let cover = minimal_jpeg(None);
        let pass = Passphrase::new("right".to_owned());
        let wrong = Passphrase::new("wrong".to_owned());

        let carrier =
            JpegCarrier::from_bytes_with_config(&cover, test_kdf(), Limits::default()).unwrap();
        assert!(matches!(
            carrier.extract(&pass),
            Err(WhisperError::ExtractionFailed)
        ));

        let stego = carrier.embed(b"hello", &pass).unwrap();
        let stego_carrier =
            JpegCarrier::from_bytes_with_config(&stego.bytes, test_kdf(), Limits::default())
                .unwrap();
        assert!(matches!(
            stego_carrier.extract(&wrong),
            Err(WhisperError::ExtractionFailed)
        ));

        let tight = Limits {
            max_jpeg_comment_bytes: 64,
            ..Limits::default()
        };
        let tight_carrier = JpegCarrier::from_bytes_with_config(&cover, test_kdf(), tight).unwrap();
        assert!(matches!(
            tight_carrier.embed(b"this payload is definitely too large for 64 bytes", &pass),
            Err(WhisperError::InsufficientCapacity { .. })
        ));

        for bad in [
            &b""[..],
            &b"\xFF\xD8\xFF"[..],
            &b"\xFF\xD8\xFF\xE0\x00\x01"[..],
            &b"\xFF\xD8\xFF\xD9"[..],
        ] {
            assert!(JpegCarrier::from_bytes(bad).is_err());
        }
    }
}
