//! Lossless MP3 steganography via ID3v2.3 / ID3v2.4 `PRIV` frames.
//!
//! Stores the encrypted envelope inside an ID3v2 `PRIV` frame with an empty
//! owner identifier (`0x00` byte followed immediately by the envelope bytes, with
//! no plaintext magic string). All MPEG audio frames and other ID3 metadata
//! frames (`TIT2`, `TPE1`, `APIC`, etc.) are preserved bit-for-bit with zero
//! re-encoding.
//!
//! Limitations & detection:
//! - Social media platforms, streaming services, and audio re-encoders strip
//!   ID3 metadata tags and re-encode audio.
//! - Binary high-entropy data inside `PRIV` is easy to spot with any ID3 tag
//!   inspector.

use zeroize::Zeroizing;

use crate::carrier::{CapacityInfo, Carrier, EmbedOutput, Format};
use crate::crypto::{ENVELOPE_OVERHEAD, KdfParams, Passphrase, open, seal};
use crate::error::WhisperError;
use crate::limits::Limits;

const ID3_MAGIC: &[u8; 3] = b"ID3";
const FRAME_PRIV: &[u8; 4] = b"PRIV";

fn decode_synchsafe(bytes: [u8; 4]) -> Option<usize> {
    if bytes.iter().any(|&b| (b & 0x80) != 0) {
        return None;
    }
    Some(
        (usize::from(bytes[0]) << 21)
            | (usize::from(bytes[1]) << 14)
            | (usize::from(bytes[2]) << 7)
            | usize::from(bytes[3]),
    )
}

fn encode_synchsafe(value: usize) -> Result<[u8; 4], WhisperError> {
    if value > 0x0FFF_FFFF {
        return Err(WhisperError::InvalidInput(
            "ID3v2 tag exceeds 256 MiB synchsafe limit".to_owned(),
        ));
    }
    Ok([
        ((value >> 21) & 0x7F) as u8,
        ((value >> 14) & 0x7F) as u8,
        ((value >> 7) & 0x7F) as u8,
        (value & 0x7F) as u8,
    ])
}

/// Detect whether `bytes` starts with an ID3v2 header or a valid MPEG audio frame sync.
pub fn detect_mp3(bytes: &[u8]) -> bool {
    if bytes.len() >= 10 && &bytes[0..3] == ID3_MAGIC {
        return true;
    }
    if bytes.len() >= 4
        && bytes[0] == 0xFF
        && (bytes[1] & 0xE0) == 0xE0
        && (bytes[1] & 0x18) != 0x08 // not reserved MPEG version
        && (bytes[1] & 0x06) != 0x00 // not reserved layer
        && (bytes[2] >> 4) != 0x0F   // not bad bitrate index
        && ((bytes[2] >> 2) & 0x03) != 0x03
    // not reserved sample rate
    {
        return true;
    }
    false
}

#[derive(Debug, Clone)]
struct Id3Frame {
    id: [u8; 4],
    flags: [u8; 2],
    data: Vec<u8>,
}

#[derive(Debug)]
struct ParsedMp3 {
    version_major: u8,
    version_minor: u8,
    header_flags: u8,
    preserved_frames: Vec<Id3Frame>,
    priv_payloads: Vec<Vec<u8>>,
    replaced_empty_priv_count: usize,
    audio_bytes: Vec<u8>,
}

fn parse_mp3(bytes: &[u8], max_bytes: usize) -> Result<ParsedMp3, WhisperError> {
    if bytes.len() > max_bytes {
        return Err(WhisperError::InvalidInput(format!(
            "MP3 file size ({} bytes) exceeds limit ({max_bytes} bytes)",
            bytes.len()
        )));
    }
    if !detect_mp3(bytes) {
        return Err(WhisperError::UnsupportedFormat);
    }

    if bytes.len() < 10 || &bytes[0..3] != ID3_MAGIC {
        return Ok(ParsedMp3 {
            version_major: 3,
            version_minor: 0,
            header_flags: 0,
            preserved_frames: Vec::new(),
            priv_payloads: Vec::new(),
            replaced_empty_priv_count: 0,
            audio_bytes: bytes.to_vec(),
        });
    }

    let version_major = bytes[3];
    let version_minor = bytes[4];
    let header_flags = bytes[5];
    if version_major != 3 && version_major != 4 {
        return Err(WhisperError::InvalidInput(format!(
            "unsupported ID3v2.{version_major} tag (supported: ID3v2.3 and ID3v2.4)"
        )));
    }
    if (header_flags & 0x80) != 0 {
        return Err(WhisperError::InvalidInput(
            "ID3v2 global unsynchronisation is not supported".to_owned(),
        ));
    }
    if (header_flags & 0x40) != 0 {
        return Err(WhisperError::InvalidInput(
            "ID3v2 extended headers are not supported".to_owned(),
        ));
    }

    let tag_size = decode_synchsafe([bytes[6], bytes[7], bytes[8], bytes[9]])
        .ok_or_else(|| WhisperError::InvalidInput("invalid ID3v2 synchsafe size".to_owned()))?;
    let tag_end = tag_size
        .checked_add(10)
        .ok_or_else(|| WhisperError::InvalidInput("ID3v2 tag size overflow".to_owned()))?;
    if tag_end > bytes.len() {
        return Err(WhisperError::InvalidInput(
            "truncated ID3v2 tag data".to_owned(),
        ));
    }

    let tag_body = &bytes[10..tag_end];
    let mut pos: usize = 0;
    let mut preserved_frames = Vec::new();
    let mut priv_payloads = Vec::new();
    let mut replaced_empty_priv_count = 0usize;

    while pos + 10 <= tag_body.len() {
        let id = [
            tag_body[pos],
            tag_body[pos + 1],
            tag_body[pos + 2],
            tag_body[pos + 3],
        ];
        // Padding begins with zero bytes
        if id == [0, 0, 0, 0] {
            break;
        }
        let size_bytes = [
            tag_body[pos + 4],
            tag_body[pos + 5],
            tag_body[pos + 6],
            tag_body[pos + 7],
        ];
        let frame_size = if version_major == 4 {
            decode_synchsafe(size_bytes).ok_or_else(|| {
                WhisperError::InvalidInput("invalid ID3v2.4 frame synchsafe size".to_owned())
            })?
        } else {
            usize::try_from(u32::from_be_bytes(size_bytes))
                .map_err(|_| WhisperError::InvalidInput("ID3v2.3 frame size overflow".to_owned()))?
        };
        let flags = [tag_body[pos + 8], tag_body[pos + 9]];
        let data_start = pos + 10;
        let data_end = data_start
            .checked_add(frame_size)
            .ok_or_else(|| WhisperError::InvalidInput("ID3v2 frame offset overflow".to_owned()))?;
        if data_end > tag_body.len() {
            return Err(WhisperError::InvalidInput(
                "truncated ID3v2 frame payload".to_owned(),
            ));
        }

        let data = &tag_body[data_start..data_end];
        if &id == FRAME_PRIV {
            if let Some(nul_idx) = data.iter().position(|&b| b == 0) {
                let payload = data[nul_idx + 1..].to_vec();
                if nul_idx == 0 {
                    replaced_empty_priv_count = replaced_empty_priv_count.saturating_add(1);
                    priv_payloads.push(payload);
                } else {
                    priv_payloads.push(payload);
                    preserved_frames.push(Id3Frame {
                        id,
                        flags,
                        data: data.to_vec(),
                    });
                }
            } else {
                preserved_frames.push(Id3Frame {
                    id,
                    flags,
                    data: data.to_vec(),
                });
            }
        } else {
            preserved_frames.push(Id3Frame {
                id,
                flags,
                data: data.to_vec(),
            });
        }
        pos = data_end;
    }

    Ok(ParsedMp3 {
        version_major,
        version_minor,
        header_flags,
        preserved_frames,
        priv_payloads,
        replaced_empty_priv_count,
        audio_bytes: bytes[tag_end..].to_vec(),
    })
}

fn encode_frame(
    out: &mut Vec<u8>,
    version_major: u8,
    id: &[u8; 4],
    flags: [u8; 2],
    data: &[u8],
) -> Result<(), WhisperError> {
    out.extend_from_slice(id);
    if version_major == 4 {
        out.extend_from_slice(&encode_synchsafe(data.len())?);
    } else {
        let len_u32 = u32::try_from(data.len())
            .map_err(|_| WhisperError::InvalidInput("ID3v2.3 frame exceeds 4 GiB".to_owned()))?;
        out.extend_from_slice(&len_u32.to_be_bytes());
    }
    out.extend_from_slice(&flags);
    out.extend_from_slice(data);
    Ok(())
}

/// Lossless MP3 steganographic carrier storing an encrypted envelope in an ID3v2 `PRIV` frame.
pub struct Mp3Carrier {
    parsed: ParsedMp3,
    kdf: KdfParams,
    limits: Limits,
}

impl Mp3Carrier {
    /// Parse and validate an MP3 file using production KDF settings and default limits.
    pub fn from_bytes(bytes: &[u8]) -> Result<Self, WhisperError> {
        Self::from_bytes_with_config(bytes, KdfParams::default(), Limits::default())
    }

    /// Parse and validate an MP3 file using custom [`Limits`].
    pub fn from_bytes_with_limits(bytes: &[u8], limits: Limits) -> Result<Self, WhisperError> {
        Self::from_bytes_with_config(bytes, KdfParams::default(), limits)
    }

    /// Parse and validate an MP3 file with custom KDF and [`Limits`] (for tests/fuzzing).
    #[doc(hidden)]
    pub fn from_bytes_with_config(
        bytes: &[u8],
        kdf: KdfParams,
        limits: Limits,
    ) -> Result<Self, WhisperError> {
        let parsed = parse_mp3(bytes, limits.max_mp3_bytes)?;
        Ok(Self {
            parsed,
            kdf,
            limits,
        })
    }

    /// Borrow parsed `PRIV` frame payloads for heuristic detection.
    pub(crate) fn priv_payloads(&self) -> Vec<&[u8]> {
        self.parsed
            .priv_payloads
            .iter()
            .map(Vec::as_slice)
            .collect()
    }
}

impl Carrier for Mp3Carrier {
    fn format(&self) -> Format {
        Format::Mp3
    }

    fn capacity(&self) -> Result<CapacityInfo, WhisperError> {
        let raw_bytes = self.limits.max_mp3_priv_bytes;
        Ok(CapacityInfo {
            format: Format::Mp3,
            raw_bytes,
            usable_bytes: CapacityInfo::usable_from_raw(raw_bytes),
        })
    }

    fn embed(&self, payload: &[u8], passphrase: &Passphrase) -> Result<EmbedOutput, WhisperError> {
        let max_raw = self.limits.max_mp3_priv_bytes;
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

        let mut body = Vec::with_capacity(
            self.parsed
                .preserved_frames
                .iter()
                .map(|f| f.data.len() + 10)
                .sum::<usize>()
                + env_bytes.len()
                + 16,
        );
        for frame in &self.parsed.preserved_frames {
            encode_frame(
                &mut body,
                self.parsed.version_major,
                &frame.id,
                frame.flags,
                &frame.data,
            )?;
        }

        // Empty owner identifier (leading 0x00) avoids plaintext magic bytes.
        let mut priv_data = Vec::with_capacity(env_bytes.len() + 1);
        priv_data.push(0x00);
        priv_data.extend_from_slice(&env_bytes);
        encode_frame(
            &mut body,
            self.parsed.version_major,
            FRAME_PRIV,
            [0, 0],
            &priv_data,
        )?;

        let mut out = Vec::with_capacity(10 + body.len() + self.parsed.audio_bytes.len());
        out.extend_from_slice(ID3_MAGIC);
        out.push(self.parsed.version_major);
        out.push(self.parsed.version_minor);
        out.push(self.parsed.header_flags & 0x10); // preserve footer flag bit only
        out.extend_from_slice(&encode_synchsafe(body.len())?);
        out.extend_from_slice(&body);
        out.extend_from_slice(&self.parsed.audio_bytes);

        let mut warnings = vec![
            "MP3 ID3v2 PRIV frames are stripped by re-encoders and many platforms, and binary data in PRIV is easy to inspect".to_owned(),
        ];
        if self.parsed.replaced_empty_priv_count > 0 {
            warnings.push(format!(
                "replaced {} existing empty-owner ID3v2 PRIV frame(s)",
                self.parsed.replaced_empty_priv_count
            ));
        }

        Ok(EmbedOutput {
            bytes: out,
            warnings,
        })
    }

    fn extract(&self, passphrase: &Passphrase) -> Result<Zeroizing<Vec<u8>>, WhisperError> {
        for payload in &self.parsed.priv_payloads {
            if payload.len() >= ENVELOPE_OVERHEAD
                && let Ok(plain) = open(
                    passphrase,
                    payload,
                    self.limits.max_payload_bytes,
                    &self.kdf,
                )
            {
                return Ok(plain);
            }
        }
        Err(WhisperError::ExtractionFailed)
    }
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]
mod tests {
    use super::*;

    fn test_kdf() -> KdfParams {
        KdfParams::fast_for_testing()
    }

    fn dummy_audio() -> Vec<u8> {
        // Valid MPEG-1 Layer III frame sync header + dummy bytes
        vec![0xFF, 0xFB, 0x90, 0x64, 0x11, 0x22, 0x33, 0x44]
    }

    fn make_id3_mp3(version_major: u8, title: Option<&[u8]>) -> Vec<u8> {
        let mut body = Vec::new();
        if let Some(t) = title {
            let mut data = vec![0x00]; // ISO-8859-1 encoding byte
            data.extend_from_slice(t);
            encode_frame(&mut body, version_major, b"TIT2", [0, 0], &data).unwrap();
        }
        let mut out = Vec::new();
        out.extend_from_slice(ID3_MAGIC);
        out.push(version_major);
        out.push(0);
        out.push(0);
        out.extend_from_slice(&encode_synchsafe(body.len()).unwrap());
        out.extend_from_slice(&body);
        out.extend_from_slice(&dummy_audio());
        out
    }

    #[test]
    fn round_trip_raw_id3v23_and_id3v24_preserve_audio_and_title() {
        let pass = Passphrase::new("mp3-secret".to_owned());
        let payload = b"hidden inside mp3 id3v2 priv frame";
        let audio = dummy_audio();

        for cover in [
            audio.clone(),
            make_id3_mp3(3, Some(b"My Song")),
            make_id3_mp3(4, Some(b"My Song v2.4")),
        ] {
            let carrier =
                Mp3Carrier::from_bytes_with_config(&cover, test_kdf(), Limits::default()).unwrap();
            assert_eq!(carrier.format(), Format::Mp3);
            let stego = carrier.embed(payload, &pass).unwrap();
            assert!(stego.bytes.ends_with(&audio));

            let extracted =
                Mp3Carrier::from_bytes_with_config(&stego.bytes, test_kdf(), Limits::default())
                    .unwrap()
                    .extract(&pass)
                    .unwrap();
            assert_eq!(extracted.as_slice(), payload);
        }

        // Verify TIT2 frame survived on ID3v2.3
        let stego_v23 = Mp3Carrier::from_bytes_with_config(
            &make_id3_mp3(3, Some(b"KeepMe")),
            test_kdf(),
            Limits::default(),
        )
        .unwrap()
        .embed(payload, &pass)
        .unwrap();
        assert!(stego_v23.bytes.windows(6).any(|w| w == b"KeepMe"));
    }

    #[test]
    fn wrong_passphrase_clean_cover_over_capacity_and_corrupted() {
        let cover = make_id3_mp3(3, None);
        let pass = Passphrase::new("right".to_owned());
        let wrong = Passphrase::new("wrong".to_owned());

        let carrier =
            Mp3Carrier::from_bytes_with_config(&cover, test_kdf(), Limits::default()).unwrap();
        assert!(matches!(
            carrier.extract(&pass),
            Err(WhisperError::ExtractionFailed)
        ));

        let stego = carrier.embed(b"hello mp3", &pass).unwrap();
        assert!(matches!(
            Mp3Carrier::from_bytes_with_config(&stego.bytes, test_kdf(), Limits::default())
                .unwrap()
                .extract(&wrong),
            Err(WhisperError::ExtractionFailed)
        ));

        let tight = Limits {
            max_mp3_priv_bytes: 32,
            ..Limits::default()
        };
        assert!(matches!(
            Mp3Carrier::from_bytes_with_config(&cover, test_kdf(), tight)
                .unwrap()
                .embed(b"too big", &pass),
            Err(WhisperError::InsufficientCapacity { .. })
        ));

        for bad in [
            &b""[..],
            &b"ID3\x02\x00\x00\x00\x00\x00\x00"[..],
            &b"ID3\x03\x00\x00\x00\x00\x00\x10short"[..],
        ] {
            assert!(Mp3Carrier::from_bytes(bad).is_err());
        }
    }
}
