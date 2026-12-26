use std::io::Cursor;

use claxon::FlacReader;
use flacenc::bitsink::ByteSink;
use flacenc::component::BitRepr;
use flacenc::constant::{MAX_BITS_PER_SAMPLE, MAX_CHANNELS, MIN_BITS_PER_SAMPLE};
use flacenc::error::Verify;
use flacenc::source::MemSource;
use zeroize::Zeroizing;

use crate::carrier::{CapacityInfo, Carrier, EmbedOutput, Format};
use crate::crypto::{KdfParams, Passphrase};
use crate::error::WhisperError;
use crate::formats::pcm::{
    check_sample_budget, detect_digital_silence_warning, embed_pcm_samples, extract_pcm_samples,
};
use crate::limits::Limits;

const FLAC_MAGIC: &[u8; 4] = b"fLaC";

/// Detect whether `bytes` starts with the `fLaC` magic header.
pub fn detect_flac(bytes: &[u8]) -> bool {
    bytes.starts_with(FLAC_MAGIC)
}

/// Bounds-checked FLAC metadata-block walker recording non-`STREAMINFO`,
/// non-`PADDING` blocks that `flacenc` drops on re-encode.
fn scan_dropped_flac_blocks(bytes: &[u8]) -> Vec<String> {
    let mut dropped = Vec::new();
    let mut pos: usize = FLAC_MAGIC.len();

    while let Some(header) = bytes.get(pos..pos.saturating_add(4)) {
        let is_last = (header[0] & 0x80) != 0;
        let block_type = header[0] & 0x7F;
        let block_len =
            usize::from(header[1]) << 16 | usize::from(header[2]) << 8 | usize::from(header[3]);

        let name = match block_type {
            0 | 1 => None, // STREAMINFO, PADDING
            2 => Some("APPLICATION"),
            3 => Some("SEEKTABLE"),
            4 => Some("VORBIS_COMMENT"),
            5 => Some("CUESHEET"),
            6 => Some("PICTURE"),
            _ => Some("UNKNOWN"),
        };
        if let Some(n) = name {
            let s = n.to_owned();
            if !dropped.contains(&s) {
                dropped.push(s);
            }
        }

        pos = match pos.checked_add(4).and_then(|v| v.checked_add(block_len)) {
            Some(next) => next,
            None => break,
        };
        if is_last {
            break;
        }
    }

    dropped
}

/// Lossless FLAC integer PCM carrier using key-seeded LSB scattering.
///
/// Uses `claxon` for decoding and `flacenc` for pure-Rust encoding.
/// Supported ranges (per `flacenc 0.5`):
/// - `bits_per_sample`: `8..=24`
/// - `channels`: `1..=8`
/// - `sample_rate`: `> 0`
///
/// Metadata behavior on re-encode:
/// - `flacenc` writes `STREAMINFO` and audio frames only. Other metadata blocks
///   (`VORBIS_COMMENT`, `PICTURE`, `CUESHEET`, `SEEKTABLE`, `APPLICATION`) are
///   dropped and reported in [`EmbedOutput::warnings`].
pub struct FlacCarrier {
    channels: usize,
    sample_rate: usize,
    bits_per_sample: usize,
    samples: Vec<i32>,
    dropped_blocks: Vec<String>,
    kdf: KdfParams,
    limits: Limits,
}

impl FlacCarrier {
    /// Decode and validate a FLAC file using production KDF and default limits.
    pub fn from_bytes(bytes: &[u8]) -> Result<Self, WhisperError> {
        Self::from_bytes_with_config(bytes, KdfParams::default(), Limits::default())
    }

    /// Decode and validate a FLAC file using custom resource limits.
    pub fn from_bytes_with_limits(bytes: &[u8], limits: Limits) -> Result<Self, WhisperError> {
        Self::from_bytes_with_config(bytes, KdfParams::default(), limits)
    }

    /// Decode and validate a FLAC file using custom KDF and limits (for tests/fuzzing).
    #[doc(hidden)]
    pub fn from_bytes_with_config(
        bytes: &[u8],
        kdf: KdfParams,
        limits: Limits,
    ) -> Result<Self, WhisperError> {
        if !detect_flac(bytes) {
            return Err(WhisperError::InvalidInput("not a FLAC file".to_owned()));
        }

        let dropped_blocks = scan_dropped_flac_blocks(bytes);
        let mut reader = FlacReader::new(Cursor::new(bytes))
            .map_err(|e| WhisperError::InvalidInput(format!("invalid FLAC file: {e}")))?;
        let info = reader.streaminfo();

        let channels = usize::try_from(info.channels)
            .map_err(|_| WhisperError::InvalidInput("FLAC channel count overflow".to_owned()))?;
        let bits_per_sample = usize::try_from(info.bits_per_sample)
            .map_err(|_| WhisperError::InvalidInput("FLAC bit depth overflow".to_owned()))?;
        let sample_rate = usize::try_from(info.sample_rate)
            .map_err(|_| WhisperError::InvalidInput("FLAC sample rate overflow".to_owned()))?;

        if channels == 0 || channels > MAX_CHANNELS {
            return Err(WhisperError::InvalidInput(format!(
                "unsupported FLAC channel count: {channels} (supported 1..={MAX_CHANNELS})"
            )));
        }
        if !(MIN_BITS_PER_SAMPLE..=MAX_BITS_PER_SAMPLE).contains(&bits_per_sample) {
            return Err(WhisperError::InvalidInput(format!(
                "unsupported FLAC bit depth: {bits_per_sample} (flacenc supports {MIN_BITS_PER_SAMPLE}..={MAX_BITS_PER_SAMPLE})"
            )));
        }
        if sample_rate == 0 {
            return Err(WhisperError::InvalidInput(
                "FLAC sample rate must be non-zero".to_owned(),
            ));
        }

        let declared_total = if let Some(per_ch) = info.samples {
            let per_ch_usize = usize::try_from(per_ch)
                .map_err(|_| WhisperError::InvalidInput("FLAC sample count overflow".to_owned()))?;
            let total = per_ch_usize.checked_mul(channels).ok_or_else(|| {
                WhisperError::InvalidInput("FLAC sample count overflow".to_owned())
            })?;
            check_sample_budget(total, &limits)?;
            total
        } else {
            0
        };

        let max_samples = limits.max_pcm_samples();
        let mut samples = Vec::with_capacity(declared_total.min(max_samples));
        for sample_res in reader.samples() {
            if samples.len() >= max_samples {
                check_sample_budget(samples.len().saturating_add(1), &limits)?;
            }
            let s = sample_res.map_err(|e| {
                WhisperError::InvalidInput(format!("FLAC sample decode failed: {e}"))
            })?;
            samples.push(s);
        }

        if !samples.len().is_multiple_of(channels) {
            return Err(WhisperError::InvalidInput(
                "FLAC sample count is not a multiple of channel count".to_owned(),
            ));
        }

        Ok(Self {
            channels,
            sample_rate,
            bits_per_sample,
            samples,
            dropped_blocks,
            kdf,
            limits,
        })
    }

    pub fn channels(&self) -> usize {
        self.channels
    }

    pub fn sample_rate(&self) -> usize {
        self.sample_rate
    }

    pub fn bits_per_sample(&self) -> usize {
        self.bits_per_sample
    }

    pub fn samples(&self) -> &[i32] {
        &self.samples
    }

    fn encode_flac(&self, samples: &[i32]) -> Result<Vec<u8>, WhisperError> {
        let config = flacenc::config::Encoder::default()
            .into_verified()
            .map_err(|(_, e)| WhisperError::InvalidInput(format!("FLAC config error: {e:?}")))?;
        let source = MemSource::from_samples(
            samples,
            self.channels,
            self.bits_per_sample,
            self.sample_rate,
        );
        let stream = flacenc::encode_with_fixed_block_size(&config, source, config.block_size)
            .map_err(|e| WhisperError::InvalidInput(format!("FLAC encode failed: {e:?}")))?;

        let mut sink = ByteSink::new();
        stream
            .write(&mut sink)
            .map_err(|e| WhisperError::InvalidInput(format!("FLAC serialize failed: {e:?}")))?;
        Ok(sink.as_slice().to_vec())
    }
}

impl Carrier for FlacCarrier {
    fn format(&self) -> Format {
        Format::Flac
    }

    fn capacity(&self) -> Result<CapacityInfo, WhisperError> {
        let raw_bytes = self.samples.len() / 8;
        let usable_bytes = CapacityInfo::usable_from_raw(raw_bytes);
        Ok(CapacityInfo {
            format: Format::Flac,
            raw_bytes,
            usable_bytes,
        })
    }

    fn embed(&self, payload: &[u8], passphrase: &Passphrase) -> Result<EmbedOutput, WhisperError> {
        let modified = embed_pcm_samples(
            &self.samples,
            payload,
            passphrase,
            &self.kdf,
            self.limits.max_payload_bytes,
            u16::try_from(self.bits_per_sample).unwrap_or(16),
        )?;
        let bytes = self.encode_flac(&modified)?;

        let mut warnings = Vec::new();
        if !self.dropped_blocks.is_empty() {
            warnings.push(format!(
                "FLAC metadata blocks not preserved on re-encode: {}",
                self.dropped_blocks.join(", ")
            ));
        }
        if let Some(silence_warn) = detect_digital_silence_warning(&self.samples) {
            warnings.push(silence_warn);
        }

        Ok(EmbedOutput { bytes, warnings })
    }

    fn extract(&self, passphrase: &Passphrase) -> Result<Zeroizing<Vec<u8>>, WhisperError> {
        extract_pcm_samples(
            &self.samples,
            passphrase,
            &self.kdf,
            self.limits.max_payload_bytes,
        )
    }
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]
mod tests {
    use super::*;
    use crate::crypto::ENVELOPE_OVERHEAD;
    use std::process::Command;
    use tempfile::NamedTempFile;

    fn test_kdf() -> KdfParams {
        KdfParams::fast_for_testing()
    }

    fn make_flac(channels: usize, bits: usize, sample_rate: usize, samples: &[i32]) -> Vec<u8> {
        let config = flacenc::config::Encoder::default().into_verified().unwrap();
        let source = MemSource::from_samples(samples, channels, bits, sample_rate);
        let stream =
            flacenc::encode_with_fixed_block_size(&config, source, config.block_size).unwrap();
        let mut sink = ByteSink::new();
        stream.write(&mut sink).unwrap();
        sink.as_slice().to_vec()
    }

    fn active_samples(count: usize, bits: usize) -> Vec<i32> {
        let amp: i32 = match bits {
            8 => 100,
            16 => 10_000,
            _ => 4_000_000,
        };
        (0..count)
            .map(|i| {
                let v = ((i * 73) % 200) as i32 - 100;
                (v * amp) / 100
            })
            .collect()
    }

    fn verify_with_reference_flac(bytes: &[u8]) {
        let tmp = NamedTempFile::new().unwrap();
        std::fs::write(tmp.path(), bytes).unwrap();
        let output = Command::new("flac")
            .arg("-t")
            .arg("--totally-silent")
            .arg(tmp.path())
            .output()
            .expect("reference `flac` binary must be installed to run FLAC verification test");
        assert!(
            output.status.success(),
            "reference `flac -t` failed: {}",
            String::from_utf8_lossy(&output.stderr)
        );
    }

    #[test]
    fn round_trip_bit0_only_and_reference_flac_test() {
        let kdf = test_kdf();
        let pass = Passphrase::new("flac-secret".to_owned());
        let payload = b"hidden inside flac!";

        for bits in [8usize, 16, 24] {
            for channels in [1usize, 2] {
                let samples = active_samples(2_000, bits);
                let cover = make_flac(channels, bits, 44_100, &samples);
                let carrier =
                    FlacCarrier::from_bytes_with_config(&cover, kdf, Limits::default()).unwrap();
                let stego = carrier.embed(payload, &pass).unwrap();

                // Verify encoded output with reference `flac -t`
                verify_with_reference_flac(&stego.bytes);

                let out = FlacCarrier::from_bytes_with_config(&stego.bytes, kdf, Limits::default())
                    .unwrap();
                assert_eq!(out.bits_per_sample(), bits);
                assert_eq!(out.channels(), channels);
                assert_eq!(out.sample_rate(), 44_100);
                assert_eq!(out.samples().len(), samples.len());

                for (i, (&orig, &mod_s)) in samples.iter().zip(out.samples().iter()).enumerate() {
                    assert!(
                        orig.abs_diff(mod_s) <= 1,
                        "FLAC sample {i} (bits={bits}, ch={channels}) changed by more than ±1: orig={orig}, mod={mod_s}"
                    );
                }

                let recovered = out.extract(&pass).unwrap();
                assert_eq!(recovered.as_slice(), payload.as_slice());
            }
        }
    }

    #[test]
    fn scan_dropped_flac_blocks_detects_vorbis_comment() {
        let mut buf = Vec::new();
        buf.extend_from_slice(FLAC_MAGIC);
        // STREAMINFO (type 0, not last, len 0)
        buf.extend_from_slice(&[0x00, 0x00, 0x00, 0x00]);
        // VORBIS_COMMENT (type 4, last, len 2)
        buf.extend_from_slice(&[0x84, 0x00, 0x00, 0x02, 0xAA, 0xBB]);
        let dropped = scan_dropped_flac_blocks(&buf);
        assert_eq!(dropped, vec!["VORBIS_COMMENT".to_owned()]);
    }

    #[test]
    fn wrong_pass_over_capacity_limits_and_corrupted() {
        let kdf = test_kdf();
        let samples = active_samples(800, 16);
        let cover = make_flac(1, 16, 44_100, &samples);

        let tight = Limits {
            max_audio_memory_bytes: 1_200,
            ..Limits::default()
        };
        assert!(matches!(
            FlacCarrier::from_bytes_with_config(&cover, kdf, tight),
            Err(WhisperError::InvalidInput(_))
        ));

        let carrier = FlacCarrier::from_bytes_with_config(&cover, kdf, Limits::default()).unwrap();
        let pass = Passphrase::new("ok".to_owned());
        let cap = carrier.capacity().unwrap();
        assert_eq!(cap.raw_bytes, 100);
        assert_eq!(cap.usable_bytes, 100 - ENVELOPE_OVERHEAD);

        assert!(matches!(
            carrier.extract(&pass),
            Err(WhisperError::ExtractionFailed)
        ));
        let stego = carrier.embed(&vec![0x33; cap.usable_bytes], &pass).unwrap();
        let out =
            FlacCarrier::from_bytes_with_config(&stego.bytes, kdf, Limits::default()).unwrap();
        assert!(matches!(
            out.extract(&Passphrase::new("wrong".to_owned())),
            Err(WhisperError::ExtractionFailed)
        ));
        assert_eq!(out.extract(&pass).unwrap().len(), cap.usable_bytes);

        assert!(matches!(
            carrier.embed(&vec![0; cap.usable_bytes + 1], &pass),
            Err(WhisperError::InsufficientCapacity { .. })
        ));

        for bad in [&b""[..], &b"fLaC"[..], &cover[..16]] {
            assert!(FlacCarrier::from_bytes_with_config(bad, kdf, Limits::default()).is_err());
        }
    }
}
