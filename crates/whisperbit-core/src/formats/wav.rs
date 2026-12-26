use std::io::Cursor;

use hound::{SampleFormat, WavReader, WavSpec, WavWriter};
use zeroize::Zeroizing;

use crate::carrier::{CapacityInfo, Carrier, EmbedOutput, Format};
use crate::crypto::{KdfParams, Passphrase};
use crate::error::WhisperError;
use crate::formats::pcm::{
    check_sample_budget, detect_digital_silence_warning, embed_pcm_samples, extract_pcm_samples,
};
use crate::limits::Limits;

const WAVE_FORMAT_PCM: u16 = 0x0001;
const WAVE_FORMAT_EXTENSIBLE: u16 = 0xFFFE;

/// `KSDATAFORMAT_SUBTYPE_PCM` = `{00000001-0000-0010-8000-00aa00389b71}` (little-endian).
const KSDATAFORMAT_SUBTYPE_PCM: [u8; 16] = [
    0x01, 0x00, 0x00, 0x00, 0x00, 0x00, 0x10, 0x00, 0x80, 0x00, 0x00, 0xAA, 0x00, 0x38, 0x9B, 0x71,
];

/// Detect whether `bytes` starts with a `RIFF....WAVE` header.
pub fn detect_wav(bytes: &[u8]) -> bool {
    bytes.len() >= 12 && bytes.get(0..4) == Some(b"RIFF") && bytes.get(8..12) == Some(b"WAVE")
}

struct RiffInspection {
    dropped_chunks: Vec<String>,
    extensible_non_default_mask: Option<u32>,
}

fn default_channel_mask(channels: u16) -> u32 {
    let clamped = channels.min(18);
    (0..u32::from(clamped)).fold(0u32, |acc, c| acc | (1u32 << c))
}

/// Bounds-checked RIFF chunk walker that validates `WAVE_FORMAT_PCM` /
/// `WAVE_FORMAT_EXTENSIBLE` and records metadata chunks that `hound` drops.
fn inspect_riff(bytes: &[u8]) -> Result<RiffInspection, WhisperError> {
    if !detect_wav(bytes) {
        return Err(WhisperError::InvalidInput(
            "not a RIFF/WAVE file".to_owned(),
        ));
    }

    let mut pos: usize = 12;
    let mut dropped_chunks = Vec::new();
    let mut extensible_non_default_mask = None;
    let mut saw_fmt = false;

    while let Some(header) = bytes.get(pos..pos.saturating_add(8)) {
        let Some(chunk_id) = header.get(0..4) else {
            break;
        };
        let Some(size_arr) = header.get(4..8).and_then(|s| <[u8; 4]>::try_from(s).ok()) else {
            break;
        };
        let chunk_size = usize::try_from(u32::from_le_bytes(size_arr)).unwrap_or(usize::MAX);
        let data_start = match pos.checked_add(8) {
            Some(v) => v,
            None => break,
        };
        let data_end = match data_start.checked_add(chunk_size) {
            Some(v) => v,
            None => break,
        };

        if chunk_id == b"fmt " {
            saw_fmt = true;
            let fmt = bytes
                .get(data_start..data_end)
                .ok_or_else(|| WhisperError::InvalidInput("truncated WAV fmt chunk".to_owned()))?;
            if fmt.len() < 16 {
                return Err(WhisperError::InvalidInput(
                    "WAV fmt chunk shorter than 16 bytes".to_owned(),
                ));
            }
            let audio_format = u16::from_le_bytes([fmt[0], fmt[1]]);
            let channels = u16::from_le_bytes([fmt[2], fmt[3]]);
            let container_bits = u16::from_le_bytes([fmt[14], fmt[15]]);

            match audio_format {
                WAVE_FORMAT_PCM => {}
                WAVE_FORMAT_EXTENSIBLE => {
                    if fmt.len() < 40 {
                        return Err(WhisperError::InvalidInput(
                            "WAVE_FORMAT_EXTENSIBLE fmt chunk shorter than 40 bytes".to_owned(),
                        ));
                    }
                    let valid_bits = u16::from_le_bytes([fmt[18], fmt[19]]);
                    let channel_mask = u32::from_le_bytes([fmt[20], fmt[21], fmt[22], fmt[23]]);
                    let subformat = fmt.get(24..40).ok_or_else(|| {
                        WhisperError::InvalidInput("truncated WAV GUID".to_owned())
                    })?;
                    if subformat != KSDATAFORMAT_SUBTYPE_PCM {
                        return Err(WhisperError::InvalidInput(
                            "WAVE_FORMAT_EXTENSIBLE with non-PCM subformat (e.g. IEEE float) is not supported".to_owned(),
                        ));
                    }
                    if valid_bits != 0 && valid_bits != container_bits {
                        return Err(WhisperError::InvalidInput(format!(
                            "WAVE_FORMAT_EXTENSIBLE valid_bits_per_sample ({valid_bits}) differs from container bits ({container_bits}); refusing to modify padded samples"
                        )));
                    }
                    if channel_mask != 0 && channel_mask != default_channel_mask(channels) {
                        extensible_non_default_mask = Some(channel_mask);
                    }
                }
                3 => {
                    return Err(WhisperError::InvalidInput(
                        "IEEE float WAV files are not supported (integer PCM only)".to_owned(),
                    ));
                }
                other => {
                    return Err(WhisperError::InvalidInput(format!(
                        "unsupported WAV audio format tag {other:#06x} (integer PCM only)"
                    )));
                }
            }
        } else if chunk_id != b"data" {
            let name = String::from_utf8_lossy(chunk_id).trim().to_owned();
            if !name.is_empty() && !dropped_chunks.contains(&name) {
                dropped_chunks.push(name);
            }
        }

        // RIFF chunks are word-aligned (padded with 1 byte if chunk_size is odd)
        let padded = if !chunk_size.is_multiple_of(2) {
            chunk_size.checked_add(1)
        } else {
            Some(chunk_size)
        };
        pos = match padded.and_then(|p| data_start.checked_add(p)) {
            Some(next) => next,
            None => break,
        };
    }

    if !saw_fmt {
        return Err(WhisperError::InvalidInput(
            "WAV file missing fmt chunk".to_owned(),
        ));
    }

    Ok(RiffInspection {
        dropped_chunks,
        extensible_non_default_mask,
    })
}

/// Lossless integer PCM WAV carrier using key-seeded LSB scattering.
///
/// Metadata behavior on re-encode:
/// - `hound` writes only standard `fmt ` and `data` chunks. Other chunks (e.g.,
///   `LIST`, `id3`, `bext`, `cue`) are dropped and reported in
///   [`EmbedOutput::warnings`].
/// - `hound` 3.5.x always writes a default `WAVE_FORMAT_EXTENSIBLE` channel mask
///   based on channel count. If the input used a custom channel mask, a warning
///   is emitted in [`EmbedOutput::warnings`].
pub struct WavCarrier {
    spec: WavSpec,
    samples: Vec<i32>,
    dropped_chunks: Vec<String>,
    extensible_non_default_mask: Option<u32>,
    kdf: KdfParams,
    limits: Limits,
}

impl WavCarrier {
    /// Decode and validate a WAV file using production KDF and default limits.
    pub fn from_bytes(bytes: &[u8]) -> Result<Self, WhisperError> {
        Self::from_bytes_with_config(bytes, KdfParams::default(), Limits::default())
    }

    /// Decode and validate a WAV file using custom resource limits.
    pub fn from_bytes_with_limits(bytes: &[u8], limits: Limits) -> Result<Self, WhisperError> {
        Self::from_bytes_with_config(bytes, KdfParams::default(), limits)
    }

    /// Decode and validate a WAV file using custom KDF and limits (for tests/fuzzing).
    #[doc(hidden)]
    pub fn from_bytes_with_config(
        bytes: &[u8],
        kdf: KdfParams,
        limits: Limits,
    ) -> Result<Self, WhisperError> {
        let inspection = inspect_riff(bytes)?;

        let mut reader = WavReader::new(Cursor::new(bytes))
            .map_err(|e| WhisperError::InvalidInput(format!("invalid WAV file: {e}")))?;
        let spec = reader.spec();

        if spec.sample_format != SampleFormat::Int {
            return Err(WhisperError::InvalidInput(
                "only integer PCM WAV files are supported".to_owned(),
            ));
        }
        if !matches!(spec.bits_per_sample, 8 | 16 | 24 | 32) {
            return Err(WhisperError::InvalidInput(format!(
                "unsupported WAV bit depth: {} (expected 8, 16, 24, or 32)",
                spec.bits_per_sample
            )));
        }
        if spec.channels == 0 || spec.sample_rate == 0 {
            return Err(WhisperError::InvalidInput(
                "WAV channels and sample rate must be non-zero".to_owned(),
            ));
        }

        let declared_len = usize::try_from(reader.len())
            .map_err(|_| WhisperError::InvalidInput("WAV sample count overflow".to_owned()))?;
        check_sample_budget(declared_len, &limits)?;

        let max_samples = limits.max_pcm_samples();
        let mut samples = Vec::with_capacity(declared_len.min(max_samples));
        for sample_res in reader.samples::<i32>() {
            if samples.len() >= max_samples {
                check_sample_budget(samples.len().saturating_add(1), &limits)?;
            }
            let s = sample_res.map_err(|e| {
                WhisperError::InvalidInput(format!("WAV sample decode failed: {e}"))
            })?;
            samples.push(s);
        }

        if !samples.len().is_multiple_of(usize::from(spec.channels)) {
            return Err(WhisperError::InvalidInput(
                "WAV sample count is not a multiple of channel count".to_owned(),
            ));
        }

        Ok(Self {
            spec,
            samples,
            dropped_chunks: inspection.dropped_chunks,
            extensible_non_default_mask: inspection.extensible_non_default_mask,
            kdf,
            limits,
        })
    }

    /// Return the decoded WAV specification.
    pub fn spec(&self) -> WavSpec {
        self.spec
    }

    /// Return the decoded integer PCM samples.
    pub fn samples(&self) -> &[i32] {
        &self.samples
    }

    fn encode_wav(&self, samples: &[i32]) -> Result<Vec<u8>, WhisperError> {
        let mut buf = Cursor::new(Vec::new());
        {
            let mut writer = WavWriter::new(&mut buf, self.spec)
                .map_err(|e| WhisperError::InvalidInput(format!("WAV encode init failed: {e}")))?;
            match self.spec.bits_per_sample {
                8 => {
                    for &s in samples {
                        let v = i8::try_from(s).map_err(|_| {
                            WhisperError::InvalidInput("8-bit WAV sample out of range".to_owned())
                        })?;
                        writer.write_sample(v).map_err(|e| {
                            WhisperError::InvalidInput(format!("WAV write failed: {e}"))
                        })?;
                    }
                }
                16 => {
                    for &s in samples {
                        let v = i16::try_from(s).map_err(|_| {
                            WhisperError::InvalidInput("16-bit WAV sample out of range".to_owned())
                        })?;
                        writer.write_sample(v).map_err(|e| {
                            WhisperError::InvalidInput(format!("WAV write failed: {e}"))
                        })?;
                    }
                }
                24 | 32 => {
                    for &s in samples {
                        writer.write_sample(s).map_err(|e| {
                            WhisperError::InvalidInput(format!("WAV write failed: {e}"))
                        })?;
                    }
                }
                other => {
                    return Err(WhisperError::InvalidInput(format!(
                        "unsupported WAV bit depth: {other}"
                    )));
                }
            }
            writer
                .finalize()
                .map_err(|e| WhisperError::InvalidInput(format!("WAV finalize failed: {e}")))?;
        }
        Ok(buf.into_inner())
    }
}

impl Carrier for WavCarrier {
    fn format(&self) -> Format {
        Format::Wav
    }

    fn capacity(&self) -> Result<CapacityInfo, WhisperError> {
        let raw_bytes = self.samples.len() / 8;
        let usable_bytes = CapacityInfo::usable_from_raw(raw_bytes);
        Ok(CapacityInfo {
            format: Format::Wav,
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
            self.spec.bits_per_sample,
        )?;
        let bytes = self.encode_wav(&modified)?;

        let mut warnings = Vec::new();
        if !self.dropped_chunks.is_empty() {
            warnings.push(format!(
                "WAV metadata chunks not preserved on re-encode: {}",
                self.dropped_chunks.join(", ")
            ));
        }
        if let Some(mask) = self.extensible_non_default_mask {
            warnings.push(format!(
                "WAVE_FORMAT_EXTENSIBLE channel_mask ({mask:#x}) is not preserved by hound on re-encode (rewritten to default mask)"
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

    fn test_kdf() -> KdfParams {
        KdfParams::fast_for_testing()
    }

    fn make_wav(bits: u16, channels: u16, sample_rate: u32, samples: &[i32]) -> Vec<u8> {
        let spec = WavSpec {
            channels,
            sample_rate,
            bits_per_sample: bits,
            sample_format: SampleFormat::Int,
        };
        let mut cursor = Cursor::new(Vec::new());
        {
            let mut w = WavWriter::new(&mut cursor, spec).unwrap();
            for &s in samples {
                match bits {
                    8 => w.write_sample(s as i8).unwrap(),
                    16 => w.write_sample(s as i16).unwrap(),
                    _ => w.write_sample(s).unwrap(),
                }
            }
            w.finalize().unwrap();
        }
        cursor.into_inner()
    }

    fn active_samples(count: usize, bits: u16) -> Vec<i32> {
        let amp: i32 = match bits {
            8 => 100,
            16 => 10_000,
            24 => 4_000_000,
            _ => 100_000_000,
        };
        (0..count)
            .map(|i| {
                let v = ((i * 73) % 200) as i32 - 100;
                v * (amp / 100)
            })
            .collect()
    }

    #[test]
    fn round_trip_and_bit0_only_diff_all_int_depths() {
        let kdf = test_kdf();
        let pass = Passphrase::new("wav-secret".to_owned());
        let payload = b"hidden inside wav pcm!";

        for bits in [8u16, 16, 24, 32] {
            for channels in [1u16, 2] {
                let samples = active_samples(2_000, bits);
                let cover = make_wav(bits, channels, 44_100, &samples);
                let carrier =
                    WavCarrier::from_bytes_with_config(&cover, kdf, Limits::default()).unwrap();
                let stego = carrier.embed(payload, &pass).unwrap();
                let out = WavCarrier::from_bytes_with_config(&stego.bytes, kdf, Limits::default())
                    .unwrap();

                assert_eq!(out.spec().bits_per_sample, bits);
                assert_eq!(out.spec().channels, channels);
                assert_eq!(out.spec().sample_rate, 44_100);
                assert_eq!(out.samples().len(), samples.len());
                for (i, (&orig, &mod_s)) in samples.iter().zip(out.samples().iter()).enumerate() {
                    assert!(
                        orig.abs_diff(mod_s) <= 1,
                        "sample {i} (bits={bits}, ch={channels}) changed by more than ±1: orig={orig}, mod={mod_s}"
                    );
                }

                let recovered = out.extract(&pass).unwrap();
                assert_eq!(recovered.as_slice(), payload.as_slice());
            }
        }
    }

    #[test]
    fn rejects_float_wav_and_mismatched_extensible_bits() {
        let kdf = test_kdf();
        // Float WAV via hound
        let mut cursor = Cursor::new(Vec::new());
        {
            let spec = WavSpec {
                channels: 1,
                sample_rate: 44_100,
                bits_per_sample: 32,
                sample_format: SampleFormat::Float,
            };
            let mut w = WavWriter::new(&mut cursor, spec).unwrap();
            w.write_sample(0.25f32).unwrap();
            w.finalize().unwrap();
        }
        assert!(matches!(
            WavCarrier::from_bytes_with_config(&cursor.into_inner(), kdf, Limits::default()),
            Err(WhisperError::InvalidInput(_))
        ));

        // Synthetic WAVE_FORMAT_EXTENSIBLE with 24 valid bits in 32-bit container
        let mut ext = vec![0u8; 68];
        ext[0..4].copy_from_slice(b"RIFF");
        ext[4..8].copy_from_slice(&60u32.to_le_bytes());
        ext[8..12].copy_from_slice(b"WAVE");
        ext[12..16].copy_from_slice(b"fmt ");
        ext[16..20].copy_from_slice(&40u32.to_le_bytes());
        ext[20..22].copy_from_slice(&WAVE_FORMAT_EXTENSIBLE.to_le_bytes());
        ext[22..24].copy_from_slice(&2u16.to_le_bytes()); // channels
        ext[24..28].copy_from_slice(&48_000u32.to_le_bytes()); // sample rate
        ext[34..36].copy_from_slice(&32u16.to_le_bytes()); // container bits
        ext[36..38].copy_from_slice(&22u16.to_le_bytes()); // cbSize
        ext[38..40].copy_from_slice(&24u16.to_le_bytes()); // valid bits != 32
        ext[40..44].copy_from_slice(&0x3u32.to_le_bytes()); // channel mask
        ext[44..60].copy_from_slice(&KSDATAFORMAT_SUBTYPE_PCM);
        ext[60..64].copy_from_slice(b"data");
        ext[64..68].copy_from_slice(&0u32.to_le_bytes());
        let err = WavCarrier::from_bytes_with_config(&ext, kdf, Limits::default());
        assert!(matches!(err, Err(WhisperError::InvalidInput(_))));
    }

    #[test]
    fn custom_extensible_channel_mask_emits_warning() {
        let mut wav = make_wav(24, 2, 48_000, &active_samples(1_000, 24));
        // Overwrite WAVE_FORMAT_EXTENSIBLE channel_mask if present (24-bit uses extensible in hound)
        if let Some(pos) = wav.windows(4).position(|w| w == b"fmt ") {
            let fmt_start = pos + 8;
            let fmt_tag = u16::from_le_bytes([wav[fmt_start], wav[fmt_start + 1]]);
            if fmt_tag == WAVE_FORMAT_EXTENSIBLE {
                // Non-default mask 0x103 instead of 0x3
                wav[fmt_start + 20..fmt_start + 24].copy_from_slice(&0x103u32.to_le_bytes());
                let carrier =
                    WavCarrier::from_bytes_with_config(&wav, test_kdf(), Limits::default())
                        .unwrap();
                let stego = carrier
                    .embed(b"mask test", &Passphrase::new("p".to_owned()))
                    .unwrap();
                assert!(
                    stego.warnings.iter().any(|w| w.contains("channel_mask")),
                    "expected channel_mask warning, got {:?}",
                    stego.warnings
                );
            }
        }
    }

    #[test]
    fn silence_warning_and_dropped_chunk_warning() {
        let silent = vec![0i32; 5_000];
        let mut wav = make_wav(16, 1, 44_100, &silent);
        // Append a dummy LIST chunk and bump RIFF size
        let extra_payload = b"INFO";
        wav.extend_from_slice(b"LIST");
        wav.extend_from_slice(&(extra_payload.len() as u32).to_le_bytes());
        wav.extend_from_slice(extra_payload);
        let new_riff_size = (wav.len() - 8) as u32;
        wav[4..8].copy_from_slice(&new_riff_size.to_le_bytes());

        let carrier =
            WavCarrier::from_bytes_with_config(&wav, test_kdf(), Limits::default()).unwrap();
        let stego = carrier
            .embed(b"warn test", &Passphrase::new("pw".to_owned()))
            .unwrap();
        assert!(stego.warnings.iter().any(|w| w.contains("digital silence")));
        assert!(stego.warnings.iter().any(|w| w.contains("LIST")));
    }

    #[test]
    fn limits_wrong_pass_over_capacity_and_corrupted() {
        let kdf = test_kdf();
        let samples = active_samples(800, 16);
        let cover = make_wav(16, 1, 44_100, &samples);

        // Tight memory limit rejects cleanly
        let tight = Limits {
            max_audio_memory_bytes: 1_200, // 100 samples max
            ..Limits::default()
        };
        assert!(matches!(
            WavCarrier::from_bytes_with_config(&cover, kdf, tight),
            Err(WhisperError::InvalidInput(_))
        ));

        let carrier = WavCarrier::from_bytes_with_config(&cover, kdf, Limits::default()).unwrap();
        let pass = Passphrase::new("ok".to_owned());
        let cap = carrier.capacity().unwrap();
        assert_eq!(cap.raw_bytes, 100);
        assert_eq!(cap.usable_bytes, 100 - ENVELOPE_OVERHEAD);

        // Clean cover & wrong passphrase both return ExtractionFailed
        assert!(matches!(
            carrier.extract(&pass),
            Err(WhisperError::ExtractionFailed)
        ));
        let stego = carrier.embed(&vec![0x77; cap.usable_bytes], &pass).unwrap();
        let stego_carrier =
            WavCarrier::from_bytes_with_config(&stego.bytes, kdf, Limits::default()).unwrap();
        assert!(matches!(
            stego_carrier.extract(&Passphrase::new("bad".to_owned())),
            Err(WhisperError::ExtractionFailed)
        ));
        assert_eq!(
            stego_carrier.extract(&pass).unwrap().len(),
            cap.usable_bytes
        );

        // Over capacity
        assert!(matches!(
            carrier.embed(&vec![0; cap.usable_bytes + 1], &pass),
            Err(WhisperError::InsufficientCapacity { .. })
        ));

        // Corrupted/garbage
        for bad in [&b""[..], &b"RIFF"[..], &cover[..24]] {
            assert!(WavCarrier::from_bytes_with_config(bad, kdf, Limits::default()).is_err());
        }
    }
}
