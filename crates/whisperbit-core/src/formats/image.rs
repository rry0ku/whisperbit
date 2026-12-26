use std::io::Cursor;

use image::codecs::bmp::{BmpDecoder, BmpEncoder};
use image::codecs::png::{PngDecoder, PngEncoder};
use image::{ColorType, DynamicImage, ImageDecoder, ImageEncoder, Limits as ImageLimits};
use rand::TryRng as _;
use rand::rngs::SysRng;
use rand_chacha::ChaCha20Rng;
use rand_chacha::rand_core::{Rng as _, SeedableRng};
use zeroize::Zeroizing;

use crate::adaptive::suniward_costs;
use crate::carrier::{CapacityInfo, Carrier, EmbedOutput, Format};
use crate::crypto::{
    DerivedKeys, ENCRYPTED_HEADER_LEN, ENVELOPE_OVERHEAD, KdfParams, Passphrase, SALT_LEN, TAG_LEN,
    decrypt_header, decrypt_payload, derive_keys, seal_with_keys,
};
use crate::error::WhisperError;
use crate::limits::Limits;
use crate::lsb::{
    SALT_BITS, ScatterIter, bits_to_bytes, bytes_to_bits, fill_ratio_warning, lsb_match_u8,
    lsb_match_u16,
};
use crate::stc::{STC_W, stc_embed, stc_extract};

/// Maximum permitted image width in pixels.
pub const MAX_IMAGE_WIDTH: u32 = 16_384;

/// Maximum permitted image height in pixels.
pub const MAX_IMAGE_HEIGHT: u32 = 16_384;

/// Maximum memory allocation permitted during image decoding (128 MiB).
pub const MAX_DECODE_ALLOC_BYTES: u64 = 128 * 1024 * 1024;

const PNG_MAGIC: &[u8; 8] = b"\x89PNG\r\n\x1a\n";
const BMP_MAGIC: &[u8; 2] = b"BM";

/// Detect whether `bytes` starts with PNG or BMP magic bytes.
pub fn detect_image_format(bytes: &[u8]) -> Option<Format> {
    if bytes.starts_with(PNG_MAGIC) {
        Some(Format::Png)
    } else if bytes.starts_with(BMP_MAGIC) {
        Some(Format::Bmp)
    } else {
        None
    }
}

fn decoder_limits(limits: &Limits) -> ImageLimits {
    let mut img_limits = ImageLimits::default();
    img_limits.max_image_width = Some(limits.max_image_width);
    img_limits.max_image_height = Some(limits.max_image_height);
    img_limits.max_alloc = Some(limits.max_image_decode_alloc_bytes);
    img_limits
}

/// Inspect PNG header bytes before decoding to reject indexed/palette images
/// without letting the decoder silently expand them to RGB.
fn reject_indexed_png(bytes: &[u8]) -> Result<(), WhisperError> {
    // Signature (8) + length (4) + "IHDR" (4) + width (4) + height (4) + bit_depth (1) + color_type (1)
    if bytes.len() < 26 {
        return Err(WhisperError::InvalidInput(
            "truncated PNG header".to_owned(),
        ));
    }
    let chunk_type = bytes
        .get(12..16)
        .ok_or_else(|| WhisperError::InvalidInput("truncated PNG header".to_owned()))?;
    if chunk_type != b"IHDR" {
        return Err(WhisperError::InvalidInput(
            "PNG missing leading IHDR chunk".to_owned(),
        ));
    }
    let color_type = *bytes
        .get(25)
        .ok_or_else(|| WhisperError::InvalidInput("truncated PNG IHDR".to_owned()))?;
    if color_type == 3 {
        return Err(WhisperError::InvalidInput(
            "indexed/palette PNG images are not supported to avoid silent palette expansion"
                .to_owned(),
        ));
    }
    Ok(())
}

/// Inspect BMP DIB header before decoding to reject paletted/indexed BMPs (`<= 8` bpp).
fn reject_indexed_bmp(bytes: &[u8]) -> Result<(), WhisperError> {
    // File header (14) + DIB header size (4)
    if bytes.len() < 26 {
        return Err(WhisperError::InvalidInput(
            "truncated BMP header".to_owned(),
        ));
    }
    let dib_size_bytes: [u8; 4] = bytes
        .get(14..18)
        .and_then(|s| s.try_into().ok())
        .ok_or_else(|| WhisperError::InvalidInput("truncated BMP DIB header".to_owned()))?;
    let dib_size = u32::from_le_bytes(dib_size_bytes);

    let bpp_bytes: [u8; 2] = if dib_size == 12 {
        // BITMAPCOREHEADER: width(2), height(2), planes(2), bpp(2) at offset 24..26
        bytes
            .get(24..26)
            .and_then(|s| s.try_into().ok())
            .ok_or_else(|| WhisperError::InvalidInput("truncated BMP core header".to_owned()))?
    } else if dib_size >= 40 {
        // BITMAPINFOHEADER/V4/V5: bpp(2) at offset 28..30
        bytes
            .get(28..30)
            .and_then(|s| s.try_into().ok())
            .ok_or_else(|| WhisperError::InvalidInput("truncated BMP info header".to_owned()))?
    } else {
        return Err(WhisperError::InvalidInput(
            "unsupported BMP DIB header size".to_owned(),
        ));
    };

    let bpp = u16::from_le_bytes(bpp_bytes);
    if bpp <= 8 {
        return Err(WhisperError::InvalidInput(format!(
            "indexed/palette BMP images ({bpp}-bit) are not supported to avoid silent expansion"
        )));
    }
    Ok(())
}

/// Walk PNG chunk headers (bounds-checked) and return ancillary chunk types that
/// will not be preserved on re-encode (everything other than critical chunks,
/// `iCCP`, and `eXIf`).
fn scan_dropped_png_chunks(bytes: &[u8]) -> Vec<String> {
    let mut dropped = Vec::new();
    let mut pos: usize = PNG_MAGIC.len();

    while let Some(len_slice) = bytes.get(pos..pos.saturating_add(4)) {
        let Ok(len_arr) = <[u8; 4]>::try_from(len_slice) else {
            break;
        };
        let chunk_len = usize::try_from(u32::from_be_bytes(len_arr)).unwrap_or(usize::MAX);
        let type_start = match pos.checked_add(4) {
            Some(v) => v,
            None => break,
        };
        let type_end = match type_start.checked_add(4) {
            Some(v) => v,
            None => break,
        };
        let Some(chunk_type) = bytes.get(type_start..type_end) else {
            break;
        };

        let is_preserved = matches!(
            chunk_type,
            b"IHDR" | b"PLTE" | b"IDAT" | b"IEND" | b"iCCP" | b"eXIf"
        );
        if !is_preserved {
            let name = String::from_utf8_lossy(chunk_type).into_owned();
            if !dropped.contains(&name) {
                dropped.push(name);
            }
        }

        // Skip data + 4-byte CRC
        pos = match type_end
            .checked_add(chunk_len)
            .and_then(|v| v.checked_add(4))
        {
            Some(next) => next,
            None => break,
        };
        if chunk_type == b"IEND" {
            break;
        }
    }

    dropped
}

/// Raw pixel layout holding either 8-bit or 16-bit samples without downconversion.
enum PixelStorage {
    U8 {
        samples: Vec<u8>,
        total_channels: usize,
        embed_channels: usize,
    },
    U16 {
        samples: Vec<u16>,
        total_channels: usize,
        embed_channels: usize,
    },
}

impl PixelStorage {
    fn from_dynamic_image(img: DynamicImage, format: Format) -> Result<Self, WhisperError> {
        let color = img.color();
        if format == Format::Bmp {
            match color {
                ColorType::Rgb8 | ColorType::Rgba8 => {}
                other => {
                    return Err(WhisperError::InvalidInput(format!(
                        "BMP format preserves only Rgb8/Rgba8 without conversion (got {other:?})"
                    )));
                }
            }
        }

        match img {
            DynamicImage::ImageLuma8(buf) => Ok(Self::U8 {
                samples: buf.into_raw(),
                total_channels: 1,
                embed_channels: 1,
            }),
            DynamicImage::ImageLumaA8(buf) => Ok(Self::U8 {
                samples: buf.into_raw(),
                total_channels: 2,
                embed_channels: 1,
            }),
            DynamicImage::ImageRgb8(buf) => Ok(Self::U8 {
                samples: buf.into_raw(),
                total_channels: 3,
                embed_channels: 3,
            }),
            DynamicImage::ImageRgba8(buf) => Ok(Self::U8 {
                samples: buf.into_raw(),
                total_channels: 4,
                embed_channels: 3,
            }),
            DynamicImage::ImageLuma16(buf) => Ok(Self::U16 {
                samples: buf.into_raw(),
                total_channels: 1,
                embed_channels: 1,
            }),
            DynamicImage::ImageLumaA16(buf) => Ok(Self::U16 {
                samples: buf.into_raw(),
                total_channels: 2,
                embed_channels: 1,
            }),
            DynamicImage::ImageRgb16(buf) => Ok(Self::U16 {
                samples: buf.into_raw(),
                total_channels: 3,
                embed_channels: 3,
            }),
            DynamicImage::ImageRgba16(buf) => Ok(Self::U16 {
                samples: buf.into_raw(),
                total_channels: 4,
                embed_channels: 3,
            }),
            other => Err(WhisperError::InvalidInput(format!(
                "unsupported image color format {:?} (floating-point and exotic formats are rejected rather than downconverted)",
                other.color()
            ))),
        }
    }

    fn slot_to_sample_index(
        slot: usize,
        total_channels: usize,
        embed_channels: usize,
    ) -> Option<usize> {
        let pixel = slot / embed_channels;
        let channel = slot % embed_channels;
        pixel.checked_mul(total_channels)?.checked_add(channel)
    }

    fn num_slots(&self) -> Result<usize, WhisperError> {
        let (len, total_channels, embed_channels) = match self {
            Self::U8 {
                samples,
                total_channels,
                embed_channels,
            } => (samples.len(), *total_channels, *embed_channels),
            Self::U16 {
                samples,
                total_channels,
                embed_channels,
            } => (samples.len(), *total_channels, *embed_channels),
        };
        let pixels = len / total_channels;
        pixels
            .checked_mul(embed_channels)
            .ok_or_else(|| WhisperError::InvalidInput("image dimensions overflow".to_owned()))
    }

    fn read_lsb(&self, slot: usize) -> Result<u8, WhisperError> {
        match self {
            Self::U8 {
                samples,
                total_channels,
                embed_channels,
            } => {
                let idx = Self::slot_to_sample_index(slot, *total_channels, *embed_channels)
                    .ok_or(WhisperError::ExtractionFailed)?;
                let val = *samples.get(idx).ok_or(WhisperError::ExtractionFailed)?;
                Ok(val & 1)
            }
            Self::U16 {
                samples,
                total_channels,
                embed_channels,
            } => {
                let idx = Self::slot_to_sample_index(slot, *total_channels, *embed_channels)
                    .ok_or(WhisperError::ExtractionFailed)?;
                let val = *samples.get(idx).ok_or(WhisperError::ExtractionFailed)?;
                Ok((val & 1) as u8)
            }
        }
    }

    fn write_lsb(&mut self, slot: usize, bit: u8, coin: bool) -> Result<(), WhisperError> {
        let bit_u8 = bit & 1;
        match self {
            Self::U8 {
                samples,
                total_channels,
                embed_channels,
            } => {
                let idx = Self::slot_to_sample_index(slot, *total_channels, *embed_channels)
                    .ok_or_else(|| {
                        WhisperError::InvalidInput("LSB slot out of bounds".to_owned())
                    })?;
                let val = samples.get_mut(idx).ok_or_else(|| {
                    WhisperError::InvalidInput("LSB slot out of bounds".to_owned())
                })?;
                *val = lsb_match_u8(*val, bit_u8, coin);
                Ok(())
            }
            Self::U16 {
                samples,
                total_channels,
                embed_channels,
            } => {
                let idx = Self::slot_to_sample_index(slot, *total_channels, *embed_channels)
                    .ok_or_else(|| {
                        WhisperError::InvalidInput("LSB slot out of bounds".to_owned())
                    })?;
                let val = samples.get_mut(idx).ok_or_else(|| {
                    WhisperError::InvalidInput("LSB slot out of bounds".to_owned())
                })?;
                *val = lsb_match_u16(*val, bit_u8, coin);
                Ok(())
            }
        }
    }

    fn slot_value_and_max(&self, slot: usize) -> Option<(f64, f64)> {
        match self {
            Self::U8 {
                samples,
                total_channels,
                embed_channels,
            } => {
                let idx = Self::slot_to_sample_index(slot, *total_channels, *embed_channels)?;
                Some((f64::from(*samples.get(idx)?), f64::from(u8::MAX)))
            }
            Self::U16 {
                samples,
                total_channels,
                embed_channels,
            } => {
                let idx = Self::slot_to_sample_index(slot, *total_channels, *embed_channels)?;
                Some((f64::from(*samples.get(idx)?), f64::from(u16::MAX)))
            }
        }
    }

    fn slot_costs(&self, width: usize, height: usize) -> Result<Vec<f64>, WhisperError> {
        let num_slots = self.num_slots()?;
        let (embed_channels, total_channels, max_val) = match self {
            Self::U8 {
                embed_channels,
                total_channels,
                ..
            } => (*embed_channels, *total_channels, f64::from(u8::MAX)),
            Self::U16 {
                embed_channels,
                total_channels,
                ..
            } => (*embed_channels, *total_channels, f64::from(u16::MAX)),
        };
        let pixel_count = width
            .checked_mul(height)
            .ok_or_else(|| WhisperError::InvalidInput("image dimensions overflow".to_owned()))?;
        let mut costs = vec![1.0f64; num_slots];

        for c in 0..embed_channels {
            let mut plane = vec![0.0f64; pixel_count];
            for (p, dst) in plane.iter_mut().enumerate() {
                let idx = p.saturating_mul(total_channels).saturating_add(c);
                *dst = match self {
                    Self::U8 { samples, .. } => samples.get(idx).map_or(0.0, |&v| f64::from(v)),
                    Self::U16 { samples, .. } => samples.get(idx).map_or(0.0, |&v| f64::from(v)),
                };
            }
            let c_costs = suniward_costs(&plane, width, height, max_val);
            for (p, &cost) in c_costs.iter().enumerate() {
                let slot = p.saturating_mul(embed_channels).saturating_add(c);
                if let Some(dst) = costs.get_mut(slot) {
                    *dst = cost;
                }
            }
        }

        // Suppress unused helper warning if optimized differently
        let _ = self.slot_value_and_max(0);
        Ok(costs)
    }

    fn to_raw_bytes(&self) -> Vec<u8> {
        match self {
            Self::U8 { samples, .. } => samples.clone(),
            Self::U16 { samples, .. } => {
                let mut out = Vec::with_capacity(samples.len().saturating_mul(2));
                for &s in samples {
                    out.extend_from_slice(&s.to_ne_bytes());
                }
                out
            }
        }
    }
}

/// Embedding method for PNG/BMP image carriers.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum ImageMethod {
    /// Scattered ±1 LSB matching (fast, full capacity, defeats PoV chi-square).
    #[default]
    Standard,
    /// Content-adaptive S-UNIWARD + rate-1/2 Syndrome-Trellis Codes (STC) with ±1 LSB matching.
    /// Concentrates changes in noisy/textured regions at half the raw capacity.
    Adaptive,
}

/// Lossless PNG or BMP steganographic carrier using key-seeded LSB matching
/// (and optional S-UNIWARD + STC adaptive embedding).
///
/// Metadata behavior on re-encode:
/// - **PNG**: preserves ICC profiles (`iCCP`) and EXIF (`eXIf`) via `image`'s
///   encoder hooks. Other ancillary chunks (e.g., `tEXt`, `iTXt`, `zTXt`, `pHYs`,
///   `tIME`, `gAMA`, `cHRM`) are dropped on re-encode and reported via
///   [`EmbedOutput::warnings`].
/// - **BMP**: `image::codecs::bmp::BmpEncoder` does not preserve ICC or EXIF
///   metadata; if present on input, warnings are emitted in [`EmbedOutput::warnings`].
pub struct ImageCarrier {
    format: Format,
    width: u32,
    height: u32,
    color_type: ColorType,
    storage: PixelStorage,
    icc_profile: Option<Vec<u8>>,
    exif_metadata: Option<Vec<u8>>,
    dropped_png_chunks: Vec<String>,
    kdf: KdfParams,
    max_payload_bytes: usize,
    method: ImageMethod,
}

impl ImageCarrier {
    /// Decode and validate a PNG or BMP image from raw bytes using production KDF settings.
    pub fn from_bytes(bytes: &[u8]) -> Result<Self, WhisperError> {
        Self::from_bytes_with_limits(bytes, Limits::default())
    }

    /// Decode and validate a PNG or BMP image from raw bytes using custom [`Limits`].
    pub fn from_bytes_with_limits(bytes: &[u8], limits: Limits) -> Result<Self, WhisperError> {
        Self::from_bytes_with_config(bytes, KdfParams::default(), limits)
    }

    /// Decode and validate a PNG or BMP image using custom KDF settings (for tests/fuzzing).
    #[doc(hidden)]
    pub fn from_bytes_with_kdf(bytes: &[u8], kdf: KdfParams) -> Result<Self, WhisperError> {
        Self::from_bytes_with_config(bytes, kdf, Limits::default())
    }

    /// Decode and validate a PNG or BMP image using custom KDF and [`Limits`] settings.
    #[doc(hidden)]
    pub fn from_bytes_with_config(
        bytes: &[u8],
        kdf: KdfParams,
        limits: Limits,
    ) -> Result<Self, WhisperError> {
        let format = detect_image_format(bytes).ok_or(WhisperError::UnsupportedFormat)?;
        let img_limits = decoder_limits(&limits);

        let (img, icc_profile, exif_metadata, dropped_png_chunks) = match format {
            Format::Png => {
                reject_indexed_png(bytes)?;
                let dropped = scan_dropped_png_chunks(bytes);
                let mut decoder = PngDecoder::with_limits(Cursor::new(bytes), img_limits)
                    .map_err(|e| WhisperError::InvalidInput(format!("invalid PNG image: {e}")))?;
                let icc = decoder.icc_profile().ok().flatten();
                let exif = decoder.exif_metadata().ok().flatten();
                let img = DynamicImage::from_decoder(decoder).map_err(|e| {
                    WhisperError::InvalidInput(format!("failed to decode PNG image: {e}"))
                })?;
                (img, icc, exif, dropped)
            }
            Format::Bmp => {
                reject_indexed_bmp(bytes)?;
                let mut decoder = BmpDecoder::new(Cursor::new(bytes))
                    .map_err(|e| WhisperError::InvalidInput(format!("invalid BMP image: {e}")))?;
                decoder.set_limits(img_limits).map_err(|e| {
                    WhisperError::InvalidInput(format!("BMP image exceeds limits: {e}"))
                })?;
                let icc = decoder.icc_profile().ok().flatten();
                let exif = decoder.exif_metadata().ok().flatten();
                let img = DynamicImage::from_decoder(decoder).map_err(|e| {
                    WhisperError::InvalidInput(format!("failed to decode BMP image: {e}"))
                })?;
                (img, icc, exif, Vec::new())
            }
            _ => return Err(WhisperError::UnsupportedFormat),
        };

        let width = img.width();
        let height = img.height();
        let color_type = img.color();
        let storage = PixelStorage::from_dynamic_image(img, format)?;

        Ok(Self {
            format,
            width,
            height,
            color_type,
            storage,
            icc_profile,
            exif_metadata,
            dropped_png_chunks,
            kdf,
            max_payload_bytes: limits.max_payload_bytes,
            method: ImageMethod::Standard,
        })
    }

    /// Select between [`ImageMethod::Standard`] (±1 LSB matching) and
    /// [`ImageMethod::Adaptive`] (S-UNIWARD + STC).
    pub fn with_method(mut self, method: ImageMethod) -> Self {
        self.method = method;
        self
    }

    /// Return the active [`ImageMethod`].
    pub fn method(&self) -> ImageMethod {
        self.method
    }

    fn encode_image(&self, storage: &PixelStorage) -> Result<(Vec<u8>, Vec<String>), WhisperError> {
        let mut out = Vec::new();
        let mut warnings = Vec::new();
        let raw = storage.to_raw_bytes();

        match self.format {
            Format::Png => {
                let mut encoder = PngEncoder::new(&mut out);
                if let Some(icc) = &self.icc_profile
                    && let Err(e) = encoder.set_icc_profile(icc.clone())
                {
                    warnings.push(format!("ICC profile could not be preserved in PNG: {e}"));
                }
                if let Some(exif) = &self.exif_metadata
                    && let Err(e) = encoder.set_exif_metadata(exif.clone())
                {
                    warnings.push(format!("EXIF metadata could not be preserved in PNG: {e}"));
                }
                if !self.dropped_png_chunks.is_empty() {
                    warnings.push(format!(
                        "PNG ancillary chunks not preserved on re-encode: {}",
                        self.dropped_png_chunks.join(", ")
                    ));
                }
                encoder
                    .write_image(&raw, self.width, self.height, self.color_type.into())
                    .map_err(|e| WhisperError::InvalidInput(format!("PNG encode failed: {e}")))?;
            }
            Format::Bmp => {
                let mut encoder = BmpEncoder::new(&mut out);
                if let Some(icc) = &self.icc_profile
                    && let Err(e) = encoder.set_icc_profile(icc.clone())
                {
                    warnings.push(format!("ICC profile could not be preserved in BMP: {e}"));
                }
                if let Some(exif) = &self.exif_metadata
                    && let Err(e) = encoder.set_exif_metadata(exif.clone())
                {
                    warnings.push(format!("EXIF metadata could not be preserved in BMP: {e}"));
                }
                encoder
                    .write_image(&raw, self.width, self.height, self.color_type.into())
                    .map_err(|e| WhisperError::InvalidInput(format!("BMP encode failed: {e}")))?;
            }
            _ => return Err(WhisperError::UnsupportedFormat),
        }

        Ok((out, warnings))
    }

    fn clone_storage(&self) -> PixelStorage {
        match &self.storage {
            PixelStorage::U8 {
                samples,
                total_channels,
                embed_channels,
            } => PixelStorage::U8 {
                samples: samples.clone(),
                total_channels: *total_channels,
                embed_channels: *embed_channels,
            },
            PixelStorage::U16 {
                samples,
                total_channels,
                embed_channels,
            } => PixelStorage::U16 {
                samples: samples.clone(),
                total_channels: *total_channels,
                embed_channels: *embed_channels,
            },
        }
    }

    /// Return the decoded image's color type (useful for verifying preservation).
    pub fn color_type(&self) -> ColorType {
        self.color_type
    }

    /// Return the image's raw ICC profile, if present.
    pub fn icc_profile(&self) -> Option<&[u8]> {
        self.icc_profile.as_deref()
    }

    fn capacity_for_method(&self, method: ImageMethod) -> Result<CapacityInfo, WhisperError> {
        let num_slots = self.storage.num_slots()?;
        let raw_bytes = match method {
            ImageMethod::Standard => num_slots / 8,
            ImageMethod::Adaptive => {
                let body_slots = num_slots.saturating_sub(SALT_BITS);
                let body_bits = body_slots / STC_W;
                (SALT_BITS + body_bits) / 8
            }
        };
        let usable_bytes = CapacityInfo::usable_from_raw(raw_bytes);
        Ok(CapacityInfo {
            format: self.format,
            raw_bytes,
            usable_bytes,
        })
    }

    fn extract_standard(
        &self,
        keys: &DerivedKeys,
        salt: &[u8; SALT_LEN],
        offset: u32,
        scatter_slots: u32,
    ) -> Result<Zeroizing<Vec<u8>>, WhisperError> {
        let cap = self.capacity_for_method(ImageMethod::Standard)?;
        let header_bits_len = ENCRYPTED_HEADER_LEN * 8;
        let mut scatter =
            ScatterIter::new(offset, scatter_slots, header_bits_len, keys.scatter_rng());

        let mut header_bits = [0u8; ENCRYPTED_HEADER_LEN * 8];
        for out_bit in &mut header_bits {
            let slot = scatter.next().ok_or(WhisperError::ExtractionFailed)?;
            *out_bit = self.storage.read_lsb(slot)?;
        }
        let header_vec = bits_to_bytes(&header_bits).map_err(|_| WhisperError::ExtractionFailed)?;
        let encrypted_header: [u8; ENCRYPTED_HEADER_LEN] = header_vec
            .try_into()
            .map_err(|_| WhisperError::ExtractionFailed)?;

        let header = decrypt_header(
            keys,
            salt,
            &encrypted_header,
            cap.usable_bytes,
            self.max_payload_bytes,
        )?;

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
            ct_bits.push(self.storage.read_lsb(slot)?);
        }
        let encrypted_payload =
            bits_to_bytes(&ct_bits).map_err(|_| WhisperError::ExtractionFailed)?;

        decrypt_payload(
            keys,
            salt,
            &encrypted_header,
            &encrypted_payload,
            header.payload_len,
        )
    }

    fn extract_adaptive(
        &self,
        keys: &DerivedKeys,
        salt: &[u8; SALT_LEN],
        offset: u32,
        scatter_slots: u32,
    ) -> Result<Zeroizing<Vec<u8>>, WhisperError> {
        let num_slots = self.storage.num_slots()?;
        let min_adaptive_slots = SALT_BITS + (ENCRYPTED_HEADER_LEN * 8 + TAG_LEN * 8) * STC_W;
        if num_slots < min_adaptive_slots {
            return Err(WhisperError::ExtractionFailed);
        }

        let cap = self.capacity_for_method(ImageMethod::Adaptive)?;
        let header_bits_len = ENCRYPTED_HEADER_LEN * 8;
        let header_slots_n = header_bits_len
            .checked_mul(STC_W)
            .ok_or(WhisperError::ExtractionFailed)?;
        let mut scatter =
            ScatterIter::new(offset, scatter_slots, header_slots_n, keys.scatter_rng());

        let mut h_stego = Vec::with_capacity(header_slots_n);
        for _ in 0..header_slots_n {
            let slot = scatter.next().ok_or(WhisperError::ExtractionFailed)?;
            h_stego.push(self.storage.read_lsb(slot)?);
        }
        let header_bits = stc_extract(&h_stego, header_bits_len)?;
        let header_vec = bits_to_bytes(&header_bits).map_err(|_| WhisperError::ExtractionFailed)?;
        let encrypted_header: [u8; ENCRYPTED_HEADER_LEN] = header_vec
            .try_into()
            .map_err(|_| WhisperError::ExtractionFailed)?;

        let header = decrypt_header(
            keys,
            salt,
            &encrypted_header,
            cap.usable_bytes,
            self.max_payload_bytes,
        )?;

        let ct_len = header
            .payload_len
            .checked_add(TAG_LEN)
            .ok_or(WhisperError::ExtractionFailed)?;
        let ct_bits_len = ct_len
            .checked_mul(8)
            .ok_or(WhisperError::ExtractionFailed)?;
        let payload_slots_n = ct_bits_len
            .checked_mul(STC_W)
            .ok_or(WhisperError::ExtractionFailed)?;

        let mut p_stego = Vec::with_capacity(payload_slots_n);
        for _ in 0..payload_slots_n {
            let slot = scatter.next().ok_or(WhisperError::ExtractionFailed)?;
            p_stego.push(self.storage.read_lsb(slot)?);
        }
        let ct_bits = stc_extract(&p_stego, ct_bits_len)?;
        let encrypted_payload =
            bits_to_bytes(&ct_bits).map_err(|_| WhisperError::ExtractionFailed)?;

        decrypt_payload(
            keys,
            salt,
            &encrypted_header,
            &encrypted_payload,
            header.payload_len,
        )
    }

    /// Low byte of every embeddable channel sample (used by PoV chi-square detection).
    pub(crate) fn embeddable_low_bytes(&self) -> Vec<u8> {
        match &self.storage {
            PixelStorage::U8 {
                samples,
                total_channels,
                embed_channels,
            } => {
                let mut out = Vec::with_capacity(samples.len());
                for (i, &v) in samples.iter().enumerate() {
                    if i % total_channels < *embed_channels {
                        out.push(v);
                    }
                }
                out
            }
            PixelStorage::U16 {
                samples,
                total_channels,
                embed_channels,
            } => {
                let mut out = Vec::with_capacity(samples.len());
                for (i, &v) in samples.iter().enumerate() {
                    if i % total_channels < *embed_channels {
                        out.push((v & 0xFF) as u8);
                    }
                }
                out
            }
        }
    }
}

impl Carrier for ImageCarrier {
    fn format(&self) -> Format {
        self.format
    }

    fn capacity(&self) -> Result<CapacityInfo, WhisperError> {
        self.capacity_for_method(self.method)
    }

    fn embed(&self, payload: &[u8], passphrase: &Passphrase) -> Result<EmbedOutput, WhisperError> {
        let cap = self.capacity()?;
        let required_bytes =
            payload
                .len()
                .checked_add(ENVELOPE_OVERHEAD)
                .ok_or(WhisperError::PayloadTooLarge {
                    payload_len: payload.len(),
                    max_len: self.max_payload_bytes,
                })?;
        if required_bytes > cap.raw_bytes {
            return Err(WhisperError::InsufficientCapacity {
                required: required_bytes,
                available: cap.raw_bytes,
            });
        }

        let num_slots = self.storage.num_slots()?;
        let scatter_slots_usize =
            num_slots
                .checked_sub(SALT_BITS)
                .ok_or(WhisperError::InsufficientCapacity {
                    required: required_bytes,
                    available: cap.raw_bytes,
                })?;
        let scatter_slots = u32::try_from(scatter_slots_usize).map_err(|_| {
            WhisperError::InvalidInput("image has more than u32::MAX embeddable slots".to_owned())
        })?;
        let offset = u32::try_from(SALT_BITS).map_err(|_| WhisperError::CryptoFailure)?;

        let (envelope, keys) =
            seal_with_keys(passphrase, payload, self.max_payload_bytes, &self.kdf)?;

        let mut coin_seed = [0u8; 32];
        SysRng
            .try_fill_bytes(&mut coin_seed)
            .map_err(|_| WhisperError::CryptoFailure)?;
        let mut coin_rng = ChaCha20Rng::from_seed(coin_seed);

        let mut storage = self.clone_storage();

        // Write fixed-position 16-byte salt (slots 0..128) using ±1 LSB matching
        for (slot, bit) in bytes_to_bits(&envelope.salt).enumerate() {
            let coin = (coin_rng.next_u32() & 1) != 0;
            storage.write_lsb(slot, bit, coin)?;
        }

        match self.method {
            ImageMethod::Standard => {
                let body_len = ENCRYPTED_HEADER_LEN
                    .checked_add(envelope.encrypted_payload.len())
                    .ok_or(WhisperError::CryptoFailure)?;
                let body_bits_count = body_len.checked_mul(8).ok_or(WhisperError::CryptoFailure)?;

                let mut scatter =
                    ScatterIter::new(offset, scatter_slots, body_bits_count, keys.scatter_rng());
                let body_bits = bytes_to_bits(&envelope.encrypted_header)
                    .chain(bytes_to_bits(&envelope.encrypted_payload));
                for bit in body_bits {
                    let slot = scatter.next().ok_or(WhisperError::InsufficientCapacity {
                        required: required_bytes,
                        available: cap.raw_bytes,
                    })?;
                    let coin = (coin_rng.next_u32() & 1) != 0;
                    storage.write_lsb(slot, bit, coin)?;
                }
            }
            ImageMethod::Adaptive => {
                let costs = self
                    .storage
                    .slot_costs(self.width as usize, self.height as usize)?;
                let header_bits: Vec<u8> = bytes_to_bits(&envelope.encrypted_header).collect();
                let payload_bits: Vec<u8> = bytes_to_bits(&envelope.encrypted_payload).collect();
                let header_slots_n = header_bits
                    .len()
                    .checked_mul(STC_W)
                    .ok_or(WhisperError::CryptoFailure)?;
                let payload_slots_n = payload_bits
                    .len()
                    .checked_mul(STC_W)
                    .ok_or(WhisperError::CryptoFailure)?;
                let total_body_slots = header_slots_n
                    .checked_add(payload_slots_n)
                    .ok_or(WhisperError::CryptoFailure)?;

                let mut scatter =
                    ScatterIter::new(offset, scatter_slots, total_body_slots, keys.scatter_rng());

                // Header STC block
                let mut h_slots = Vec::with_capacity(header_slots_n);
                let mut h_cover = Vec::with_capacity(header_slots_n);
                let mut h_costs = Vec::with_capacity(header_slots_n);
                for _ in 0..header_slots_n {
                    let slot = scatter.next().ok_or(WhisperError::InsufficientCapacity {
                        required: required_bytes,
                        available: cap.raw_bytes,
                    })?;
                    h_slots.push(slot);
                    h_cover.push(self.storage.read_lsb(slot)?);
                    h_costs.push(*costs.get(slot).unwrap_or(&1.0));
                }
                let h_stego = stc_embed(&h_cover, &h_costs, &header_bits)?;
                for (&slot, &bit) in h_slots.iter().zip(h_stego.iter()) {
                    let coin = (coin_rng.next_u32() & 1) != 0;
                    storage.write_lsb(slot, bit, coin)?;
                }

                // Payload STC block
                let mut p_slots = Vec::with_capacity(payload_slots_n);
                let mut p_cover = Vec::with_capacity(payload_slots_n);
                let mut p_costs = Vec::with_capacity(payload_slots_n);
                for _ in 0..payload_slots_n {
                    let slot = scatter.next().ok_or(WhisperError::InsufficientCapacity {
                        required: required_bytes,
                        available: cap.raw_bytes,
                    })?;
                    p_slots.push(slot);
                    p_cover.push(self.storage.read_lsb(slot)?);
                    p_costs.push(*costs.get(slot).unwrap_or(&1.0));
                }
                let p_stego = stc_embed(&p_cover, &p_costs, &payload_bits)?;
                for (&slot, &bit) in p_slots.iter().zip(p_stego.iter()) {
                    let coin = (coin_rng.next_u32() & 1) != 0;
                    storage.write_lsb(slot, bit, coin)?;
                }
            }
        }

        let (bytes, mut warnings) = self.encode_image(&storage)?;
        if let Some(w) = fill_ratio_warning(required_bytes, cap.raw_bytes) {
            warnings.push(w);
        }
        Ok(EmbedOutput { bytes, warnings })
    }

    fn extract(&self, passphrase: &Passphrase) -> Result<Zeroizing<Vec<u8>>, WhisperError> {
        let num_slots = self.storage.num_slots()?;
        if num_slots < ENVELOPE_OVERHEAD * 8 {
            return Err(WhisperError::ExtractionFailed);
        }

        let scatter_slots_usize = num_slots
            .checked_sub(SALT_BITS)
            .ok_or(WhisperError::ExtractionFailed)?;
        let scatter_slots =
            u32::try_from(scatter_slots_usize).map_err(|_| WhisperError::ExtractionFailed)?;
        let offset = u32::try_from(SALT_BITS).map_err(|_| WhisperError::ExtractionFailed)?;

        // Phase 1: read fixed-position salt and derive keys ONCE (no plaintext mode flag).
        let mut salt_bits = [0u8; SALT_BITS];
        for (slot, out_bit) in salt_bits.iter_mut().enumerate() {
            *out_bit = self.storage.read_lsb(slot)?;
        }
        let salt_vec = bits_to_bytes(&salt_bits).map_err(|_| WhisperError::ExtractionFailed)?;
        let salt: [u8; SALT_LEN] = salt_vec
            .try_into()
            .map_err(|_| WhisperError::ExtractionFailed)?;

        let keys = derive_keys(passphrase, &salt, &self.kdf)?;

        // Try preferred method first, then automatically fall back to the other method
        // so callers never have to remember whether Adaptive mode was used on embed.
        match self.method {
            ImageMethod::Standard => self
                .extract_standard(&keys, &salt, offset, scatter_slots)
                .or_else(|_| self.extract_adaptive(&keys, &salt, offset, scatter_slots)),
            ImageMethod::Adaptive => self
                .extract_adaptive(&keys, &salt, offset, scatter_slots)
                .or_else(|_| self.extract_standard(&keys, &salt, offset, scatter_slots)),
        }
    }
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]
mod tests {
    use super::*;
    use image::{ImageBuffer, Luma, LumaA, Rgb, Rgba};

    fn test_kdf() -> KdfParams {
        KdfParams::fast_for_testing()
    }

    fn make_png(img: DynamicImage) -> Vec<u8> {
        let mut buf = Vec::new();
        let encoder = PngEncoder::new(&mut buf);
        encoder
            .write_image(
                img.as_bytes(),
                img.width(),
                img.height(),
                img.color().into(),
            )
            .unwrap();
        buf
    }

    fn make_bmp(img: DynamicImage) -> Vec<u8> {
        let mut buf = Vec::new();
        let encoder = BmpEncoder::new(&mut buf);
        encoder
            .write_image(
                img.as_bytes(),
                img.width(),
                img.height(),
                img.color().into(),
            )
            .unwrap();
        buf
    }

    fn sample_rgb8(w: u32, h: u32) -> DynamicImage {
        DynamicImage::ImageRgb8(ImageBuffer::from_fn(w, h, |x, y| {
            Rgb([(x * 7) as u8, (y * 13) as u8, ((x + y) * 5) as u8])
        }))
    }

    fn sample_rgba8(w: u32, h: u32) -> DynamicImage {
        DynamicImage::ImageRgba8(ImageBuffer::from_fn(w, h, |x, y| {
            Rgba([
                (x * 7) as u8,
                (y * 13) as u8,
                ((x + y) * 5) as u8,
                (x ^ y) as u8,
            ])
        }))
    }

    fn sample_luma8(w: u32, h: u32) -> DynamicImage {
        DynamicImage::ImageLuma8(ImageBuffer::from_fn(w, h, |x, y| {
            Luma([(x * 3 + y * 5) as u8])
        }))
    }

    fn sample_lumaa8(w: u32, h: u32) -> DynamicImage {
        DynamicImage::ImageLumaA8(ImageBuffer::from_fn(w, h, |x, y| {
            LumaA([(x * 3 + y * 5) as u8, (255 - (x % 256)) as u8])
        }))
    }

    fn sample_rgb16(w: u32, h: u32) -> DynamicImage {
        DynamicImage::ImageRgb16(ImageBuffer::from_fn(w, h, |x, y| {
            Rgb([(x * 257) as u16, (y * 521) as u16, ((x + y) * 199) as u16])
        }))
    }

    fn sample_luma16(w: u32, h: u32) -> DynamicImage {
        DynamicImage::ImageLuma16(ImageBuffer::from_fn(w, h, |x, y| {
            Luma([(x * 131 + y * 257) as u16])
        }))
    }

    #[test]
    fn round_trip_png_rgb8_rgba8_and_alpha_preserved() {
        let kdf = test_kdf();
        let pass = Passphrase::new("png-secret".to_owned());
        let payload = b"hidden inside png!";

        for img in [sample_rgb8(32, 32), sample_rgba8(32, 32)] {
            let orig_color = img.color();
            let orig_alpha: Option<Vec<u8>> = match &img {
                DynamicImage::ImageRgba8(b) => Some(b.pixels().map(|p| p[3]).collect()),
                _ => None,
            };
            let cover = make_png(img);
            let carrier = ImageCarrier::from_bytes_with_kdf(&cover, kdf).unwrap();
            let stego = carrier.embed(payload, &pass).unwrap();
            let extracted_carrier = ImageCarrier::from_bytes_with_kdf(&stego.bytes, kdf).unwrap();
            assert_eq!(extracted_carrier.color_type(), orig_color);
            assert_eq!(extracted_carrier.format(), Format::Png);

            let recovered = extracted_carrier.extract(&pass).unwrap();
            assert_eq!(recovered.as_slice(), payload.as_slice());

            if let Some(expected_alpha) = orig_alpha {
                let decoded = image::load_from_memory(&stego.bytes).unwrap().to_rgba8();
                let actual_alpha: Vec<u8> = decoded.pixels().map(|p| p[3]).collect();
                assert_eq!(actual_alpha, expected_alpha);
            }
        }
    }

    #[test]
    fn grayscale_and_16bit_png_are_preserved() {
        let kdf = test_kdf();
        let pass = Passphrase::new("preserve-mode".to_owned());
        let payload = b"preserve grayscale and 16-bit";

        for (img, expected_bits_per_pixel) in [
            (sample_luma8(40, 40), 1usize),
            (sample_lumaa8(40, 40), 1usize),
            (sample_luma16(40, 40), 1usize),
            (sample_rgb16(32, 32), 3usize),
        ] {
            let expected_color = img.color();
            let expected_raw = (img.width() * img.height()) as usize * expected_bits_per_pixel / 8;
            let cover = make_png(img);
            let carrier = ImageCarrier::from_bytes_with_kdf(&cover, kdf).unwrap();
            assert_eq!(carrier.capacity().unwrap().raw_bytes, expected_raw);

            let stego = carrier.embed(payload, &pass).unwrap();
            let out_carrier = ImageCarrier::from_bytes_with_kdf(&stego.bytes, kdf).unwrap();
            assert_eq!(out_carrier.color_type(), expected_color);
            let recovered = out_carrier.extract(&pass).unwrap();
            assert_eq!(recovered.as_slice(), payload.as_slice());
        }
    }

    #[test]
    fn round_trip_bmp_rgb8_rgba8() {
        let kdf = test_kdf();
        let pass = Passphrase::new("bmp-secret".to_owned());
        let payload = b"hidden inside bmp!";

        for img in [sample_rgb8(32, 32), sample_rgba8(32, 32)] {
            let orig_color = img.color();
            let cover = make_bmp(img);
            let carrier = ImageCarrier::from_bytes_with_kdf(&cover, kdf).unwrap();
            let stego = carrier.embed(payload, &pass).unwrap();
            let out_carrier = ImageCarrier::from_bytes_with_kdf(&stego.bytes, kdf).unwrap();
            assert_eq!(out_carrier.format(), Format::Bmp);
            assert_eq!(out_carrier.color_type(), orig_color);
            let recovered = out_carrier.extract(&pass).unwrap();
            assert_eq!(recovered.as_slice(), payload.as_slice());
        }
    }

    #[test]
    fn wrong_passphrase_and_clean_cover_return_extraction_failed() {
        let kdf = test_kdf();
        let cover = make_png(sample_rgb8(24, 24));
        let carrier = ImageCarrier::from_bytes_with_kdf(&cover, kdf).unwrap();
        let pass = Passphrase::new("right".to_owned());
        let wrong = Passphrase::new("wrong".to_owned());

        let clean_err = carrier.extract(&pass).unwrap_err();
        assert!(matches!(clean_err, WhisperError::ExtractionFailed));

        let stego = carrier.embed(b"secret", &pass).unwrap();
        let stego_carrier = ImageCarrier::from_bytes_with_kdf(&stego.bytes, kdf).unwrap();
        let wrong_err = stego_carrier.extract(&wrong).unwrap_err();
        assert!(matches!(wrong_err, WhisperError::ExtractionFailed));
    }

    #[test]
    fn over_capacity_and_max_capacity_round_trip() {
        let kdf = test_kdf();
        let pass = Passphrase::new("cap-test".to_owned());
        let cover = make_png(sample_rgb8(16, 16));
        let carrier = ImageCarrier::from_bytes_with_kdf(&cover, kdf).unwrap();
        let cap = carrier.capacity().unwrap();
        assert_eq!(cap.raw_bytes, 16 * 16 * 3 / 8); // 96 bytes
        assert_eq!(cap.usable_bytes, 96 - ENVELOPE_OVERHEAD); // 43 bytes

        // Exactly max usable capacity succeeds (and exercises dense ScatterIter)
        let exact = vec![0x5Au8; cap.usable_bytes];
        let stego = carrier.embed(&exact, &pass).unwrap();
        let recovered = ImageCarrier::from_bytes_with_kdf(&stego.bytes, kdf)
            .unwrap()
            .extract(&pass)
            .unwrap();
        assert_eq!(recovered.as_slice(), exact.as_slice());

        // One byte over capacity fails cleanly
        let too_big = vec![0x5Au8; cap.usable_bytes + 1];
        let err = carrier.embed(&too_big, &pass).unwrap_err();
        assert!(matches!(err, WhisperError::InsufficientCapacity { .. }));
    }

    #[test]
    fn rejects_indexed_png_and_bmp() {
        // Minimal 1x1 indexed PNG header (color_type = 3 at byte 25)
        let mut indexed_png = vec![0u8; 32];
        indexed_png[..8].copy_from_slice(PNG_MAGIC);
        indexed_png[12..16].copy_from_slice(b"IHDR");
        indexed_png[25] = 3;
        let err = ImageCarrier::from_bytes_with_kdf(&indexed_png, test_kdf());
        assert!(matches!(err, Err(WhisperError::InvalidInput(_))));

        // Minimal 8-bpp BMP header (BITMAPINFOHEADER, size=40, bpp=8 at 28..30)
        let mut indexed_bmp = vec![0u8; 54];
        indexed_bmp[..2].copy_from_slice(BMP_MAGIC);
        indexed_bmp[14..18].copy_from_slice(&40u32.to_le_bytes());
        indexed_bmp[28..30].copy_from_slice(&8u16.to_le_bytes());
        let err = ImageCarrier::from_bytes_with_kdf(&indexed_bmp, test_kdf());
        assert!(matches!(err, Err(WhisperError::InvalidInput(_))));
    }

    #[test]
    fn rejects_corrupted_and_garbage_inputs() {
        for bad in [
            &b""[..],
            &b"not an image"[..],
            PNG_MAGIC,
            BMP_MAGIC,
            &make_png(sample_rgb8(8, 8))[..20],
            &make_bmp(sample_rgb8(8, 8))[..20],
        ] {
            assert!(ImageCarrier::from_bytes_with_kdf(bad, test_kdf()).is_err());
        }
    }

    #[test]
    fn png_preserves_icc_and_warns_on_dropped_text_chunk() {
        let img = sample_rgb8(24, 24);
        let mut cover = Vec::new();
        let mut encoder = PngEncoder::new(&mut cover);
        let fake_icc = b"dummy-icc-profile-bytes".to_vec();
        let _ = encoder.set_icc_profile(fake_icc.clone());
        encoder
            .write_image(
                img.as_bytes(),
                img.width(),
                img.height(),
                img.color().into(),
            )
            .unwrap();

        let carrier = ImageCarrier::from_bytes_with_kdf(&cover, test_kdf()).unwrap();
        assert_eq!(carrier.icc_profile(), Some(fake_icc.as_slice()));

        let stego = carrier
            .embed(b"with icc", &Passphrase::new("icc-pass".to_owned()))
            .unwrap();
        let out_carrier = ImageCarrier::from_bytes_with_kdf(&stego.bytes, test_kdf()).unwrap();
        assert_eq!(out_carrier.icc_profile(), Some(fake_icc.as_slice()));
    }

    #[test]
    fn scan_dropped_png_chunks_detects_text_chunk() {
        // Synthetic chunk sequence: magic + IHDR + tEXt + IEND
        let mut buf = Vec::new();
        buf.extend_from_slice(PNG_MAGIC);
        for (ctype, data) in [
            (*b"IHDR", vec![0u8; 13]),
            (*b"tEXt", b"Comment\0hi".to_vec()),
            (*b"IEND", vec![]),
        ] {
            buf.extend_from_slice(&(data.len() as u32).to_be_bytes());
            buf.extend_from_slice(&ctype);
            buf.extend_from_slice(&data);
            buf.extend_from_slice(&[0u8; 4]);
        }
        let dropped = scan_dropped_png_chunks(&buf);
        assert_eq!(dropped, vec!["tEXt".to_owned()]);
    }

    #[test]
    fn from_bytes_with_limits_enforces_dimensions() {
        let img = sample_rgb8(16, 16);
        let mut cover = Vec::new();
        PngEncoder::new(&mut cover)
            .write_image(
                img.as_bytes(),
                img.width(),
                img.height(),
                img.color().into(),
            )
            .unwrap();

        let tight = Limits {
            max_image_width: 8,
            ..Limits::default()
        };
        assert!(ImageCarrier::from_bytes_with_limits(&cover, tight).is_err());
        assert!(ImageCarrier::from_bytes_with_limits(&cover, Limits::default()).is_ok());
    }

    #[test]
    fn adaptive_suniward_stc_round_trip_and_wrong_passphrase() {
        let img = sample_rgb8(36, 36);
        let mut cover = Vec::new();
        PngEncoder::new(&mut cover)
            .write_image(
                img.as_bytes(),
                img.width(),
                img.height(),
                img.color().into(),
            )
            .unwrap();

        let pass = Passphrase::new("adaptive-pw".to_owned());
        let wrong = Passphrase::new("wrong-pw".to_owned());
        let payload = b"adaptive s-uniward + stc payload!";

        let carrier = ImageCarrier::from_bytes_with_kdf(&cover, test_kdf())
            .unwrap()
            .with_method(ImageMethod::Adaptive);
        assert_eq!(carrier.method(), ImageMethod::Adaptive);
        let stego = carrier.embed(payload, &pass).unwrap();

        // Extracts cleanly WITHOUT specifying ImageMethod::Adaptive (auto-detected)
        let extracted_auto = ImageCarrier::from_bytes_with_kdf(&stego.bytes, test_kdf())
            .unwrap()
            .extract(&pass)
            .unwrap();
        assert_eq!(extracted_auto.as_slice(), payload);

        let extracted = ImageCarrier::from_bytes_with_kdf(&stego.bytes, test_kdf())
            .unwrap()
            .with_method(ImageMethod::Adaptive)
            .extract(&pass)
            .unwrap();
        assert_eq!(extracted.as_slice(), payload);

        assert!(matches!(
            ImageCarrier::from_bytes_with_kdf(&stego.bytes, test_kdf())
                .unwrap()
                .with_method(ImageMethod::Adaptive)
                .extract(&wrong),
            Err(WhisperError::ExtractionFailed)
        ));
    }
}
