use crate::crypto::DEFAULT_MAX_PAYLOAD_BYTES;

/// Estimated peak memory bytes per decoded PCM sample across in-memory copies
/// during embed/extract (4B stored `Vec<i32>` + 4B working clone + ~4B output buffer).
pub const PCM_BYTES_PER_SAMPLE_BUDGET: usize = 12;

/// Default maximum memory budget for decoded PCM audio (1 GiB, ~89.4M samples,
/// roughly 17 minutes of 44.1 kHz stereo audio).
pub const DEFAULT_MAX_AUDIO_MEMORY_BYTES: usize = 1024 * 1024 * 1024;

/// Default maximum image width in pixels.
pub const DEFAULT_MAX_IMAGE_WIDTH: u32 = 16_384;

/// Default maximum image height in pixels.
pub const DEFAULT_MAX_IMAGE_HEIGHT: u32 = 16_384;

/// Default maximum image decoder memory allocation (128 MiB).
pub const DEFAULT_MAX_IMAGE_DECODE_ALLOC_BYTES: u64 = 128 * 1024 * 1024;

/// Default maximum JPEG carrier size in bytes (64 MiB).
pub const DEFAULT_MAX_JPEG_BYTES: usize = 64 * 1024 * 1024;

/// Default maximum raw envelope capacity stored across JPEG `COM` segments (1 MiB).
pub const DEFAULT_MAX_JPEG_COMMENT_BYTES: usize = 1024 * 1024;

/// Default maximum WebP carrier size in bytes (64 MiB).
pub const DEFAULT_MAX_WEBP_BYTES: usize = 64 * 1024 * 1024;

/// Default maximum raw envelope capacity stored in a WebP `XMP ` chunk (1 MiB).
pub const DEFAULT_MAX_WEBP_CHUNK_BYTES: usize = 1024 * 1024;

/// Default maximum MP3 carrier size in bytes (64 MiB).
pub const DEFAULT_MAX_MP3_BYTES: usize = 64 * 1024 * 1024;

/// Default maximum raw envelope capacity stored in an MP3 ID3v2 `PRIV` frame (1 MiB).
pub const DEFAULT_MAX_MP3_PRIV_BYTES: usize = 1024 * 1024;

/// Default maximum plain-text carrier size (64 MiB).
pub const DEFAULT_MAX_TEXT_BYTES: usize = 64 * 1024 * 1024;

/// Default maximum number of Git commits walked along first-parent history.
pub const DEFAULT_MAX_GIT_COMMITS: usize = 100_000;

/// Default maximum PDF carrier size (64 MiB).
pub const DEFAULT_MAX_PDF_BYTES: usize = 64 * 1024 * 1024;

/// Default maximum PDF page count.
pub const DEFAULT_MAX_PDF_PAGES: usize = 1_000;

/// Default maximum raw envelope capacity for PDF metadata / invisible-text methods (64 KiB).
pub const DEFAULT_MAX_PDF_METADATA_BYTES: usize = 64 * 1024;

/// Configurable resource limits for hostile-input protection across carriers.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Limits {
    /// Maximum allowed plaintext payload size in bytes.
    pub max_payload_bytes: usize,
    /// Peak memory budget for decoded PCM audio (accounting for in-memory copies).
    pub max_audio_memory_bytes: usize,
    /// Maximum permitted image width in pixels.
    pub max_image_width: u32,
    /// Maximum permitted image height in pixels.
    pub max_image_height: u32,
    /// Maximum memory allocation permitted inside the image decoder.
    pub max_image_decode_alloc_bytes: u64,
    /// Maximum allowed plain-text carrier size in bytes.
    pub max_text_bytes: usize,
    /// Maximum number of Git commits walked along first-parent history.
    pub max_git_commits: usize,
    /// Maximum allowed PDF carrier size in bytes before invoking `lopdf::Document::load_mem`.
    pub max_pdf_bytes: usize,
    /// Maximum allowed PDF page count.
    pub max_pdf_pages: usize,
    /// Maximum raw envelope size for PDF `metadata` and `invisible-text` methods.
    pub max_pdf_metadata_bytes: usize,
    /// Maximum allowed JPEG carrier size in bytes.
    pub max_jpeg_bytes: usize,
    /// Maximum raw envelope capacity stored across JPEG `COM` segments.
    pub max_jpeg_comment_bytes: usize,
    /// Maximum allowed WebP carrier size in bytes.
    pub max_webp_bytes: usize,
    /// Maximum raw envelope capacity stored in a WebP `XMP ` chunk.
    pub max_webp_chunk_bytes: usize,
    /// Maximum allowed MP3 carrier size in bytes.
    pub max_mp3_bytes: usize,
    /// Maximum raw envelope capacity stored in an MP3 ID3v2 `PRIV` frame.
    pub max_mp3_priv_bytes: usize,
}

impl Default for Limits {
    fn default() -> Self {
        Self {
            max_payload_bytes: DEFAULT_MAX_PAYLOAD_BYTES,
            max_audio_memory_bytes: DEFAULT_MAX_AUDIO_MEMORY_BYTES,
            max_image_width: DEFAULT_MAX_IMAGE_WIDTH,
            max_image_height: DEFAULT_MAX_IMAGE_HEIGHT,
            max_image_decode_alloc_bytes: DEFAULT_MAX_IMAGE_DECODE_ALLOC_BYTES,
            max_text_bytes: DEFAULT_MAX_TEXT_BYTES,
            max_git_commits: DEFAULT_MAX_GIT_COMMITS,
            max_pdf_bytes: DEFAULT_MAX_PDF_BYTES,
            max_pdf_pages: DEFAULT_MAX_PDF_PAGES,
            max_pdf_metadata_bytes: DEFAULT_MAX_PDF_METADATA_BYTES,
            max_jpeg_bytes: DEFAULT_MAX_JPEG_BYTES,
            max_jpeg_comment_bytes: DEFAULT_MAX_JPEG_COMMENT_BYTES,
            max_webp_bytes: DEFAULT_MAX_WEBP_BYTES,
            max_webp_chunk_bytes: DEFAULT_MAX_WEBP_CHUNK_BYTES,
            max_mp3_bytes: DEFAULT_MAX_MP3_BYTES,
            max_mp3_priv_bytes: DEFAULT_MAX_MP3_PRIV_BYTES,
        }
    }
}

impl Limits {
    /// Maximum number of interleaved PCM samples allowed under `max_audio_memory_bytes`.
    pub fn max_pcm_samples(&self) -> usize {
        self.max_audio_memory_bytes / PCM_BYTES_PER_SAMPLE_BUDGET
    }
}
