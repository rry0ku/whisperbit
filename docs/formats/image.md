# Image Formats (`png`, `bmp`, `jpeg`, `webp`)

## Theory & Pixel Preservation
- Stores the 16-byte salt in fixed bit slots `0..128` (MSB-first), then scatters the encrypted header and payload across remaining slots using a pinned `u32` Fisher-Yates permutation (`ScatterIter`) seeded from `HKDF-SHA256(Argon2id(...))`.
- **LSB Matching (±1):** standard mode modifies samples by `+1` or `-1` (chosen randomly via `SysRng`-seeded `ChaCha20Rng` and clamped at `0`/`max`) when bit 0 differs. Extraction still reads only bit 0 (100% compatible with existing golden fixtures), while Pairs-of-Values artifacts created by simple LSB replacement are eliminated.
- **Content-adaptive S-UNIWARD + STC (`--adaptive`):** optional mode combining Daubechies-8 (`db8`) 2D directional wavelet residuals (`LH`, `HL`, `HH`) with a rate-`1/2` binary Syndrome-Trellis Code (`h = 7`, `w = 2`, 128-state Viterbi solver) and `±1` LSB matching. High-cost flat/saturated pixels are avoided in favor of noisy textures at half raw capacity. Extraction auto-detects Standard vs Adaptive with a single Argon2id derivation and no plaintext mode flag.
- **Fill-ratio warning:** embeds exceeding `5%` of raw capacity emit an explicit warning.
- `ScatterIter` automatically uses a sparse `HashMap<u32, u32>` for low-fill embeds and switches to a dense `Vec<u32>` when requested bits reach `>= 25%` of slots. Both produce identical index sequences (covered by unit tests and golden vectors).
- **Pixel preservation:**
  - `Rgb8`/`Rgba8`/`Rgb16`/`Rgba16`: 3 bits/pixel (R, G, B); alpha channel untouched.
  - `Luma8`/`LumaA8`/`Luma16`/`LumaA16`: 1 bit/pixel (grayscale stays grayscale).
  - Indexed/palette PNG (`color_type == 3`), indexed BMP (`<= 8 bpp`), and floating-point images are rejected rather than silently expanded or downconverted.
  - BMP encoder (`image 0.25`) preserves `Rgb8`/`Rgba8` only.

## Metadata Behavior on Re-encode
- **PNG:** preserves `iCCP` (ICC) and `eXIf` (EXIF) via `image`'s encoder hooks. Other ancillary chunks (`tEXt`, `iTXt`, `zTXt`, `pHYs`, `tIME`, `gAMA`, `cHRM`) are dropped on re-encode and reported as warnings.
- **BMP:** `image::codecs::bmp::BmpEncoder` does not preserve ICC or EXIF metadata; warnings are emitted if present on input.

## Detection & Thresholds
Uses both Westfeld & Pfitzmann Pairs-of-Values `(2k, 2k+1)` chi-square (Wilson-Hilferty upper-tail p-value) and **RS Analysis** (Fridrich, Goljan & Du 2001) with 4-byte groups and masks `M = [0, 1, 1, 0]` / `-M = [0, -1, -1, 0]`:
- PoV: `p >= 0.95` elevated, `0.50 <= p < 0.95` moderate, `p < 0.50` low.
- RS asymmetry `delta = |R_M - R_-M| + |S_M - S_-M|`: `>= 0.08` elevated, `>= 0.03` moderate.
- Note: both PoV and RS specifically catch **LSB replacement**. `±1` LSB matching and S-UNIWARD+STC intentionally evade both tests (which does **not** make them invisible to modern Rich Model or deep-learning steganalyzers).

### Honest False-Positive / False-Negative Caveats
- **Low-fill scattered LSB** can evade global PoV chi-square completely.
- **Real-world noisy, high-ISO, or dithered photos** were **not** benchmarked in CI here; PoV chi-square is well known in steganalysis literature to produce elevated false-positive rates on such images.
- Solid-color or nearly flat images (`df < 5`) cannot be evaluated by PoV and report `low` with an explicit caveat.

## JPEG (`.jpg`, `.jpeg`)

- Stores the encrypted envelope inside ISO/IEC 10918-1 `COM` (`0xFF 0xFE`) comment segments placed immediately before `SOS` (`0xFF 0xDA`).
- Payloads larger than `65,533` bytes are split across multiple consecutive `COM` segments (each segment's big-endian `u16` length includes the 2 length bytes themselves).
- Zero re-compression occurs: quantization tables, Huffman tables, `APPn` metadata (EXIF/ICC/JFIF), and `SOS`..EOF scan data are copied byte-for-byte unchanged.
- Existing `COM` segments are replaced on embed, and a warning is emitted when that happens.
- Default limits: `max_jpeg_bytes` is `64 MiB` and `max_jpeg_comment_bytes` is `1 MiB`.

### JPEG Detection & Caveats
- `whisperbit detect` reads `COM` segments and measures byte length, Shannon entropy, and non-ASCII byte count. Any JPEG marker inspector trivially reveals binary data stored in `COM`.
- Social media platforms, messaging apps, and image re-encoders commonly strip `COM` segments.
- Cameras and editors occasionally store vendor or ASCII data inside `COM`, so small or plain-text comments can still appear on clean files.

## WebP (`.webp`)

- Stores the encrypted envelope inside a RIFF `XMP ` metadata chunk without re-compressing image frames (works on lossy `VP8 `, lossless `VP8L`, and extended `VP8X` files).
- For simple `VP8 ` or `VP8L` inputs, `whisperbit` synthesizes a spec-compliant 10-byte `VP8X` header with the XMP flag (`0x04`) set (plus the alpha flag `0x10` when present in `VP8L`).
- Image, animation, `EXIF`, and `ICCP` chunks are preserved byte-for-byte. Odd-length `XMP ` payloads receive the required 1-byte RIFF pad.
- Existing `XMP ` chunks are replaced on embed, and a warning is emitted when that happens.
- Default limits: `max_webp_bytes` is `64 MiB` and `max_webp_chunk_bytes` is `1 MiB`.

### WebP Detection & Caveats
- `whisperbit detect` inspects the `XMP ` chunk's length, Shannon entropy, and non-ASCII byte count. High-entropy binary data in `XMP ` is easy to spot with any RIFF chunk inspector.
- Social media platforms, messaging apps, and re-encoders commonly strip WebP metadata chunks (`XMP `, `EXIF`, `ICCP`).
