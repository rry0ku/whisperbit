# Image Formats (`png`, `bmp`)

## Theory & Pixel Preservation
- Stores the 16-byte salt in fixed bit slots `0..128` (MSB-first), then scatters the encrypted header and payload across remaining slots using a pinned `u32` Fisher-Yates permutation (`ScatterIter`) seeded from `HKDF-SHA256(Argon2id(...))`.
- `ScatterIter` automatically uses a sparse `HashMap<u32, u32>` for low-fill embeds and switches to a dense `Vec<u32>` when requested bits reach `>= 25%` of slots — both produce identical index sequences (covered by unit tests and golden vectors).
- **Pixel preservation:**
  - `Rgb8`/`Rgba8`/`Rgb16`/`Rgba16`: 3 bits/pixel (R, G, B); alpha channel untouched.
  - `Luma8`/`LumaA8`/`Luma16`/`LumaA16`: 1 bit/pixel (grayscale stays grayscale).
  - Indexed/palette PNG (`color_type == 3`), indexed BMP (`<= 8 bpp`), and floating-point images are rejected rather than silently expanded or downconverted.
  - BMP encoder (`image 0.25`) preserves `Rgb8`/`Rgba8` only.

## Metadata Behavior on Re-encode
- **PNG:** preserves `iCCP` (ICC) and `eXIf` (EXIF) via `image`'s encoder hooks. Other ancillary chunks (`tEXt`, `iTXt`, `zTXt`, `pHYs`, `tIME`, `gAMA`, `cHRM`) are dropped on re-encode and reported as warnings.
- **BMP:** `image::codecs::bmp::BmpEncoder` does not preserve ICC or EXIF metadata; warnings are emitted if present on input.

## Detection & Thresholds
Uses Westfeld & Pfitzmann Pairs-of-Values `(2k, 2k+1)` chi-square with Wilson-Hilferty upper-tail p-value:
- `p >= 0.95` → `elevated`
- `0.50 <= p < 0.95` → `moderate`
- `p < 0.50` → `low`

### Honest False-Positive / False-Negative Caveats
- **Low-fill scattered LSB** can evade global PoV chi-square completely.
- **Real-world noisy, high-ISO, or dithered photos** were **not** benchmarked in CI here; PoV chi-square is well known in steganalysis literature to produce elevated false-positive rates on such images.
- Solid-color or nearly flat images (`df < 5`) cannot be evaluated by PoV and report `low` with an explicit caveat.
