# Audio Formats (`wav`, `flac`)

## Theory & Sample Preservation
- Embeds 1 bit per interleaved signed integer PCM sample (bit 0 only: `(s & !1) | bit`), reusing the same pinned `u32` hybrid sparse/dense `ScatterIter` as PNG/BMP.
- Modifying bit 0 in two's complement never overflows any signed integer depth `b >= 2`.
- Tests verify every output sample differs from the cover **only in bit 0**, with identical sample count, sample rate, channel count, and bit depth.
- **WAV (`hound 3.5.1`):** integer PCM `8`, `16`, `24`, `32`-bit. IEEE float WAVs are rejected. For `WAVE_FORMAT_EXTENSIBLE`, non-PCM subformats and mismatched `valid_bits_per_sample != container_bits` are rejected; non-default `channel_mask` values emit a warning because `hound` writes the default mask.
- **FLAC (`claxon 0.4.3` + `flacenc 0.5.1`):** enforces `8..=24` bits/sample and `1..=8` channels. Outputs are verified with the reference `flac -t` CLI in CI.

## Limits & Silence Warnings
- Configurable `Limits::max_audio_memory_bytes` (default `1 GiB`, budgeted at `12 bytes/sample` across in-memory copies ≈ 89.4M samples / ~17 min of 44.1 kHz stereo).
- Long runs of digital silence (`0` samples) trigger a warning on `embed` because flipping `0 → ±1` creates obvious low-level noise.

## Detection & Thresholds
- **PoV chi-square** on the low byte `(sample & 0xFF)` using the same thresholds as images (`p >= 0.95` elevated, `0.50 <= p < 0.95` moderate, `p < 0.50` low).
- **Silence isolated `±1` flips:** counts `±1` samples immediately flanked by exact zeros (`0, ±1, 0`). `>= 64` flips → `elevated`; `>= 16` → at least `moderate`.

### Honest False-Positive Caveats
- Lossy-re-encoded audio (e.g. MP3/AAC decoded to WAV) and high-noise recordings were **not** benchmarked in CI here; PoV chi-square can produce false positives on already-randomized LSBs.
- Low-fill scattered LSB inside active audio can evade global PoV chi-square.
