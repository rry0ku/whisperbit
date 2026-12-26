# Audio Formats (`wav`, `flac`, `mp3`)

## Theory & Sample Preservation
- Embeds 1 bit per interleaved signed integer PCM sample using **±1 LSB matching** (clamped to the sample depth's signed min/max) and the same pinned `u32` hybrid sparse/dense `ScatterIter` as PNG/BMP.
- Extraction still reads only bit 0 (100% compatible with existing golden fixtures), while eliminating Pairs-of-Values artifacts created by simple LSB replacement.
- Tests verify every output sample differs from the cover by **at most ±1**, with identical sample count, sample rate, channel count, and bit depth.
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

## MP3 (`.mp3`)

- Stores the encrypted envelope inside an ID3v2.3 or ID3v2.4 `PRIV` frame with an empty owner identifier (leading `0x00` byte followed immediately by the envelope, with no plaintext magic string).
- All MPEG audio frames and other ID3 metadata frames (`TIT2`, `TPE1`, `APIC`, etc.) are preserved bit-for-bit with zero audio re-encoding.
- Raw MP3 files without an existing ID3v2 header get a fresh ID3v2.3 tag on embed.
- ID3v2.2, global unsynchronisation (`flags & 0x80`), and extended headers (`flags & 0x40`) are rejected with a clear error.
- Existing empty-owner `PRIV` frames are replaced on embed, and a warning is emitted when that happens.
- Default limits: `max_mp3_bytes` is `64 MiB` and `max_mp3_priv_bytes` is `1 MiB`.

### MP3 Detection & Caveats
- `whisperbit detect` inspects `PRIV` frame payloads for byte length, Shannon entropy, and non-ASCII bytes. Any ID3 tag inspector trivially reveals binary data stored in `PRIV`.
- Social media platforms, streaming services, and audio re-encoders strip ID3 metadata tags and re-encode audio.
- Some media players and streaming tools legitimately store binary data inside `PRIV` frames.
