# Threat Model

> **Plain Disclaimer:** `whisperbit` is an **educational and portfolio project**, **not** a tool for real covert communication, whistleblower safety, or operational security. Do not rely on it where detection or loss of data carries real-world risk.

## What `whisperbit` Protects Against
- **Confidentiality & integrity of the payload:** Argon2id (`64 MiB / t=3 / p=1`, fresh 16-byte salt per embed) + HKDF-SHA256 + AES-256-GCM with distinct header/payload nonces and AAD binding.
- **Passphrase leakage in process lists:** passphrases are prompted interactively via `rpassword` (never accepted as CLI arguments) and zeroized on drop via `zeroize`.
- **Oracle distinction between "wrong passphrase" and "no payload":** both return `WhisperError::ExtractionFailed`.
- **Hostile / malformed input files:** `#![forbid(unsafe_code)]`, clippy denies `unwrap`/`expect`/`panic` outside tests, configurable `Limits`, pre-allocation header length validation, and 6 `cargo-fuzz` targets (`fuzz_image`, `fuzz_wav`, `fuzz_flac`, `fuzz_zwtext`, `fuzz_pdf`, `fuzz_qr`).
- **Accidental destructive writes:** output files require `--force` to overwrite; Git mode only creates new branches (`PreviousValue::MustNotExist`).

## What `whisperbit` Does NOT Protect Against
- **Statistical & structural steganalysis:** outputs may look identical to humans, but every format has detectable signals (PoV chi-square, JPEG `COM`, WebP `XMP `, MP3 ID3v2 `PRIV`, silence flips, Unicode `Cf` counts, Git timestamp divergence, PDF `/Keywords`/`3 Tr`/`TJ`, QR Reed-Solomon syndromes).
- **Active wardens & re-encoding:** lossy compression (JPEG, MP3, Opus), image resizing, chat platform Unicode stripping (Discord/Slack/editors), PDF sanitization / "Print to PDF", or camera re-scanning destroy hidden payloads.
- **Metadata stripping:** `image` drops non-`iCCP`/`eXIf` PNG chunks; `hound` drops extra RIFF chunks and non-default `WAVE_FORMAT_EXTENSIBLE` channel masks; `flacenc` drops non-`STREAMINFO` metadata blocks. `whisperbit` emits warnings when this happens.
- **Endpoint compromise / memory forensics:** an attacker with access to the host running `whisperbit` can observe keys or plaintext before zeroization.
- **Traffic analysis & plausibility:** the existence of a modified file or branch may itself raise suspicion.

## Format Comparison

| Format | Capacity | Fragility | Detectability | Notable False-Positive Caveat |
|---|---|---|---|---|
| **PNG / BMP** | ~3 bpp (RGB) / 1 bpp (Gray) | High (lossy/resize destroys) | PoV chi-square (high fill); evades at low fill | Dithered/noisy photos trigger PoV |
| **JPEG (`.jpg`/`.jpeg`)** | Up to 1 MiB (configurable `COM` limit) | High (re-encoders/social media strip `COM`) | **Trivial** (inspect `COM` segment entropy/bytes) | Camera/editor ASCII or vendor `COM` comments |
| **WebP (`.webp`)** | Up to 1 MiB (configurable `XMP ` limit) | High (re-encoders/social media strip `XMP `) | **Trivial** (inspect `XMP ` chunk entropy/bytes) | Editors store normal XML text in `XMP ` |
| **WAV / FLAC** | 1 bit / PCM sample | High (lossy destroys) | PoV chi-square + silence `±1` flips | Noisy/lossy-re-encoded audio triggers PoV |
| **MP3 (`.mp3`)** | Up to 1 MiB (configurable `PRIV` limit) | High (re-encoders/tag strippers erase `PRIV`) | **Trivial** (inspect ID3v2 `PRIV` entropy/bytes) | Some players store binary data in `PRIV` |
| **Zero-Width Text** | ~1 byte / 5.06 gaps | High (platform stripping) | **Trivial** (counts `U+200B`/`C`/`D`) | Rare pasted invisible chars |
| **Git** | 5 bits / commit (min 85) | Medium (rebases alter) | **Trivial** (`git log --format=%ai`, diffing) | Legitimate amend/rebase/squash also mismatch |
| **PDF** | 64 KiB (`metadata`/`3 Tr`), 1 bit/space (`word-spacing`) | High (sanitizers/print) | **Trivial** (`pdfinfo`, `pdftotext`, `TJ ±1`) | Normal `/Keywords` or kerning `TJ` |
| **QR** | `m * blocks` (min ~V10-H) | High (blur/glare) | **Trivial** (recompute RS syndromes) | Physical camera noise also triggers syndromes |
