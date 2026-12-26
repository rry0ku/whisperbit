# whisperbit

A multi-format steganography toolkit in Rust (2024 edition) that hides authenticated, encrypted payloads inside images, audio, text, Git branches, PDFs, and QR codes.

> **Educational / Portfolio Project:** Outputs may look identical to humans, but they are **not undetectable**. Do **not** use `whisperbit` for real covert communication or operational security. See [THREAT_MODEL.md](THREAT_MODEL.md) for what is and is not protected.

## Features

| Format | Technique | Key / Scattering | Extra Flags | Docs |
|---|---|---|---|---|
| **PNG / BMP** | Lossless LSB (RGB / Grayscale; preserves 16-bit PNG & alpha) | Fixed salt + `ChaCha20Rng` | Auto-detected | [docs/formats/image.md](docs/formats/image.md) |
| **WAV / FLAC** | Integer PCM LSB (bit 0 only) | Fixed salt + `ChaCha20Rng` | Auto-detected | [docs/formats/audio.md](docs/formats/audio.md) |
| **Zero-Width Text** | Radix-3 over `U+200B`/`U+200C`/`U+200D` (coexists with ZWJ emoji) | Evenly-spaced salt + `ChaCha20Rng` | Auto-detected | [docs/formats/zero-width-text.md](docs/formats/zero-width-text.md) |
| **Git** | 5 bits/commit in author timestamp seconds (**new branch only**) | Sequential newest-to-oldest | `--branch` | [docs/formats/git.md](docs/formats/git.md) |
| **PDF** | `/Info /Keywords`, `3 Tr` invisible text, or `TJ` word spacing | Sequential | `--method` | [docs/formats/pdf.md](docs/formats/pdf.md) |
| **QR Code** | Reed-Solomon EC-tail perturbation (`m = t / 2`) | Sequential | `--format qr` | [docs/formats/qr.md](docs/formats/qr.md) |

## Encryption Envelope
Every carrier wraps payloads in the same 53-byte-overhead envelope with no plaintext magic bytes or length:
- **Argon2id** (`v0x13`, `64 MiB / t=3 / p=1`) with a fresh 16-byte random salt per embed
- **HKDF-SHA256** domain separation into `aead_key`, distinct `header_nonce` and `payload_nonce`, and `scatter_seed`
- **AES-256-GCM** encrypted fixed-size header (`version: u8`, `payload_len: u32 BE`) + encrypted payload
- Interactive passphrase prompt via `rpassword` (never a CLI argument); secrets zeroized on drop
- Wrong passphrase, tampered data, and "no payload present" return the same error (`ExtractionFailed`)

## Quick Start

```sh
cargo build --release

# Inspect capacity and recommend the best-fitting carrier
cargo run -- capacity cover.png audio.wav notes.txt --payload secret.bin --json

# Embed (prompts for passphrase twice; never overwrites without --force)
cargo run -- embed --in cover.png --payload secret.bin --out stego.png

# Extract (supports multiple --in files into an output directory)
cargo run -- extract --in stego.png --out recovered.bin

# Heuristic detection (likelihood only, never certainty)
cargo run -- detect stego.png stego.wav --json

# Format-specific options
cargo run -- embed --in doc.pdf --payload secret.bin --out stego.pdf --method word-spacing
cargo run -- embed --in qr.png --payload secret.bin --out stego_qr.png --format qr
cargo run -- embed --in ./demo-repo --payload secret.bin --out stego-branch
```

## Verification & Fuzzing

```sh
cargo fmt --all -- --check
cargo clippy --workspace --all-targets -- -D warnings
cargo test --workspace       # includes flac -t, git fsck --full, pdftoppm, and E2E tests
cargo deny check

# Smoke-test any parser fuzz target (nightly required)
cargo +nightly fuzz run fuzz_image -- -max_total_time=30
cargo +nightly fuzz run fuzz_wav -- -max_total_time=30
cargo +nightly fuzz run fuzz_flac -- -max_total_time=30
cargo +nightly fuzz run fuzz_zwtext -- -max_total_time=30
cargo +nightly fuzz run fuzz_pdf -- -max_total_time=30
cargo +nightly fuzz run fuzz_qr -- -max_total_time=30
```

External tools used by integration tests: `flac` (FLAC validation), `git` (`git fsck --full`), and `poppler-utils` (`pdftoppm` PDF rendering).
