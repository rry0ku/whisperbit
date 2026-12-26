# whisperbit

A multi-format steganography toolkit written in **Rust (2024 edition)** that hides authenticated, encrypted payloads inside images, lossless audio, plain UTF-8 text, Git branches, PDFs, and QR codes — and extracts them back without needing the original cover file.

Built as a security-focused portfolio project with `#![forbid(unsafe_code)]`, strict hostile-input limits, uniform error handling, property-based tests, golden fixtures, end-to-end integration tests, `cargo-deny` auditing, and six `cargo-fuzz` targets.

> [!CAUTION]
> **Educational / Portfolio Project:** Outputs may look identical to humans, but they are **not undetectable**. Every format has documented statistical or structural signals that reveal modified carriers. Do **not** use `whisperbit` for real covert communication, whistleblower safety, or operational security. See [THREAT_MODEL.md](THREAT_MODEL.md) for what is and is not protected.

---

## Table of Contents

- [Architecture](#architecture)
- [Supported Formats](#supported-formats)
- [Encryption & Security Model](#encryption--security-model)
- [Installation & Prerequisites](#installation--prerequisites)
- [CLI Reference](#cli-reference)
  - [`embed`](#whisperbit-embed)
  - [`extract`](#whisperbit-extract)
  - [`capacity`](#whisperbit-capacity)
  - [`detect`](#whisperbit-detect)
- [Usage Examples](#usage-examples)
- [Heuristic Detection](#heuristic-detection)
- [Development, Testing & Fuzzing](#development-testing--fuzzing)
- [Documentation Index](#documentation-index)
- [License](#license)

---

## Architecture

`whisperbit` is organized as a Cargo workspace separating pure cryptographic/steganographic logic from terminal I/O:

```text
whisperbit/
├── crates/
│   ├── whisperbit-core/          # Pure library: crypto, Carrier trait, limits, formats, detect (no terminal I/O)
│   │   ├── src/
│   │   │   ├── carrier.rs        # Common Carrier trait, Format enum, CapacityInfo, EmbedOutput
│   │   │   ├── crypto.rs         # Argon2id + HKDF-SHA256 + AES-256-GCM envelope & two-phase API
│   │   │   ├── detect.rs         # Heuristic detectors (PoV chi-square, RS syndromes, structural checks)
│   │   │   ├── error.rs          # Typed WhisperError with uniform ExtractionFailed
│   │   │   ├── limits.rs         # Configurable resource budgets for hostile inputs
│   │   │   ├── lsb.rs            # Hybrid sparse/dense Fisher-Yates ScatterIter (pinned u32 sampler)
│   │   │   └── formats/          # image, pcm, wav, flac, zwtext, git, pdf, qr (+ qr_tables)
│   │   └── tests/
│   │       ├── fixtures/         # Committed golden stego fixtures (production Argon2id defaults)
│   │       ├── fixture_extract.rs
│   │       └── e2e_pipeline.rs   # detect (Low) -> embed -> detect (Elevated) -> extract
│   └── whisperbit-cli/           # Thin clap front end, rpassword prompt, rayon + indicatif batch mode
├── fuzz/                         # 6 cargo-fuzz targets (excluded from workspace)
├── docs/formats/                 # Per-format theory, limits, caveats, and detection notes
├── scripts/
│   └── make_demo_git_repo.sh     # Helper to generate a throwaway Git repo for local demos
├── .github/workflows/ci.yml      # fmt, clippy -D warnings, test (with flac + pdftoppm), cargo-deny
├── deny.toml                     # Supply-chain advisories, licenses, bans, and source policy
└── THREAT_MODEL.md
```

Every carrier format implements a common trait:

```rust
pub trait Carrier {
    fn format(&self) -> Format;
    fn capacity(&self) -> Result<CapacityInfo, WhisperError>;
    fn embed(&self, payload: &[u8], passphrase: &Passphrase) -> Result<EmbedOutput, WhisperError>;
    fn extract(&self, passphrase: &Passphrase) -> Result<Zeroizing<Vec<u8>>, WhisperError>;
}
```

Workspace-wide lints enforce:
- `unsafe_code = "forbid"`
- `clippy::unwrap_used = "deny"`, `clippy::expect_used = "deny"`, `clippy::panic = "deny"` (relaxed only inside test modules)

---

## Supported Formats

| Format | Technique | Positioning | Notes & Key Limits | Docs |
|---|---|---|---|---|
| **PNG / BMP** | Lossless LSB (3 bpp RGB, 1 bpp Grayscale) | Fixed salt (`0..128`) + `ChaCha20Rng` `ScatterIter` | Preserves grayscale & 16-bit PNG; alpha untouched; rejects indexed/palette & float images; PNG preserves ICC/EXIF and warns on dropped chunks | [image.md](docs/formats/image.md) |
| **WAV / FLAC** | Integer PCM LSB (bit 0 only) | Fixed salt (`0..128`) + `ChaCha20Rng` `ScatterIter` | WAV: 8/16/24/32-bit int PCM (rejects float & mismatched `WAVE_FORMAT_EXTENSIBLE` valid bits); FLAC: 8–24 bit, 1–8 ch; warns on digital silence runs; `1 GiB` default audio memory budget | [audio.md](docs/formats/audio.md) |
| **Zero-Width Text** | Radix-3 blocks over `U+200B`, `U+200C`, `U+200D` | Evenly-spaced salt (`81` trits) + `ChaCha20Rng` `ScatterIter` | 32-byte → 162-trit blocks (~99.7% base-3 efficiency); UAX #29 grapheme clusters preserve combining marks & ZWJ emoji; trivial to detect | [zero-width-text.md](docs/formats/zero-width-text.md) |
| **Git** | 5 bits/commit in author timestamp seconds | Sequential newest-to-oldest (rebuilt oldest-to-newest) | **New branch only** (`MustNotExist`); min **85 commits** for empty payload; local-demo technique only; strips `gpgsig` with warning | [git.md](docs/formats/git.md) |
| **PDF** | `metadata` (`/Info /Keywords`), `invisible-text` (`3 Tr`), or `word-spacing` (`TJ ±1`) | Sequential | Selectable with `--method`; `word-spacing` skips `/Type0` (CID) fonts & hex strings; `invisible-text` avoids `/Fwb0` font collisions; rejects encrypted PDFs | [pdf.md](docs/formats/pdf.md) |
| **QR Code** | ISO/IEC 18004 Reed-Solomon EC-tail perturbation | Interleaved EC tail per RS block | Select with `--format qr`; modifies at most `m = t/2` EC codewords/block; keeps all function patterns untouched; re-scans lossless PNG with `rqrr` | [qr.md](docs/formats/qr.md) |

All binary and text file formats are **auto-detected by content magic bytes**, never by file extension.

---

## Encryption & Security Model

Every carrier wraps its payload in the exact same authenticated envelope — **53 bytes** of fixed overhead, with **no plaintext magic bytes and no plaintext length**:

```text
┌───────────────────┬────────────────────────────┬───────────────────────────────────┐
│   salt (16 B)     │  encrypted_header (21 B)   │  encrypted_payload (len + 16 B)   │
├───────────────────┼────────────────────────────┼───────────────────────────────────┤
│ Fresh CSPRNG salt │ AES-256-GCM(key,           │ AES-256-GCM(key,                  │
│ per embed         │   header_nonce,            │   payload_nonce,                  │
│ (rand::SysRng)    │   [version: u8,            │   payload,                        │
│                   │    len: u32 BE],           │   aad = salt || encrypted_header) │
│                   │   aad = salt)              │                                   │
└───────────────────┴────────────────────────────┴───────────────────────────────────┘
```

- **Key Derivation:** Argon2id (`v0x13`, `m = 64 MiB`, `t = 3`, `p = 1`) producing a 32-byte master key.
- **Key Separation:** HKDF-SHA256 expands the master key into four domain-separated outputs: `aead_key` (32 B), `header_nonce` (12 B), `payload_nonce` (12 B), and `scatter_seed` (32 B, seeds `ChaCha20Rng`).
- **Pre-allocation Bounds Checks:** Lengths are encoded with `u32::try_from(len)` (never `as`). During extraction, the decrypted header's `payload_len` is validated against both the carrier's remaining capacity and `Limits::max_payload_bytes` **before** allocating the payload buffer.
- **Uniform Failure:** Wrong passphrase, missing hidden payload, tampered ciphertext, unsupported version, truncated input, and out-of-bounds header lengths all return the same error (`WhisperError::ExtractionFailed`).
- **Passphrase Hygiene:** Passphrases are always prompted interactively via `rpassword` (never accepted as a CLI argument) and wrapped in `Zeroizing<String>`. Derived keys and plaintext buffers are zeroized on drop.
- **Safe File Handling:** Output files are opened with `create_new(true)` unless `--force` is passed. Git mode refuses to overwrite existing branches even with `--force`.

---

## Installation & Prerequisites

### Required
- **Rust `1.89+`** (2024 edition) — install via [rustup](https://rustup.rs/).

### Build or Install from Source

```sh
git clone <repo-url> whisperbit
cd whisperbit

# Build release binary at target/release/whisperbit
cargo build --release

# Or install directly onto your PATH
cargo install --path crates/whisperbit-cli
```

Verify installation:

```sh
whisperbit --version
whisperbit --help
```

### Optional Tools (for Tests, Auditing & Fuzzing)

| Tool | Purpose |
|---|---|
| `flac` | Reference FLAC stream verification (`flac -t`) in integration tests |
| `git` | `git fsck --full` verification and `scripts/make_demo_git_repo.sh` |
| `poppler-utils` (`pdftoppm`) | External PDF rendering verification in integration tests |
| `cargo-deny` | Dependency advisory, license, ban, and source auditing |
| `cargo-fuzz` + `nightly` | Running the 6 parser fuzz targets |

On Debian/Ubuntu:

```sh
sudo apt-get update && sudo apt-get install -y flac git poppler-utils
rustup component add rustfmt clippy
rustup toolchain install nightly
cargo install --locked cargo-deny cargo-fuzz
```

---

## CLI Reference

All commands use **content-based auto-detection** (except `--format qr` for QR codes) and **never accept a passphrase as a CLI flag**.

### `whisperbit embed`

Embed an encrypted payload into a carrier file or Git repository. Prompts interactively for the passphrase twice (with confirmation).

```text
whisperbit embed --in <PATH> --payload <FILE> --out <PATH_OR_BRANCH> [OPTIONS]
```

| Flag | Description |
|---|---|
| `--in <PATH>` | Input carrier file or Git repository directory *(required)* |
| `--payload <FILE>` | Secret payload file to encrypt and embed *(required)* |
| `--out <PATH>` | Output carrier file path, or **new branch name** when `--in` is a Git repo *(required)* |
| `--branch <REF>` | Source branch or ref for Git repositories *(defaults to `HEAD`)* |
| `--method <METHOD>` | PDF embedding method: `metadata`, `invisible-text`, or `word-spacing` *(defaults to `metadata`)* |
| `--format <FORMAT>` | Format override: `auto` or `qr` (use `qr` for QR Reed-Solomon steganography) |
| `--force` | Allow overwriting an existing output file *(never overwrites Git branches)* |

---

### `whisperbit extract`

Extract and decrypt a hidden payload from one or more carrier files or a Git repository. Prompts interactively for the passphrase once.

```text
# Single file or Git repo
whisperbit extract --in <PATH> --out <FILE> [OPTIONS]

# Batch mode (multiple --in flags extract in parallel via rayon into an output directory)
whisperbit extract --in <FILE_1> --in <FILE_2> ... --out <DIR> [OPTIONS]
```

| Flag | Description |
|---|---|
| `--in <PATH>` | Carrier file(s) or a Git repository directory *(repeatable, required)* |
| `--out <PATH>` | Output file path (single input) or output directory (multiple inputs) *(required)* |
| `--branch <REF>` | Branch or ref to read for Git repositories *(defaults to `HEAD`)* |
| `--method <METHOD>` | PDF extraction method: `metadata`, `invisible-text`, or `word-spacing` *(defaults to `metadata`)* |
| `--format <FORMAT>` | Format override: `auto` or `qr` |
| `--force` | Allow overwriting existing output file(s) |

In batch mode, each file `<name>` is written to `<out>/<name>.extracted`. Progress bars are shown on interactive stderr via `indicatif` and suppressed automatically on non-TTY output.

---

### `whisperbit capacity`

Inspect raw and usable payload capacity across one or more files or Git repositories in parallel.

```text
whisperbit capacity <FILES...> [OPTIONS]
```

| Argument / Flag | Description |
|---|---|
| `<FILES...>` | One or more carrier files or Git repository directories *(required)* |
| `--payload <FILE>` | Check which carriers fit this payload and mark the tightest fit as `recommended` |
| `--branch <REF>` | Branch or ref to inspect for Git repositories *(defaults to `HEAD`)* |
| `--method <METHOD>` | PDF method to measure: `metadata`, `invisible-text`, or `word-spacing` *(defaults to `metadata`)* |
| `--format <FORMAT>` | Format override: `auto` or `qr` |
| `--json` | Emit machine-readable JSON output (suppresses progress bars) |

---

### `whisperbit detect`

Run heuristic steganography detection on one or more files or Git repositories in parallel. Reports **likelihood** (`low`, `moderate`, `elevated`) — **never certainty** — along with numeric findings and honest caveats.

```text
whisperbit detect <FILES...> [OPTIONS]
```

| Argument / Flag | Description |
|---|---|
| `<FILES...>` | One or more files or Git repository directories to analyze *(required)* |
| `--branch <REF>` | Branch or ref to inspect for Git repositories *(defaults to `HEAD`)* |
| `--format <FORMAT>` | Format override: `auto` or `qr` (required to run QR RS syndrome analysis on PNG/BMP) |
| `--json` | Emit machine-readable JSON output (suppresses progress bars) |

---

## Usage Examples

### Capacity & Best-Fit Recommendation

```sh
whisperbit capacity photo.png song.wav notes.txt --payload secret.bin
whisperbit capacity photo.png song.wav notes.txt --payload secret.bin --json
```

### PNG / BMP Images

```sh
whisperbit embed --in cover.png --payload secret.bin --out stego.png
whisperbit extract --in stego.png --out recovered.bin
whisperbit detect stego.png
```

### WAV / FLAC Audio

```sh
whisperbit embed --in cover.wav --payload secret.bin --out stego.wav
whisperbit embed --in cover.flac --payload secret.bin --out stego.flac
whisperbit extract --in stego.flac --out recovered.bin
```

### Zero-Width Text

```sh
whisperbit embed --in article.txt --payload secret.bin --out stego.txt
whisperbit extract --in stego.txt --out recovered.bin
whisperbit detect stego.txt
```

### Git Repository (Local Demo Only)

Requires at least **85 commits** for the 53-byte envelope alone. Generate a throwaway demo repository with the included script:

```sh
./scripts/make_demo_git_repo.sh /tmp/whisperbit-demo 140
whisperbit capacity /tmp/whisperbit-demo
whisperbit embed --in /tmp/whisperbit-demo --payload secret.bin --out stego
whisperbit extract --in /tmp/whisperbit-demo --branch stego --out recovered.bin
whisperbit detect /tmp/whisperbit-demo --branch stego
```

### PDF (`--method`)

```sh
whisperbit embed --in doc.pdf --payload secret.bin --out stego_meta.pdf --method metadata
whisperbit embed --in doc.pdf --payload secret.bin --out stego_inv.pdf --method invisible-text
whisperbit embed --in doc.pdf --payload secret.bin --out stego_ws.pdf --method word-spacing

whisperbit extract --in stego_ws.pdf --out recovered.bin --method word-spacing
whisperbit detect stego_ws.pdf
```

### QR Code (`--format qr`)

```sh
whisperbit capacity qr_v15_h.png --format qr
whisperbit embed --in qr_v15_h.png --payload secret.bin --out stego_qr.png --format qr
whisperbit extract --in stego_qr.png --out recovered.bin --format qr
whisperbit detect stego_qr.png --format qr
```

### Batch Mode

```sh
# Parallel capacity check and detection across many files
whisperbit capacity covers/*.png covers/*.wav --payload secret.bin --json
whisperbit detect stego/* --json

# Parallel extraction into an output directory with one passphrase prompt
whisperbit extract --in stego_a.png --in stego_b.wav --out ./recovered/
```

---

## Heuristic Detection

Every detector outputs a `Likelihood` (`low`, `moderate`, or `elevated`) alongside findings and caveats explaining false positives:

- **PNG / BMP / WAV / FLAC:** Westfeld & Pfitzmann Pairs-of-Values `(2k, 2k+1)` chi-square with Wilson-Hilferty upper-tail p-value (`p >= 0.95` → `elevated`, `0.50 <= p < 0.95` → `moderate`, `p < 0.50` → `low`). Audio also checks isolated `±1` samples flanked by exact zeros.
- **Zero-Width Text:** Counts `U+200B`/`U+200C`/`U+200D` inside embeddable gaps (skipping ZWJ emoji).
- **Git:** Reports same-minute author/committer timestamp mismatches and `28..31` second frequency bias, noting that legitimate `amend`, `rebase`, `cherry-pick`, and squash-merges also mismatch.
- **PDF:** Inspects `/Info /Keywords` hex strings, Page 1 `3 Tr` invisible text hex blocks, and `TJ` `±1` space adjustments.
- **QR:** Computes GF(256) (`0x11D`) Reed-Solomon syndromes across every RS block.

---

## Development, Testing & Fuzzing

```sh
# Format, lint, test, and supply-chain audit
cargo fmt --all -- --check
cargo clippy --workspace --all-targets -- -D warnings
cargo test --workspace
cargo deny check
```

The test suite includes **71 tests**:
- Unit & property-based (`proptest`) tests covering crypto, scattering parity, golden permutation vectors, bit-0-only PCM diffs, `WAVE_FORMAT_EXTENSIBLE`, exact base-3 tables, ZWJ emoji coexistence, Git `git fsck --full`, PDF `pdftoppm` rendering, and QR function-pattern immutability
- 6 committed golden stego fixtures (generated with production Argon2id parameters)
- 6 end-to-end pipeline integration tests (`detect` clean → `embed` → `detect` elevated → `extract`) across every format family and all 3 PDF methods

### Fuzzing

Six `cargo-fuzz` targets exercise hostile input parsing under tight resource limits:

```sh
cargo +nightly fuzz run fuzz_image -- -max_total_time=30
cargo +nightly fuzz run fuzz_wav -- -max_total_time=30
cargo +nightly fuzz run fuzz_flac -- -max_total_time=30
cargo +nightly fuzz run fuzz_zwtext -- -max_total_time=30
cargo +nightly fuzz run fuzz_pdf -- -max_total_time=30
cargo +nightly fuzz run fuzz_qr -- -max_total_time=30
```

> **Note on verification scope:** Real-world corpora (camera photos from different devices, lossy-re-encoded audio, and live copy-paste through Discord/Slack/browsers) were **not** benchmarked in CI. Those limits are stated explicitly in [THREAT_MODEL.md](THREAT_MODEL.md) and the per-format docs.

---

## Documentation Index

- [THREAT_MODEL.md](THREAT_MODEL.md) — Guarantees, non-goals, and format comparison table
- [docs/formats/image.md](docs/formats/image.md) — PNG & BMP pixel preservation, metadata, and PoV chi-square
- [docs/formats/audio.md](docs/formats/audio.md) — WAV & FLAC integer PCM LSB, `WAVE_FORMAT_EXTENSIBLE`, and silence warnings
- [docs/formats/zero-width-text.md](docs/formats/zero-width-text.md) — Radix-3 block encoding, ZWJ coexistence, and normalization caveats
- [docs/formats/git.md](docs/formats/git.md) — Author timestamp seconds encoding, 85-commit minimum, and detection caveats
- [docs/formats/pdf.md](docs/formats/pdf.md) — `metadata`, `invisible-text`, `word-spacing`, persistence warnings
- [docs/formats/qr.md](docs/formats/qr.md) — ISO/IEC 18004 interleaving, safety margin, lossless-only scan caveat, RS syndromes

---

## License

Dual-licensed under either of:
- Apache License, Version 2.0
- MIT License

at your option.
