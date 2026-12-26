# whisperbit

**Hide a password-protected file inside an everyday image, audio clip, text file, PDF, QR code, or Git branch — and pull it back out later without needing the original file.**

`whisperbit` is a command-line steganography toolkit written in Rust. Everything you hide is locked with strong modern encryption before it ever touches the cover file.

> [!CAUTION]
> **Good to know before you start:** Files created by `whisperbit` usually look and sound identical to a human, **but they are not invisible to analysis software**. This is an educational and portfolio project — **do not** use it for real covert communication or situations where getting caught carries risk. For a full, honest breakdown of what it protects against and what it does not, read [THREAT_MODEL.md](THREAT_MODEL.md).

---

## Table of Contents

- [What You Can Hide Data In](#what-you-can-hide-data-in)
- [How Your Secret Is Protected](#how-your-secret-is-protected)
- [Installation](#installation)
- [Quick Start](#quick-start)
- [Command & Flag Guide](#command--flag-guide)
  - [`capacity` — Check how much fits](#whisperbit-capacity)
  - [`embed` — Hide a file](#whisperbit-embed)
  - [`extract` — Recover a hidden file](#whisperbit-extract)
  - [`detect` — Check if a file might hold hidden data](#whisperbit-detect)
- [Practical Examples](#practical-examples)
- [Important Things to Keep in Mind](#important-things-to-keep-in-mind)
- [For Developers](#for-developers)
- [Documentation](#documentation)
- [License](#license)

---

## What You Can Hide Data In

`whisperbit` automatically recognizes your file type by inspecting the file itself (not just its name). The only time you need to tell it the format is `--format qr` when working with a QR code saved as an image.

| File Type | How It Hides Your Data | Good to Know | Deep Dive |
|---|---|---|---|
| **PNG & BMP Images** | Makes tiny, invisible nudges to the brightness of individual pixel colors | Keeps grayscale images grayscale, keeps 16-bit PNGs intact, leaves transparency untouched, and warns if extra metadata gets dropped | [image.md](docs/formats/image.md) |
| **WAV & FLAC Audio** | Makes tiny, inaudible nudges to the quietest bit of each sound sample | Only changes the lowest bit of each sample; warns if the audio has long stretches of pure silence | [audio.md](docs/formats/audio.md) |
| **Plain Text (`.txt`)** | Places invisible Unicode characters between letters | Keeps emoji (even combined family/profession emoji) intact; **very easy for software to spot**, and chat apps may strip them | [zero-width-text.md](docs/formats/zero-width-text.md) |
| **Git Repository** | Adjusts commit timestamp seconds slightly on a **brand-new branch** | Never changes your existing branches or `HEAD`; needs at least **85 commits** just to get started; **for local demos only** | [git.md](docs/formats/git.md) |
| **PDF Documents** | Pick one of 3 styles with `--method`: file properties (`metadata`), invisible text (`invisible-text`), or tiny space nudges (`word-spacing`) | `word-spacing` avoids breaking special fonts; encrypted PDFs are safely refused | [pdf.md](docs/formats/pdf.md) |
| **QR Codes** | Borrows part of a QR code's built-in error-correction space | The QR code still scans to the exact same link/text on PNG; needs a fairly large QR code (e.g., Version 10-H+) | [qr.md](docs/formats/qr.md) |

---

## How Your Secret Is Protected

Even if someone suspects a file contains hidden data, they cannot read it without your passphrase:

- **Strong encryption:** Your file is locked with **AES-256-GCM** using a key derived from your passphrase via **Argon2id** (a slow, memory-hard password checker that makes guessing expensive).
- **No obvious labels:** Every hidden bundle starts with a fresh random salt followed by encrypted header information and encrypted data. There are no plain-text markers or visible file sizes.
- **Safer password entry:** `whisperbit` always asks for your passphrase in the terminal without showing what you type. It never lets you put your passphrase in the command line where it could leak into your shell history.
- **No guessing clues:** A wrong passphrase and a normal file with nothing hidden return the exact same error message.
- **Memory cleanup:** Passphrases, keys, and decrypted data are wiped from memory as soon as `whisperbit` finishes using them.
- **Won't accidentally overwrite files:** Commands refuse to replace an existing file unless you explicitly pass `--force`. (In Git mode, existing branches are never overwritten, even with `--force`.)

---

## Installation

### What You Need
- **Rust 1.89 or newer** (easy to install from [rustup.rs](https://rustup.rs/)).

### Install `whisperbit`

```sh
git clone <repo-url> whisperbit
cd whisperbit
cargo install --path crates/whisperbit-cli
```

Confirm it works:

```sh
whisperbit --version
whisperbit --help
```

*(Prefer not to install globally? Run `cargo build --release` and use `./target/release/whisperbit` instead.)*

### Optional Tools (Only Needed for Running the Full Test Suite)
If you want to run all developer tests, fuzzing, or the Git demo script, you'll also want:
- `flac` — double-checks generated FLAC audio files with the official decoder
- `git` — checks generated Git branches and runs the demo repo script
- `poppler-utils` (`pdftoppm`) — confirms modified PDFs open cleanly in a real viewer

On Ubuntu/Debian:

```sh
sudo apt-get update && sudo apt-get install -y flac git poppler-utils
```

---

## Quick Start

Hide a file called `secret.txt` inside `photo.png`, then recover it:

```sh
# 1. Check if your secret fits inside the image
whisperbit capacity photo.png --payload secret.txt

# 2. Hide the file (you will be asked to enter and confirm a passphrase)
whisperbit embed --in photo.png --payload secret.txt --out stego.png

# 3. Get the secret back later (enter the same passphrase)
whisperbit extract --in stego.png --out recovered.txt
```

Want to see how likely a file is to contain hidden data?

```sh
whisperbit detect stego.png
```

---

## Command & Flag Guide

`whisperbit` has four commands. You can run `whisperbit <command> --help` anytime for a quick reminder.

### `whisperbit capacity`

Check how many bytes can fit inside one or more files (or a Git repository). If you pass `--payload`, it tells you which files are big enough and recommends the tightest fit.

```text
whisperbit capacity <FILES...> [OPTIONS]
```

| Argument / Flag | What It Does |
|---|---|
| `<FILES...>` | One or more carrier files or Git repo folders *(required)* |
| `--payload <FILE>` | Compare against this secret file and highlight the best match as `recommended` |
| `--branch <REF>` | For Git repos: which branch to measure *(default: `HEAD`)* |
| `--method <METHOD>` | For PDFs: `metadata`, `invisible-text`, or `word-spacing` *(default: `metadata`)* |
| `--format <FORMAT>` | Set to `qr` to measure a QR code image instead of normal pixel hiding *(default: `auto`)* |
| `--json` | Print results as JSON (handy for scripts) |

---

### `whisperbit embed`

Lock your secret file with a passphrase and hide it inside a carrier. Prompts for your passphrase twice to prevent typos.

```text
whisperbit embed --in <PATH> --payload <FILE> --out <PATH_OR_BRANCH> [OPTIONS]
```

| Flag | What It Does |
|---|---|
| `--in <PATH>` | The cover file (or Git repo folder) to hide data in *(required)* |
| `--payload <FILE>` | The secret file you want to hide *(required)* |
| `--out <PATH>` | Where to save the new file — or the **new branch name** for Git repos *(required)* |
| `--branch <REF>` | For Git repos: which branch to copy recent commits from *(default: `HEAD`)* |
| `--method <METHOD>` | For PDFs: `metadata`, `invisible-text`, or `word-spacing` *(default: `metadata`)* |
| `--format <FORMAT>` | Set to `qr` to embed inside a QR code's error-correction space *(default: `auto`)* |
| `--force` | Allow overwriting `--out` if that file already exists *(never overwrites Git branches)* |

---

### `whisperbit extract`

Recover a hidden file using the passphrase. You can extract one file at a time, or pass `--in` multiple times to extract several files at once in parallel.

```text
# One file (or Git repo)
whisperbit extract --in <PATH> --out <FILE> [OPTIONS]

# Multiple files into a folder (asks for the passphrase once)
whisperbit extract --in <FILE_1> --in <FILE_2> ... --out <FOLDER> [OPTIONS]
```

| Flag | What It Does |
|---|---|
| `--in <PATH>` | File(s) or a Git repo folder containing hidden data *(required; repeat for batch mode)* |
| `--out <PATH>` | Output file path (for 1 input) or output folder (for 2+ inputs) *(required)* |
| `--branch <REF>` | For Git repos: which branch to read from *(default: `HEAD`)* |
| `--method <METHOD>` | For PDFs: `metadata`, `invisible-text`, or `word-spacing` *(default: `metadata`)* |
| `--format <FORMAT>` | Set to `qr` when reading a QR code image *(default: `auto`)* |
| `--force` | Allow overwriting existing output file(s) |

In batch mode, each input `<name>` is saved as `<FOLDER>/<name>.extracted`.

---

### `whisperbit detect`

Run heuristic checks to estimate whether files or a Git branch might contain hidden data. Reports a likelihood (`low`, `moderate`, or `elevated`) alongside the numbers behind the score and known caveats — **never certainty**.

```text
whisperbit detect <FILES...> [OPTIONS]
```

| Argument / Flag | What It Does |
|---|---|
| `<FILES...>` | One or more files or Git repo folders to inspect *(required)* |
| `--branch <REF>` | For Git repos: which branch to check *(default: `HEAD`)* |
| `--format <FORMAT>` | Set to `qr` to run QR error-correction checks on a PNG/BMP *(default: `auto`)* |
| `--json` | Print results as JSON (handy for scripts) |

---

## Practical Examples

**Compare multiple files and pick the best fit:**
```sh
whisperbit capacity cover.png song.wav notes.txt --payload secret.bin
whisperbit capacity cover.png song.wav notes.txt --payload secret.bin --json
```

**Hide in an image or audio file:**
```sh
whisperbit embed --in cover.png --payload secret.bin --out stego.png
whisperbit embed --in cover.wav --payload secret.bin --out stego.wav
whisperbit embed --in cover.flac --payload secret.bin --out stego.flac
```

**Hide in plain text:**
```sh
whisperbit embed --in article.txt --payload secret.bin --out stego.txt
whisperbit extract --in stego.txt --out recovered.bin
```

**Hide in a PDF (choose one of the 3 methods):**
```sh
whisperbit embed --in report.pdf --payload secret.bin --out stego_meta.pdf --method metadata
whisperbit embed --in report.pdf --payload secret.bin --out stego_inv.pdf --method invisible-text
whisperbit embed --in report.pdf --payload secret.bin --out stego_ws.pdf --method word-spacing

whisperbit extract --in stego_ws.pdf --out recovered.bin --method word-spacing
```

**Hide in a QR code:**
```sh
whisperbit capacity qr_code.png --format qr
whisperbit embed --in qr_code.png --payload secret.bin --out stego_qr.png --format qr
whisperbit extract --in stego_qr.png --out recovered.bin --format qr
whisperbit detect stego_qr.png --format qr
```

**Try Git mode on a throwaway demo repo (needs 85+ commits):**
```sh
./scripts/make_demo_git_repo.sh /tmp/whisperbit-demo 140
whisperbit capacity /tmp/whisperbit-demo
whisperbit embed --in /tmp/whisperbit-demo --payload secret.bin --out stego
whisperbit extract --in /tmp/whisperbit-demo --branch stego --out recovered.bin
whisperbit detect /tmp/whisperbit-demo --branch stego
```

**Process multiple files at once:**
```sh
whisperbit detect stego_a.png stego_b.wav stego_c.pdf --json
whisperbit extract --in stego_a.png --in stego_b.wav --out ./recovered/
```

---

## Important Things to Keep in Mind

- **Re-saving or compressing destroys hidden data.** Uploading an image to social media, converting WAV to MP3, resizing a photo, or running "Print to PDF" will usually erase the hidden payload.
- **Chat apps may strip invisible text characters.** Platforms like Discord, Slack, or some web editors may remove or alter zero-width Unicode characters when you copy and paste.
- **Detectors can give false alarms.** Noisy photos, audio decoded from MP3, normal PDF metadata, or normal Git rebases/amends can all trigger warnings even when nothing is hidden.
- **Git mode is strictly for local learning.** Modifying commit timestamps on duplicated commits is easy to spot with `git log` and should never be used on shared repositories.

---

## For Developers

### Project Layout

```text
whisperbit/
├── crates/
│   ├── whisperbit-core/    # All steganography, crypto, limits, and detection logic (no terminal I/O)
│   └── whisperbit-cli/     # Thin clap CLI, password prompt, parallel batch mode (rayon + indicatif)
├── fuzz/                   # 6 cargo-fuzz targets (image, wav, flac, zwtext, pdf, qr)
├── docs/formats/           # Technical notes for every format
├── scripts/                # make_demo_git_repo.sh helper
├── .github/workflows/      # CI: fmt, clippy -D warnings, tests, cargo-deny
├── deny.toml               # Dependency & license policy
├── LICENSE                 # MIT License
└── THREAT_MODEL.md         # Security guarantees and explicit non-goals
```

### Design & Safety Rules
- Every format implements a single `Carrier` trait (`format`, `capacity`, `embed`, `extract`).
- Zero `unsafe` code (`#![forbid(unsafe_code)]`) and clippy denies `unwrap`, `expect`, and `panic` outside test modules.
- Configurable resource `Limits` protect against oversized or crafted hostile files.

### Run Checks & Tests

```sh
cargo fmt --all -- --check
cargo clippy --workspace --all-targets -- -D warnings
cargo test --workspace
cargo deny check
```

The test suite contains **71 tests** (unit tests, property-based `proptest` tests, 6 golden fixtures generated with production Argon2id settings, and 6 end-to-end `detect → embed → detect → extract` integration tests).

### Fuzzing (requires nightly + `cargo-fuzz`)

```sh
cargo +nightly fuzz run fuzz_image -- -max_total_time=30
cargo +nightly fuzz run fuzz_wav -- -max_total_time=30
cargo +nightly fuzz run fuzz_flac -- -max_total_time=30
cargo +nightly fuzz run fuzz_zwtext -- -max_total_time=30
cargo +nightly fuzz run fuzz_pdf -- -max_total_time=30
cargo +nightly fuzz run fuzz_qr -- -max_total_time=30
```

---

## Documentation

- [THREAT_MODEL.md](THREAT_MODEL.md) — Plain security summary, non-goals, and format comparison
- [docs/formats/image.md](docs/formats/image.md) — PNG & BMP details, metadata behavior, detection thresholds
- [docs/formats/audio.md](docs/formats/audio.md) — WAV & FLAC details, silence warnings, detection thresholds
- [docs/formats/zero-width-text.md](docs/formats/zero-width-text.md) — Base-3 encoding, emoji coexistence, platform caveats
- [docs/formats/git.md](docs/formats/git.md) — Timestamp seconds encoding, 85-commit minimum, detection caveats
- [docs/formats/pdf.md](docs/formats/pdf.md) — All 3 PDF methods, persistence warnings, detection notes
- [docs/formats/qr.md](docs/formats/qr.md) — Error-correction safety margin, lossless-only scan caveat, RS syndromes

---

## License

This project is licensed under the [MIT License](LICENSE).
