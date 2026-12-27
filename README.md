# whisperbit

Hide a password-protected file inside an image, audio clip, text file, PDF, QR code, or Git branch, then recover it later without keeping the original file.

`whisperbit` is a command-line steganography toolkit written in Rust. It encrypts your data before embedding it in the cover file.

> [!CAUTION]
> Files produced by `whisperbit` usually look and sound identical to a person, but analysis software can still spot them. This is an educational and portfolio project. Do not use it for real covert communication or anywhere detection carries risk. Read [THREAT_MODEL.md](THREAT_MODEL.md) for what it protects against and what it leaves exposed.

## Contents

- [Supported Files](#supported-files)
- [How Encryption and Safety Work](#how-encryption-and-safety-work)
- [Installation](#installation)
- [Quick Start](#quick-start)
- [Interactive TUI](#interactive-tui)
- [Commands and Flags](#commands-and-flags)
- [Examples](#examples)
- [Caveats](#caveats)
- [Development](#development)
- [Documentation](#documentation)
- [License](#license)

## Supported Files

`whisperbit` detects the file type from its contents rather than its filename extension. The only exception is `--format qr` for QR codes stored as PNG or BMP images.

| File type | Method | Practical notes | Docs |
| --- | --- | --- | --- |
| PNG and BMP images | Scattered `±1` LSB matching, or `--adaptive` for S-UNIWARD + rate-`1/2` STC | Defeats PoV chi-square and RS analysis; keeps grayscale and 16-bit PNGs intact, skips alpha, warns above 5% fill | [image.md](docs/formats/image.md) |
| JPEG (`.jpg`, `.jpeg`) | Stores encrypted envelope inside ISO/IEC 10918-1 `COM` (`0xFF 0xFE`) segments | Zero re-compression and scan data stays byte-identical; stripped by social media and re-encoders, and easy to inspect | [image.md](docs/formats/image.md) |
| WebP (`.webp`) | Stores encrypted envelope inside a RIFF `XMP ` chunk | Zero re-compression on lossy `VP8 `, lossless `VP8L`, and `VP8X`; stripped by social media and re-encoders, and easy to inspect | [image.md](docs/formats/image.md) |
| WAV and FLAC audio | Flips the least significant bit of integer PCM samples in a key-seeded order | Changes only bit 0 of each sample; warns on long runs of digital silence | [audio.md](docs/formats/audio.md) |
| MP3 audio (`.mp3`) | Stores encrypted envelope inside an ID3v2.3 or ID3v2.4 `PRIV` frame | Zero audio re-encoding and existing tags stay intact; stripped by re-encoders and tag strippers, and easy to inspect | [audio.md](docs/formats/audio.md) |
| Plain text (`.txt`) | Inserts invisible Unicode characters (`U+200B`, `U+200C`, `U+200D`) between visible characters | Leaves ZWJ emoji intact outside embeddable gaps; easy for automated checks to spot, and chat apps may strip them | [zero-width-text.md](docs/formats/zero-width-text.md) |
| Git repository | Encodes 5 bits per commit inside author timestamp seconds on a new branch | Leaves existing branches and `HEAD` untouched; requires at least 85 commits; local demo only | [git.md](docs/formats/git.md) |
| PDF documents | Selectable with `--method`: `metadata`, `invisible-text`, or `word-spacing` | `word-spacing` skips CID/Type0 fonts and hex strings; encrypted PDFs are rejected | [pdf.md](docs/formats/pdf.md) |
| QR codes | Alters tail error-correction codewords within Reed-Solomon correction limits | Re-scans lossless PNG output on every embed; needs a larger QR code such as Version 10-H or above | [qr.md](docs/formats/qr.md) |

## How Encryption and Safety Work

Even if someone suspects a file contains hidden data, they cannot read the payload without the passphrase.

- Payloads are encrypted with AES-256-GCM using a key derived by Argon2id and a fresh random 16-byte salt per embed.
- There are no plaintext magic bytes or unencrypted lengths. Every envelope stores the salt, an encrypted header (version and payload length), and the encrypted payload with distinct nonces.
- The CLI prompts for the passphrase directly without echoing characters. It never accepts the passphrase as a command-line argument.
- A wrong passphrase and a clean file with no hidden data return the same error message.
- Passphrases, derived keys, and decrypted output are zeroized when dropped.
- Commands refuse to overwrite existing output files unless you pass `--force`. Git mode never overwrites an existing branch, even with `--force`.

## Installation

You need Rust 1.89 or newer from [rustup.rs](https://rustup.rs/).

```sh
git clone https://github.com/rry0ku/whisperbit.git whisperbit
cd whisperbit
cargo install --path crates/whisperbit-cli
```

Check that the binary works:

```sh
whisperbit --version
whisperbit --help
```

If you prefer not to install it globally, run `cargo build --release` and invoke `./target/release/whisperbit`.

### Optional Tools for Tests

The core CLI has no runtime dependencies beyond the compiled binary. Running the full test suite and demo script also uses:

- `flac` to verify generated FLAC files with the reference decoder
- `git` to check generated branches and run the demo repo script
- `poppler-utils` (`pdftoppm`) to confirm modified PDFs open cleanly in Poppler

On Ubuntu or Debian:

```sh
sudo apt-get update && sudo apt-get install -y flac git poppler-utils
```

## Quick Start

Hide `secret.txt` inside `photo.png`, then extract it:

```sh
# 1. Check whether the payload fits
whisperbit capacity photo.png --payload secret.txt

# 2. Embed (prompts for passphrase twice)
whisperbit embed --in photo.png --payload secret.txt --out stego.png

# 3. Extract (prompts for passphrase once)
whisperbit extract --in stego.png --out recovered.txt
```

Run heuristic detection on the output:

```sh
whisperbit detect stego.png
```

## Interactive TUI

Run `whisperbit` with no arguments (in an interactive terminal) or `whisperbit tui` to open the terminal interface. All CLI subcommands continue to work unchanged.

```sh
whisperbit
# or explicitly:
whisperbit tui
```

The interface has four tabs (`Embed`, `Extract`, `Capacity`, `Detect`), a choice of hiding a **file** or typing a **secret message directly**, auto-suggested output paths, a live capacity and fill-ratio bar, context-aware option hiding per file type, full cursor text editing, mouse support, masked passphrase entry (plus optional `Ctrl+P` preview for recovered text), a built-in fuzzy file browser (`fzf`/`sk` supported), and non-blocking background jobs so Argon2id does not freeze the screen.

| Key | Action |
| --- | --- |
| `Alt+1` to `Alt+4` | Switch tabs (`Embed`, `Extract`, `Capacity`, `Detect`), or click a tab |
| `Tab` / `Shift+Tab` / `Up` / `Down` | Move focus between fields, or click a field |
| `Left` / `Right` / `Home` / `End` | Move cursor inside text fields (`Ctrl+W` deletes word, `Ctrl+U` clears line) |
| `F2` or `Ctrl+O` | Open fuzzy file finder on any path field (uses `fzf` or `sk` if installed, else built-in browser) |
| `F3` | Always open the built-in directory browser (`Enter`/`Right` open, `Left` parent, type to filter, `~` home, `Space` pick dir, `Ctrl+A` hidden) |
| `Space` / `Left` / `Right` | Toggle payload source (`file`/`message`), format, adaptive mode, PDF method, or overwrite option |
| `Ctrl+P` | Show or hide recovered UTF-8 text preview on Extract (hidden by default) |
| `Ctrl+R` | Run the active tab |
| `PageUp` / `PageDown` | Scroll the results pane (or mouse wheel) |
| `F1` | Open help and keybindings |
| `Ctrl+Q` or `Ctrl+C` | Clear secrets and quit |

## Commands and Flags

Run `whisperbit <command> --help` for built-in usage text.

### `whisperbit capacity`

Shows how many bytes fit inside one or more files or a Git repository. Passing `--payload` checks each file against the payload size and marks the tightest fit as `recommended`.

```text
whisperbit capacity <FILES...> [OPTIONS]
```

| Argument or flag | Description |
| --- | --- |
| `<FILES...>` | One or more carrier files or Git repository directories (required) |
| `--payload <FILE>` | Compare capacity against this payload file and flag the best match |
| `--branch <REF>` | Git branch to measure (default: `HEAD`) |
| `--method <METHOD>` | PDF method: `metadata`, `invisible-text`, or `word-spacing` (default: `metadata`) |
| `--format <FORMAT>` | Set to `qr` to measure a QR code image instead of pixel LSB |
| `--json` | Emit JSON output |

### `whisperbit embed`

Encrypts a payload file and embeds it into a carrier. Prompts for the passphrase twice to catch typos.

```text
whisperbit embed --in <PATH> --payload <FILE> --out <PATH_OR_BRANCH> [OPTIONS]
```

| Flag | Description |
| --- | --- |
| `--in <PATH>` | Cover file or Git repository directory (required) |
| `--payload <FILE>` | Payload file to hide (required) |
| `--out <PATH>` | Output file path, or new branch name for Git repositories (required) |
| `--branch <REF>` | Source Git branch to duplicate commits from (default: `HEAD`) |
| `--method <METHOD>` | PDF method: `metadata`, `invisible-text`, or `word-spacing` (default: `metadata`) |
| `--format <FORMAT>` | Set to `qr` to embed inside a QR code's error-correction space |
| `--adaptive` | Use content-adaptive S-UNIWARD + STC embedding (PNG/BMP only, half capacity) |
| `--force` | Allow overwriting an existing output file (never overwrites Git branches) |

### `whisperbit extract`

Extracts and decrypts a hidden payload. Pass `--in` once for a single file, or repeat `--in` to extract multiple files in parallel into an output directory.

```text
# Single file or Git repo
whisperbit extract --in <PATH> --out <FILE> [OPTIONS]

# Multiple files into a directory (prompts once)
whisperbit extract --in <FILE_1> --in <FILE_2> ... --out <DIR> [OPTIONS]
```

| Flag | Description |
| --- | --- |
| `--in <PATH>` | Input file or Git repository directory (required; repeat for batch mode) |
| `--out <PATH>` | Output file path for one input, or output directory for two or more inputs (required) |
| `--branch <REF>` | Git branch to read from (default: `HEAD`) |
| `--method <METHOD>` | PDF method: `metadata`, `invisible-text`, or `word-spacing` (default: `metadata`) |
| `--format <FORMAT>` | Set to `qr` when reading a QR code image |
| `--force` | Allow overwriting existing output files |

In batch mode, each input `<name>` is written to `<DIR>/<name>.extracted`. If two inputs share the same filename, `whisperbit` stops before prompting or writing files.

### `whisperbit detect`

Runs format-specific heuristics and reports a likelihood (`low`, `moderate`, or `elevated`) along with supporting numbers and caveats. Detection reports likelihood, never certainty.

```text
whisperbit detect <FILES...> [OPTIONS]
```

| Argument or flag | Description |
| --- | --- |
| `<FILES...>` | One or more files or Git repository directories to check (required) |
| `--branch <REF>` | Git branch to inspect (default: `HEAD`) |
| `--format <FORMAT>` | Set to `qr` to run Reed-Solomon checks on a PNG or BMP QR image |
| `--json` | Emit JSON output |

## Examples

Compare several cover files and print JSON:

```sh
whisperbit capacity cover.png song.wav notes.txt --payload secret.bin
whisperbit capacity cover.png song.wav notes.txt --payload secret.bin --json
```

Embed into images, audio, or plain text:

```sh
whisperbit embed --in cover.png --payload secret.bin --out stego.png
whisperbit embed --in cover.jpg --payload secret.bin --out stego.jpg
whisperbit embed --in cover.webp --payload secret.bin --out stego.webp
whisperbit embed --in cover.wav --payload secret.bin --out stego.wav
whisperbit embed --in cover.flac --payload secret.bin --out stego.flac
whisperbit embed --in cover.mp3 --payload secret.bin --out stego.mp3
whisperbit embed --in article.txt --payload secret.bin --out stego.txt
```

Use each PDF method:

```sh
whisperbit embed --in report.pdf --payload secret.bin --out stego_meta.pdf --method metadata
whisperbit embed --in report.pdf --payload secret.bin --out stego_inv.pdf --method invisible-text
whisperbit embed --in report.pdf --payload secret.bin --out stego_ws.pdf --method word-spacing

whisperbit extract --in stego_ws.pdf --out recovered.bin --method word-spacing
```

Embed and inspect a QR code:

```sh
whisperbit capacity qr_code.png --format qr
whisperbit embed --in qr_code.png --payload secret.bin --out stego_qr.png --format qr
whisperbit extract --in stego_qr.png --out recovered.bin --format qr
whisperbit detect stego_qr.png --format qr
```

Try Git mode on a throwaway demo repository (85+ commits):

```sh
./scripts/make_demo_git_repo.sh /tmp/whisperbit-demo 140
whisperbit capacity /tmp/whisperbit-demo
whisperbit embed --in /tmp/whisperbit-demo --payload secret.bin --out stego
whisperbit extract --in /tmp/whisperbit-demo --branch stego --out recovered.bin
whisperbit detect /tmp/whisperbit-demo --branch stego
```

Batch detect and batch extract:

```sh
whisperbit detect stego_a.png stego_b.wav stego_c.pdf --json
whisperbit extract --in stego_a.png --in stego_b.wav --out ./recovered/
```

## Caveats

- Re-saving or compressing destroys embedded data. Social media image uploads, WAV-to-MP3 conversion, resizing, and "Print to PDF" generally erase the payload.
- Messaging apps such as Discord, Slack, and some web editors may strip or normalize zero-width Unicode characters on paste.
- Heuristic detectors produce false positives on noisy images, audio decoded from lossy formats, standard PDF metadata, and normal Git operations like `amend`, `rebase`, or `squash-merge`.
- Git mode duplicates commits with altered author timestamps. Anyone running `git log` or diffing against the source branch can spot it immediately, so keep it strictly for local demos.

## Development

```text
whisperbit/
├── crates/
│   ├── whisperbit-core/    # Crypto, Carrier trait, limits, formats, detection (no terminal I/O)
│   └── whisperbit-cli/     # clap frontend, hidden passphrase prompt, parallel batch mode
├── fuzz/                   # 6 cargo-fuzz targets (image, wav, flac, zwtext, pdf, qr)
├── docs/formats/           # Per-format theory, limits, and detection notes
├── scripts/                # make_demo_git_repo.sh helper
├── .github/workflows/      # CI: fmt, clippy -D warnings, tests, cargo-deny
├── deny.toml               # Dependency and license policy
├── LICENSE                 # MIT License
└── THREAT_MODEL.md         # Security properties and non-goals
```

Every format implements the `Carrier` trait (`format`, `capacity`, `embed`, `extract`). Both crates forbid `unsafe` (`#![forbid(unsafe_code)]`), and Clippy denies `unwrap`, `expect`, and `panic` outside test modules. Configurable `Limits` guard image dimensions, memory allocations, text size, Git commit walks, and PDF parsing.

Run all checks locally:

```sh
cargo fmt --all -- --check
cargo clippy --workspace --all-targets -- -D warnings
cargo test --workspace
cargo deny check
```

## Documentation

- [THREAT_MODEL.md](THREAT_MODEL.md)
- [docs/formats/image.md](docs/formats/image.md)
- [docs/formats/audio.md](docs/formats/audio.md)
- [docs/formats/zero-width-text.md](docs/formats/zero-width-text.md)
- [docs/formats/git.md](docs/formats/git.md)
- [docs/formats/pdf.md](docs/formats/pdf.md)
- [docs/formats/qr.md](docs/formats/qr.md)

## License

MIT License. See [LICENSE](LICENSE).
