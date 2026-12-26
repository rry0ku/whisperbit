# PDF Format (`pdf`)

Selectable via `--method <metadata|invisible-text|word-spacing>` (default: `metadata`).

## Methods

### 1. `metadata`
- Stores the lowercase-hex-encoded encrypted envelope inside the PDF trailer `/Info` dictionary under `/Keywords`.
- Overwriting an existing `/Keywords` entry emits a warning.
- **Persistence warning:** `/Keywords` metadata is **commonly stripped** by PDF sanitizers, Ghostscript reprocessing (`gs -sDEVICE=pdfwrite`), and "Print to PDF" exporters. Do **not** assume it survives any third-party PDF pipeline.
- **Detection:** trivial via `pdfinfo <file>` or inspecting the `/Info` dictionary.

### 2. `invisible-text`
- Appends a `BT 3 Tr /FwbN 1 Tf 0 0 Td (...) Tj ET` block to Page 1 (`3 Tr` = invisible text rendering mode).
- Automatically checks Page 1's `/Resources` -> `/Font` dictionary and picks a non-colliding font name (`Fwb0`, `Fwb1`, ...).
- **Detection:** trivial via `pdftotext <file> -` or Select-All copy-paste in any PDF viewer.

### 3. `word-spacing`
- Adjusts spacing after ASCII spaces (`0x20`) inside single-byte literal-string `Tj`/`TJ` text operations by `-1` (bit `0`) or `+1` (bit `1`) thousandth of an em (~0.01 pt at 10pt font).
- Skips `/Type0` (CID) fonts, unknown fonts, and hexadecimal strings so multi-byte glyph codes and escaped parentheses are not corrupted.
- **Capacity:** 1 bit per safe ASCII space across all pages (`raw_bytes = spaces / 8`, `usable_bytes = raw_bytes.saturating_sub(53)`). Scanned PDFs and CID-only PDFs report `0` capacity.
- **Detection:** inspecting decoded page content streams reveals `TJ` arrays alternating literal strings ending in ` ` with `-1`/`1` integers.

## Limits & Security Notes
- `bytes.len()` is checked against `Limits::max_pdf_bytes` (default `64 MiB`) before invoking `lopdf::Document::load_mem`.
- Page count is bounded by `Limits::max_pdf_pages` (default `1,000`).
- Encrypted PDFs are rejected cleanly.
- External reader compatibility is verified with `pdftoppm` in CI.
