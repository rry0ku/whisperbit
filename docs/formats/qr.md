# QR Code Reed-Solomon Format (`qr`)

Use `--format qr` on PNG/BMP inputs to select QR Reed-Solomon steganography instead of PNG pixel LSB mode.

## Theory & ISO/IEC 18004 Interleaving
- Every QR code (Versions `1..=40`, EC levels `L/M/Q/H`) splits its codewords into Group 1 (short) and Group 2 (long) Reed-Solomon blocks sharing the same `ec_per_block`.
- In the zigzag bitstream (skipping finders, separators, timing patterns, alignment patterns, dark module, format info, and version info), **data codewords are interleaved first** across all blocks, followed by **EC codewords interleaved** across all blocks.
- Interleaved EC codeword `j` (`0..ec_per_block`) of block `b` (`0..total_blocks`) sits at stream index `ecc_offset + j * total_blocks + b`.
- **Function-pattern immutability:** finders, timing patterns, alignment patterns, format info, and version info are never modified.

## Safety Margin & Capacity
- Each RS block can correct up to `t = ec_per_block / 2` byte errors.
- This implementation modifies at most `m = t / 2` trailing EC codewords per block (**50% safety margin**).
- For printed/photographed codes exposed to blur, skew, or glare, a tighter margin such as `m = t / 4` would leave substantially more room for real-world error correction.
- **Lossless verification caveat:** `embed` immediately re-scans the rendered PNG with `rqrr` and verifies it decodes to the exact original public text, version, EC level, and mask. This proves **lossless PNG scan compatibility only** — it does **not** demonstrate camera-scan robustness.
- Raw capacity is `m * total_blocks` bytes; usable capacity subtracts the 53-byte encrypted envelope. Small QR codes (e.g., Version 2-H) cannot fit the envelope; Version 10-H+ or 15-H+ is needed in practice.

## Detection
Detection is straightforward: decode the QR code, recompute the expected Reed-Solomon EC codewords from the decoded data codewords, and compare them against the raw uncorrected EC codewords. Any QR code with deliberately modified EC-tail bytes shows non-zero syndromes immediately.
