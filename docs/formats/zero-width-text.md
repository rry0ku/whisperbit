# Zero-Width Text Format (`text`)

## Theory & Encoding
- Uses three invisible Unicode format characters (`Cf`):
  - `U+200B` (ZERO WIDTH SPACE) → trit `0`
  - `U+200C` (ZERO WIDTH NON-JOINER) → trit `1`
  - `U+200D` (ZERO WIDTH JOINER) → trit `2`
- **Radix-3 block encoding:** Bytes are converted to base-3 trits in 32-byte blocks (`162` trits per 32-byte block, since 3¹⁶² > 2²⁵⁶), avoiding the waste of fixed 6-trits-per-byte encoding (~99.7% of theoretical base-3 efficiency).
  - Salt (`16` bytes) → `81` trits placed at evenly-spaced deterministic gap indices across the cover.
  - Encrypted header (`21` bytes) → `106` trits placed into key-seeded scattered gaps via `ScatterIter`.
  - Encrypted payload + GCM tag → scattered into remaining gaps via the same `ScatterIter`.
- At most **one** zero-width character is placed in any gap, so gaps never accumulate suspicious multi-character runs.

## Coexistence with Emoji & Combining Marks
- Cover text is segmented using UAX #29 extended grapheme clusters (`unicode-segmentation`).
- Combining marks (e.g. `cafe\u{0301}`), ZWJ emoji (e.g. `👨‍👩‍👧‍👦`, `👩‍💻`), Arabic/Syriac/Indic joining scripts, whitespace, and control characters are skipped as gap endpoints and preserved untouched.
- Existing `U+200B`/`U+200C`/`U+200D` inside *embeddable* gaps are rejected on `embed` with `InvalidInput` rather than colliding with pre-existing invisible text.

## Limits & Capacity
- Minimum slots required for an empty payload: `81 + 106 + 81 = 268` valid inter-cluster gaps.
- Approximate overhead: ~268 gaps (53 bytes encrypted envelope). Each additional 32 bytes of payload needs `162` gaps (~5.06 gaps/byte).
- Configurable hard limit via `Limits::max_text_bytes` (default `64 MiB`).

## Detection (Trivial)
> **Warning:** Zero-width steganalysis is **trivial**. Any tool or regex that counts Unicode `Cf` format characters or checks for `U+200B`/`U+200C`/`U+200D` will flag stego output immediately. This format is included for educational and capacity demonstrations, **not** for evading inspection or censorship.

## Platform Normalization & Copy-Paste Caveats
Messaging and publishing platforms vary in how they handle invisible Unicode characters:
- **Verified by automated tests:** line-ending normalization (`\n` ↔ `\r\n`) does not affect extraction; any sanitizer that strips `U+200B` (or `U+200C`/`U+200D`) breaks extraction cleanly with `ExtractionFailed`.
- **Not verified in CI (requires live manual testing):** Discord, Slack, and browser rich-text editors can change their message normalization or stripping behavior over time. Test your exact target client before relying on copy-paste survival through any third-party platform.
