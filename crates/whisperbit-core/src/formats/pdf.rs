//! PDF steganography supporting three selectable methods:
//! - [`PdfMethod::Metadata`]: hex-encoded envelope in `/Info` -> `/Keywords`.
//! - [`PdfMethod::InvisibleText`]: hex-encoded envelope in Page 1 using `3 Tr`
//!   (invisible text rendering mode) with a collision-free `/Fwb*` font resource.
//! - [`PdfMethod::WordSpacing`]: 1 bit per safe ASCII space (`0x20`) inside
//!   literal-string `Tj`/`TJ` text operations using `TJ` `-1`/`+1` thousandth-em
//!   adjustments. Skips `/Type0` (CID) fonts and hex strings.
//!
//! Hostile-input note: `bytes.len()` is checked against [`Limits::max_pdf_bytes`]
//! before calling `lopdf::Document::load_mem`. Encrypted PDFs are rejected.

use std::collections::HashSet;
use std::str::FromStr;

use lopdf::content::{Content, Operation};
use lopdf::{Dictionary, Document, Object, ObjectId, StringFormat, dictionary};
use zeroize::Zeroizing;

use crate::carrier::{CapacityInfo, Carrier, EmbedOutput, Format};
use crate::crypto::{
    ENCRYPTED_HEADER_LEN, ENVELOPE_OVERHEAD, KdfParams, Passphrase, SALT_LEN, TAG_LEN,
    decrypt_header, decrypt_payload, derive_keys, open, seal,
};
use crate::error::WhisperError;
use crate::limits::Limits;
use crate::lsb::{SALT_BITS, bits_to_bytes, bytes_to_bits};

const PDF_MAGIC: &[u8; 5] = b"%PDF-";

/// Detect whether `bytes` starts with `%PDF-`.
pub fn detect_pdf(bytes: &[u8]) -> bool {
    bytes.starts_with(PDF_MAGIC)
}

/// Embedding/extraction strategy for PDF carriers.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum PdfMethod {
    /// Store hex-encoded envelope in `/Info` dictionary (`/Keywords`).
    #[default]
    Metadata,
    /// Append a `3 Tr` (invisible) text block to Page 1 with a non-colliding font name.
    InvisibleText,
    /// Adjust spacing after safe ASCII spaces in literal `Tj`/`TJ` ops by `-1`/`+1`.
    WordSpacing,
}

impl std::fmt::Display for PdfMethod {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            PdfMethod::Metadata => f.write_str("metadata"),
            PdfMethod::InvisibleText => f.write_str("invisible-text"),
            PdfMethod::WordSpacing => f.write_str("word-spacing"),
        }
    }
}

impl FromStr for PdfMethod {
    type Err = WhisperError;

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        match s {
            "metadata" => Ok(PdfMethod::Metadata),
            "invisible-text" => Ok(PdfMethod::InvisibleText),
            "word-spacing" => Ok(PdfMethod::WordSpacing),
            other => Err(WhisperError::InvalidInput(format!(
                "unknown PDF method '{other}' (expected metadata, invisible-text, or word-spacing)"
            ))),
        }
    }
}

fn hex_encode(bytes: &[u8]) -> Vec<u8> {
    const HEX: &[u8; 16] = b"0123456789abcdef";
    let mut out = Vec::with_capacity(bytes.len().saturating_mul(2));
    for &b in bytes {
        out.push(HEX[usize::from(b >> 4)]);
        out.push(HEX[usize::from(b & 0x0F)]);
    }
    out
}

fn hex_nibble(b: u8) -> Option<u8> {
    match b {
        b'0'..=b'9' => Some(b - b'0'),
        b'a'..=b'f' => Some(b - b'a' + 10),
        b'A'..=b'F' => Some(b - b'A' + 10),
        _ => None,
    }
}

fn hex_decode(bytes: &[u8]) -> Result<Vec<u8>, WhisperError> {
    if !bytes.len().is_multiple_of(2) {
        return Err(WhisperError::ExtractionFailed);
    }
    let mut out = Vec::with_capacity(bytes.len() / 2);
    for pair in bytes.as_chunks::<2>().0 {
        let hi = hex_nibble(pair[0]).ok_or(WhisperError::ExtractionFailed)?;
        let lo = hex_nibble(pair[1]).ok_or(WhisperError::ExtractionFailed)?;
        out.push((hi << 4) | lo);
    }
    Ok(out)
}

/// Resolve a page's `/Font` dictionary (checking page `/Resources`, then walking
/// `/Parent` nodes for inherited resources) and collect font names that are safe
/// single-byte fonts (not `/Type0` CID fonts).
fn safe_single_byte_fonts(doc: &Document, page_id: ObjectId) -> HashSet<Vec<u8>> {
    let mut safe = HashSet::new();
    let mut current_id = Some(page_id);
    let mut visited = HashSet::new();

    while let Some(obj_id) = current_id {
        if !visited.insert(obj_id) {
            break;
        }
        let Ok(dict) = doc.get_dictionary(obj_id) else {
            break;
        };

        if let Ok(res_obj) = dict.get(b"Resources") {
            let res_dict = match res_obj {
                Object::Dictionary(d) => Some(d),
                Object::Reference(rid) => doc.get_dictionary(*rid).ok(),
                _ => None,
            };
            if let Some(res) = res_dict
                && let Ok(fonts_obj) = res.get(b"Font")
            {
                let fonts_dict = match fonts_obj {
                    Object::Dictionary(d) => Some(d),
                    Object::Reference(fid) => doc.get_dictionary(*fid).ok(),
                    _ => None,
                };
                if let Some(fonts) = fonts_dict {
                    for (name, val) in fonts.iter() {
                        if safe.contains(name) {
                            continue;
                        }
                        let font_dict = match val {
                            Object::Dictionary(d) => Some(d),
                            Object::Reference(fid) => doc.get_dictionary(*fid).ok(),
                            _ => None,
                        };
                        if let Some(fd) = font_dict
                            && let Ok(subtype) = fd.get(b"Subtype").and_then(Object::as_name)
                            && matches!(subtype, b"Type1" | b"TrueType" | b"MMType1" | b"Type3")
                        {
                            safe.insert(name.clone());
                        }
                    }
                }
            }
        }

        current_id = dict.get(b"Parent").and_then(Object::as_reference).ok();
    }

    safe
}

/// Walk `page_id` and its `/Parent` chain to find the nearest `/Resources` dictionary.
/// Returns a cloned copy (resolving indirect references) so callers never shadow
/// inherited fonts or XObjects when adding a page-level resource.
fn find_inherited_resources(doc: &Document, page_id: ObjectId) -> Option<Dictionary> {
    let mut current_id = Some(page_id);
    let mut visited = HashSet::new();

    while let Some(obj_id) = current_id {
        if !visited.insert(obj_id) {
            break;
        }
        let Ok(dict) = doc.get_dictionary(obj_id) else {
            break;
        };
        if let Ok(res_obj) = dict.get(b"Resources") {
            let res_dict = match res_obj {
                Object::Dictionary(d) => Some(d),
                Object::Reference(rid) => doc.get_dictionary(*rid).ok(),
                _ => None,
            };
            if let Some(res) = res_dict {
                return Some(res.clone());
            }
        }
        current_id = dict.get(b"Parent").and_then(Object::as_reference).ok();
    }

    None
}

/// Collect existing font resource names on `page_id` (including inherited `/Parent`
/// resources) and return the first free name among `Fwb0`, `Fwb1`, ...
fn pick_non_colliding_font_name(doc: &Document, page_id: ObjectId) -> Vec<u8> {
    let mut existing = HashSet::new();
    let mut current_id = Some(page_id);
    let mut visited = HashSet::new();

    while let Some(obj_id) = current_id {
        if !visited.insert(obj_id) {
            break;
        }
        let Ok(dict) = doc.get_dictionary(obj_id) else {
            break;
        };
        if let Ok(res_obj) = dict.get(b"Resources") {
            let res_dict = match res_obj {
                Object::Dictionary(d) => Some(d),
                Object::Reference(rid) => doc.get_dictionary(*rid).ok(),
                _ => None,
            };
            if let Some(res) = res_dict
                && let Ok(fonts_obj) = res.get(b"Font")
            {
                let fonts_dict = match fonts_obj {
                    Object::Dictionary(d) => Some(d),
                    Object::Reference(fid) => doc.get_dictionary(*fid).ok(),
                    _ => None,
                };
                if let Some(fonts) = fonts_dict {
                    for (name, _) in fonts.iter() {
                        existing.insert(name.clone());
                    }
                }
            }
        }
        current_id = dict.get(b"Parent").and_then(Object::as_reference).ok();
    }

    let mut idx: usize = 0;
    loop {
        let candidate = format!("Fwb{idx}").into_bytes();
        if !existing.contains(&candidate) {
            return candidate;
        }
        idx = idx.saturating_add(1);
    }
}

/// Ensure `page_id` has a `/Resources` -> `/Font` dictionary and insert `font_name -> font_id`.
///
/// When `page_id` inherits `/Resources` from an ancestor `/Pages` node, the inherited
/// dictionary (and any indirect `/Font` dictionary inside it) is cloned onto the page
/// so existing inherited fonts/images are preserved without mutating shared parent objects.
fn register_page_font(
    doc: &mut Document,
    page_id: ObjectId,
    font_name: Vec<u8>,
    font_id: ObjectId,
) -> Result<(), WhisperError> {
    let page_dict = doc
        .get_dictionary(page_id)
        .map_err(|e| WhisperError::InvalidInput(format!("cannot read PDF page 1: {e}")))?
        .clone();

    let direct_res_ref_opt = page_dict.get(b"Resources").ok().and_then(|o| match o {
        Object::Reference(rid) => Some(*rid),
        _ => None,
    });
    let has_direct_resources = page_dict.has(b"Resources");

    let mut res_dict = match page_dict.get(b"Resources") {
        Ok(Object::Dictionary(d)) => d.clone(),
        Ok(Object::Reference(rid)) => doc
            .get_dictionary(*rid)
            .map_err(|e| WhisperError::InvalidInput(format!("cannot read PDF /Resources: {e}")))?
            .clone(),
        _ => find_inherited_resources(doc, page_id).unwrap_or_default(),
    };

    let font_ref_opt = if has_direct_resources {
        res_dict.get(b"Font").ok().and_then(|o| match o {
            Object::Reference(fid) => Some(*fid),
            _ => None,
        })
    } else {
        None
    };

    let mut font_dict = match res_dict.get(b"Font") {
        Ok(Object::Dictionary(d)) => d.clone(),
        Ok(Object::Reference(fid)) => doc
            .get_dictionary(*fid)
            .map_err(|e| WhisperError::InvalidInput(format!("cannot read PDF /Font: {e}")))?
            .clone(),
        _ => Dictionary::new(),
    };

    font_dict.set(font_name, Object::Reference(font_id));

    if let Some(fid) = font_ref_opt {
        doc.set_object(fid, Object::Dictionary(font_dict));
    } else {
        res_dict.set(b"Font", Object::Dictionary(font_dict));
    }

    if let Some(rid) = direct_res_ref_opt {
        doc.set_object(rid, Object::Dictionary(res_dict));
    } else {
        let mut updated_page = page_dict;
        updated_page.set(b"Resources", Object::Dictionary(res_dict));
        doc.set_object(page_id, Object::Dictionary(updated_page));
    }

    Ok(())
}

/// Count safe ASCII space (`0x20`) bit slots inside literal `Tj`/`TJ` strings across all pages.
fn count_word_spacing_slots(doc: &Document) -> usize {
    let mut total = 0usize;
    let pages = doc.get_pages();

    for &page_id in pages.values() {
        let safe_fonts = safe_single_byte_fonts(doc, page_id);
        if safe_fonts.is_empty() {
            continue;
        }
        let Ok(content) = doc.get_and_decode_page_content(page_id) else {
            continue;
        };

        let mut active_font_safe = false;
        let mut in_text = false;

        for op in &content.operations {
            match op.operator.as_str() {
                "BT" => in_text = true,
                "ET" => {
                    in_text = false;
                    active_font_safe = false;
                }
                "Tf" if in_text => {
                    active_font_safe = op
                        .operands
                        .first()
                        .and_then(|o| o.as_name().ok())
                        .is_some_and(|n| safe_fonts.contains(n));
                }
                "Tj" if in_text && active_font_safe => {
                    if let Some(Object::String(bytes, StringFormat::Literal)) = op.operands.first()
                    {
                        total = total.saturating_add(bytes.iter().filter(|&&b| b == b' ').count());
                    }
                }
                "TJ" if in_text && active_font_safe => {
                    if let Some(Object::Array(items)) = op.operands.first() {
                        for item in items {
                            if let Object::String(bytes, StringFormat::Literal) = item {
                                total = total
                                    .saturating_add(bytes.iter().filter(|&&b| b == b' ').count());
                            }
                        }
                    }
                }
                _ => {}
            }
        }
    }

    total
}

/// Split a literal string right after each ASCII `0x20` byte, emitting `TJ`
/// adjustment integers (`-1` for bit `0`, `1` for bit `1`) from `bits`.
fn split_literal_with_bits(
    bytes: &[u8],
    bits: &mut impl Iterator<Item = u8>,
    out_items: &mut Vec<Object>,
) {
    let mut start = 0usize;
    for (idx, &b) in bytes.iter().enumerate() {
        if b == b' '
            && let Some(bit) = bits.next()
        {
            if let Some(segment) = bytes.get(start..=idx) {
                out_items.push(Object::String(segment.to_vec(), StringFormat::Literal));
            }
            let adj = if (bit & 1) == 0 { -1 } else { 1 };
            out_items.push(Object::Integer(adj));
            start = idx + 1;
        }
    }
    if start < bytes.len()
        && let Some(tail) = bytes.get(start..)
    {
        out_items.push(Object::String(tail.to_vec(), StringFormat::Literal));
    }
}

/// PDF steganographic carrier supporting `metadata`, `invisible-text`, and `word-spacing`.
pub struct PdfCarrier {
    bytes: Vec<u8>,
    doc: Document,
    method: PdfMethod,
    kdf: KdfParams,
    limits: Limits,
}

impl PdfCarrier {
    /// Parse and validate a PDF file with default method (`Metadata`), production KDF, and default limits.
    pub fn from_bytes(bytes: &[u8]) -> Result<Self, WhisperError> {
        Self::from_bytes_with_config(
            bytes,
            PdfMethod::default(),
            KdfParams::default(),
            Limits::default(),
        )
    }

    /// Parse and validate a PDF file with a chosen [`PdfMethod`].
    pub fn from_bytes_with_method(
        bytes: &[u8],
        method: PdfMethod,
        limits: Limits,
    ) -> Result<Self, WhisperError> {
        Self::from_bytes_with_config(bytes, method, KdfParams::default(), limits)
    }

    /// Parse and validate a PDF file with custom method, KDF, and limits (for tests/fuzzing).
    #[doc(hidden)]
    pub fn from_bytes_with_config(
        bytes: &[u8],
        method: PdfMethod,
        kdf: KdfParams,
        limits: Limits,
    ) -> Result<Self, WhisperError> {
        if !detect_pdf(bytes) {
            return Err(WhisperError::UnsupportedFormat);
        }
        if bytes.len() > limits.max_pdf_bytes {
            return Err(WhisperError::InvalidInput(format!(
                "PDF size ({} bytes) exceeds configured limit ({} bytes)",
                bytes.len(),
                limits.max_pdf_bytes
            )));
        }

        let doc = Document::load_mem(bytes)
            .map_err(|e| WhisperError::InvalidInput(format!("invalid PDF document: {e}")))?;

        if doc.is_encrypted() {
            return Err(WhisperError::InvalidInput(
                "encrypted PDF documents are not supported".to_owned(),
            ));
        }

        let page_count = doc.get_pages().len();
        if page_count == 0 {
            return Err(WhisperError::InvalidInput(
                "PDF document has no pages".to_owned(),
            ));
        }
        if page_count > limits.max_pdf_pages {
            return Err(WhisperError::InvalidInput(format!(
                "PDF page count ({page_count}) exceeds configured limit ({})",
                limits.max_pdf_pages
            )));
        }

        Ok(Self {
            bytes: bytes.to_vec(),
            doc,
            method,
            kdf,
            limits,
        })
    }

    pub fn method(&self) -> PdfMethod {
        self.method
    }

    /// Inspect structural indicators across all three PDF methods for heuristic detection.
    pub(crate) fn detection_signals(&self) -> (usize, usize, usize) {
        // 1. /Info /Keywords hex string length
        let keywords_hex_len = match self.doc.trailer.get(b"Info") {
            Ok(Object::Reference(id)) => self.doc.get_dictionary(*id).ok(),
            Ok(Object::Dictionary(d)) => Some(d),
            _ => None,
        }
        .and_then(|d| d.get(b"Keywords").ok())
        .and_then(|o| match o {
            Object::String(b, _)
                if b.len() >= 106
                    && b.len().is_multiple_of(2)
                    && b.iter().all(|&c| hex_nibble(c).is_some()) =>
            {
                Some(b.len())
            }
            _ => None,
        })
        .unwrap_or(0);

        // 2. Page 1 `3 Tr` invisible text hex length
        let invisible_hex_len = self
            .doc
            .get_pages()
            .values()
            .next()
            .and_then(|&p1| self.doc.get_and_decode_page_content(p1).ok())
            .map(|content| {
                let mut in_text = false;
                let mut mode: i64 = 0;
                let mut buf = Vec::new();
                for op in &content.operations {
                    match op.operator.as_str() {
                        "BT" => {
                            in_text = true;
                            mode = 0;
                        }
                        "ET" => {
                            in_text = false;
                            mode = 0;
                        }
                        "Tr" if in_text => {
                            if let Some(Object::Integer(m)) = op.operands.first() {
                                mode = *m;
                            }
                        }
                        "Tj" if in_text && mode == 3 => {
                            if let Some(Object::String(b, _)) = op.operands.first() {
                                buf.extend_from_slice(b);
                            }
                        }
                        "TJ" if in_text && mode == 3 => {
                            if let Some(Object::Array(items)) = op.operands.first() {
                                for item in items {
                                    if let Object::String(b, _) = item {
                                        buf.extend_from_slice(b);
                                    }
                                }
                            }
                        }
                        _ => {}
                    }
                }
                if buf.len() >= 106
                    && buf.len().is_multiple_of(2)
                    && buf.iter().all(|&c| hex_nibble(c).is_some())
                {
                    buf.len()
                } else {
                    0
                }
            })
            .unwrap_or(0);

        // 3. TJ `±1` adjustments after space-terminated literal strings
        let mut tj_pm1_count = 0usize;
        for &page_id in self.doc.get_pages().values() {
            let safe_fonts = safe_single_byte_fonts(&self.doc, page_id);
            if safe_fonts.is_empty() {
                continue;
            }
            let Ok(content) = self.doc.get_and_decode_page_content(page_id) else {
                continue;
            };
            let mut in_text = false;
            let mut safe = false;
            for op in &content.operations {
                match op.operator.as_str() {
                    "BT" => in_text = true,
                    "ET" => {
                        in_text = false;
                        safe = false;
                    }
                    "Tf" if in_text => {
                        safe = op
                            .operands
                            .first()
                            .and_then(|o| o.as_name().ok())
                            .is_some_and(|n| safe_fonts.contains(n));
                    }
                    "TJ" if in_text && safe => {
                        if let Some(Object::Array(items)) = op.operands.first() {
                            for pair in items.windows(2) {
                                if let [
                                    Object::String(b, StringFormat::Literal),
                                    Object::Integer(adj),
                                ] = pair
                                    && b.ends_with(b" ")
                                    && matches!(*adj, -1 | 1)
                                {
                                    tj_pm1_count = tj_pm1_count.saturating_add(1);
                                }
                            }
                        }
                    }
                    _ => {}
                }
            }
        }

        (keywords_hex_len, invisible_hex_len, tj_pm1_count)
    }

    fn fresh_doc(&self) -> Result<Document, WhisperError> {
        Document::load_mem(&self.bytes)
            .map_err(|e| WhisperError::InvalidInput(format!("invalid PDF document: {e}")))
    }

    fn save_doc(mut doc: Document) -> Result<Vec<u8>, WhisperError> {
        let mut out = Vec::new();
        doc.save_to(&mut out)
            .map_err(|e| WhisperError::InvalidInput(format!("failed to serialize PDF: {e}")))?;
        Ok(out)
    }

    fn embed_metadata(
        &self,
        payload: &[u8],
        passphrase: &Passphrase,
    ) -> Result<EmbedOutput, WhisperError> {
        let max_raw = self.limits.max_pdf_metadata_bytes;
        let required =
            payload
                .len()
                .checked_add(ENVELOPE_OVERHEAD)
                .ok_or(WhisperError::PayloadTooLarge {
                    payload_len: payload.len(),
                    max_len: self.limits.max_payload_bytes,
                })?;
        if required > max_raw {
            return Err(WhisperError::InsufficientCapacity {
                required,
                available: max_raw,
            });
        }

        let env = seal(
            passphrase,
            payload,
            self.limits.max_payload_bytes,
            &self.kdf,
        )?;
        let hex = hex_encode(&env.to_bytes());
        let mut doc = self.fresh_doc()?;
        let mut warnings = vec![
            "/Keywords metadata is commonly stripped by PDF sanitizers, Ghostscript reprocessing, and 'Print to PDF'".to_owned(),
        ];

        let info_id = match doc.trailer.get(b"Info") {
            Ok(Object::Reference(id)) => *id,
            Ok(Object::Dictionary(d)) => {
                let id = doc.add_object(Object::Dictionary(d.clone()));
                doc.trailer.set(b"Info", Object::Reference(id));
                id
            }
            _ => {
                let id = doc.add_object(Object::Dictionary(Dictionary::new()));
                doc.trailer.set(b"Info", Object::Reference(id));
                id
            }
        };

        let mut info_dict = doc
            .get_dictionary(info_id)
            .map_err(|e| WhisperError::InvalidInput(format!("cannot read PDF /Info dict: {e}")))?
            .clone();
        if info_dict.has(b"Keywords") {
            warnings.push("overwrote existing /Info /Keywords entry".to_owned());
        }
        info_dict.set(b"Keywords", Object::String(hex, StringFormat::Literal));
        doc.set_object(info_id, Object::Dictionary(info_dict));

        Ok(EmbedOutput {
            bytes: Self::save_doc(doc)?,
            warnings,
        })
    }

    fn extract_metadata(
        &self,
        passphrase: &Passphrase,
    ) -> Result<Zeroizing<Vec<u8>>, WhisperError> {
        let info_dict = match self.doc.trailer.get(b"Info") {
            Ok(Object::Reference(id)) => self
                .doc
                .get_dictionary(*id)
                .map_err(|_| WhisperError::ExtractionFailed)?,
            Ok(Object::Dictionary(d)) => d,
            _ => return Err(WhisperError::ExtractionFailed),
        };
        let Object::String(raw_hex, _) = info_dict
            .get(b"Keywords")
            .map_err(|_| WhisperError::ExtractionFailed)?
        else {
            return Err(WhisperError::ExtractionFailed);
        };
        let env_bytes = hex_decode(raw_hex)?;
        open(
            passphrase,
            &env_bytes,
            self.limits.max_payload_bytes,
            &self.kdf,
        )
    }

    fn embed_invisible_text(
        &self,
        payload: &[u8],
        passphrase: &Passphrase,
    ) -> Result<EmbedOutput, WhisperError> {
        let max_raw = self.limits.max_pdf_metadata_bytes;
        let required =
            payload
                .len()
                .checked_add(ENVELOPE_OVERHEAD)
                .ok_or(WhisperError::PayloadTooLarge {
                    payload_len: payload.len(),
                    max_len: self.limits.max_payload_bytes,
                })?;
        if required > max_raw {
            return Err(WhisperError::InsufficientCapacity {
                required,
                available: max_raw,
            });
        }

        let env = seal(
            passphrase,
            payload,
            self.limits.max_payload_bytes,
            &self.kdf,
        )?;
        let hex = hex_encode(&env.to_bytes());
        let mut doc = self.fresh_doc()?;

        let page1_id = *doc
            .get_pages()
            .values()
            .next()
            .ok_or_else(|| WhisperError::InvalidInput("PDF has no pages".to_owned()))?;

        let font_name = pick_non_colliding_font_name(&doc, page1_id);
        let font_id = doc.add_object(dictionary! {
            "Type" => "Font",
            "Subtype" => "Type1",
            "BaseFont" => "Helvetica",
        });
        register_page_font(&mut doc, page1_id, font_name.clone(), font_id)?;

        let mut content = doc
            .get_and_decode_page_content(page1_id)
            .unwrap_or(Content {
                operations: Vec::new(),
            });

        content.operations.push(Operation::new("BT", vec![]));
        content
            .operations
            .push(Operation::new("Tr", vec![Object::Integer(3)]));
        content.operations.push(Operation::new(
            "Tf",
            vec![Object::Name(font_name), Object::Integer(1)],
        ));
        content.operations.push(Operation::new(
            "Td",
            vec![Object::Integer(0), Object::Integer(0)],
        ));
        for chunk in hex.chunks(256) {
            content.operations.push(Operation::new(
                "Tj",
                vec![Object::String(chunk.to_vec(), StringFormat::Literal)],
            ));
        }
        content.operations.push(Operation::new("ET", vec![]));

        let encoded = content
            .encode()
            .map_err(|e| WhisperError::InvalidInput(format!("failed to encode PDF stream: {e}")))?;
        doc.change_page_content(page1_id, encoded)
            .map_err(|e| WhisperError::InvalidInput(format!("failed to update PDF page: {e}")))?;

        Ok(EmbedOutput {
            bytes: Self::save_doc(doc)?,
            warnings: vec![
                "invisible text (3 Tr) is trivially exposed by pdftotext, Select-All copy-paste, or PDF inspection".to_owned(),
            ],
        })
    }

    fn extract_invisible_text(
        &self,
        passphrase: &Passphrase,
    ) -> Result<Zeroizing<Vec<u8>>, WhisperError> {
        let page1_id = *self
            .doc
            .get_pages()
            .values()
            .next()
            .ok_or(WhisperError::ExtractionFailed)?;
        let content = self
            .doc
            .get_and_decode_page_content(page1_id)
            .map_err(|_| WhisperError::ExtractionFailed)?;

        let mut in_text = false;
        let mut render_mode: i64 = 0;
        let mut collected = Vec::new();

        for op in &content.operations {
            match op.operator.as_str() {
                "BT" => {
                    in_text = true;
                    render_mode = 0;
                }
                "ET" => {
                    in_text = false;
                    render_mode = 0;
                }
                "Tr" if in_text => {
                    if let Some(Object::Integer(mode)) = op.operands.first() {
                        render_mode = *mode;
                    }
                }
                "Tj" if in_text && render_mode == 3 => {
                    if let Some(Object::String(bytes, _)) = op.operands.first() {
                        collected.extend_from_slice(bytes);
                    }
                }
                "TJ" if in_text && render_mode == 3 => {
                    if let Some(Object::Array(items)) = op.operands.first() {
                        for item in items {
                            if let Object::String(bytes, _) = item {
                                collected.extend_from_slice(bytes);
                            }
                        }
                    }
                }
                _ => {}
            }
        }

        let env_bytes = hex_decode(&collected)?;
        open(
            passphrase,
            &env_bytes,
            self.limits.max_payload_bytes,
            &self.kdf,
        )
    }

    fn embed_word_spacing(
        &self,
        payload: &[u8],
        passphrase: &Passphrase,
    ) -> Result<EmbedOutput, WhisperError> {
        let total_slots = count_word_spacing_slots(&self.doc);
        let raw_bytes = total_slots / 8;
        let required =
            payload
                .len()
                .checked_add(ENVELOPE_OVERHEAD)
                .ok_or(WhisperError::PayloadTooLarge {
                    payload_len: payload.len(),
                    max_len: self.limits.max_payload_bytes,
                })?;
        if required > raw_bytes {
            return Err(WhisperError::InsufficientCapacity {
                required,
                available: raw_bytes,
            });
        }

        let env = seal(
            passphrase,
            payload,
            self.limits.max_payload_bytes,
            &self.kdf,
        )?;
        let env_bytes = env.to_bytes();
        let mut bits = bytes_to_bits(&env_bytes).peekable();
        let mut doc = self.fresh_doc()?;
        let pages = doc.get_pages();

        for &page_id in pages.values() {
            if bits.peek().is_none() {
                break;
            }
            let safe_fonts = safe_single_byte_fonts(&doc, page_id);
            if safe_fonts.is_empty() {
                continue;
            }
            let Ok(mut content) = doc.get_and_decode_page_content(page_id) else {
                continue;
            };

            let mut modified = false;
            let mut in_text = false;
            let mut active_font_safe = false;

            for op in &mut content.operations {
                match op.operator.as_str() {
                    "BT" => in_text = true,
                    "ET" => {
                        in_text = false;
                        active_font_safe = false;
                    }
                    "Tf" if in_text => {
                        active_font_safe = op
                            .operands
                            .first()
                            .and_then(|o| o.as_name().ok())
                            .is_some_and(|n| safe_fonts.contains(n));
                    }
                    "Tj" if in_text && active_font_safe && bits.peek().is_some() => {
                        if let Some(Object::String(bytes, StringFormat::Literal)) =
                            op.operands.first()
                            && bytes.contains(&b' ')
                        {
                            let mut items = Vec::new();
                            split_literal_with_bits(bytes, &mut bits, &mut items);
                            op.operator = "TJ".to_owned();
                            op.operands = vec![Object::Array(items)];
                            modified = true;
                        }
                    }
                    "TJ" if in_text && active_font_safe && bits.peek().is_some() => {
                        if let Some(Object::Array(orig_items)) = op.operands.first() {
                            let mut new_items = Vec::with_capacity(orig_items.len());
                            let mut touched = false;
                            for item in orig_items {
                                if bits.peek().is_some()
                                    && let Object::String(bytes, StringFormat::Literal) = item
                                    && bytes.contains(&b' ')
                                {
                                    split_literal_with_bits(bytes, &mut bits, &mut new_items);
                                    touched = true;
                                } else {
                                    new_items.push(item.clone());
                                }
                            }
                            if touched {
                                op.operands = vec![Object::Array(new_items)];
                                modified = true;
                            }
                        }
                    }
                    _ => {}
                }
            }

            if modified {
                let encoded = content.encode().map_err(|e| {
                    WhisperError::InvalidInput(format!("failed to encode PDF page stream: {e}"))
                })?;
                doc.change_page_content(page_id, encoded).map_err(|e| {
                    WhisperError::InvalidInput(format!("failed to update PDF page stream: {e}"))
                })?;
            }
        }

        if bits.next().is_some() {
            return Err(WhisperError::InsufficientCapacity {
                required,
                available: raw_bytes,
            });
        }

        Ok(EmbedOutput {
            bytes: Self::save_doc(doc)?,
            warnings: vec![
                "word-spacing adjusts TJ arrays by ±1/1000 em; PDF sanitizers or re-exporting may erase adjustments".to_owned(),
            ],
        })
    }

    fn extract_word_spacing(
        &self,
        passphrase: &Passphrase,
    ) -> Result<Zeroizing<Vec<u8>>, WhisperError> {
        let total_slots = count_word_spacing_slots(&self.doc);
        if total_slots < ENVELOPE_OVERHEAD * 8 {
            return Err(WhisperError::ExtractionFailed);
        }
        let raw_bytes = total_slots / 8;
        let usable_bytes = CapacityInfo::usable_from_raw(raw_bytes);

        let mut extracted_bits = Vec::with_capacity(total_slots);
        let pages = self.doc.get_pages();

        for &page_id in pages.values() {
            let safe_fonts = safe_single_byte_fonts(&self.doc, page_id);
            if safe_fonts.is_empty() {
                continue;
            }
            let Ok(content) = self.doc.get_and_decode_page_content(page_id) else {
                continue;
            };

            let mut in_text = false;
            let mut active_font_safe = false;

            for op in &content.operations {
                match op.operator.as_str() {
                    "BT" => in_text = true,
                    "ET" => {
                        in_text = false;
                        active_font_safe = false;
                    }
                    "Tf" if in_text => {
                        active_font_safe = op
                            .operands
                            .first()
                            .and_then(|o| o.as_name().ok())
                            .is_some_and(|n| safe_fonts.contains(n));
                    }
                    "TJ" if in_text && active_font_safe => {
                        if let Some(Object::Array(items)) = op.operands.first() {
                            for pair in items.windows(2) {
                                if let [
                                    Object::String(bytes, StringFormat::Literal),
                                    Object::Integer(adj),
                                ] = pair
                                    && bytes.ends_with(b" ")
                                {
                                    match *adj {
                                        -1 => extracted_bits.push(0u8),
                                        1 => extracted_bits.push(1u8),
                                        _ => {}
                                    }
                                }
                            }
                        }
                    }
                    _ => {}
                }
            }
        }

        if extracted_bits.len() < ENVELOPE_OVERHEAD * 8 {
            return Err(WhisperError::ExtractionFailed);
        }

        let mut bit_iter = extracted_bits.into_iter();
        let mut salt_bits = [0u8; SALT_BITS];
        for out_bit in &mut salt_bits {
            *out_bit = bit_iter.next().ok_or(WhisperError::ExtractionFailed)?;
        }
        let salt_vec = bits_to_bytes(&salt_bits).map_err(|_| WhisperError::ExtractionFailed)?;
        let salt: [u8; SALT_LEN] = salt_vec
            .try_into()
            .map_err(|_| WhisperError::ExtractionFailed)?;

        let keys = derive_keys(passphrase, &salt, &self.kdf)?;

        let mut header_bits = [0u8; ENCRYPTED_HEADER_LEN * 8];
        for out_bit in &mut header_bits {
            *out_bit = bit_iter.next().ok_or(WhisperError::ExtractionFailed)?;
        }
        let header_vec = bits_to_bytes(&header_bits).map_err(|_| WhisperError::ExtractionFailed)?;
        let encrypted_header: [u8; ENCRYPTED_HEADER_LEN] = header_vec
            .try_into()
            .map_err(|_| WhisperError::ExtractionFailed)?;

        let header = decrypt_header(
            &keys,
            &salt,
            &encrypted_header,
            usable_bytes,
            self.limits.max_payload_bytes,
        )?;

        let ct_len = header
            .payload_len
            .checked_add(TAG_LEN)
            .ok_or(WhisperError::ExtractionFailed)?;
        let ct_bits_len = ct_len
            .checked_mul(8)
            .ok_or(WhisperError::ExtractionFailed)?;

        let mut ct_bits = Vec::with_capacity(ct_bits_len);
        for _ in 0..ct_bits_len {
            ct_bits.push(bit_iter.next().ok_or(WhisperError::ExtractionFailed)?);
        }
        let encrypted_payload =
            bits_to_bytes(&ct_bits).map_err(|_| WhisperError::ExtractionFailed)?;

        decrypt_payload(
            &keys,
            &salt,
            &encrypted_header,
            &encrypted_payload,
            header.payload_len,
        )
    }
}

impl Carrier for PdfCarrier {
    fn format(&self) -> Format {
        Format::Pdf
    }

    fn capacity(&self) -> Result<CapacityInfo, WhisperError> {
        let raw_bytes = match self.method {
            PdfMethod::Metadata | PdfMethod::InvisibleText => self.limits.max_pdf_metadata_bytes,
            PdfMethod::WordSpacing => count_word_spacing_slots(&self.doc) / 8,
        };
        let usable_bytes = CapacityInfo::usable_from_raw(raw_bytes);
        Ok(CapacityInfo {
            format: Format::Pdf,
            raw_bytes,
            usable_bytes,
        })
    }

    fn embed(&self, payload: &[u8], passphrase: &Passphrase) -> Result<EmbedOutput, WhisperError> {
        match self.method {
            PdfMethod::Metadata => self.embed_metadata(payload, passphrase),
            PdfMethod::InvisibleText => self.embed_invisible_text(payload, passphrase),
            PdfMethod::WordSpacing => self.embed_word_spacing(payload, passphrase),
        }
    }

    fn extract(&self, passphrase: &Passphrase) -> Result<Zeroizing<Vec<u8>>, WhisperError> {
        match self.method {
            PdfMethod::Metadata => self.extract_metadata(passphrase),
            PdfMethod::InvisibleText => self.extract_invisible_text(passphrase),
            PdfMethod::WordSpacing => self.extract_word_spacing(passphrase),
        }
    }
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]
mod tests {
    use super::*;
    use std::process::Command;
    use tempfile::tempdir;

    fn test_kdf() -> KdfParams {
        KdfParams::fast_for_testing()
    }

    fn make_test_pdf(lines: &[&str], predefine_fwb0: bool) -> Vec<u8> {
        let mut doc = Document::with_version("1.5");
        let pages_id = doc.new_object_id();
        let font_id = doc.add_object(dictionary! {
            "Type" => "Font",
            "Subtype" => "Type1",
            "BaseFont" => "Helvetica",
        });

        let mut fonts = dictionary! {
            "F1" => font_id,
        };
        if predefine_fwb0 {
            fonts.set("Fwb0", Object::Reference(font_id));
        }

        let mut content = Content {
            operations: Vec::new(),
        };
        content.operations.push(Operation::new("BT", vec![]));
        content
            .operations
            .push(Operation::new("Tf", vec!["F1".into(), 10.into()]));
        content
            .operations
            .push(Operation::new("Td", vec![50.into(), 700.into()]));
        for line in lines {
            content.operations.push(Operation::new(
                "Tj",
                vec![Object::String(
                    line.as_bytes().to_vec(),
                    StringFormat::Literal,
                )],
            ));
            content
                .operations
                .push(Operation::new("Td", vec![0.into(), (-12).into()]));
        }
        content.operations.push(Operation::new("ET", vec![]));

        let content_id = doc.add_object(lopdf::Stream::new(
            dictionary! {},
            content.encode().unwrap(),
        ));
        let resources_id = doc.add_object(dictionary! {
            "Font" => fonts,
        });
        let page_id = doc.add_object(dictionary! {
            "Type" => "Page",
            "Parent" => pages_id,
            "MediaBox" => vec![0.into(), 0.into(), 612.into(), 792.into()],
            "Resources" => resources_id,
            "Contents" => content_id,
        });
        let pages = dictionary! {
            "Type" => "Pages",
            "Kids" => vec![page_id.into()],
            "Count" => 1,
        };
        doc.objects.insert(pages_id, Object::Dictionary(pages));
        let catalog_id = doc.add_object(dictionary! {
            "Type" => "Catalog",
            "Pages" => pages_id,
        });
        doc.trailer.set("Root", catalog_id);

        let mut out = Vec::new();
        doc.save_to(&mut out).unwrap();
        out
    }

    fn verify_with_pdftoppm(pdf_bytes: &[u8]) {
        let dir = tempdir().unwrap();
        let pdf_path = dir.path().join("test.pdf");
        let prefix = dir.path().join("page");
        std::fs::write(&pdf_path, pdf_bytes).unwrap();

        let out = Command::new("pdftoppm")
            .args(["-png", "-r", "72"])
            .arg(&pdf_path)
            .arg(&prefix)
            .output()
            .expect("pdftoppm must be installed");
        assert!(
            out.status.success(),
            "pdftoppm failed: {}",
            String::from_utf8_lossy(&out.stderr)
        );
        let rendered = dir.path().join("page-1.png");
        assert!(rendered.exists(), "pdftoppm did not produce page-1.png");
        assert!(std::fs::metadata(rendered).unwrap().len() > 0);
    }

    #[test]
    fn round_trip_all_three_methods_and_pdftoppm() {
        let line = "alpha (beta) gamma delta epsilon zeta eta theta iota kappa lambda mu nu xi";
        let lines: Vec<&str> = std::iter::repeat_n(line, 45).collect();
        let cover = make_test_pdf(&lines, false);
        let kdf = test_kdf();
        let pass = Passphrase::new("pdf-secret".to_owned());
        let payload = b"hidden inside pdf!";

        for method in [
            PdfMethod::Metadata,
            PdfMethod::InvisibleText,
            PdfMethod::WordSpacing,
        ] {
            let carrier =
                PdfCarrier::from_bytes_with_config(&cover, method, kdf, Limits::default()).unwrap();

            // Clean cover returns ExtractionFailed
            assert!(matches!(
                carrier.extract(&pass),
                Err(WhisperError::ExtractionFailed)
            ));

            let stego = carrier.embed(payload, &pass).unwrap();
            assert!(!stego.warnings.is_empty());

            // Verify real external reader opens and renders the modified PDF
            verify_with_pdftoppm(&stego.bytes);

            let out_carrier =
                PdfCarrier::from_bytes_with_config(&stego.bytes, method, kdf, Limits::default())
                    .unwrap();
            let recovered = out_carrier.extract(&pass).unwrap();
            assert_eq!(recovered.as_slice(), payload.as_slice());

            // Wrong passphrase returns ExtractionFailed
            assert!(matches!(
                out_carrier.extract(&Passphrase::new("wrong".to_owned())),
                Err(WhisperError::ExtractionFailed)
            ));
        }
    }

    #[test]
    fn invisible_text_avoids_fwb0_collision() {
        let cover = make_test_pdf(&["hello world"], true);
        let carrier = PdfCarrier::from_bytes_with_config(
            &cover,
            PdfMethod::InvisibleText,
            test_kdf(),
            Limits::default(),
        )
        .unwrap();
        let pass = Passphrase::new("collide".to_owned());
        let stego = carrier.embed(b"no collision", &pass).unwrap();
        verify_with_pdftoppm(&stego.bytes);

        let doc = Document::load_mem(&stego.bytes).unwrap();
        let page1_id = *doc.get_pages().values().next().unwrap();
        let content = doc.get_and_decode_page_content(page1_id).unwrap();
        let used_fwb1 = content.operations.iter().any(|op| {
            op.operator == "Tf"
                && op
                    .operands
                    .first()
                    .and_then(|o| o.as_name().ok())
                    .is_some_and(|n| n == b"Fwb1")
        });
        assert!(used_fwb1, "expected /Fwb1 when /Fwb0 already exists");
    }

    #[test]
    fn word_spacing_skips_type0_cid_fonts() {
        let mut doc = Document::with_version("1.5");
        let pages_id = doc.new_object_id();
        let cid_font_id = doc.add_object(dictionary! {
            "Type" => "Font",
            "Subtype" => "Type0",
            "BaseFont" => "Identity-H",
        });
        let content = Content {
            operations: vec![
                Operation::new("BT", vec![]),
                Operation::new("Tf", vec!["CID".into(), 10.into()]),
                Operation::new(
                    "Tj",
                    vec![Object::String(
                        b"a b c d e f g h i j".to_vec(),
                        StringFormat::Literal,
                    )],
                ),
                Operation::new("ET", vec![]),
            ],
        };
        let content_id = doc.add_object(lopdf::Stream::new(
            dictionary! {},
            content.encode().unwrap(),
        ));
        let resources_id = doc.add_object(dictionary! {
            "Font" => dictionary! { "CID" => cid_font_id },
        });
        let page_id = doc.add_object(dictionary! {
            "Type" => "Page",
            "Parent" => pages_id,
            "MediaBox" => vec![0.into(), 0.into(), 612.into(), 792.into()],
            "Resources" => resources_id,
            "Contents" => content_id,
        });
        doc.objects.insert(
            pages_id,
            Object::Dictionary(dictionary! {
                "Type" => "Pages",
                "Kids" => vec![page_id.into()],
                "Count" => 1,
            }),
        );
        let catalog_id = doc.add_object(dictionary! {
            "Type" => "Catalog",
            "Pages" => pages_id,
        });
        doc.trailer.set("Root", catalog_id);
        let mut buf = Vec::new();
        doc.save_to(&mut buf).unwrap();

        let carrier = PdfCarrier::from_bytes_with_config(
            &buf,
            PdfMethod::WordSpacing,
            test_kdf(),
            Limits::default(),
        )
        .unwrap();
        assert_eq!(carrier.capacity().unwrap().raw_bytes, 0);
    }

    #[test]
    fn limits_over_capacity_and_corrupted_pdf() {
        let cover = make_test_pdf(&["only a few words"], false);
        let tight = Limits {
            max_pdf_bytes: 16,
            ..Limits::default()
        };
        assert!(PdfCarrier::from_bytes_with_method(&cover, PdfMethod::Metadata, tight).is_err());

        let carrier = PdfCarrier::from_bytes_with_config(
            &cover,
            PdfMethod::WordSpacing,
            test_kdf(),
            Limits::default(),
        )
        .unwrap();
        assert!(matches!(
            carrier.embed(b"too big", &Passphrase::new("pw".to_owned())),
            Err(WhisperError::InsufficientCapacity { .. })
        ));

        for bad in [&b""[..], &b"%PDF-"[..], &b"not a pdf"[..]] {
            assert!(PdfCarrier::from_bytes(bad).is_err());
        }
    }

    #[test]
    fn invisible_text_preserves_inherited_page_resources() {
        let mut doc = Document::with_version("1.5");
        let pages_id = doc.new_object_id();
        let font_id = doc.add_object(dictionary! {
            "Type" => "Font",
            "Subtype" => "Type1",
            "BaseFont" => "Helvetica",
        });
        let inherited_fonts = doc.add_object(dictionary! {
            "F1" => font_id,
            "Fwb0" => font_id,
        });
        let content_id = doc.add_object(lopdf::Stream::new(
            dictionary! {},
            b"BT /F1 12 Tf (Hello inherited) Tj ET".to_vec(),
        ));
        // Page has NO direct /Resources; it inherits them from /Pages.
        let page_id = doc.add_object(dictionary! {
            "Type" => "Page",
            "Parent" => pages_id,
            "MediaBox" => vec![0.into(), 0.into(), 612.into(), 792.into()],
            "Contents" => content_id,
        });
        let pages = dictionary! {
            "Type" => "Pages",
            "Kids" => vec![page_id.into()],
            "Count" => 1,
            "Resources" => dictionary! {
                "Font" => inherited_fonts,
            },
        };
        doc.objects.insert(pages_id, Object::Dictionary(pages));
        let catalog_id = doc.add_object(dictionary! {
            "Type" => "Catalog",
            "Pages" => pages_id,
        });
        doc.trailer.set("Root", catalog_id);
        let mut buf = Vec::new();
        doc.save_to(&mut buf).unwrap();

        let pass = Passphrase::new("inherit-pw".to_owned());
        let carrier = PdfCarrier::from_bytes_with_config(
            &buf,
            PdfMethod::InvisibleText,
            test_kdf(),
            Limits::default(),
        )
        .unwrap();
        let stego = carrier.embed(b"secret payload", &pass).unwrap();

        // Extraction succeeds
        let out = PdfCarrier::from_bytes_with_config(
            &stego.bytes,
            PdfMethod::InvisibleText,
            test_kdf(),
            Limits::default(),
        )
        .unwrap()
        .extract(&pass)
        .unwrap();
        assert_eq!(out.as_slice(), b"secret payload");

        // Page 1 still has inherited /F1 and picked /Fwb1 instead of colliding with /Fwb0
        let out_doc = Document::load_mem(&stego.bytes).unwrap();
        let p1 = *out_doc.get_pages().values().next().unwrap();
        let p1_dict = out_doc.get_dictionary(p1).unwrap();
        let res = p1_dict.get(b"Resources").unwrap().as_dict().unwrap();
        let fonts = res.get(b"Font").unwrap().as_dict().unwrap();
        assert!(fonts.has(b"F1"), "inherited /F1 must be preserved");
        assert!(fonts.has(b"Fwb0"), "inherited /Fwb0 must be preserved");
        assert!(
            fonts.has(b"Fwb1"),
            "new font must avoid colliding with inherited /Fwb0"
        );
    }

    #[test]
    fn detection_signals_counts_invisible_text_in_tj_array() {
        let mut doc = Document::with_version("1.5");
        let pages_id = doc.new_object_id();
        let font_id = doc.add_object(dictionary! {
            "Type" => "Font",
            "Subtype" => "Type1",
            "BaseFont" => "Helvetica",
        });
        let hex_a = "0123456789abcdef".repeat(4); // 64 chars
        let hex_b = "fedcba9876543210".repeat(4); // 64 chars
        let stream_data = format!("BT 3 Tr /F1 1 Tf [({hex_a}) -1 ({hex_b})] TJ ET");
        let content_id =
            doc.add_object(lopdf::Stream::new(dictionary! {}, stream_data.into_bytes()));
        let page_id = doc.add_object(dictionary! {
            "Type" => "Page",
            "Parent" => pages_id,
            "MediaBox" => vec![0.into(), 0.into(), 612.into(), 792.into()],
            "Resources" => dictionary! { "Font" => dictionary! { "F1" => font_id } },
            "Contents" => content_id,
        });
        let pages = dictionary! {
            "Type" => "Pages",
            "Kids" => vec![page_id.into()],
            "Count" => 1,
        };
        doc.objects.insert(pages_id, Object::Dictionary(pages));
        let catalog_id = doc.add_object(dictionary! {
            "Type" => "Catalog",
            "Pages" => pages_id,
        });
        doc.trailer.set("Root", catalog_id);
        let mut buf = Vec::new();
        doc.save_to(&mut buf).unwrap();

        let carrier = PdfCarrier::from_bytes_with_config(
            &buf,
            PdfMethod::InvisibleText,
            test_kdf(),
            Limits::default(),
        )
        .unwrap();
        let (_, inv_hex, _) = carrier.detection_signals();
        assert_eq!(inv_hex, 128);
    }
}
