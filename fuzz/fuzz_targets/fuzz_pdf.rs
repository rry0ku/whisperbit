#![no_main]

use libfuzzer_sys::fuzz_target;
use whisperbit_core::{Carrier, KdfParams, Limits, Passphrase, PdfCarrier, PdfMethod};

// Fuzz target specifically exercises `lopdf::Document::load_mem` on malformed
// xref tables, object streams, and corrupted content streams under tight limits.
fuzz_target!(|data: &[u8]| {
    let kdf = KdfParams::fast_for_testing();
    let limits = Limits {
        max_pdf_bytes: 256 * 1024,
        max_pdf_pages: 16,
        max_pdf_metadata_bytes: 4 * 1024,
        ..Limits::default()
    };
    let pass = Passphrase::new("fuzz-pass".to_owned());
    for method in [
        PdfMethod::Metadata,
        PdfMethod::InvisibleText,
        PdfMethod::WordSpacing,
    ] {
        if let Ok(carrier) = PdfCarrier::from_bytes_with_config(data, method, kdf, limits) {
            let _ = carrier.capacity();
            let _ = carrier.extract(&pass);
        }
    }
});
