#![no_main]

use libfuzzer_sys::fuzz_target;
use whisperbit_core::{Carrier, KdfParams, Limits, Passphrase, QrCarrier};

fuzz_target!(|data: &[u8]| {
    let kdf = KdfParams::fast_for_testing();
    let limits = Limits {
        max_image_width: 1024,
        max_image_height: 1024,
        max_image_decode_alloc_bytes: 4 * 1024 * 1024,
        ..Limits::default()
    };
    let pass = Passphrase::new("fuzz-pass".to_owned());
    if let Ok(carrier) = QrCarrier::from_bytes_with_config(data, kdf, limits) {
        let _ = carrier.capacity();
        let _ = carrier.extract(&pass);
    }
});
