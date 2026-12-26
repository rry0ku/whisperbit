#![no_main]

use libfuzzer_sys::fuzz_target;
use whisperbit_core::{Carrier, KdfParams, Limits, Passphrase, ZeroWidthTextCarrier};

fuzz_target!(|data: &[u8]| {
    let kdf = KdfParams::fast_for_testing();
    let limits = Limits {
        max_text_bytes: 16 * 1024,
        ..Limits::default()
    };
    let pass = Passphrase::new("fuzz-pass".to_owned());
    if let Ok(carrier) = ZeroWidthTextCarrier::from_bytes_with_config(data, kdf, limits) {
        let _ = carrier.capacity();
        let _ = carrier.extract(&pass);
    }
});
