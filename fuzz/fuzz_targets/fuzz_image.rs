#![no_main]

use libfuzzer_sys::fuzz_target;
use whisperbit_core::{Carrier, ImageCarrier, KdfParams, Passphrase};

fuzz_target!(|data: &[u8]| {
    let kdf = KdfParams::fast_for_testing();
    let pass = Passphrase::new("fuzz-pass".to_owned());
    if let Ok(carrier) = ImageCarrier::from_bytes_with_kdf(data, kdf) {
        let _ = carrier.capacity();
        let _ = carrier.extract(&pass);
    }
});
