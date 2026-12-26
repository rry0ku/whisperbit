#![no_main]

use libfuzzer_sys::fuzz_target;
use whisperbit_core::{Carrier, FlacCarrier, KdfParams, Limits, Passphrase};

fuzz_target!(|data: &[u8]| {
    let kdf = KdfParams::fast_for_testing();
    let limits = Limits {
        max_audio_memory_bytes: 1024 * 1024, // 1 MiB cap for fast fuzzing
        ..Limits::default()
    };
    let pass = Passphrase::new("fuzz-pass".to_owned());
    if let Ok(carrier) = FlacCarrier::from_bytes_with_config(data, kdf, limits) {
        let _ = carrier.capacity();
        let _ = carrier.extract(&pass);
    }
});
