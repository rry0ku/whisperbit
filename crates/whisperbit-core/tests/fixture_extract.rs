#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

use whisperbit_core::{Carrier, ImageCarrier, Passphrase};

const FIXTURE_BYTES: &[u8] = include_bytes!("fixtures/stego_v1.png");
const FIXTURE_PASSPHRASE: &str = "whisperbit-fixture-pass";
const FIXTURE_PAYLOAD: &[u8] = b"whisperbit v1 golden fixture payload";

#[test]
fn extract_committed_stego_v1_png_fixture() {
    let carrier = ImageCarrier::from_bytes(FIXTURE_BYTES).expect("fixture must parse");
    let pass = Passphrase::new(FIXTURE_PASSPHRASE.to_owned());
    let recovered = carrier.extract(&pass).expect("fixture must extract");
    assert_eq!(recovered.as_slice(), FIXTURE_PAYLOAD);
}
