#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

use std::process::Command;

use whisperbit_core::{
    Carrier, FlacCarrier, ImageCarrier, Passphrase, WavCarrier, ZeroWidthTextCarrier,
};

const FIXTURE_PNG: &[u8] = include_bytes!("fixtures/stego_v1.png");
const FIXTURE_WAV: &[u8] = include_bytes!("fixtures/stego_v1.wav");
const FIXTURE_FLAC: &[u8] = include_bytes!("fixtures/stego_v1.flac");
const FIXTURE_TXT: &[u8] = include_bytes!("fixtures/stego_v1.txt");
const FIXTURE_PASSPHRASE: &str = "whisperbit-fixture-pass";
const FIXTURE_PAYLOAD: &[u8] = b"whisperbit v1 golden fixture payload";

#[test]
fn extract_committed_stego_v1_png_fixture() {
    let carrier = ImageCarrier::from_bytes(FIXTURE_PNG).expect("PNG fixture must parse");
    let pass = Passphrase::new(FIXTURE_PASSPHRASE.to_owned());
    let recovered = carrier.extract(&pass).expect("PNG fixture must extract");
    assert_eq!(recovered.as_slice(), FIXTURE_PAYLOAD);
}

#[test]
fn extract_committed_stego_v1_wav_fixture() {
    let carrier = WavCarrier::from_bytes(FIXTURE_WAV).expect("WAV fixture must parse");
    let pass = Passphrase::new(FIXTURE_PASSPHRASE.to_owned());
    let recovered = carrier.extract(&pass).expect("WAV fixture must extract");
    assert_eq!(recovered.as_slice(), FIXTURE_PAYLOAD);
}

#[test]
fn extract_committed_stego_v1_flac_fixture_and_verify_with_flac_cli() {
    let status = Command::new("flac")
        .arg("-t")
        .arg("--totally-silent")
        .arg("tests/fixtures/stego_v1.flac")
        .status()
        .expect("reference `flac` binary must be installed");
    assert!(status.success(), "reference `flac -t` failed on fixture");

    let carrier = FlacCarrier::from_bytes(FIXTURE_FLAC).expect("FLAC fixture must parse");
    let pass = Passphrase::new(FIXTURE_PASSPHRASE.to_owned());
    let recovered = carrier.extract(&pass).expect("FLAC fixture must extract");
    assert_eq!(recovered.as_slice(), FIXTURE_PAYLOAD);
}

#[test]
fn extract_committed_stego_v1_txt_fixture() {
    let carrier = ZeroWidthTextCarrier::from_bytes(FIXTURE_TXT).expect("TXT fixture must parse");
    let pass = Passphrase::new(FIXTURE_PASSPHRASE.to_owned());
    let recovered = carrier.extract(&pass).expect("TXT fixture must extract");
    assert_eq!(recovered.as_slice(), FIXTURE_PAYLOAD);
}
