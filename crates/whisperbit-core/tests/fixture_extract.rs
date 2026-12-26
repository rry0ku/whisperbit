#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

use std::process::Command;

use whisperbit_core::{
    Carrier, FlacCarrier, ImageCarrier, Limits, Passphrase, PdfCarrier, PdfMethod, QrCarrier,
    WavCarrier, ZeroWidthTextCarrier,
};

const FIXTURE_PNG: &[u8] = include_bytes!("fixtures/stego_v1.png");
const FIXTURE_WAV: &[u8] = include_bytes!("fixtures/stego_v1.wav");
const FIXTURE_FLAC: &[u8] = include_bytes!("fixtures/stego_v1.flac");
const FIXTURE_TXT: &[u8] = include_bytes!("fixtures/stego_v1.txt");
const FIXTURE_PDF: &[u8] = include_bytes!("fixtures/stego_v1.pdf");
const FIXTURE_QR: &[u8] = include_bytes!("fixtures/stego_v1_qr.png");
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

#[test]
fn extract_committed_stego_v1_pdf_fixture_and_verify_with_pdftoppm() {
    let dir = tempfile::tempdir().expect("tempdir");
    let prefix = dir.path().join("page");
    let status = Command::new("pdftoppm")
        .args(["-png", "-r", "72"])
        .arg("tests/fixtures/stego_v1.pdf")
        .arg(&prefix)
        .status()
        .expect("pdftoppm must be installed");
    assert!(status.success(), "pdftoppm failed on stego_v1.pdf");

    let carrier =
        PdfCarrier::from_bytes_with_method(FIXTURE_PDF, PdfMethod::Metadata, Limits::default())
            .expect("PDF fixture must parse");
    let pass = Passphrase::new(FIXTURE_PASSPHRASE.to_owned());
    let recovered = carrier.extract(&pass).expect("PDF fixture must extract");
    assert_eq!(recovered.as_slice(), FIXTURE_PAYLOAD);
}

#[test]
fn extract_committed_stego_v1_qr_fixture() {
    let carrier = QrCarrier::from_bytes(FIXTURE_QR).expect("QR fixture must parse");
    assert_eq!(
        carrier.public_content(),
        "https://example.com/whisperbit-fixture"
    );
    let pass = Passphrase::new(FIXTURE_PASSPHRASE.to_owned());
    let recovered = carrier.extract(&pass).expect("QR fixture must extract");
    assert_eq!(recovered.as_slice(), FIXTURE_PAYLOAD);
}
