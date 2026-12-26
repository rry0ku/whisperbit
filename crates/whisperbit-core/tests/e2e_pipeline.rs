#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

use std::io::Cursor;
use std::process::Command;

use flacenc::bitsink::ByteSink;
use flacenc::component::BitRepr;
use flacenc::error::Verify;
use flacenc::source::MemSource;
use hound::{SampleFormat, WavSpec, WavWriter};
use image::codecs::bmp::BmpEncoder;
use image::codecs::png::PngEncoder;
use image::{ImageBuffer, ImageEncoder, Rgb};
use lopdf::content::{Content, Operation};
use lopdf::{Document, Object, StringFormat, dictionary};
use qrcode::{Color, EcLevel, QrCode, Version};
use tempfile::tempdir;
use whisperbit_core::{
    Carrier, FlacCarrier, GitCarrier, ImageCarrier, KdfParams, Likelihood, Limits, Passphrase,
    PdfCarrier, PdfMethod, QrCarrier, WavCarrier, WhisperError, ZeroWidthTextCarrier, detect_bytes,
    detect_git_repo,
};

fn test_kdf() -> KdfParams {
    KdfParams::fast_for_testing()
}

fn gradient_rgb_png(w: u32, h: u32) -> Vec<u8> {
    let img = ImageBuffer::from_fn(w, h, |x, y| {
        // Deliberately even values (clear PoV asymmetry on clean cover)
        let r = ((x * 2) % 254) as u8 & !1;
        let g = ((y * 2) % 254) as u8 & !1;
        let b = (((x + y) * 2) % 254) as u8 & !1;
        Rgb([r, g, b])
    });
    let mut out = Vec::new();
    PngEncoder::new(&mut out)
        .write_image(img.as_raw(), w, h, image::ExtendedColorType::Rgb8)
        .unwrap();
    out
}

fn gradient_rgb_bmp(w: u32, h: u32) -> Vec<u8> {
    let img = ImageBuffer::from_fn(w, h, |x, y| {
        let r = ((x * 2) % 254) as u8 & !1;
        let g = ((y * 2) % 254) as u8 & !1;
        let b = (((x + y) * 2) % 254) as u8 & !1;
        Rgb([r, g, b])
    });
    let mut out = Vec::new();
    BmpEncoder::new(&mut out)
        .write_image(img.as_raw(), w, h, image::ExtendedColorType::Rgb8)
        .unwrap();
    out
}

#[test]
fn e2e_png_and_bmp() {
    let kdf = test_kdf();
    let pass = Passphrase::new("e2e-img".to_owned());
    let wrong = Passphrase::new("wrong".to_owned());

    for cover in [gradient_rgb_png(48, 48), gradient_rgb_bmp(48, 48)] {
        let clean_report = detect_bytes(&cover, false, Limits::default()).unwrap();
        assert_eq!(clean_report.likelihood, Likelihood::Low);

        let carrier = ImageCarrier::from_bytes_with_kdf(&cover, kdf).unwrap();
        let cap = carrier.capacity().unwrap();
        let payload: Vec<u8> = (0..cap.usable_bytes).map(|i| (i * 19 + 7) as u8).collect();
        let stego = carrier.embed(&payload, &pass).unwrap();
        assert!(
            stego.warnings.iter().any(|w| w.contains("> 5%")),
            "high-fill embed should emit fill-ratio warning"
        );

        let stego_report = detect_bytes(&stego.bytes, false, Limits::default()).unwrap();
        assert_eq!(stego_report.format, carrier.format());

        let out_carrier = ImageCarrier::from_bytes_with_kdf(&stego.bytes, kdf).unwrap();
        assert_eq!(
            out_carrier.extract(&pass).unwrap().as_slice(),
            payload.as_slice()
        );
        assert!(matches!(
            out_carrier.extract(&wrong),
            Err(WhisperError::ExtractionFailed)
        ));
    }
}

#[test]
fn e2e_wav_and_flac() {
    let kdf = test_kdf();
    let pass = Passphrase::new("e2e-audio".to_owned());
    let samples: Vec<i32> = (0..2_000)
        .map(|i| ((((i * 17) % 240) - 120) * 10) & !1)
        .collect();

    // WAV
    let mut wav_buf = Cursor::new(Vec::new());
    {
        let mut w = WavWriter::new(
            &mut wav_buf,
            WavSpec {
                channels: 1,
                sample_rate: 44_100,
                bits_per_sample: 16,
                sample_format: SampleFormat::Int,
            },
        )
        .unwrap();
        for &s in &samples {
            w.write_sample(s as i16).unwrap();
        }
        w.finalize().unwrap();
    }
    let wav_cover = wav_buf.into_inner();
    assert_eq!(
        detect_bytes(&wav_cover, false, Limits::default())
            .unwrap()
            .likelihood,
        Likelihood::Low
    );
    let wav_carrier =
        WavCarrier::from_bytes_with_config(&wav_cover, kdf, Limits::default()).unwrap();
    let wav_payload = vec![0xA5u8; wav_carrier.capacity().unwrap().usable_bytes];
    let wav_stego = wav_carrier.embed(&wav_payload, &pass).unwrap();
    let wav_report = detect_bytes(&wav_stego.bytes, false, Limits::default()).unwrap();
    assert_eq!(wav_report.format, whisperbit_core::Format::Wav);
    assert_eq!(
        WavCarrier::from_bytes_with_config(&wav_stego.bytes, kdf, Limits::default())
            .unwrap()
            .extract(&pass)
            .unwrap()
            .as_slice(),
        wav_payload.as_slice()
    );

    // FLAC
    let config = flacenc::config::Encoder::default().into_verified().unwrap();
    let source = MemSource::from_samples(&samples, 1, 16, 44_100);
    let stream = flacenc::encode_with_fixed_block_size(&config, source, config.block_size).unwrap();
    let mut sink = ByteSink::new();
    stream.write(&mut sink).unwrap();
    let flac_cover = sink.as_slice().to_vec();
    assert_eq!(
        detect_bytes(&flac_cover, false, Limits::default())
            .unwrap()
            .likelihood,
        Likelihood::Low
    );
    let flac_carrier =
        FlacCarrier::from_bytes_with_config(&flac_cover, kdf, Limits::default()).unwrap();
    let flac_payload = vec![0x3Cu8; flac_carrier.capacity().unwrap().usable_bytes];
    let flac_stego = flac_carrier.embed(&flac_payload, &pass).unwrap();
    let flac_report = detect_bytes(&flac_stego.bytes, false, Limits::default()).unwrap();
    assert_eq!(flac_report.format, whisperbit_core::Format::Flac);
    assert_eq!(
        FlacCarrier::from_bytes_with_config(&flac_stego.bytes, kdf, Limits::default())
            .unwrap()
            .extract(&pass)
            .unwrap()
            .as_slice(),
        flac_payload.as_slice()
    );
}

#[test]
fn e2e_webp() {
    let vp8 = [0x00, 0x00, 0x00, 0x9D, 0x01, 0x2A, 16, 0, 12, 0];
    let mut cover = Vec::new();
    cover.extend_from_slice(b"RIFF");
    cover.extend_from_slice(&((4 + 8 + vp8.len()) as u32).to_le_bytes());
    cover.extend_from_slice(b"WEBP");
    cover.extend_from_slice(b"VP8 ");
    cover.extend_from_slice(&(vp8.len() as u32).to_le_bytes());
    cover.extend_from_slice(&vp8);

    let kdf = test_kdf();
    let pass = Passphrase::new("e2e-webp".to_owned());
    let payload = b"e2e webp xmp payload";

    assert_eq!(
        detect_bytes(&cover, false, Limits::default())
            .unwrap()
            .likelihood,
        Likelihood::Low
    );

    let stego =
        whisperbit_core::WebpCarrier::from_bytes_with_config(&cover, kdf, Limits::default())
            .unwrap()
            .embed(payload, &pass)
            .unwrap();
    assert_eq!(
        detect_bytes(&stego.bytes, false, Limits::default())
            .unwrap()
            .likelihood,
        Likelihood::Elevated
    );

    let recovered =
        whisperbit_core::WebpCarrier::from_bytes_with_config(&stego.bytes, kdf, Limits::default())
            .unwrap()
            .extract(&pass)
            .unwrap();
    assert_eq!(recovered.as_slice(), payload);
}

#[test]
fn e2e_mp3() {
    let cover = vec![0xFF, 0xFB, 0x90, 0x64, 0x11, 0x22, 0x33, 0x44];
    let kdf = test_kdf();
    let pass = Passphrase::new("e2e-mp3".to_owned());
    let payload = b"e2e mp3 id3v2 priv payload";

    assert_eq!(
        detect_bytes(&cover, false, Limits::default())
            .unwrap()
            .likelihood,
        Likelihood::Low
    );

    let stego = whisperbit_core::Mp3Carrier::from_bytes_with_config(&cover, kdf, Limits::default())
        .unwrap()
        .embed(payload, &pass)
        .unwrap();
    assert_eq!(
        detect_bytes(&stego.bytes, false, Limits::default())
            .unwrap()
            .likelihood,
        Likelihood::Elevated
    );

    let recovered =
        whisperbit_core::Mp3Carrier::from_bytes_with_config(&stego.bytes, kdf, Limits::default())
            .unwrap()
            .extract(&pass)
            .unwrap();
    assert_eq!(recovered.as_slice(), payload);
}

#[test]
fn e2e_jpeg() {
    let mut cover = vec![
        0xFF, 0xD8, 0xFF, 0xE0, 0x00, 0x07, b'J', b'F', b'I', b'F', 0x00,
    ];
    cover.extend_from_slice(&[0xFF, 0xDA, 0x00, 0x04, 0x01, 0x00, 0x12, 0x34, 0xFF, 0xD9]);
    let kdf = test_kdf();
    let pass = Passphrase::new("e2e-jpeg".to_owned());
    let payload = b"e2e jpeg com payload";

    assert_eq!(
        detect_bytes(&cover, false, Limits::default())
            .unwrap()
            .likelihood,
        Likelihood::Low
    );

    let stego =
        whisperbit_core::JpegCarrier::from_bytes_with_config(&cover, kdf, Limits::default())
            .unwrap()
            .embed(payload, &pass)
            .unwrap();
    assert_eq!(
        detect_bytes(&stego.bytes, false, Limits::default())
            .unwrap()
            .likelihood,
        Likelihood::Elevated
    );

    let recovered =
        whisperbit_core::JpegCarrier::from_bytes_with_config(&stego.bytes, kdf, Limits::default())
            .unwrap()
            .extract(&pass)
            .unwrap();
    assert_eq!(recovered.as_slice(), payload);
}

#[test]
fn e2e_zero_width_text() {
    let cover = "Clean text with ZWJ emoji 👨‍👩‍👧‍👦 and normal English prose. ".repeat(14);
    let kdf = test_kdf();
    let pass = Passphrase::new("e2e-zw".to_owned());
    let payload = b"e2e zero-width text payload";

    assert_eq!(
        detect_bytes(cover.as_bytes(), false, Limits::default())
            .unwrap()
            .likelihood,
        Likelihood::Low
    );

    let stego =
        ZeroWidthTextCarrier::from_bytes_with_config(cover.as_bytes(), kdf, Limits::default())
            .unwrap()
            .embed(payload, &pass)
            .unwrap();
    assert_eq!(
        detect_bytes(&stego.bytes, false, Limits::default())
            .unwrap()
            .likelihood,
        Likelihood::Elevated
    );
    let recovered =
        ZeroWidthTextCarrier::from_bytes_with_config(&stego.bytes, kdf, Limits::default())
            .unwrap()
            .extract(&pass)
            .unwrap();
    assert_eq!(recovered.as_slice(), payload);
}

#[test]
fn e2e_git() {
    let dir = tempdir().unwrap();
    let path = dir.path();
    let run = |args: &[&str], env: &[(&str, &str)]| {
        let mut cmd = Command::new("git");
        cmd.current_dir(path).args(args);
        for (k, v) in env {
            cmd.env(k, v);
        }
        assert!(cmd.output().unwrap().status.success());
    };
    run(&["init", "-b", "main"], &[]);
    run(&["config", "user.name", "E2E"], &[]);
    run(&["config", "user.email", "e2e@example.com"], &[]);
    for i in 0..140 {
        let ts = format!("{} +0000", 1_700_000_000 + i as i64 * 60 + 37);
        run(
            &["commit", "--allow-empty", "-m", &format!("c{i}")],
            &[("GIT_AUTHOR_DATE", &ts), ("GIT_COMMITTER_DATE", &ts)],
        );
    }

    assert_eq!(
        detect_git_repo(path, Some("main"), Limits::default())
            .unwrap()
            .likelihood,
        Likelihood::Low
    );

    let kdf = test_kdf();
    let pass = Passphrase::new("e2e-git".to_owned());
    let payload = b"e2e git payload";
    GitCarrier::open(path)
        .with_target_branch("stego".to_owned())
        .with_kdf(kdf)
        .embed(payload, &pass)
        .unwrap();

    assert_eq!(
        detect_git_repo(path, Some("stego"), Limits::default())
            .unwrap()
            .likelihood,
        Likelihood::Elevated
    );
    let recovered = GitCarrier::open(path)
        .with_source_ref(Some("stego".to_owned()))
        .with_kdf(kdf)
        .extract(&pass)
        .unwrap();
    assert_eq!(recovered.as_slice(), payload);
}

#[test]
fn e2e_pdf_all_methods() {
    let mut doc = Document::with_version("1.5");
    let pages_id = doc.new_object_id();
    let font_id = doc.add_object(dictionary! {
        "Type" => "Font",
        "Subtype" => "Type1",
        "BaseFont" => "Helvetica",
    });
    let mut content = Content {
        operations: vec![
            Operation::new("BT", vec![]),
            Operation::new("Tf", vec!["F1".into(), 10.into()]),
            Operation::new("Td", vec![50.into(), 700.into()]),
        ],
    };
    let line = "alpha beta gamma delta epsilon zeta eta theta iota kappa lambda mu nu xi";
    for _ in 0..45 {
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
        "Font" => dictionary! { "F1" => font_id },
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
    let info_id = doc.add_object(dictionary! {
        "Keywords" => Object::String(b"finance, quarterly report".to_vec(), StringFormat::Literal),
    });
    doc.trailer.set("Root", catalog_id);
    doc.trailer.set("Info", info_id);
    let mut cover = Vec::new();
    doc.save_to(&mut cover).unwrap();

    // Real-world normal /Keywords string must NOT trigger Elevated
    assert_eq!(
        detect_bytes(&cover, false, Limits::default())
            .unwrap()
            .likelihood,
        Likelihood::Low
    );

    let kdf = test_kdf();
    let pass = Passphrase::new("e2e-pdf".to_owned());
    let payload = b"e2e pdf payload";

    for method in [
        PdfMethod::Metadata,
        PdfMethod::InvisibleText,
        PdfMethod::WordSpacing,
    ] {
        let stego = PdfCarrier::from_bytes_with_config(&cover, method, kdf, Limits::default())
            .unwrap()
            .embed(payload, &pass)
            .unwrap();
        assert_eq!(
            detect_bytes(&stego.bytes, false, Limits::default())
                .unwrap()
                .likelihood,
            Likelihood::Elevated,
            "expected Elevated for PDF method {method}"
        );
        let recovered =
            PdfCarrier::from_bytes_with_config(&stego.bytes, method, kdf, Limits::default())
                .unwrap()
                .extract(&pass)
                .unwrap();
        assert_eq!(recovered.as_slice(), payload);
    }
}

#[test]
fn e2e_qr() {
    let code =
        QrCode::with_version(b"https://example.com/e2e", Version::Normal(15), EcLevel::H).unwrap();
    let size = code.width();
    let qz = 4u32;
    let scale = 4u32;
    let img_px = (size as u32 + qz * 2) * scale;
    let mut pixels = vec![255u8; (img_px as usize) * (img_px as usize)];
    let colors = code.to_colors();
    for y in 0..size {
        for x in 0..size {
            if colors[y * size + x] == Color::Dark {
                for dy in 0..scale {
                    let row = (((y as u32 + qz) * scale + dy) as usize) * (img_px as usize);
                    for dx in 0..scale {
                        pixels[row + ((x as u32 + qz) * scale + dx) as usize] = 0;
                    }
                }
            }
        }
    }
    let mut cover = Vec::new();
    PngEncoder::new(&mut cover)
        .write_image(&pixels, img_px, img_px, image::ExtendedColorType::L8)
        .unwrap();

    // Clean QR has zero RS syndromes -> Low
    assert_eq!(
        detect_bytes(&cover, true, Limits::default())
            .unwrap()
            .likelihood,
        Likelihood::Low
    );

    let kdf = test_kdf();
    let pass = Passphrase::new("e2e-qr".to_owned());
    let payload = b"e2e qr payload";
    let stego = QrCarrier::from_bytes_with_config(&cover, kdf, Limits::default())
        .unwrap()
        .embed(payload, &pass)
        .unwrap();

    // Modified QR has non-zero RS syndromes -> Elevated
    assert_eq!(
        detect_bytes(&stego.bytes, true, Limits::default())
            .unwrap()
            .likelihood,
        Likelihood::Elevated
    );
    let recovered = QrCarrier::from_bytes_with_config(&stego.bytes, kdf, Limits::default())
        .unwrap()
        .extract(&pass)
        .unwrap();
    assert_eq!(recovered.as_slice(), payload);
}
