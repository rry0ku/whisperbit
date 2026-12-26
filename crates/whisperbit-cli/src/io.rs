use std::fs::{File, OpenOptions};
use std::io::{Read, Write};
use std::path::Path;

use anyhow::{Context, bail};
use whisperbit_core::Passphrase;
use zeroize::Zeroizing;

/// Read a file into memory while enforcing a hard upper byte limit.
#[allow(dead_code)]
pub fn read_file_bounded(path: &Path, max_bytes: u64) -> anyhow::Result<Vec<u8>> {
    let file = File::open(path)
        .with_context(|| format!("failed to open input file {}", path.display()))?;
    let meta = file
        .metadata()
        .with_context(|| format!("failed to read metadata for {}", path.display()))?;

    if meta.len() > max_bytes {
        bail!(
            "file {} ({} bytes) exceeds maximum allowed size ({max_bytes} bytes)",
            path.display(),
            meta.len()
        );
    }

    let limit = max_bytes.saturating_add(1);
    let mut buf = Vec::new();
    file.take(limit)
        .read_to_end(&mut buf)
        .with_context(|| format!("failed to read {}", path.display()))?;

    if u64::try_from(buf.len()).unwrap_or(u64::MAX) > max_bytes {
        bail!(
            "file {} exceeds maximum allowed size ({max_bytes} bytes)",
            path.display()
        );
    }

    Ok(buf)
}

/// Write `data` to `path`, refusing to overwrite existing files unless `force` is true.
#[allow(dead_code)]
pub fn write_file_safe(path: &Path, data: &[u8], force: bool) -> anyhow::Result<()> {
    let mut opts = OpenOptions::new();
    opts.write(true);
    if force {
        opts.create(true).truncate(true);
    } else {
        opts.create_new(true);
    }

    let mut file = opts.open(path).with_context(|| {
        if !force && path.exists() {
            format!(
                "refusing to overwrite existing file {} (pass --force to overwrite)",
                path.display()
            )
        } else {
            format!("failed to open output file {}", path.display())
        }
    })?;

    file.write_all(data)
        .with_context(|| format!("failed to write output file {}", path.display()))?;
    file.sync_all()
        .with_context(|| format!("failed to flush output file {}", path.display()))?;

    Ok(())
}

/// Prompt interactively for a passphrase without echoing it to the terminal.
#[allow(dead_code)]
pub fn prompt_passphrase(confirm: bool) -> anyhow::Result<Passphrase> {
    let first = Zeroizing::new(
        rpassword::prompt_password("Passphrase: ").context("failed to read passphrase")?,
    );

    if confirm {
        let second = Zeroizing::new(
            rpassword::prompt_password("Confirm passphrase: ")
                .context("failed to read passphrase confirmation")?,
        );
        if first.as_str() != second.as_str() {
            bail!("passphrases do not match");
        }
    }

    Ok(Passphrase::new(first.to_string()))
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]
mod tests {
    use super::*;
    use tempfile::tempdir;

    #[test]
    fn write_file_safe_refuses_overwrite_without_force() {
        let dir = tempdir().unwrap();
        let path = dir.path().join("out.bin");

        write_file_safe(&path, b"first", false).unwrap();
        assert_eq!(std::fs::read(&path).unwrap(), b"first");

        let err = write_file_safe(&path, b"second", false).unwrap_err();
        assert!(err.to_string().contains("--force"));
        assert_eq!(std::fs::read(&path).unwrap(), b"first");

        write_file_safe(&path, b"second", true).unwrap();
        assert_eq!(std::fs::read(&path).unwrap(), b"second");
    }

    #[test]
    fn read_file_bounded_enforces_limit() {
        let dir = tempdir().unwrap();
        let path = dir.path().join("data.bin");
        std::fs::write(&path, vec![0x42; 64]).unwrap();

        let ok = read_file_bounded(&path, 64).unwrap();
        assert_eq!(ok.len(), 64);

        let err = read_file_bounded(&path, 63).unwrap_err();
        assert!(err.to_string().contains("exceeds maximum"));
    }
}
