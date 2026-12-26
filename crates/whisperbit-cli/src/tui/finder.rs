use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ExternalFinder {
    Fzf,
    Skim,
}

impl ExternalFinder {
    pub fn binary_name(self) -> &'static str {
        match self {
            ExternalFinder::Fzf => "fzf",
            ExternalFinder::Skim => "sk",
        }
    }

    pub fn display_name(self) -> &'static str {
        self.binary_name()
    }
}

/// Detect whether `fzf` or `sk` (skim) is installed on `PATH`. Prefers `fzf`.
pub fn detect_external_finder() -> Option<ExternalFinder> {
    let path_var = std::env::var_os("PATH")?;
    let dirs: Vec<PathBuf> = std::env::split_paths(&path_var).collect();
    if find_in_paths(&dirs, ExternalFinder::Fzf.binary_name()).is_some() {
        return Some(ExternalFinder::Fzf);
    }
    if find_in_paths(&dirs, ExternalFinder::Skim.binary_name()).is_some() {
        return Some(ExternalFinder::Skim);
    }
    None
}

pub fn find_in_paths(dirs: &[PathBuf], name: &str) -> Option<PathBuf> {
    for dir in dirs {
        let candidate = dir.join(name);
        if is_executable_file(&candidate) {
            return Some(candidate);
        }
    }
    None
}

fn is_executable_file(path: &Path) -> bool {
    let Ok(meta) = std::fs::metadata(path) else {
        return false;
    };
    if !meta.is_file() {
        return false;
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        (meta.permissions().mode() & 0o111) != 0
    }
    #[cfg(not(unix))]
    {
        true
    }
}

/// Run the external fuzzy finder in `start_dir`.
///
/// Returns:
/// - `Ok(Some(path))` when the user selected an entry
/// - `Ok(None)` when the user cancelled
/// - `Err(msg)` when the finder could not be launched (caller should fall back to built-in picker)
pub fn run_external_finder(
    finder: ExternalFinder,
    start_dir: &Path,
) -> Result<Option<PathBuf>, String> {
    let output = Command::new(finder.binary_name())
        .current_dir(start_dir)
        .args([
            "--prompt",
            "whisperbit > ",
            "--header",
            "Type to fuzzy-find | Enter: select | Esc: cancel",
        ])
        .stdin(Stdio::inherit())
        .stderr(Stdio::inherit())
        .stdout(Stdio::piped())
        .output()
        .map_err(|e| format!("failed to launch {}: {e}", finder.display_name()))?;

    if !output.status.success() {
        return Ok(None);
    }

    let selected = String::from_utf8_lossy(&output.stdout).trim().to_owned();
    if selected.is_empty() {
        return Ok(None);
    }

    let selected_path = PathBuf::from(&selected);
    let resolved = if selected_path.is_absolute() {
        selected_path
    } else {
        start_dir.join(selected_path)
    };
    Ok(Some(resolved))
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]
mod tests {
    use super::*;
    use tempfile::tempdir;

    #[test]
    fn find_in_paths_locates_executable_and_skips_missing_dirs() {
        let dir = tempdir().unwrap();
        let missing = dir.path().join("does-not-exist");
        let bin_dir = dir.path().join("bin");
        std::fs::create_dir(&bin_dir).unwrap();

        let fake_bin = bin_dir.join("fzf");
        std::fs::write(&fake_bin, b"#!/bin/sh\n").unwrap();
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let mut perms = std::fs::metadata(&fake_bin).unwrap().permissions();
            perms.set_mode(0o755);
            std::fs::set_permissions(&fake_bin, perms).unwrap();
        }

        assert_eq!(
            find_in_paths(&[missing.clone(), bin_dir.clone()], "fzf"),
            Some(fake_bin)
        );
        assert_eq!(find_in_paths(&[missing, bin_dir], "sk"), None);
    }
}
