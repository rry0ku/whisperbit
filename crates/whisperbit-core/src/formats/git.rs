//! Git commit timestamp steganography (5 bits per commit in author timestamp seconds).
//!
//! **Local-demo warning:** Duplicating commits with modified author timestamps is
//! forgery-adjacent. Never use this to alter shared history or impersonate another
//! contributor's timing. Pushing the generated branch makes the rewritten
//! timestamps immediately obvious via `git log --format=%ai` or diffing against
//! the source branch.
//!
//! Policy:
//! - Writes **only** to a brand-new branch (`PreviousValue::MustNotExist`).
//! - Never moves `HEAD` or modifies any existing branch or commit.
//! - Rebuilds only the `K` newest commits **oldest-to-newest** so each duplicated
//!   commit's first parent points at the newly written OID of its predecessor
//!   (and the oldest duplicated commit points at the original untouched ancestor).
//! - Requires at least **85 commits** for the 53-byte encrypted envelope alone.

use std::path::{Path, PathBuf};

use gix::ObjectId;
use gix::objs::Commit as GixCommit;
use gix::refs::transaction::PreviousValue;
use zeroize::Zeroizing;

use crate::carrier::{CapacityInfo, Carrier, EmbedOutput, Format};
use crate::crypto::{
    ENCRYPTED_HEADER_LEN, ENVELOPE_OVERHEAD, KdfParams, Passphrase, SALT_LEN, TAG_LEN,
    decrypt_header, decrypt_payload, derive_keys, seal,
};
use crate::error::WhisperError;
use crate::limits::Limits;
use crate::lsb::{SALT_BITS, bits_to_bytes, bytes_to_bits};

/// Bits encoded in each commit's author timestamp seconds field.
pub const BITS_PER_COMMIT: usize = 5;

/// Minimum number of commits required to hold the 53-byte encrypted envelope.
pub const MIN_GIT_COMMITS: usize = (ENVELOPE_OVERHEAD * 8).div_ceil(BITS_PER_COMMIT); // 85

/// Check whether `path` is a readable Git repository directory.
pub fn is_git_repo(path: &Path) -> bool {
    path.is_dir() && gix::open(path).is_ok()
}

/// Read 5 bits (`0..=31`) from the seconds-of-minute of a Unix timestamp.
#[inline]
pub fn read_5bits(unix_seconds: i64) -> u8 {
    (unix_seconds.rem_euclid(60) & 0x1F) as u8
}

/// Encode a 5-bit value (`0..=31`) into the seconds-of-minute of `unix_seconds`,
/// staying within the exact same minute and choosing the closer of `val` or
/// `val + 32` when `val < 28`.
#[inline]
pub fn write_5bits(unix_seconds: i64, val: u8) -> i64 {
    let v = i64::from(val & 0x1F);
    let orig_sec = unix_seconds.rem_euclid(60);
    let minute_base = unix_seconds - orig_sec;
    let chosen = if v < 28 && (v + 32 - orig_sec).abs() < (v - orig_sec).abs() {
        v + 32
    } else {
        v
    };
    minute_base + chosen
}

/// Pack an MSB-first bit stream into 5-bit chunks (`0..=31`), zero-padding the final chunk.
fn bytes_to_5bit_chunks(bytes: &[u8]) -> Vec<u8> {
    let total_bits = bytes.len().saturating_mul(8);
    let num_chunks = total_bits.div_ceil(BITS_PER_COMMIT);
    let mut chunks = Vec::with_capacity(num_chunks);
    let mut cur: u8 = 0;
    let mut count: u8 = 0;

    for bit in bytes_to_bits(bytes) {
        cur = (cur << 1) | (bit & 1);
        count += 1;
        if count == 5 {
            chunks.push(cur);
            cur = 0;
            count = 0;
        }
    }
    if count > 0 {
        chunks.push(cur << (5 - count));
    }
    chunks
}

/// Resolve the starting commit OID from `source_ref` (branch name or full ref) or `HEAD`.
fn resolve_source_commit(
    repo: &gix::Repository,
    source_ref: Option<&str>,
) -> Result<ObjectId, WhisperError> {
    let id = match source_ref {
        Some(name) => {
            let mut r = repo.find_reference(name).map_err(|e| {
                WhisperError::InvalidInput(format!("cannot find git ref '{name}': {e}"))
            })?;
            r.peel_to_id().map_err(|e| {
                WhisperError::InvalidInput(format!("cannot peel git ref '{name}' to commit: {e}"))
            })?
        }
        None => repo.head_id().map_err(|e| {
            WhisperError::InvalidInput(format!("cannot resolve repository HEAD: {e}"))
        })?,
    };
    Ok(id.detach())
}

/// Walk the first-parent commit chain starting at `tip_oid`, bounded by `max_commits`.
///
/// Returns commits ordered **newest-to-oldest** (`result[0]` is `tip_oid`).
fn walk_first_parent(
    repo: &gix::Repository,
    tip_oid: ObjectId,
    max_commits: usize,
) -> Result<Vec<(ObjectId, GixCommit)>, WhisperError> {
    let mut commits = Vec::new();
    let mut current = Some(tip_oid);

    while let Some(oid) = current {
        if commits.len() >= max_commits {
            return Err(WhisperError::InvalidInput(format!(
                "repository first-parent history exceeds configured limit of {max_commits} commits"
            )));
        }
        let obj = repo.find_object(oid).map_err(|e| {
            WhisperError::InvalidInput(format!("failed to read git object {oid}: {e}"))
        })?;
        let commit_ref = obj
            .try_into_commit()
            .map_err(|_| WhisperError::InvalidInput(format!("git object {oid} is not a commit")))?;
        let decoded = commit_ref.decode().map_err(|e| {
            WhisperError::InvalidInput(format!("failed to decode git commit {oid}: {e}"))
        })?;
        let owned: GixCommit = decoded.into_owned().map_err(|e| {
            WhisperError::InvalidInput(format!("failed to convert git commit {oid}: {e}"))
        })?;
        current = owned.parents.first().copied();
        commits.push((oid, owned));
    }

    Ok(commits)
}

fn normalize_branch_ref(branch: &str) -> Result<String, WhisperError> {
    let trimmed = branch.trim();
    if trimmed.is_empty() || trimmed.contains("..") || trimmed.ends_with('/') {
        return Err(WhisperError::InvalidInput(format!(
            "invalid target branch name '{branch}'"
        )));
    }
    if let Some(rest) = trimmed.strip_prefix("refs/heads/") {
        if rest.is_empty() {
            return Err(WhisperError::InvalidInput(format!(
                "invalid target branch name '{branch}'"
            )));
        }
        Ok(trimmed.to_owned())
    } else {
        Ok(format!("refs/heads/{trimmed}"))
    }
}

/// Git commit-timestamp steganographic carrier.
///
/// Stores 5 bits per commit in the seconds-of-minute of each duplicated commit's
/// **author** timestamp, writing strictly to a new branch ref.
pub struct GitCarrier {
    repo_path: PathBuf,
    source_ref: Option<String>,
    target_branch: Option<String>,
    kdf: KdfParams,
    limits: Limits,
}

impl GitCarrier {
    /// Open a Git repository carrier using production KDF and default limits.
    pub fn open(repo_path: impl Into<PathBuf>) -> Self {
        Self {
            repo_path: repo_path.into(),
            source_ref: None,
            target_branch: None,
            kdf: KdfParams::default(),
            limits: Limits::default(),
        }
    }

    /// Select the source ref/branch to read from (defaults to `HEAD`).
    pub fn with_source_ref(mut self, source_ref: Option<String>) -> Self {
        self.source_ref = source_ref;
        self
    }

    /// Select the brand-new branch name to create on `embed`.
    pub fn with_target_branch(mut self, target_branch: String) -> Self {
        self.target_branch = Some(target_branch);
        self
    }

    /// Override resource limits.
    pub fn with_limits(mut self, limits: Limits) -> Self {
        self.limits = limits;
        self
    }

    /// Override Argon2id KDF parameters (for tests).
    #[doc(hidden)]
    pub fn with_kdf(mut self, kdf: KdfParams) -> Self {
        self.kdf = kdf;
        self
    }

    /// Expose `(author_seconds, committer_seconds)` pairs newest-to-oldest for detection.
    pub(crate) fn commit_timestamp_pairs(&self) -> Result<Vec<(i64, i64)>, WhisperError> {
        let (_repo, commits) = self.load_commits()?;
        Ok(commits
            .iter()
            .map(|(_, c)| (c.author.time.seconds, c.committer.time.seconds))
            .collect())
    }

    fn load_commits(&self) -> Result<(gix::Repository, Vec<(ObjectId, GixCommit)>), WhisperError> {
        let repo = gix::open(&self.repo_path).map_err(|e| {
            WhisperError::InvalidInput(format!(
                "failed to open git repository at {}: {e}",
                self.repo_path.display()
            ))
        })?;
        let tip = resolve_source_commit(&repo, self.source_ref.as_deref())?;
        let commits = walk_first_parent(&repo, tip, self.limits.max_git_commits)?;
        Ok((repo, commits))
    }
}

impl Carrier for GitCarrier {
    fn format(&self) -> Format {
        Format::Git
    }

    fn capacity(&self) -> Result<CapacityInfo, WhisperError> {
        let (_repo, commits) = self.load_commits()?;
        let raw_bytes = commits.len().saturating_mul(BITS_PER_COMMIT) / 8;
        let usable_bytes = CapacityInfo::usable_from_raw(raw_bytes);
        Ok(CapacityInfo {
            format: Format::Git,
            raw_bytes,
            usable_bytes,
        })
    }

    fn embed(&self, payload: &[u8], passphrase: &Passphrase) -> Result<EmbedOutput, WhisperError> {
        let target_raw = self.target_branch.as_deref().ok_or_else(|| {
            WhisperError::InvalidInput("target branch name is required for git embed".to_owned())
        })?;
        let target_ref = normalize_branch_ref(target_raw)?;

        let (repo, commits) = self.load_commits()?;

        // Refuse to overwrite an existing branch BEFORE writing any objects
        if repo
            .try_find_reference(target_ref.as_str())
            .is_ok_and(|r| r.is_some())
        {
            return Err(WhisperError::InvalidInput(format!(
                "branch '{target_ref}' already exists; refusing to overwrite existing history"
            )));
        }

        let raw_bytes = commits.len().saturating_mul(BITS_PER_COMMIT) / 8;
        let required_bytes =
            payload
                .len()
                .checked_add(ENVELOPE_OVERHEAD)
                .ok_or(WhisperError::PayloadTooLarge {
                    payload_len: payload.len(),
                    max_len: self.limits.max_payload_bytes,
                })?;
        if required_bytes > raw_bytes {
            return Err(WhisperError::InsufficientCapacity {
                required: required_bytes,
                available: raw_bytes,
            });
        }

        let env = seal(
            passphrase,
            payload,
            self.limits.max_payload_bytes,
            &self.kdf,
        )?;
        let env_bytes = env.to_bytes();
        let chunks = bytes_to_5bit_chunks(&env_bytes);
        let k = chunks.len();

        if k > commits.len() {
            return Err(WhisperError::InsufficientCapacity {
                required: required_bytes,
                available: raw_bytes,
            });
        }

        // Rebuild the K newest commits **oldest-to-newest** (idx = K-1 down to 0)
        // so each duplicated commit's first parent points to the newly created OID
        // of its predecessor, and idx = K-1 keeps the original untouched ancestor.
        let mut prev_new_oid: Option<ObjectId> = None;
        let mut stripped_gpgsig = false;

        for idx in (0..k).rev() {
            let (_orig_oid, orig_commit) = commits.get(idx).ok_or(WhisperError::CryptoFailure)?;
            let val = *chunks.get(idx).ok_or(WhisperError::CryptoFailure)?;

            let mut new_commit = orig_commit.clone();
            new_commit.author.time.seconds = write_5bits(new_commit.author.time.seconds, val);

            // Strip any GPG signature header since the commit bytes changed
            let before = new_commit.extra_headers.len();
            new_commit
                .extra_headers
                .retain(|(name, _)| name.as_slice() != b"gpgsig");
            if new_commit.extra_headers.len() < before {
                stripped_gpgsig = true;
            }

            if let Some(new_parent) = prev_new_oid {
                if let Some(first_parent) = new_commit.parents.first_mut() {
                    *first_parent = new_parent;
                } else {
                    new_commit.parents.push(new_parent);
                }
            }

            let written_id = repo.write_object(&new_commit).map_err(|e| {
                WhisperError::InvalidInput(format!("failed to write duplicated git commit: {e}"))
            })?;
            prev_new_oid = Some(written_id.detach());
        }

        let tip_oid = prev_new_oid.ok_or(WhisperError::CryptoFailure)?;
        repo.reference(
            target_ref.as_str(),
            tip_oid,
            PreviousValue::MustNotExist,
            "whisperbit: create branch with embedded payload",
        )
        .map_err(|e| {
            WhisperError::InvalidInput(format!("failed to create branch '{target_ref}': {e}"))
        })?;

        let mut warnings = vec![
            "local-demo technique only: rewritten author timestamps are obvious via `git log --format=%ai` or diffing against the source branch; do not push or alter shared history".to_owned(),
        ];
        if stripped_gpgsig {
            warnings.push(
                "stripped gpgsig header from one or more duplicated commits because commit contents changed".to_owned(),
            );
        }

        Ok(EmbedOutput {
            bytes: format!("{tip_oid}\n").into_bytes(),
            warnings,
        })
    }

    fn extract(&self, passphrase: &Passphrase) -> Result<Zeroizing<Vec<u8>>, WhisperError> {
        let (_repo, commits) = self.load_commits()?;
        if commits.len() < MIN_GIT_COMMITS {
            return Err(WhisperError::ExtractionFailed);
        }

        let raw_bytes = commits.len().saturating_mul(BITS_PER_COMMIT) / 8;
        let usable_bytes = CapacityInfo::usable_from_raw(raw_bytes);

        // Stream 5 bits per commit (MSB-first) across the first-parent chain
        let mut bit_iter = commits.iter().flat_map(|(_, c)| {
            let val = read_5bits(c.author.time.seconds);
            (0u8..5u8).rev().map(move |shift| (val >> shift) & 1)
        });

        // Phase 1: salt (128 bits)
        let mut salt_bits = [0u8; SALT_BITS];
        for out_bit in &mut salt_bits {
            *out_bit = bit_iter.next().ok_or(WhisperError::ExtractionFailed)?;
        }
        let salt_vec = bits_to_bytes(&salt_bits).map_err(|_| WhisperError::ExtractionFailed)?;
        let salt: [u8; SALT_LEN] = salt_vec
            .try_into()
            .map_err(|_| WhisperError::ExtractionFailed)?;

        let keys = derive_keys(passphrase, &salt, &self.kdf)?;

        // Phase 2: encrypted header (168 bits)
        let mut header_bits = [0u8; ENCRYPTED_HEADER_LEN * 8];
        for out_bit in &mut header_bits {
            *out_bit = bit_iter.next().ok_or(WhisperError::ExtractionFailed)?;
        }
        let header_vec = bits_to_bytes(&header_bits).map_err(|_| WhisperError::ExtractionFailed)?;
        let encrypted_header: [u8; ENCRYPTED_HEADER_LEN] = header_vec
            .try_into()
            .map_err(|_| WhisperError::ExtractionFailed)?;

        let header = decrypt_header(
            &keys,
            &salt,
            &encrypted_header,
            usable_bytes,
            self.limits.max_payload_bytes,
        )?;

        // Phase 3: encrypted payload + GCM tag
        let ct_len = header
            .payload_len
            .checked_add(TAG_LEN)
            .ok_or(WhisperError::ExtractionFailed)?;
        let ct_bits_len = ct_len
            .checked_mul(8)
            .ok_or(WhisperError::ExtractionFailed)?;

        let mut ct_bits = Vec::with_capacity(ct_bits_len);
        for _ in 0..ct_bits_len {
            ct_bits.push(bit_iter.next().ok_or(WhisperError::ExtractionFailed)?);
        }
        let encrypted_payload =
            bits_to_bytes(&ct_bits).map_err(|_| WhisperError::ExtractionFailed)?;

        decrypt_payload(
            &keys,
            &salt,
            &encrypted_header,
            &encrypted_payload,
            header.payload_len,
        )
    }
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]
mod tests {
    use super::*;
    use std::process::Command;
    use tempfile::tempdir;

    fn test_kdf() -> KdfParams {
        KdfParams::fast_for_testing()
    }

    fn create_test_repo(num_commits: usize) -> tempfile::TempDir {
        let dir = tempdir().unwrap();
        let path = dir.path();

        let run_git = |args: &[&str], env: &[(&str, &str)]| {
            let mut cmd = Command::new("git");
            cmd.current_dir(path).args(args);
            for (k, v) in env {
                cmd.env(k, v);
            }
            let out = cmd.output().unwrap();
            assert!(
                out.status.success(),
                "git {:?} failed: {}",
                args,
                String::from_utf8_lossy(&out.stderr)
            );
        };

        run_git(&["init", "-b", "main"], &[]);
        run_git(&["config", "user.name", "Test User"], &[]);
        run_git(&["config", "user.email", "test@example.com"], &[]);

        for i in 0..num_commits {
            let ts = format!("{} +0000", 1_700_000_000 + i as i64 * 60 + 37);
            run_git(
                &["commit", "--allow-empty", "-m", &format!("commit {i}")],
                &[("GIT_AUTHOR_DATE", &ts), ("GIT_COMMITTER_DATE", &ts)],
            );
        }

        dir
    }

    #[test]
    fn write_read_5bits_round_trip_and_same_minute() {
        for orig_sec in 0..60i64 {
            let base = 1_700_000_040 - 40 + orig_sec; // minute-aligned + orig_sec
            let minute = base - base.rem_euclid(60);
            for val in 0..32u8 {
                let encoded = write_5bits(base, val);
                assert_eq!(read_5bits(encoded), val);
                assert_eq!(encoded - encoded.rem_euclid(60), minute);
            }
        }
    }

    #[test]
    fn round_trip_new_branch_preserves_head_and_passes_git_fsck() {
        let dir = create_test_repo(140);
        let kdf = test_kdf();
        let pass = Passphrase::new("git-secret".to_owned());
        let payload = b"hidden inside git timestamps";

        let repo = gix::open(dir.path()).unwrap();
        let orig_head = repo.head_id().unwrap().detach();

        let carrier = GitCarrier::open(dir.path())
            .with_target_branch("stego".to_owned())
            .with_kdf(kdf);
        let out = carrier.embed(payload, &pass).unwrap();
        assert!(!out.warnings.is_empty());

        // HEAD and main must remain untouched
        let repo_after = gix::open(dir.path()).unwrap();
        assert_eq!(repo_after.head_id().unwrap().detach(), orig_head);

        // Extract from the new `stego` branch
        let extracted = GitCarrier::open(dir.path())
            .with_source_ref(Some("stego".to_owned()))
            .with_kdf(kdf)
            .extract(&pass)
            .unwrap();
        assert_eq!(extracted.as_slice(), payload.as_slice());

        // Untouched `main` and wrong passphrase both return ExtractionFailed
        assert!(matches!(
            GitCarrier::open(dir.path())
                .with_source_ref(Some("main".to_owned()))
                .with_kdf(kdf)
                .extract(&pass),
            Err(WhisperError::ExtractionFailed)
        ));
        assert!(matches!(
            GitCarrier::open(dir.path())
                .with_source_ref(Some("stego".to_owned()))
                .with_kdf(kdf)
                .extract(&Passphrase::new("wrong".to_owned())),
            Err(WhisperError::ExtractionFailed)
        ));

        // Ancestors older than K share identical OIDs between `main` and `stego`
        let k = ((ENVELOPE_OVERHEAD + payload.len()) * 8).div_ceil(BITS_PER_COMMIT);
        let main_commits = walk_first_parent(&repo_after, orig_head, 1_000).unwrap();
        let stego_tip = resolve_source_commit(&repo_after, Some("stego")).unwrap();
        let stego_commits = walk_first_parent(&repo_after, stego_tip, 1_000).unwrap();
        assert_eq!(main_commits.len(), stego_commits.len());
        assert_ne!(main_commits[0].0, stego_commits[0].0);
        assert_eq!(main_commits[k].0, stego_commits[k].0);

        // Real `git fsck --full` must pass cleanly
        let fsck = Command::new("git")
            .current_dir(dir.path())
            .args(["fsck", "--full"])
            .output()
            .unwrap();
        assert!(
            fsck.status.success(),
            "git fsck --full failed: {}",
            String::from_utf8_lossy(&fsck.stderr)
        );
    }

    #[test]
    fn refuses_existing_branch_and_enforces_capacity_and_limits() {
        let dir = create_test_repo(100);
        let kdf = test_kdf();
        let pass = Passphrase::new("ok".to_owned());

        // Existing branch `main` must be rejected
        let err = GitCarrier::open(dir.path())
            .with_target_branch("main".to_owned())
            .with_kdf(kdf)
            .embed(b"nope", &pass);
        assert!(matches!(err, Err(WhisperError::InvalidInput(_))));

        // Capacity check: 100 * 5 / 8 = 62 raw bytes, 9 usable bytes
        let cap = GitCarrier::open(dir.path())
            .with_kdf(kdf)
            .capacity()
            .unwrap();
        assert_eq!(cap.raw_bytes, 62);
        assert_eq!(cap.usable_bytes, 62 - ENVELOPE_OVERHEAD);

        // Over capacity rejected
        let err = GitCarrier::open(dir.path())
            .with_target_branch("too-big".to_owned())
            .with_kdf(kdf)
            .embed(&vec![0u8; cap.usable_bytes + 1], &pass);
        assert!(matches!(
            err,
            Err(WhisperError::InsufficientCapacity { .. })
        ));

        // Exact max capacity succeeds
        GitCarrier::open(dir.path())
            .with_target_branch("exact".to_owned())
            .with_kdf(kdf)
            .embed(&vec![0x5Au8; cap.usable_bytes], &pass)
            .unwrap();
        assert_eq!(
            GitCarrier::open(dir.path())
                .with_source_ref(Some("exact".to_owned()))
                .with_kdf(kdf)
                .extract(&pass)
                .unwrap()
                .len(),
            cap.usable_bytes
        );

        // Limits::max_git_commits enforced
        let tight = Limits {
            max_git_commits: 10,
            ..Limits::default()
        };
        assert!(matches!(
            GitCarrier::open(dir.path()).with_limits(tight).capacity(),
            Err(WhisperError::InvalidInput(_))
        ));

        // Non-repo directory rejected
        let empty = tempdir().unwrap();
        assert!(!is_git_repo(empty.path()));
        assert!(GitCarrier::open(empty.path()).capacity().is_err());
    }
}
