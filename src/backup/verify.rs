//! Checksum verification of `gitea dump` archives.
//!
//! Every archive has a sidecar manifest recording its sha256 and size. An
//! archive counts as verified only when its bytes on disk hash to the
//! manifest's sha256; restore, marking a backup GOOD, and pruning all require
//! a verified archive.
//!
//! Trust model: the manifest is unsigned and lives next to the archive, so it
//! catches corruption (bit rot, truncation, a half-written copy), not
//! tampering — anyone who can rewrite the archive can rewrite its manifest.
//! `created_unix` is the writer's claim, not an observed fact.
//!
//! A verdict is true only at the moment it was taken. Every executor that acts
//! on an archive — restore, the prune deleter, anything that consumes a GOOD
//! verdict — must re-verify it immediately before use. Restore must also
//! re-hash the bytes after transfer, inside the guest, against the manifest's
//! sha256 before applying them.

use std::path::{Path, PathBuf};

use plugin_toolkit::prelude::*;

/// Sidecar suffix: `gitea-dump-x.zip` → `gitea-dump-x.zip.manifest.json`.
pub const MANIFEST_SUFFIX: &str = ".manifest.json";

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "camelCase")]
pub struct ArchiveManifest {
    /// File name of the archive, without directory.
    pub archive: String,
    /// Lowercase-hex sha256 of the archive bytes.
    pub sha256: String,
    pub size_bytes: u64,
    /// When the dump was taken, unix seconds.
    pub created_unix: i64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub gitea_version: Option<String>,
}

impl ArchiveManifest {
    /// Hash `archive` and record it.
    pub fn for_file(
        archive: &Path,
        created_unix: i64,
        gitea_version: Option<String>,
    ) -> Result<Self> {
        let size_bytes = std::fs::metadata(archive)
            .with_context(|| format!("stat {}", archive.display()))?
            .len();
        Ok(Self {
            archive: file_name(archive)?,
            sha256: plugin_toolkit::hash::sha256_file(archive)?,
            size_bytes,
            created_unix,
            gitea_version,
        })
    }

    pub fn read(path: &Path) -> Result<Self> {
        let raw =
            std::fs::read_to_string(path).with_context(|| format!("read {}", path.display()))?;
        plugin_toolkit::serde_json::from_str(&raw)
            .with_context(|| format!("parse manifest {}", path.display()))
    }

    /// Why this manifest cannot vouch for anything, if it cannot.
    fn defect(&self) -> Option<String> {
        if self.archive.is_empty() {
            return Some("manifest names no archive".into());
        }
        let hex = self.sha256.len() == 64
            && self
                .sha256
                .bytes()
                .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b));
        if !hex {
            return Some(format!(
                "manifest sha256 `{}` is not 64 lowercase hex chars",
                self.sha256
            ));
        }
        None
    }
}

pub fn manifest_path_for(archive: &Path) -> PathBuf {
    let mut s = archive.as_os_str().to_owned();
    s.push(MANIFEST_SUFFIX);
    PathBuf::from(s)
}

fn file_name(path: &Path) -> Result<String> {
    path.file_name()
        .and_then(|n| n.to_str())
        .map(str::to_string)
        .ok_or_else(|| anyhow!("{} has no utf-8 file name", path.display()))
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(tag = "verdict", rename_all = "camelCase")]
pub enum Verdict {
    Verified,
    Missing,
    BadManifest {
        reason: String,
    },
    /// Size is checked first so a truncated copy fails without a full hash.
    SizeMismatch {
        expected: u64,
        actual: u64,
    },
    ChecksumMismatch {
        expected: String,
        actual: String,
    },
    Unreadable {
        reason: String,
    },
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "camelCase")]
pub struct Verification {
    pub archive: String,
    #[serde(flatten)]
    pub verdict: Verdict,
}

impl Verification {
    pub fn is_verified(&self) -> bool {
        self.verdict == Verdict::Verified
    }

    /// Error unless verified, naming the archive and why.
    pub fn require(&self, action: &str) -> Result<()> {
        if self.is_verified() {
            return Ok(());
        }
        bail!(
            "refusing to {action} {}: checksum verification failed: {}",
            self.archive,
            self.reason()
        )
    }

    pub fn reason(&self) -> String {
        match &self.verdict {
            Verdict::Verified => "verified".into(),
            Verdict::Missing => "archive is missing".into(),
            Verdict::BadManifest { reason } | Verdict::Unreadable { reason } => reason.clone(),
            Verdict::SizeMismatch { expected, actual } => {
                format!("size {actual} bytes, manifest says {expected}")
            }
            Verdict::ChecksumMismatch { expected, actual } => {
                format!("sha256 {actual}, manifest says {expected}")
            }
        }
    }
}

/// Hash `archive` and compare it against `manifest`.
pub fn verify_archive(archive: &Path, manifest: &ArchiveManifest) -> Verification {
    let name = archive.display().to_string();
    let done = |verdict| Verification {
        archive: name.clone(),
        verdict,
    };
    if let Some(reason) = manifest.defect() {
        return done(Verdict::BadManifest { reason });
    }
    if file_name(archive).ok().as_deref() != Some(manifest.archive.as_str()) {
        return done(Verdict::BadManifest {
            reason: format!("manifest is for `{}`", manifest.archive),
        });
    }
    let actual_size = match std::fs::metadata(archive) {
        Ok(m) => m.len(),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return done(Verdict::Missing),
        Err(e) => {
            return done(Verdict::Unreadable {
                reason: e.to_string(),
            });
        }
    };
    if actual_size != manifest.size_bytes {
        return done(Verdict::SizeMismatch {
            expected: manifest.size_bytes,
            actual: actual_size,
        });
    }
    match plugin_toolkit::hash::sha256_file(archive) {
        Ok(actual) if actual == manifest.sha256 => done(Verdict::Verified),
        Ok(actual) => done(Verdict::ChecksumMismatch {
            expected: manifest.sha256.clone(),
            actual,
        }),
        Err(e) => done(Verdict::Unreadable {
            reason: format!("{e:#}"),
        }),
    }
}

/// An archive's verification together with the manifest it was checked
/// against, so callers never re-read the sidecar.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Checked {
    /// `None` when the sidecar could not be read.
    pub manifest: Option<ArchiveManifest>,
    pub verification: Verification,
}

/// Verify `archive` against its sidecar manifest.
pub fn verify_with_sidecar(archive: &Path) -> Checked {
    let manifest_path = manifest_path_for(archive);
    match ArchiveManifest::read(&manifest_path) {
        Ok(m) => Checked {
            verification: verify_archive(archive, &m),
            manifest: Some(m),
        },
        Err(e) => {
            let verdict = match std::fs::symlink_metadata(archive) {
                Err(io) if io.kind() == std::io::ErrorKind::NotFound => Verdict::Missing,
                _ => Verdict::BadManifest {
                    reason: format!("{e:#}"),
                },
            };
            Checked {
                manifest: None,
                verification: Verification {
                    archive: archive.display().to_string(),
                    verdict,
                },
            }
        }
    }
}

/// Current unix time in seconds; 0 if the clock is before the epoch.
pub fn now_unix() -> i64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map_or(0, |d| i64::try_from(d.as_secs()).unwrap_or(i64::MAX))
}

#[cfg(test)]
pub(crate) mod testutil {
    use std::path::{Path, PathBuf};

    /// A fresh, empty per-test directory.
    pub fn scratch(name: &str) -> PathBuf {
        let dir = std::env::temp_dir().join(format!("gitea-backup-{}-{name}", std::process::id()));
        if dir.exists() {
            std::fs::remove_dir_all(&dir).unwrap();
        }
        std::fs::create_dir_all(&dir).unwrap();
        dir
    }

    /// Write `dir/name` with `bytes` and a matching sidecar manifest.
    pub fn write_verified_archive(
        dir: &Path,
        name: &str,
        bytes: &[u8],
        created_unix: i64,
    ) -> PathBuf {
        let archive = dir.join(name);
        std::fs::write(&archive, bytes).unwrap();
        let m = super::ArchiveManifest::for_file(&archive, created_unix, None).unwrap();
        std::fs::write(
            super::manifest_path_for(&archive),
            plugin_toolkit::serde_json::to_string(&m).unwrap(),
        )
        .unwrap();
        archive
    }
}

#[cfg(test)]
mod tests {
    use super::testutil::scratch;
    use super::*;

    fn archive_with(dir: &Path, bytes: &[u8]) -> (PathBuf, ArchiveManifest) {
        let p = dir.join("gitea-dump-1.zip");
        std::fs::write(&p, bytes).unwrap();
        let m = ArchiveManifest::for_file(&p, 1_700_000_000, Some("1.22.0".into())).unwrap();
        (p, m)
    }

    #[test]
    fn intact_archive_verifies() {
        let dir = scratch("intact");
        let (p, m) = archive_with(&dir, b"dump bytes");
        assert_eq!(
            m.sha256,
            plugin_toolkit::hash::sha256_hex(b"dump bytes"),
            "manifest records the real digest"
        );
        let v = verify_archive(&p, &m);
        assert!(v.is_verified(), "{v:?}");
        v.require("restore").unwrap();
    }

    #[test]
    fn same_size_corruption_is_a_checksum_mismatch() {
        let dir = scratch("corrupt");
        let (p, m) = archive_with(&dir, b"dump bytes");
        std::fs::write(&p, b"dump bytez").unwrap();
        let v = verify_archive(&p, &m);
        assert!(
            matches!(v.verdict, Verdict::ChecksumMismatch { .. }),
            "{v:?}"
        );
        let err = v.require("restore").unwrap_err().to_string();
        assert!(err.contains("refusing to restore"), "{err}");
    }

    #[test]
    fn truncation_is_a_size_mismatch() {
        let dir = scratch("trunc");
        let (p, m) = archive_with(&dir, b"dump bytes");
        std::fs::write(&p, b"dump").unwrap();
        assert_eq!(
            verify_archive(&p, &m).verdict,
            Verdict::SizeMismatch {
                expected: 10,
                actual: 4
            }
        );
    }

    #[test]
    fn missing_archive_is_missing() {
        let dir = scratch("missing");
        let (p, m) = archive_with(&dir, b"x");
        std::fs::remove_file(&p).unwrap();
        assert_eq!(verify_archive(&p, &m).verdict, Verdict::Missing);
    }

    #[test]
    fn malformed_or_foreign_manifest_never_verifies() {
        let dir = scratch("badmanifest");
        let (p, m) = archive_with(&dir, b"x");
        for bad in [
            ArchiveManifest {
                sha256: m.sha256.to_uppercase(),
                ..m.clone()
            },
            ArchiveManifest {
                sha256: String::new(),
                ..m.clone()
            },
            ArchiveManifest {
                archive: "other.zip".into(),
                ..m.clone()
            },
            ArchiveManifest {
                archive: String::new(),
                ..m.clone()
            },
        ] {
            let v = verify_archive(&p, &bad);
            assert!(matches!(v.verdict, Verdict::BadManifest { .. }), "{v:?}");
        }
    }

    #[test]
    fn sidecar_round_trips_and_absent_sidecar_fails() {
        let dir = scratch("sidecar");
        let (p, m) = archive_with(&dir, b"payload");
        let c = verify_with_sidecar(&p);
        assert!(matches!(
            c.verification.verdict,
            Verdict::BadManifest { .. }
        ));
        assert_eq!(c.manifest, None);
        let mp = manifest_path_for(&p);
        assert!(
            mp.to_str()
                .unwrap()
                .ends_with("gitea-dump-1.zip.manifest.json")
        );
        std::fs::write(&mp, plugin_toolkit::serde_json::to_string(&m).unwrap()).unwrap();
        let c = verify_with_sidecar(&p);
        assert!(c.verification.is_verified());
        assert_eq!(c.manifest, Some(m));
    }

    #[test]
    fn gone_archive_without_sidecar_is_missing() {
        let dir = scratch("gone");
        let c = verify_with_sidecar(&dir.join("gitea-dump-9.zip"));
        assert_eq!(c.verification.verdict, Verdict::Missing);
    }

    #[test]
    fn helper_writes_a_verifying_archive() {
        let dir = scratch("helper");
        let p = testutil::write_verified_archive(&dir, "gitea-dump-h.zip", b"h", 5);
        let c = verify_with_sidecar(&p);
        assert!(c.verification.is_verified());
        assert_eq!(c.manifest.unwrap().created_unix, 5);
    }
}
