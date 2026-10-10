//! Whether an instance's backups cover it.
//!
//! Only a checksum-verified archive counts. An instance is GOOD when its
//! newest verified archive is younger than the freshness window; a newer
//! archive that fails verification does not count and is reported.

use plugin_toolkit::prelude::*;

use super::verify::{ArchiveManifest, Verification};

/// A daily dump plus two hours of slack.
pub const DEFAULT_MAX_AGE_SECS: i64 = 26 * 3600;

/// Tolerated clock skew before a future-dated archive is distrusted.
const FUTURE_SKEW_SECS: i64 = 300;

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(tag = "state", rename_all = "camelCase")]
pub enum Coverage {
    Good,
    /// The newest verified archive is older than the window.
    Stale {
        age_secs: i64,
    },
    /// Archives exist but none verifies.
    Unverified,
    Missing,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "camelCase")]
pub struct Assessment {
    #[serde(flatten)]
    pub coverage: Coverage,
    /// Archive the verdict rests on: the newest verified one.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub newest_verified: Option<String>,
    /// Archives that do not count, with why.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub rejected: Vec<String>,
}

/// Judge coverage from each archive's manifest and verification result.
pub fn assess(
    backups: &[(ArchiveManifest, Verification)],
    now_unix: i64,
    max_age_secs: i64,
) -> Assessment {
    let mut rejected = Vec::new();
    let mut newest: Option<&ArchiveManifest> = None;
    for (m, v) in backups {
        if !v.is_verified() {
            rejected.push(format!("{}: {}", m.archive, v.reason()));
            continue;
        }
        if m.created_unix > now_unix + FUTURE_SKEW_SECS {
            rejected.push(format!(
                "{}: dated {}s in the future",
                m.archive,
                m.created_unix - now_unix
            ));
            continue;
        }
        if newest.is_none_or(|n| m.created_unix > n.created_unix) {
            newest = Some(m);
        }
    }
    let coverage = match newest {
        None if backups.is_empty() => Coverage::Missing,
        None => Coverage::Unverified,
        Some(m) => {
            let age_secs = (now_unix - m.created_unix).max(0);
            if age_secs <= max_age_secs {
                Coverage::Good
            } else {
                Coverage::Stale { age_secs }
            }
        }
    };
    Assessment {
        coverage,
        newest_verified: newest.map(|m| m.archive.clone()),
        rejected,
    }
}

#[cfg(test)]
mod tests {
    use super::super::verify::Verdict;
    use super::*;

    const NOW: i64 = 1_800_000_000;

    fn backup(name: &str, created_unix: i64, verdict: Verdict) -> (ArchiveManifest, Verification) {
        (
            ArchiveManifest {
                archive: name.into(),
                sha256: "0".repeat(64),
                size_bytes: 1,
                created_unix,
                gitea_version: None,
            },
            Verification {
                archive: name.into(),
                verdict,
            },
        )
    }

    #[test]
    fn no_archives_is_missing() {
        assert_eq!(
            assess(&[], NOW, DEFAULT_MAX_AGE_SECS).coverage,
            Coverage::Missing
        );
    }

    #[test]
    fn fresh_verified_archive_is_good() {
        let a = assess(
            &[backup("a.zip", NOW - 3600, Verdict::Verified)],
            NOW,
            DEFAULT_MAX_AGE_SECS,
        );
        assert_eq!(a.coverage, Coverage::Good);
        assert_eq!(a.newest_verified.as_deref(), Some("a.zip"));
    }

    #[test]
    fn fresh_but_corrupt_archive_is_never_good() {
        let a = assess(
            &[backup(
                "a.zip",
                NOW - 60,
                Verdict::ChecksumMismatch {
                    expected: "x".into(),
                    actual: "y".into(),
                },
            )],
            NOW,
            DEFAULT_MAX_AGE_SECS,
        );
        assert_eq!(a.coverage, Coverage::Unverified);
        assert_eq!(a.newest_verified, None);
        assert_eq!(a.rejected.len(), 1);
    }

    #[test]
    fn corrupt_newest_falls_back_to_older_verified() {
        let a = assess(
            &[
                backup("old.zip", NOW - 30 * 3600, Verdict::Verified),
                backup("new.zip", NOW - 60, Verdict::Missing),
            ],
            NOW,
            DEFAULT_MAX_AGE_SECS,
        );
        assert_eq!(
            a.coverage,
            Coverage::Stale {
                age_secs: 30 * 3600
            }
        );
        assert_eq!(a.newest_verified.as_deref(), Some("old.zip"));
        assert!(a.rejected[0].starts_with("new.zip"), "{:?}", a.rejected);
    }

    #[test]
    fn future_dated_archive_does_not_count() {
        let a = assess(
            &[backup("f.zip", NOW + 3600, Verdict::Verified)],
            NOW,
            DEFAULT_MAX_AGE_SECS,
        );
        assert_eq!(a.coverage, Coverage::Unverified);
        assert_eq!(
            assess(
                &[backup("f.zip", NOW + 60, Verdict::Verified)],
                NOW,
                DEFAULT_MAX_AGE_SECS
            )
            .coverage,
            Coverage::Good,
            "small skew is tolerated"
        );
    }
}
