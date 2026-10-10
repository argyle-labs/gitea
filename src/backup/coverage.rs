//! Whether an instance's backups cover it.
//!
//! Only a checksum-verified archive counts. An instance is GOOD when its
//! newest verified archive is younger than the freshness window; a newer
//! archive that fails verification does not count and is reported.

use plugin_toolkit::prelude::*;

use super::verify::{ArchiveManifest, Checked};

/// A daily dump plus two hours of slack.
pub const DEFAULT_MAX_AGE_SECS: i64 = 26 * 3600;

/// Tolerated clock skew before a future-dated archive is distrusted.
pub(crate) const FUTURE_SKEW_SECS: i64 = 300;

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(tag = "state", rename_all = "camelCase")]
pub enum Coverage {
    Good,
    /// The newest verified archive is older than the window.
    Stale {
        age_secs: i64,
    },
    /// The only verified archives claim a time beyond the tolerated skew;
    /// either the writer's clock or ours is wrong.
    FutureDated {
        ahead_secs: i64,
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

/// Seconds `created_unix` lies beyond `now_unix` plus the tolerated skew, if
/// it does.
pub(crate) fn future_by(created_unix: i64, now_unix: i64) -> Option<i64> {
    (created_unix > now_unix.saturating_add(FUTURE_SKEW_SECS))
        .then(|| created_unix.saturating_sub(now_unix))
}

/// Judge coverage from each archive's checked result.
pub fn assess(backups: &[Checked], now_unix: i64, max_age_secs: i64) -> Result<Assessment> {
    if max_age_secs < 0 {
        bail!("max_age_secs must not be negative, got {max_age_secs}");
    }
    let mut rejected = Vec::new();
    let mut newest: Option<&ArchiveManifest> = None;
    let mut nearest_future: Option<i64> = None;
    for c in backups {
        let v = &c.verification;
        let m = match (&c.manifest, v.is_verified()) {
            (Some(m), true) => m,
            _ => {
                rejected.push(format!("{}: {}", v.archive, v.reason()));
                continue;
            }
        };
        if m.created_unix <= 0 {
            rejected.push(format!(
                "{}: manifest date {} is not a real time",
                m.archive, m.created_unix
            ));
            continue;
        }
        if let Some(ahead) = future_by(m.created_unix, now_unix) {
            rejected.push(format!("{}: dated {ahead}s in the future", m.archive));
            nearest_future = Some(nearest_future.map_or(ahead, |n| n.min(ahead)));
            continue;
        }
        if newest.is_none_or(|n| m.created_unix > n.created_unix) {
            newest = Some(m);
        }
    }
    let coverage = match (newest, nearest_future) {
        (Some(m), _) => {
            let age_secs = now_unix.saturating_sub(m.created_unix).max(0);
            if age_secs <= max_age_secs {
                Coverage::Good
            } else {
                Coverage::Stale { age_secs }
            }
        }
        (None, Some(ahead_secs)) => Coverage::FutureDated { ahead_secs },
        (None, None) if backups.is_empty() => Coverage::Missing,
        (None, None) => Coverage::Unverified,
    };
    Ok(Assessment {
        coverage,
        newest_verified: newest.map(|m| m.archive.clone()),
        rejected,
    })
}

#[cfg(test)]
mod tests {
    use super::super::verify::{Verdict, Verification};
    use super::*;

    const NOW: i64 = 1_800_000_000;

    fn backup(name: &str, created_unix: i64, verdict: Verdict) -> Checked {
        Checked {
            manifest: Some(ArchiveManifest {
                archive: name.into(),
                sha256: "0".repeat(64),
                size_bytes: 1,
                created_unix,
                gitea_version: None,
            }),
            verification: Verification {
                archive: name.into(),
                verdict,
            },
        }
    }

    fn judge(backups: &[Checked]) -> Assessment {
        assess(backups, NOW, DEFAULT_MAX_AGE_SECS).unwrap()
    }

    #[test]
    fn no_archives_is_missing() {
        assert_eq!(judge(&[]).coverage, Coverage::Missing);
    }

    #[test]
    fn fresh_verified_archive_is_good() {
        let a = judge(&[backup("a.zip", NOW - 3600, Verdict::Verified)]);
        assert_eq!(a.coverage, Coverage::Good);
        assert_eq!(a.newest_verified.as_deref(), Some("a.zip"));
    }

    #[test]
    fn fresh_but_corrupt_archive_is_never_good() {
        let a = judge(&[backup(
            "a.zip",
            NOW - 60,
            Verdict::ChecksumMismatch {
                expected: "x".into(),
                actual: "y".into(),
            },
        )]);
        assert_eq!(a.coverage, Coverage::Unverified);
        assert_eq!(a.newest_verified, None);
        assert_eq!(a.rejected.len(), 1);
    }

    #[test]
    fn corrupt_newest_falls_back_to_older_verified() {
        let a = judge(&[
            backup("old.zip", NOW - 30 * 3600, Verdict::Verified),
            backup("new.zip", NOW - 60, Verdict::Missing),
        ]);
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
        let a = judge(&[backup("f.zip", NOW + 3600, Verdict::Verified)]);
        assert_eq!(a.coverage, Coverage::FutureDated { ahead_secs: 3600 });
        assert_eq!(a.newest_verified, None);
        assert_eq!(
            judge(&[backup("f.zip", NOW + 60, Verdict::Verified)]).coverage,
            Coverage::Good,
            "small skew is tolerated"
        );
    }

    #[test]
    fn age_exactly_max_age_is_still_good() {
        let a = judge(&[backup(
            "a.zip",
            NOW - DEFAULT_MAX_AGE_SECS,
            Verdict::Verified,
        )]);
        assert_eq!(a.coverage, Coverage::Good);
        let a = judge(&[backup(
            "a.zip",
            NOW - DEFAULT_MAX_AGE_SECS - 1,
            Verdict::Verified,
        )]);
        assert_eq!(
            a.coverage,
            Coverage::Stale {
                age_secs: DEFAULT_MAX_AGE_SECS + 1
            }
        );
    }

    #[test]
    fn extreme_times_do_not_overflow() {
        let a = assess(
            &[backup("a.zip", 1, Verdict::Verified)],
            i64::MAX,
            DEFAULT_MAX_AGE_SECS,
        )
        .unwrap();
        assert!(matches!(a.coverage, Coverage::Stale { .. }), "{a:?}");
        let a = assess(
            &[backup("f.zip", i64::MAX, Verdict::Verified)],
            i64::MIN + 1,
            DEFAULT_MAX_AGE_SECS,
        )
        .unwrap();
        assert!(matches!(a.coverage, Coverage::FutureDated { .. }), "{a:?}");
    }

    #[test]
    fn unset_or_negative_dates_and_windows_are_refused() {
        for t in [0, -5] {
            let a = judge(&[backup("z.zip", t, Verdict::Verified)]);
            assert_eq!(a.coverage, Coverage::Unverified, "{t}");
            assert_eq!(a.rejected.len(), 1);
        }
        assert!(assess(&[], NOW, -1).is_err());
    }

    #[test]
    fn future_dated_never_hides_an_older_good_archive() {
        let a = judge(&[
            backup("f.zip", NOW + 3600, Verdict::Verified),
            backup("ok.zip", NOW - 60, Verdict::Verified),
        ]);
        assert_eq!(a.coverage, Coverage::Good);
        assert_eq!(a.newest_verified.as_deref(), Some("ok.zip"));
        assert!(a.rejected[0].starts_with("f.zip"), "{:?}", a.rejected);
    }

    #[test]
    fn unreadable_sidecar_is_rejected() {
        let a = judge(&[Checked {
            manifest: None,
            verification: Verification {
                archive: "/b/x.zip".into(),
                verdict: Verdict::Missing,
            },
        }]);
        assert_eq!(a.coverage, Coverage::Unverified);
        assert!(a.rejected[0].starts_with("/b/x.zip"), "{:?}", a.rejected);
    }
}
