//! Retention planning that cannot delete the last good backup.
//!
//! Only verified archives are ever pruned, and only once `keep_last`
//! verified archives newer than them are retained. Unverified archives are
//! held for an operator: they may be the only copy of something, and so are
//! archives dated in the future, whose real age is unknown.
//!
//! A plan is advice taken at one moment. The deleter must re-verify every
//! archive in `keep` immediately before deleting anything in `prune`, and
//! delete nothing if the keep set no longer verifies.

use plugin_toolkit::prelude::*;

use super::coverage::future_by;
use super::verify::{ArchiveManifest, Checked};

pub const DEFAULT_KEEP_LAST: usize = 7;

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "camelCase")]
pub struct PrunePlan {
    pub keep: Vec<String>,
    pub prune: Vec<String>,
    /// Unverified or future-dated archives, never pruned automatically.
    pub held: Vec<String>,
    /// Why nothing is pruned, when retention is not yet met.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub blocked: Option<String>,
}

pub fn plan_prune(backups: &[Checked], now_unix: i64, keep_last: usize) -> Result<PrunePlan> {
    if keep_last == 0 {
        bail!("keep_last must be at least 1: pruning every backup is never planned");
    }
    let mut verified: Vec<&ArchiveManifest> = Vec::new();
    let mut plan = PrunePlan::default();
    for c in backups {
        let v = &c.verification;
        let m = match (&c.manifest, v.is_verified()) {
            (Some(m), true) => m,
            _ => {
                plan.held.push(format!("{}: {}", v.archive, v.reason()));
                continue;
            }
        };
        if let Some(ahead) = future_by(m.created_unix, now_unix) {
            plan.held
                .push(format!("{}: dated {ahead}s in the future", m.archive));
            continue;
        }
        verified.push(m);
    }
    // The same archive listed twice must count once toward retention.
    verified.sort_by(|a, b| {
        a.archive
            .cmp(&b.archive)
            .then_with(|| b.created_unix.cmp(&a.created_unix))
    });
    verified.dedup_by(|a, b| a.archive == b.archive);
    verified.sort_by(|a, b| {
        b.created_unix
            .cmp(&a.created_unix)
            .then_with(|| a.archive.cmp(&b.archive))
    });
    if verified.len() <= keep_last {
        plan.keep = verified.iter().map(|m| m.archive.clone()).collect();
        if verified.len() < keep_last {
            plan.blocked = Some(format!(
                "{} verified archive(s), retention wants {keep_last}",
                verified.len()
            ));
        }
        return Ok(plan);
    }
    let (keep, prune) = verified.split_at(keep_last);
    plan.keep = keep.iter().map(|m| m.archive.clone()).collect();
    plan.prune = prune.iter().map(|m| m.archive.clone()).collect();
    Ok(plan)
}

#[cfg(test)]
mod tests {
    use super::super::verify::{Verdict, Verification};
    use super::*;

    const NOW: i64 = 1_800_000_000;

    fn b(name: &str, t: i64, ok: bool) -> Checked {
        Checked {
            manifest: Some(ArchiveManifest {
                archive: name.into(),
                sha256: "0".repeat(64),
                size_bytes: 1,
                created_unix: t,
                gitea_version: None,
            }),
            verification: Verification {
                archive: name.into(),
                verdict: if ok {
                    Verdict::Verified
                } else {
                    Verdict::Missing
                },
            },
        }
    }

    fn plan(backups: &[Checked], keep_last: usize) -> Result<PrunePlan> {
        plan_prune(backups, NOW, keep_last)
    }

    #[test]
    fn prunes_oldest_verified_beyond_keep_last() {
        let p = plan(&[b("a", 1, true), b("c", 3, true), b("b", 2, true)], 2).unwrap();
        assert_eq!(p.keep, ["c", "b"]);
        assert_eq!(p.prune, ["a"]);
        assert!(p.blocked.is_none());
    }

    #[test]
    fn unverified_archives_are_held_never_pruned_nor_counted() {
        let p = plan(
            &[b("old", 1, true), b("new1", 5, false), b("new2", 6, false)],
            1,
        )
        .unwrap();
        assert_eq!(p.keep, ["old"], "the only verified archive survives");
        assert!(p.prune.is_empty());
        assert_eq!(p.held.len(), 2);
    }

    #[test]
    fn under_retention_prunes_nothing_and_says_why() {
        let p = plan(&[b("a", 1, true), b("x", 2, false)], 3).unwrap();
        assert!(p.prune.is_empty());
        assert_eq!(p.keep, ["a"]);
        assert!(p.blocked.unwrap().contains("1 verified"));
    }

    #[test]
    fn keep_zero_is_refused() {
        assert!(plan(&[b("a", 1, true)], 0).is_err());
    }

    #[test]
    fn future_dated_archives_are_held_and_not_counted() {
        let p = plan(
            &[b("a", 1, true), b("b", 2, true), b("f", NOW + 3600, true)],
            1,
        )
        .unwrap();
        assert_eq!(p.keep, ["b"]);
        assert_eq!(p.prune, ["a"]);
        assert_eq!(p.held.len(), 1);
        assert!(p.held[0].starts_with("f:"), "{:?}", p.held);
    }

    #[test]
    fn ties_order_by_name() {
        let p = plan(&[b("y", 5, true), b("x", 5, true), b("z", 5, true)], 2).unwrap();
        assert_eq!(p.keep, ["x", "y"]);
        assert_eq!(p.prune, ["z"]);
    }

    #[test]
    fn duplicates_count_once() {
        let p = plan(&[b("a", 1, true), b("b", 2, true), b("b", 2, true)], 2).unwrap();
        assert_eq!(p.keep, ["b", "a"]);
        assert!(p.prune.is_empty());
        assert!(p.blocked.is_none());
    }
}
