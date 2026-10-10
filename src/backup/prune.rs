//! Retention planning that cannot delete the last good backup.
//!
//! Only verified archives are ever pruned, and only once `keep_last`
//! verified archives newer than them are retained. Unverified archives are
//! held for an operator: they may be the only copy of something.

use plugin_toolkit::prelude::*;

use super::verify::{ArchiveManifest, Verification};

pub const DEFAULT_KEEP_LAST: usize = 7;

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "camelCase")]
pub struct PrunePlan {
    pub keep: Vec<String>,
    pub prune: Vec<String>,
    /// Unverified archives, never pruned automatically.
    pub held: Vec<String>,
    /// Why nothing is pruned, when retention is not yet met.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub blocked: Option<String>,
}

pub fn plan_prune(
    backups: &[(ArchiveManifest, Verification)],
    keep_last: usize,
) -> Result<PrunePlan> {
    if keep_last == 0 {
        bail!("keep_last must be at least 1: pruning every backup is never planned");
    }
    let mut verified: Vec<&ArchiveManifest> = Vec::new();
    let mut plan = PrunePlan::default();
    for (m, v) in backups {
        if v.is_verified() {
            verified.push(m);
        } else {
            plan.held.push(format!("{}: {}", m.archive, v.reason()));
        }
    }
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
    use super::super::verify::Verdict;
    use super::*;

    fn b(name: &str, t: i64, ok: bool) -> (ArchiveManifest, Verification) {
        (
            ArchiveManifest {
                archive: name.into(),
                sha256: "0".repeat(64),
                size_bytes: 1,
                created_unix: t,
                gitea_version: None,
            },
            Verification {
                archive: name.into(),
                verdict: if ok {
                    Verdict::Verified
                } else {
                    Verdict::Missing
                },
            },
        )
    }

    #[test]
    fn prunes_oldest_verified_beyond_keep_last() {
        let p = plan_prune(&[b("a", 1, true), b("c", 3, true), b("b", 2, true)], 2).unwrap();
        assert_eq!(p.keep, ["c", "b"]);
        assert_eq!(p.prune, ["a"]);
        assert!(p.blocked.is_none());
    }

    #[test]
    fn unverified_archives_are_held_never_pruned_nor_counted() {
        let p = plan_prune(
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
        let p = plan_prune(&[b("a", 1, true), b("x", 2, false)], 3).unwrap();
        assert!(p.prune.is_empty());
        assert_eq!(p.keep, ["a"]);
        assert!(p.blocked.unwrap().contains("1 verified"));
    }

    #[test]
    fn keep_zero_is_refused() {
        assert!(plan_prune(&[b("a", 1, true)], 0).is_err());
    }
}
