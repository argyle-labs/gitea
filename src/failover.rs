//! Planned primary/standby failover for a Gitea instance (e.g. willow →
//! maple).
//!
//! Switching is always an explicit operator action: nothing here detects an
//! outage or switches on its own. A switch is refused inside the cooldown
//! after the previous one so two sites cannot flap, and refused unless the
//! active site has GOOD backup coverage to fall back on.

use plugin_toolkit::prelude::*;

use crate::backup::coverage::{Assessment, Coverage};

/// Minimum gap between two switches; a smaller requested cooldown is raised
/// to this.
pub const DEFAULT_COOLDOWN_SECS: i64 = 3600;

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "camelCase")]
pub struct FailoverPair {
    pub primary: String,
    pub standby: String,
    /// Which of the two currently serves.
    pub active: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub last_switch_unix: Option<i64>,
}

impl FailoverPair {
    pub fn validate(&self) -> Result<()> {
        if self.primary.trim().is_empty() || self.standby.trim().is_empty() {
            bail!("failover pair needs both a primary and a standby");
        }
        if self.primary == self.standby {
            bail!("failover primary and standby are both `{}`", self.primary);
        }
        if self.active != self.primary && self.active != self.standby {
            bail!(
                "active site `{}` is neither primary `{}` nor standby `{}`",
                self.active,
                self.primary,
                self.standby
            );
        }
        Ok(())
    }

    fn other(&self, site: &str) -> &str {
        if site == self.primary {
            &self.standby
        } else {
            &self.primary
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "camelCase")]
pub struct SwitchStep {
    pub action: String,
    pub site: String,
    pub detail: String,
}

fn step(action: &str, site: &str, detail: impl Into<String>) -> SwitchStep {
    SwitchStep {
        action: action.into(),
        site: site.into(),
        detail: detail.into(),
    }
}

/// The ordered steps to move service to `to`, or why it must not happen.
pub fn plan_switch(
    pair: &FailoverPair,
    to: &str,
    active_coverage: &Assessment,
    now_unix: i64,
    cooldown_secs: i64,
) -> Result<Vec<SwitchStep>> {
    pair.validate()?;
    if to != pair.primary && to != pair.standby {
        bail!(
            "`{to}` is not in the failover pair ({} / {})",
            pair.primary,
            pair.standby
        );
    }
    if to == pair.active {
        bail!("`{to}` is already active; nothing to switch");
    }
    let cooldown_secs = cooldown_secs.max(DEFAULT_COOLDOWN_SECS);
    if let Some(last) = pair.last_switch_unix {
        let since = now_unix.saturating_sub(last);
        if since < cooldown_secs {
            bail!(
                "last switch was {since}s ago; refusing to switch again within the \
                 {cooldown_secs}s cooldown"
            );
        }
    }
    if active_coverage.coverage != Coverage::Good {
        bail!(
            "`{}` has no GOOD backup to fall back on ({:?}); refusing to switch",
            pair.active,
            active_coverage.coverage
        );
    }
    let from = pair.other(to);
    Ok(vec![
        step(
            "maintenance.on",
            from,
            "stop accepting pushes and web writes",
        ),
        step(
            "dump",
            from,
            "take a final gitea dump with its sha256 manifest",
        ),
        step(
            "verify",
            from,
            "check the final dump's sha256; on mismatch abort and turn maintenance off on \
             this site",
        ),
        step(
            "verify",
            to,
            "re-hash the transferred dump here against the manifest sha256; abort on mismatch",
        ),
        step("restore", to, "restore the verified final dump"),
        step("health", to, "web, API and git-over-SSH answer"),
        step(
            "rollback",
            from,
            "only if health fails: leave the route here, turn maintenance off and stop",
        ),
        step("route", to, "point the service name at this site"),
        step(
            "hold",
            from,
            "leave stopped as the rollback point; no automatic failback",
        ),
    ])
}

#[cfg(test)]
mod tests {
    use super::*;

    const NOW: i64 = 1_800_000_000;

    fn pair() -> FailoverPair {
        FailoverPair {
            primary: "willow".into(),
            standby: "maple".into(),
            active: "willow".into(),
            last_switch_unix: None,
        }
    }

    fn cov(coverage: Coverage) -> Assessment {
        Assessment {
            coverage,
            newest_verified: None,
            rejected: vec![],
        }
    }

    #[test]
    fn planned_switch_dumps_verifies_then_moves() {
        let steps = plan_switch(
            &pair(),
            "maple",
            &cov(Coverage::Good),
            NOW,
            DEFAULT_COOLDOWN_SECS,
        )
        .unwrap();
        let order: Vec<_> = steps
            .iter()
            .map(|s| (s.action.as_str(), s.site.as_str()))
            .collect();
        assert_eq!(
            order,
            [
                ("maintenance.on", "willow"),
                ("dump", "willow"),
                ("verify", "willow"),
                ("verify", "maple"),
                ("restore", "maple"),
                ("health", "maple"),
                ("rollback", "willow"),
                ("route", "maple"),
                ("hold", "willow"),
            ]
        );
    }

    #[test]
    fn switching_back_inside_cooldown_is_refused() {
        let p = FailoverPair {
            active: "maple".into(),
            last_switch_unix: Some(NOW - 60),
            ..pair()
        };
        let err = plan_switch(
            &p,
            "willow",
            &cov(Coverage::Good),
            NOW,
            DEFAULT_COOLDOWN_SECS,
        )
        .unwrap_err()
        .to_string();
        assert!(err.contains("cooldown"), "{err}");
        let p = FailoverPair {
            last_switch_unix: Some(NOW - DEFAULT_COOLDOWN_SECS),
            ..p
        };
        assert!(
            plan_switch(
                &p,
                "willow",
                &cov(Coverage::Good),
                NOW,
                DEFAULT_COOLDOWN_SECS
            )
            .is_ok()
        );
    }

    #[test]
    fn switch_needs_good_coverage() {
        for c in [
            Coverage::Missing,
            Coverage::Unverified,
            Coverage::Stale { age_secs: 999_999 },
        ] {
            let err = plan_switch(&pair(), "maple", &cov(c), NOW, DEFAULT_COOLDOWN_SECS)
                .unwrap_err()
                .to_string();
            assert!(err.contains("no GOOD backup"), "{err}");
        }
    }

    #[test]
    fn nonsense_targets_and_pairs_are_refused() {
        let good = cov(Coverage::Good);
        assert!(plan_switch(&pair(), "willow", &good, NOW, 0).is_err());
        assert!(plan_switch(&pair(), "oak", &good, NOW, 0).is_err());
        for bad in [
            FailoverPair {
                standby: "willow".into(),
                ..pair()
            },
            FailoverPair {
                active: "oak".into(),
                ..pair()
            },
            FailoverPair {
                standby: " ".into(),
                ..pair()
            },
        ] {
            assert!(
                plan_switch(&bad, "maple", &good, NOW, 0).is_err(),
                "{bad:?}"
            );
        }
    }

    #[test]
    fn cooldown_cannot_be_lowered_and_time_math_saturates() {
        let p = FailoverPair {
            active: "maple".into(),
            last_switch_unix: Some(NOW - 60),
            ..pair()
        };
        let good = cov(Coverage::Good);
        let err = plan_switch(&p, "willow", &good, NOW, 0)
            .unwrap_err()
            .to_string();
        assert!(err.contains("3600s cooldown"), "{err}");
        let p = FailoverPair {
            last_switch_unix: Some(i64::MIN),
            ..p
        };
        assert!(plan_switch(&p, "willow", &good, i64::MAX, DEFAULT_COOLDOWN_SECS).is_ok());
    }
}
