//! Planned primary/standby failover for a Gitea instance (e.g. willow →
//! maple).
//!
//! Switching is always an explicit operator action: nothing here detects an
//! outage or switches on its own. A switch is refused inside the cooldown
//! after the previous one so two sites cannot flap, and refused unless the
//! active site has GOOD backup coverage to fall back on.

use plugin_toolkit::prelude::*;

use crate::backup::coverage::{Assessment, Coverage};
use crate::backup::verify::now_unix;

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

const SWITCH_MISSING: &str = "no seam to put a site's Gitea into maintenance, take a dump there or \
     restore on the other site (the gitea.backup / gitea.restore gaps); no seam to repoint the \
     service name at a site; nothing records the pair's active site and last switch time";

#[derive(clap::Args, Serialize, Deserialize, JsonSchema)]
pub struct GiteaFailoverSwitchArgs {
    #[arg(long)]
    pub primary: String,
    #[arg(long)]
    pub standby: String,
    /// The site serving now.
    #[arg(long)]
    pub active: String,
    /// The site to move service to.
    #[arg(long)]
    pub to: String,
    /// When the pair last switched, unix seconds. Taken on the caller's word:
    /// nothing records switches yet, so the cooldown gate is only as good as
    /// this value.
    #[arg(long)]
    pub last_switch_unix: Option<i64>,
    /// The active site's `gitea dump` archives on this system, each with its
    /// `.manifest.json` sidecar. Repeatable.
    #[arg(long = "archive")]
    #[serde(default)]
    pub archives: Vec<String>,
    /// Raised to at least the default.
    #[arg(long, default_value_t = DEFAULT_COOLDOWN_SECS)]
    #[serde(default = "default_cooldown")]
    pub cooldown_secs: i64,
    /// Freshness window for the active site's newest verified archive.
    /// Lowered to at most the default, so a caller can only tighten it.
    #[arg(long, default_value_t = crate::backup::coverage::DEFAULT_MAX_AGE_SECS)]
    #[serde(default = "default_max_age")]
    pub max_age_secs: i64,
    /// Apply. Omitted, returns the plan and changes nothing.
    #[arg(long)]
    #[serde(default)]
    pub execute: bool,
}

fn default_cooldown() -> i64 {
    DEFAULT_COOLDOWN_SECS
}
fn default_max_age() -> i64 {
    crate::backup::coverage::DEFAULT_MAX_AGE_SECS
}

/// Plan a planned switch of a Gitea failover pair. Without `execute` returns
/// the ordered steps; a refused switch (cooldown, no GOOD backup, bad pair)
/// errors in either mode. Until switch state is recorded, the cooldown gate
/// rests on the caller's `last_switch_unix`. Execute always fails until the
/// pieces in [`SWITCH_MISSING`] exist. `role = "admin"`.
#[orca_tool(
    domain = "gitea",
    verb = "failover.switch",
    role = "admin",
    execute_gated = false
)]
pub async fn gitea_failover_switch(
    args: GiteaFailoverSwitchArgs,
    ctx: &ToolCtx,
) -> Result<plugin_toolkit::contract::plan::ExecutionPlan> {
    const TOOL: &str = "gitea.failover.switch";
    let pair = FailoverPair {
        primary: args.primary.clone(),
        standby: args.standby.clone(),
        active: args.active.clone(),
        last_switch_unix: args.last_switch_unix,
    };
    let paths = args.archives.clone();
    let max_age = args
        .max_age_secs
        .min(crate::backup::coverage::DEFAULT_MAX_AGE_SECS);
    let coverage = tokio::task::spawn_blocking(move || {
        let backups: Vec<_> = paths
            .iter()
            .map(|p| crate::backup::verify::verify_with_sidecar(std::path::Path::new(p)))
            .collect();
        crate::backup::coverage::assess(&backups, now_unix(), max_age)
    })
    .await
    .context("gitea.failover.switch: hashing task failed")??;
    let steps = plan_switch(
        &pair,
        &args.to,
        &coverage,
        now_unix(),
        args.cooldown_secs.max(DEFAULT_COOLDOWN_SECS),
    )?;
    if args.execute {
        crate::runner::tools::authorize_execute(TOOL, ctx.caller().as_ref())?;
        bail!(
            "{TOOL} {} -> {}: not implemented: {SWITCH_MISSING}",
            args.active,
            args.to
        );
    }
    let changes = steps
        .iter()
        .map(|s| {
            plugin_toolkit::contract::plan::PlannedChange::new(&s.site, &s.action)
                .with_detail(&s.detail)
        })
        .collect();
    let inputs = plugin_toolkit::serde_json::to_value(&args)?;
    let mut plan = plugin_toolkit::contract::plan::ExecutionPlan::generic(TOOL, inputs.into())
        .detailed(
            format!(
                "switch gitea from {} to {}, resting on verified backup {}",
                args.active,
                args.to,
                coverage.newest_verified.as_deref().unwrap_or("-")
            ),
            changes,
        );
    plan.how_to_execute = format!("not available yet: {SWITCH_MISSING}");
    Ok(plan)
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

    fn write_verified_archive(name: &str) -> String {
        let dir = crate::backup::verify::testutil::scratch(name);
        crate::backup::verify::testutil::write_verified_archive(
            &dir,
            "gitea-dump-f.zip",
            b"bytes",
            now_unix(),
        )
        .to_str()
        .unwrap()
        .to_string()
    }

    fn switch_args(archives: Vec<String>, execute: bool) -> plugin_toolkit::serde_json::Value {
        plugin_toolkit::serde_json::json!({
            "primary": "willow", "standby": "maple", "active": "willow", "to": "maple",
            "archives": archives, "execute": execute,
        })
    }

    #[tokio::test]
    async fn switch_dry_runs_by_default_and_execute_fails_honestly() {
        let ctx = plugin_toolkit::tool_manifest::minimal_ctx();
        let archive = write_verified_archive("switch-ok");
        let out = plugin_toolkit::dispatch::dispatch(
            "gitea.failover.switch",
            switch_args(vec![archive.clone()], false),
            &ctx,
        )
        .await
        .unwrap();
        assert_eq!(out["dryRun"], true, "{out}");
        assert_eq!(out["changes"].as_array().unwrap().len(), 9, "{out}");
        assert!(
            out["howToExecute"]
                .as_str()
                .unwrap()
                .contains("not available")
        );

        let err = plugin_toolkit::dispatch::dispatch(
            "gitea.failover.switch",
            switch_args(vec![archive], true),
            &ctx,
        )
        .await
        .unwrap_err()
        .to_string();
        assert!(
            err.contains("execute refused"),
            "fails closed without a caller: {err}"
        );
    }

    #[tokio::test]
    async fn switch_without_verified_backup_is_refused_even_as_a_dry_run() {
        let ctx = plugin_toolkit::tool_manifest::minimal_ctx();
        let err = plugin_toolkit::dispatch::dispatch(
            "gitea.failover.switch",
            switch_args(vec![], false),
            &ctx,
        )
        .await
        .unwrap_err()
        .to_string();
        assert!(err.contains("no GOOD backup"), "{err}");
        assert_eq!(
            plugin_toolkit::dispatch::required_role("gitea.failover.switch"),
            Some("admin")
        );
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

    #[tokio::test]
    async fn caller_cannot_loosen_cooldown_or_freshness() {
        let ctx = plugin_toolkit::tool_manifest::minimal_ctx();
        let fresh = write_verified_archive("switch-clamp-fresh");
        let mut args = switch_args(vec![fresh], false);
        args["cooldown_secs"] = 0.into();
        args["last_switch_unix"] = (now_unix() - 60).into();
        let err = plugin_toolkit::dispatch::dispatch("gitea.failover.switch", args, &ctx)
            .await
            .unwrap_err()
            .to_string();
        assert!(err.contains("cooldown"), "{err}");

        let dir = crate::backup::verify::testutil::scratch("switch-clamp-stale");
        let stale = crate::backup::verify::testutil::write_verified_archive(
            &dir,
            "gitea-dump-s.zip",
            b"old",
            now_unix() - 30 * 24 * 3600,
        );
        let mut args = switch_args(vec![stale.to_str().unwrap().into()], false);
        args["max_age_secs"] = i64::MAX.into();
        let err = plugin_toolkit::dispatch::dispatch("gitea.failover.switch", args, &ctx)
            .await
            .unwrap_err()
            .to_string();
        assert!(err.contains("no GOOD backup"), "{err}");
    }
}
