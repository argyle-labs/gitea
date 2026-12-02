//! Runner health classification — pure, so every rule is unit-tested.
//!
//! Inputs come from two places that can disagree: the host (is the service
//! running? how is it configured?) and Gitea (does it see the runner polling?).
//! The disagreements are the interesting failures: a process that is up but
//! has stopped fetching tasks looks healthy to the service manager and dead to
//! Gitea.

use std::path::PathBuf;

use plugin_toolkit::prelude::*;

use super::layout::Mode;

/// What the service manager reports for the runner.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "camelCase")]
pub enum ServiceState {
    Running,
    Stopped,
    /// OpenRC `crashed` / systemd `failed`: it died and was not restarted.
    Crashed,
    /// launchd has no job by this label loaded.
    NotLoaded,
    Unknown,
}

/// Gitea's view of one runner.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "camelCase")]
pub struct GiteaRunnerView {
    pub id: i64,
    pub name: String,
    /// Gitea's status string (`offline`, `idle`, `active`, ...).
    pub status: String,
    pub online: bool,
    pub busy: bool,
    pub disabled: bool,
    /// Label names (the `runs-on` keys).
    pub labels: Vec<String>,
}

impl GiteaRunnerView {
    /// Gitea reports `offline` once a runner has not polled for about a minute;
    /// every other status means it is polling.
    pub fn is_online_status(status: &str) -> bool {
        !status.is_empty() && !status.eq_ignore_ascii_case("offline")
    }
}

/// A job Gitea is holding for a runner.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "camelCase")]
pub struct WaitingJob {
    pub id: i64,
    pub labels: Vec<String>,
    pub waited_secs: i64,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "camelCase")]
pub struct ActiveJob {
    pub id: i64,
    pub runner_id: i64,
    pub run_id: i64,
    pub run_attempt: i64,
    pub name: String,
    pub running_secs: i64,
}

/// A `<workdir_parent>/<hash>` job directory and what sccache-guard's rustc
/// wrapper left in its `tmp`: `sccache-wrap.job` (`<run_id>[:<attempt>]`) and the
/// `sccache-wrap.alive` heartbeat it touches while compiles make progress.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "camelCase")]
pub struct JobDir {
    pub dir: PathBuf,
    pub run_id: Option<i64>,
    pub run_attempt: Option<i64>,
    pub heartbeat_age_secs: Option<i64>,
}

impl JobDir {
    /// A bare run id matches only attempt 1.
    pub fn is_for(&self, job: &ActiveJob) -> bool {
        self.run_id == Some(job.run_id)
            && match self.run_attempt {
                Some(a) => a == job.run_attempt,
                None => job.run_attempt == 1,
            }
    }
}

/// What Gitea said about this runner.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum GiteaSide {
    Found(GiteaRunnerView),
    /// Gitea answered and has no runner with this id/name.
    Missing,
    /// Gitea could not be asked (unreachable, or the token lacks admin scope).
    Unavailable(String),
}

/// launchd scheduling class: what the plist asks for, and what the loaded job
/// actually runs with. They differ until the job is booted out and back in.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct LaunchdPriority {
    pub plist_process_type: Option<String>,
    pub loaded_spawn_type: Option<String>,
}

/// Everything health classification looks at.
#[derive(Debug, Clone)]
pub struct Observation {
    pub service: ServiceState,
    pub mode: Option<Mode>,
    pub capacity: Option<u32>,
    pub launchd: Option<LaunchdPriority>,
    pub gitea: GiteaSide,
    pub waiting_jobs: Vec<WaitingJob>,
    /// Newest "failed to fetch task" log line, as evidence.
    pub last_fetch_error: Option<String>,
    pub running_jobs: Vec<ActiveJob>,
    pub job_dirs: Vec<JobDir>,
    /// The on-disk config.yaml differs from what this plugin renders.
    pub config_drift: bool,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "camelCase")]
pub enum FindingKind {
    ServiceDown,
    /// Process running, Gitea says offline: the fetch loop is dead.
    GiteaOffline,
    /// Gitea says online and idle while a job it can run sits waiting.
    Starved,
    /// launchd plist has no `ProcessType=Interactive`.
    ThrottledPriority,
    /// Plist is right but the loaded job still runs at the old class.
    PriorityNotApplied,
    /// Host executor configured with capacity > 1.
    HostCapacityUnsafe,
    /// Local registration exists but Gitea no longer knows the runner.
    NotRegistered,
    Disabled,
    GiteaUnavailable,
    /// Host job whose sccache heartbeat stopped: typically a compile blocked
    /// on a dead sccache storage connection.
    JobStalled,
    ConfigDrift,
}

/// What fixes a finding.
#[derive(
    Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize, JsonSchema,
)]
#[serde(rename_all = "camelCase")]
pub enum Remedy {
    /// Bring a stopped/crashed service back up.
    Start,
    Restart,
    /// Unload and reload the service definition (launchd re-reads the plist).
    Reload,
    /// Re-render the service unit, then reload.
    RewriteUnit,
    /// Re-render config.yaml, then restart.
    RewriteConfig,
    /// Create the job's sccache bypass flag so its rustc wrapper stops
    /// waiting on sccache and compiles uncached.
    BypassSccache,
    /// Needs an operator: re-register, re-enable, or fix credentials.
    Manual,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "camelCase")]
pub struct Finding {
    pub kind: FindingKind,
    pub detail: String,
    pub remedy: Remedy,
    /// For [`Remedy::BypassSccache`]: the flag file to create.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub bypass_flag: Option<PathBuf>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "camelCase")]
pub enum HealthStatus {
    Healthy,
    /// Working, but misconfigured in a way that costs throughput or safety.
    Degraded,
    /// Not taking work.
    Down,
    /// Could not be judged.
    Unknown,
}

/// Default for how long a matching job may wait on an idle online runner
/// before the runner counts as starved.
pub const DEFAULT_STALL_AFTER_SECS: i64 = 600;

/// How long a host job's sccache heartbeat may be silent before the job
/// counts as stalled.
pub const JOB_QUIET_AFTER_SECS: i64 = 600;

pub const SCCACHE_BYPASS_FLAG: &str = "sccache-bypass";

fn finding(kind: FindingKind, remedy: Remedy, detail: impl Into<String>) -> Finding {
    Finding {
        kind,
        detail: detail.into(),
        remedy,
        bypass_flag: None,
    }
}

fn stalled_job(obs: &Observation) -> Option<Finding> {
    let manual = |detail: String| Some(finding(FindingKind::JobStalled, Remedy::Manual, detail));
    let old: Vec<&ActiveJob> = obs
        .running_jobs
        .iter()
        .filter(|j| j.running_secs >= JOB_QUIET_AFTER_SECS)
        .collect();
    let job = match (old.as_slice(), obs.running_jobs.len()) {
        ([], _) => return None,
        ([job], 1) => *job,
        _ => {
            return manual(format!(
                "{} jobs are in progress on this host runner; the stalled one cannot be told apart",
                obs.running_jobs.len()
            ));
        }
    };
    let dirs: Vec<&JobDir> = obs.job_dirs.iter().filter(|d| d.is_for(job)).collect();
    let base = format!(
        "job #{} ('{}', run {} attempt {}) has run {}s",
        job.id, job.name, job.run_id, job.run_attempt, job.running_secs
    );
    let [dir] = dirs.as_slice() else {
        return manual(format!(
            "{base}; {} job directories name run {}:{} in tmp/sccache-wrap.job, so its sccache state cannot be read",
            dirs.len(),
            job.run_id,
            job.run_attempt
        ));
    };
    let Some(quiet) = dir
        .heartbeat_age_secs
        .filter(|age| *age <= job.running_secs)
    else {
        return manual(format!(
            "{base} with no sccache heartbeat since it started in {}; a stall cannot be judged",
            dir.dir.display()
        ));
    };
    if quiet < JOB_QUIET_AFTER_SECS {
        return None;
    }
    let base = format!("{base}; its sccache heartbeat has been silent {quiet}s");
    if obs.capacity != Some(1) {
        return manual(format!(
            "{base}; capacity is {:?}, not 1, so the job directory is not known to be this job's alone",
            obs.capacity
        ));
    }
    Some(Finding {
        bypass_flag: Some(dir.dir.join("tmp").join(SCCACHE_BYPASS_FLAG)),
        ..finding(
            FindingKind::JobStalled,
            Remedy::BypassSccache,
            format!("{base}; the sccache bypass flag makes its rustc wrapper compile uncached"),
        )
    })
}

fn job_fits(job: &WaitingJob, runner_labels: &[String]) -> bool {
    !job.labels.is_empty() && job.labels.iter().all(|l| runner_labels.contains(l))
}

/// Classify one runner.
pub fn classify(obs: &Observation, stall_after_secs: i64) -> (HealthStatus, Vec<Finding>) {
    let mut findings = Vec::new();
    let running = obs.service == ServiceState::Running;

    match obs.service {
        ServiceState::Running | ServiceState::Unknown => {}
        state => findings.push(finding(
            FindingKind::ServiceDown,
            Remedy::Start,
            format!("service is {state:?}"),
        )),
    }

    let evidence = obs
        .last_fetch_error
        .as_deref()
        .map(|l| format!("; last fetch error: {l}"))
        .unwrap_or_default();

    match &obs.gitea {
        GiteaSide::Found(g) => {
            if g.disabled {
                findings.push(finding(
                    FindingKind::Disabled,
                    Remedy::Manual,
                    "runner is disabled in Gitea",
                ));
            }
            if running && !g.online {
                findings.push(finding(
                    FindingKind::GiteaOffline,
                    Remedy::Restart,
                    format!(
                        "process is running but Gitea reports '{}' — it has stopped polling for tasks{evidence}",
                        g.status
                    ),
                ));
            }
            if running && g.online && !g.busy && !g.disabled {
                let starved: Vec<&WaitingJob> = obs
                    .waiting_jobs
                    .iter()
                    .filter(|j| j.waited_secs >= stall_after_secs && job_fits(j, &g.labels))
                    .collect();
                if let Some(oldest) = starved.iter().max_by_key(|j| j.waited_secs) {
                    findings.push(finding(
                        FindingKind::Starved,
                        Remedy::Restart,
                        format!(
                            "online and idle while {} matching job(s) wait; oldest #{} waiting {}s{evidence}",
                            starved.len(),
                            oldest.id,
                            oldest.waited_secs
                        ),
                    ));
                }
            }
        }
        GiteaSide::Missing => findings.push(finding(
            FindingKind::NotRegistered,
            Remedy::Manual,
            "Gitea has no runner matching the local registration; reinstall to re-register",
        )),
        GiteaSide::Unavailable(why) => findings.push(finding(
            FindingKind::GiteaUnavailable,
            Remedy::Manual,
            format!("could not read Gitea's runner list: {why}"),
        )),
    }

    if let Some(ld) = &obs.launchd {
        let interactive = |s: &str| s.to_ascii_lowercase().contains("interactive");
        match ld.plist_process_type.as_deref() {
            Some(pt) if interactive(pt) => {
                if let Some(spawn) = ld.loaded_spawn_type.as_deref()
                    && !interactive(spawn)
                {
                    findings.push(finding(
                        FindingKind::PriorityNotApplied,
                        Remedy::Reload,
                        format!(
                            "plist sets ProcessType=Interactive but the loaded job runs as '{spawn}'; launchd only re-reads it on bootout + bootstrap"
                        ),
                    ));
                }
            }
            other => findings.push(finding(
                FindingKind::ThrottledPriority,
                Remedy::RewriteUnit,
                format!(
                    "plist ProcessType is {}; launchd throttles it to background priority (30-minute builds measured on mint)",
                    other.unwrap_or("unset")
                ),
            )),
        }
    }

    if obs.mode == Some(Mode::Host)
        && let Some(cap) = obs.capacity
        && cap > 1
    {
        findings.push(finding(
            FindingKind::HostCapacityUnsafe,
            Remedy::RewriteConfig,
            format!(
                "host executor with capacity {cap}: concurrent jobs share one work tree and corrupt each other's builds"
            ),
        ));
    }

    if running
        && obs.mode == Some(Mode::Host)
        && let Some(f) = stalled_job(obs)
    {
        findings.push(f);
    }

    if obs.config_drift {
        findings.push(finding(
            FindingKind::ConfigDrift,
            Remedy::RewriteConfig,
            "config.yaml differs from the managed render",
        ));
    }

    let has = |k: FindingKind| findings.iter().any(|f| f.kind == k);
    let status = if has(FindingKind::ServiceDown)
        || has(FindingKind::GiteaOffline)
        || has(FindingKind::Starved)
        || has(FindingKind::NotRegistered)
        || has(FindingKind::Disabled)
    {
        HealthStatus::Down
    } else if has(FindingKind::GiteaUnavailable) {
        HealthStatus::Unknown
    } else if findings.is_empty() {
        HealthStatus::Healthy
    } else {
        HealthStatus::Degraded
    };
    (status, findings)
}

/// The executor mode act_runner will use for these label specs. Any label
/// that runs on the host (`name:host`, or a bare `name`, which act_runner
/// treats as host) puts jobs in the shared host work tree, so one such label
/// makes the whole runner a host executor for capacity purposes.
pub fn mode_from_labels(labels: &[String]) -> Option<Mode> {
    if labels.is_empty() {
        return None;
    }
    let host = labels
        .iter()
        .any(|l| matches!(l.split(':').nth(1), None | Some("host")));
    Some(if host { Mode::Host } else { Mode::Docker })
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::path::Path;

    fn gitea(status: &str, busy: bool) -> GiteaSide {
        GiteaSide::Found(GiteaRunnerView {
            id: 3,
            name: "mint".into(),
            status: status.into(),
            online: GiteaRunnerView::is_online_status(status),
            busy,
            disabled: false,
            labels: vec!["macos".into(), "arm64".into(), "self-hosted".into()],
        })
    }

    fn obs(service: ServiceState, g: GiteaSide) -> Observation {
        Observation {
            service,
            mode: Some(Mode::Host),
            capacity: Some(1),
            launchd: Some(LaunchdPriority {
                plist_process_type: Some("Interactive".into()),
                loaded_spawn_type: Some("interactive (4)".into()),
            }),
            gitea: g,
            waiting_jobs: vec![],
            last_fetch_error: None,
            running_jobs: vec![],
            job_dirs: vec![],
            config_drift: false,
        }
    }

    fn job(run_id: i64, running: i64) -> ActiveJob {
        ActiveJob {
            id: 9,
            runner_id: 3,
            run_id,
            run_attempt: 1,
            name: "build".into(),
            running_secs: running,
        }
    }

    fn dir(name: &str, run_id: Option<i64>, age: Option<i64>) -> JobDir {
        JobDir {
            dir: PathBuf::from(format!("/w/{name}")),
            run_id,
            run_attempt: None,
            heartbeat_age_secs: age,
        }
    }

    fn stalled(jobs: Vec<ActiveJob>, dirs: Vec<JobDir>) -> Observation {
        let mut o = obs(ServiceState::Running, gitea("active", true));
        o.running_jobs = jobs;
        o.job_dirs = dirs;
        o
    }

    fn kinds(f: &[Finding]) -> Vec<FindingKind> {
        f.iter().map(|f| f.kind).collect()
    }

    #[test]
    fn healthy_runner_has_no_findings() {
        let (s, f) = classify(&obs(ServiceState::Running, gitea("idle", false)), 600);
        assert_eq!(s, HealthStatus::Healthy);
        assert!(f.is_empty(), "{f:?}");
    }

    #[test]
    fn running_process_that_gitea_sees_offline_is_down_and_restarted() {
        let mut o = obs(ServiceState::Running, gitea("offline", false));
        o.last_fetch_error = Some("connection reset by peer".into());
        let (s, f) = classify(&o, 600);
        assert_eq!(s, HealthStatus::Down);
        assert_eq!(kinds(&f), vec![FindingKind::GiteaOffline]);
        assert_eq!(f[0].remedy, Remedy::Restart);
        assert!(f[0].detail.contains("connection reset by peer"));
    }

    #[test]
    fn stopped_service_reports_down_once_not_also_offline() {
        let (s, f) = classify(&obs(ServiceState::Crashed, gitea("offline", false)), 600);
        assert_eq!(s, HealthStatus::Down);
        assert_eq!(kinds(&f), vec![FindingKind::ServiceDown]);
        assert_eq!(f[0].remedy, Remedy::Start);
    }

    #[test]
    fn idle_online_runner_with_an_old_matching_job_is_starved() {
        let mut o = obs(ServiceState::Running, gitea("idle", false));
        o.waiting_jobs = vec![
            WaitingJob {
                id: 1,
                labels: vec!["ubuntu-latest".into()],
                waited_secs: 9_000,
            },
            WaitingJob {
                id: 2,
                labels: vec!["macos".into()],
                waited_secs: 30,
            },
            WaitingJob {
                id: 3,
                labels: vec!["macos".into(), "arm64".into()],
                waited_secs: 21_600,
            },
        ];
        let (s, f) = classify(&o, 600);
        assert_eq!(s, HealthStatus::Down);
        assert_eq!(kinds(&f), vec![FindingKind::Starved]);
        assert!(f[0].detail.contains("#3"), "{}", f[0].detail);
    }

    #[test]
    fn busy_runner_is_not_starved_by_a_queue() {
        let mut o = obs(ServiceState::Running, gitea("active", true));
        o.waiting_jobs = vec![WaitingJob {
            id: 1,
            labels: vec!["macos".into()],
            waited_secs: 9_000,
        }];
        assert_eq!(classify(&o, 600).0, HealthStatus::Healthy);
    }

    #[test]
    fn missing_process_type_is_throttled() {
        let mut o = obs(ServiceState::Running, gitea("idle", false));
        o.launchd = Some(LaunchdPriority {
            plist_process_type: None,
            loaded_spawn_type: Some("daemon (3)".into()),
        });
        let (s, f) = classify(&o, 600);
        assert_eq!(s, HealthStatus::Degraded);
        assert_eq!(kinds(&f), vec![FindingKind::ThrottledPriority]);
        assert_eq!(f[0].remedy, Remedy::RewriteUnit);
    }

    #[test]
    fn interactive_plist_not_yet_reloaded_is_flagged() {
        // mint, 2026-10-03: plist fixed with plutil, job never rebootstrapped.
        let mut o = obs(ServiceState::Running, gitea("idle", false));
        o.launchd = Some(LaunchdPriority {
            plist_process_type: Some("Interactive".into()),
            loaded_spawn_type: Some("daemon (3)".into()),
        });
        let (s, f) = classify(&o, 600);
        assert_eq!(s, HealthStatus::Degraded);
        assert_eq!(kinds(&f), vec![FindingKind::PriorityNotApplied]);
        assert_eq!(f[0].remedy, Remedy::Reload);
    }

    #[test]
    fn host_capacity_above_one_is_flagged() {
        let mut o = obs(ServiceState::Running, gitea("idle", false));
        o.capacity = Some(3);
        let (s, f) = classify(&o, 600);
        assert_eq!(s, HealthStatus::Degraded);
        assert_eq!(kinds(&f), vec![FindingKind::HostCapacityUnsafe]);
        o.mode = Some(Mode::Docker);
        assert_eq!(classify(&o, 600).0, HealthStatus::Healthy);
    }

    #[test]
    fn gitea_unreachable_is_unknown_not_healthy() {
        let (s, f) = classify(
            &obs(ServiceState::Running, GiteaSide::Unavailable("403".into())),
            600,
        );
        assert_eq!(s, HealthStatus::Unknown);
        assert_eq!(kinds(&f), vec![FindingKind::GiteaUnavailable]);
    }

    #[test]
    fn deleted_registration_is_down_and_manual() {
        let (s, f) = classify(&obs(ServiceState::Running, GiteaSide::Missing), 600);
        assert_eq!(s, HealthStatus::Down);
        assert_eq!(f[0].remedy, Remedy::Manual);
    }

    #[test]
    fn silent_heartbeat_is_stalled_and_repaired_by_the_bypass_flag() {
        let o = stalled(
            vec![job(41, 1_200)],
            vec![
                dir("other", Some(7), Some(5)),
                dir("abc", Some(41), Some(900)),
            ],
        );
        let (s, f) = classify(&o, 600);
        assert_eq!(s, HealthStatus::Degraded);
        assert_eq!(kinds(&f), vec![FindingKind::JobStalled]);
        assert_eq!(f[0].remedy, Remedy::BypassSccache);
        assert_eq!(
            f[0].bypass_flag.as_deref(),
            Some(Path::new("/w/abc/tmp/sccache-bypass"))
        );
    }

    #[test]
    fn live_heartbeat_young_jobs_and_docker_runners_are_not_stalled() {
        for o in [
            stalled(vec![job(41, 1_200)], vec![dir("abc", Some(41), Some(60))]),
            stalled(vec![job(41, 300)], vec![dir("abc", Some(41), Some(900))]),
            stalled(vec![], vec![dir("abc", Some(41), Some(900))]),
        ] {
            assert_eq!(classify(&o, 600).1, vec![]);
        }
        let mut o = stalled(vec![job(41, 1_200)], vec![dir("abc", Some(41), Some(900))]);
        o.mode = Some(Mode::Docker);
        assert_eq!(classify(&o, 600).1, vec![]);
    }

    #[test]
    fn unprovable_stalls_are_report_only() {
        let mut cap2 = stalled(vec![job(41, 1_200)], vec![dir("abc", Some(41), Some(900))]);
        cap2.capacity = Some(2);
        for (o, why) in [
            (
                stalled(vec![job(41, 1_200)], vec![dir("abc", Some(41), None)]),
                "no sccache heartbeat",
            ),
            (
                stalled(vec![job(41, 1_200)], vec![dir("abc", Some(7), Some(900))]),
                "0 job directories",
            ),
            (
                stalled(
                    vec![job(41, 1_200)],
                    vec![dir("a", Some(41), Some(900)), dir("b", Some(41), Some(900))],
                ),
                "2 job directories",
            ),
            (
                stalled(
                    vec![job(41, 1_200), job(42, 30)],
                    vec![dir("abc", Some(41), Some(900))],
                ),
                "2 jobs are in progress",
            ),
            (cap2, "not 1"),
        ] {
            let (_, f) = classify(&o, 600);
            assert_eq!(kinds(&f).last(), Some(&FindingKind::JobStalled), "{why}");
            let f = f.last().unwrap();
            assert_eq!(f.remedy, Remedy::Manual, "{why}");
            assert_eq!(f.bypass_flag, None);
            assert!(f.detail.contains(why), "{}", f.detail);
        }
    }

    #[test]
    fn job_dirs_match_on_attempt_and_heartbeats_older_than_the_job_do_not_count() {
        let mut retry = job(41, 1_200);
        retry.run_attempt = 2;
        let mut stale = dir("prev", Some(41), Some(900));
        stale.run_attempt = Some(1);
        let mut current = dir("cur", Some(41), Some(900));
        current.run_attempt = Some(2);
        let (_, f) = classify(
            &stalled(vec![retry.clone()], vec![stale.clone(), current]),
            600,
        );
        assert_eq!(
            f[0].bypass_flag.as_deref(),
            Some(Path::new("/w/cur/tmp/sccache-bypass"))
        );
        let bare = dir("bare", Some(41), Some(900));
        let (_, f) = classify(
            &stalled(vec![retry.clone()], vec![stale, bare.clone()]),
            600,
        );
        assert_eq!(f[0].remedy, Remedy::Manual);
        assert!(f[0].detail.contains("0 job directories"), "{}", f[0].detail);
        assert!(bare.is_for(&job(41, 1)));

        let (_, f) = classify(
            &stalled(vec![job(41, 700)], vec![dir("abc", Some(41), Some(900))]),
            600,
        );
        assert_eq!(f[0].remedy, Remedy::Manual);
        assert!(
            f[0].detail
                .contains("no sccache heartbeat since it started"),
            "{}",
            f[0].detail
        );
    }

    #[test]
    fn config_drift_with_a_running_job_is_still_reported() {
        let mut o = stalled(vec![job(41, 30)], vec![]);
        o.config_drift = true;
        let (_, f) = classify(&o, 600);
        assert_eq!(kinds(&f), vec![FindingKind::ConfigDrift]);
    }

    #[test]
    fn config_drift_rewrites_the_config() {
        let mut o = obs(ServiceState::Running, gitea("idle", false));
        o.config_drift = true;
        let (s, f) = classify(&o, 600);
        assert_eq!(s, HealthStatus::Degraded);
        assert_eq!(kinds(&f), vec![FindingKind::ConfigDrift]);
        assert_eq!(f[0].remedy, Remedy::RewriteConfig);
    }

    #[test]
    fn mode_is_inferred_from_label_schemes() {
        assert_eq!(
            mode_from_labels(&["macos:host".into(), "arm64:host".into()]),
            Some(Mode::Host)
        );
        assert_eq!(
            mode_from_labels(&["ubuntu-latest:docker://node:20".into()]),
            Some(Mode::Docker)
        );
        assert_eq!(mode_from_labels(&["bare".into()]), Some(Mode::Host));
        assert_eq!(
            mode_from_labels(&[
                "ubuntu-latest:docker://node:20".into(),
                "sneaky:host".into()
            ]),
            Some(Mode::Host)
        );
        assert_eq!(mode_from_labels(&[]), None);
    }
}
