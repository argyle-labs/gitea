//! `gitea.runner.*` verbs.
//!
//! Every verb acts on the orca system it runs on; a runner on another system
//! is managed by the gitea plugin on that system.
//!
//! Mutating verbs set `core_planned = false` and own their `dry_run` opt-in,
//! because the central gate can only return a generic plan while these verbs
//! can say exactly which files, commands and API calls they would run.
//! Opting out of the central gate also opts out of the role check orca runs
//! inside it, so [`require_caller_admin`] replaces it: the call, dry run
//! included, is refused unless it carries an admin caller identity. With
//! `dry_run: true` a verb returns its `ExecutionPlan` and touches nothing.

use plugin_toolkit::contract::CallerIdentity;
use plugin_toolkit::contract::plan::ExecutionPlan;
use plugin_toolkit::prelude::*;

use super::api;
use super::exec::{Executor, StepOutcome};
use super::health::{
    self, ActiveJob, DEFAULT_STALL_AFTER_SECS, Finding, GiteaRunnerView, GiteaSide, HealthStatus,
    LaunchdPriority, Observation, WaitingJob, mode_from_labels,
};
use super::host::{
    self, ETC_GROUP, ETC_PASSWD, LocalHost, LocalInstall, lookup_group, lookup_user, read_local_db,
    user_in_group,
};
use super::layout::{self, Init, Layout, Mode};
use super::plan::{self, Rerender, RunnerState, Scope, Step};
use super::release::{self, DEFAULT_VERSION, Source};
use super::render;
use crate::Config;

/// A dry-run plan, or the record of what was applied.
#[derive(Debug, Clone, Serialize, Deserialize, JsonSchema)]
#[serde(untagged)]
pub enum RunnerChange {
    Plan(ExecutionPlan),
    Applied(AppliedChange),
}

#[derive(Debug, Clone, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "camelCase")]
pub struct AppliedChange {
    /// Always `false`: changes were applied.
    pub dry_run: bool,
    pub tool: String,
    pub runner: String,
    pub summary: String,
    pub steps: Vec<StepOutcome>,
    /// For `heal`: the findings that drove the steps.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub findings: Vec<Finding>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub notes: Vec<String>,
}

fn default_install_version() -> String {
    DEFAULT_VERSION.to_string()
}
fn default_scope() -> String {
    "instance".to_string()
}

/// A dry run needs admin too: the plan reveals paths, accounts and tokens' scopes.
fn guard(tool: &str, ctx: &ToolCtx) -> Result<()> {
    require_admin(tool, ctx).map(drop)
}

async fn gitea_config(endpoint: &str) -> Result<Config> {
    crate::tools::resolve_config(endpoint).await
}

fn release_target() -> Result<&'static str> {
    layout::release_target().ok_or_else(|| {
        anyhow!(
            "no runner release for {}-{}",
            std::env::consts::OS,
            std::env::consts::ARCH
        )
    })
}

fn default_mode(init: Init) -> Mode {
    match init {
        Init::Launchd => Mode::Host,
        Init::Systemd | Init::Openrc => Mode::Docker,
    }
}

fn cores() -> u32 {
    std::thread::available_parallelism()
        .map(|n| n.get() as u32)
        .unwrap_or(1)
}

/// `MemTotal` of a `/proc/meminfo`, in bytes.
pub fn parse_meminfo_total(meminfo: &str) -> Option<u64> {
    let kib = meminfo
        .lines()
        .find_map(|l| l.strip_prefix("MemTotal:"))?
        .trim()
        .strip_suffix("kB")?
        .trim()
        .parse::<u64>()
        .ok()?;
    Some(kib * 1024)
}

/// Physical memory of this system, `None` when it cannot be read. Inside an
/// LXC, lxcfs makes `/proc/meminfo` report the container's limit.
#[cfg(target_os = "linux")]
fn host_memory_bytes() -> Option<u64> {
    parse_meminfo_total(&std::fs::read_to_string("/proc/meminfo").ok()?)
}

#[cfg(target_os = "macos")]
fn host_memory_bytes() -> Option<u64> {
    let mut bytes: u64 = 0;
    let mut len = std::mem::size_of::<u64>();
    // SAFETY: `hw.memsize` is a u64; `bytes`/`len` describe a buffer of that size.
    let rc = unsafe {
        libc::sysctlbyname(
            c"hw.memsize".as_ptr(),
            (&mut bytes as *mut u64).cast(),
            &mut len,
            std::ptr::null_mut(),
            0,
        )
    };
    (rc == 0).then_some(bytes)
}

#[cfg(not(any(target_os = "linux", target_os = "macos")))]
fn host_memory_bytes() -> Option<u64> {
    None
}

/// Refuse a capacity whose concurrent jobs would need more memory than the
/// system has. Unknown memory is a note, not a refusal.
pub fn check_job_memory(
    capacity: u32,
    job_memory_mib: Option<u64>,
    total_bytes: Option<u64>,
) -> Result<Option<String>> {
    let Some(job) = job_memory_mib else {
        return Ok(None);
    };
    // Saturating: an overflowing request exceeds any real total and is refused.
    let need = u64::from(capacity)
        .saturating_mul(job)
        .saturating_mul(1024 * 1024);
    match total_bytes {
        None => Ok(Some(format!(
            "system memory could not be read; capacity {capacity} x {job} MiB per job is unchecked"
        ))),
        Some(total) if need > total => bail!(
            "capacity {capacity} x {job} MiB per job needs {} MiB; this system has {} MiB; lower --capacity",
            need / (1024 * 1024),
            total / (1024 * 1024)
        ),
        Some(_) => Ok(None),
    }
}

/// `scheme://host[:port]`, lowercased, of an http(s) URL without userinfo.
pub fn origin(url: &str) -> Option<String> {
    let (scheme, rest) = url.trim().split_once("://")?;
    let scheme = scheme.to_ascii_lowercase();
    if scheme != "http" && scheme != "https" {
        return None;
    }
    let authority = rest.split(['/', '?', '#']).next()?;
    if authority.is_empty() || authority.contains('@') {
        return None;
    }
    Some(format!("{scheme}://{}", authority.to_ascii_lowercase()))
}

pub fn is_private_host(authority: &str) -> bool {
    let host = match authority.strip_prefix('[') {
        Some(rest) => rest.split(']').next().unwrap_or(""),
        None => authority.rsplit_once(':').map_or(authority, |(h, _)| h),
    };
    match host.parse::<std::net::IpAddr>() {
        Ok(std::net::IpAddr::V4(ip)) => {
            let [a, b, ..] = ip.octets();
            ip.is_loopback() || ip.is_private() || (a == 100 && (64..128).contains(&b))
        }
        Ok(std::net::IpAddr::V6(ip)) => ip.is_loopback(),
        Err(_) => false,
    }
}

/// Check the URL a runner will dial. It must be one of the endpoint's own
/// origins (so a caller cannot point the runner, and the registration token,
/// at an arbitrary server), and https unless plain http was allowed for this
/// install and the origin is a private or loopback address.
pub fn check_instance_url(
    url: &str,
    endpoint_origins: &[String],
    allow_plaintext_origin: bool,
) -> Result<String> {
    let o = origin(url).ok_or_else(|| anyhow!("instance_url '{url}' is not an http(s) URL"))?;
    if !endpoint_origins.contains(&o) {
        bail!(
            "instance_url origin {o} is not one of the endpoint's routes [{}]",
            endpoint_origins.join(", ")
        );
    }
    if let Some(authority) = o.strip_prefix("http://") {
        if !allow_plaintext_origin {
            bail!("instance_url {o} is plain http; pass allow_plaintext_origin to permit it");
        }
        if !is_private_host(authority) {
            bail!(
                "instance_url {o} is plain http on a non-private address; allow_plaintext_origin \
                 covers only RFC1918, 100.64.0.0/10 and loopback IPs"
            );
        }
    }
    Ok(url.trim().trim_end_matches('/').to_string())
}

fn runner_locks(host: &LocalHost, names: &[&str], execute: bool) -> Result<Vec<std::fs::File>> {
    if !execute {
        return Ok(Vec::new());
    }
    let mut names = names.to_vec();
    names.sort_unstable();
    names.dedup();
    names.into_iter().map(|n| host.lock_runner(n)).collect()
}

fn change_list(steps: &[Step]) -> String {
    steps
        .iter()
        .map(|s| {
            let c = s.to_change();
            format!("{} {}", c.action, c.target)
        })
        .collect::<Vec<_>>()
        .join("; ")
}

/// Return the plan, or run it and report. A failed step is an error that
/// names the step and what already ran: a partial apply must never read as
/// success.
#[allow(clippy::too_many_arguments)]
async fn plan_or_apply<A: Serialize>(
    tool: &str,
    args: &A,
    execute: bool,
    caller: Option<&CallerIdentity>,
    runner: &str,
    summary: String,
    steps: Vec<Step>,
    rollback: Option<plan::Rollback>,
    locks: Vec<std::fs::File>,
    exec: Executor<'_>,
    findings: Vec<Finding>,
    mut notes: Vec<String>,
) -> Result<RunnerChange> {
    let blocker = exec.host.write_blocker(&plan::touched_paths(&steps));
    if !execute {
        let inputs = plugin_toolkit::serde_json::to_value(args)?;
        let mut summary = summary;
        for n in notes.iter().chain(blocker.iter()) {
            summary.push_str("; ");
            summary.push_str(n);
        }
        if steps.is_empty() {
            summary.push_str("; nothing to change");
        }
        if let Some(rb) = &rollback {
            summary.push_str(&format!(
                "; on a failure from step {} to {}, roll back: [{}]",
                rb.armed.start() + 1,
                rb.armed.end() + 1,
                change_list(&rb.steps)
            ));
        }
        let changes = steps.iter().map(Step::to_change).collect();
        return Ok(RunnerChange::Plan(
            ExecutionPlan::generic(tool, inputs.into()).detailed(summary, changes),
        ));
    }
    require_caller_admin(tool, caller)?;
    if let Some(why) = blocker {
        bail!("{tool}: refusing to execute: {why}");
    }
    if locks.is_empty() {
        bail!("{tool}: refusing to execute without holding the lock on runner '{runner}'");
    }
    let (outcomes, err) = exec.run(&steps).await;
    if let Some(e) = err {
        let done: Vec<String> = outcomes
            .iter()
            .filter(|o| o.ok)
            .map(|o| format!("{} {}", o.action, o.target))
            .collect();
        let failed = outcomes
            .last()
            .map(|o| format!("{} {}", o.action, o.target));
        let undo = match rollback.filter(|rb| rb.armed.contains(&(outcomes.len() - 1))) {
            None => String::new(),
            Some(rb) => match exec.run(&rb.steps).await {
                (undone, None) => format!(
                    ". Rolled back: [{}]",
                    undone
                        .iter()
                        .map(|o| format!("{} {}", o.action, o.target))
                        .collect::<Vec<_>>()
                        .join("; ")
                ),
                (undone, Some(re)) => format!(
                    ". ROLLBACK FAILED at `{}`: {re:#}; rolled back only: [{}]; not done: [{}]",
                    undone
                        .last()
                        .map(|o| format!("{} {}", o.action, o.target))
                        .unwrap_or_default(),
                    undone
                        .iter()
                        .filter(|o| o.ok)
                        .map(|o| format!("{} {}", o.action, o.target))
                        .collect::<Vec<_>>()
                        .join("; "),
                    change_list(&rb.steps[undone.len()..])
                ),
            },
        };
        bail!(
            "{tool} failed at `{}`: {e:#}. Already applied: [{}]{undo}",
            failed.unwrap_or_default(),
            done.join("; ")
        );
    }
    if steps.is_empty() {
        notes.push("nothing to change".to_string());
    }
    Ok(RunnerChange::Applied(AppliedChange {
        dry_run: false,
        tool: tool.to_string(),
        runner: runner.to_string(),
        summary,
        steps: outcomes,
        findings,
        notes,
    }))
}

// ═══════════════════════════════════════════════════════════════════════════
// gitea.runner.list
// ═══════════════════════════════════════════════════════════════════════════

#[derive(clap::Args, Serialize, Deserialize, JsonSchema)]
pub struct RunnerListArgs {
    /// Registered Gitea endpoint. Omit to list only this host's installs.
    #[arg(long)]
    #[serde(default)]
    pub endpoint: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "camelCase")]
pub struct RunnerCapacity {
    pub managed: Option<bool>,
    pub capacity: Option<u32>,
    pub labels: Vec<String>,
    pub container_options: Option<String>,
    pub gitea_id: Option<i64>,
    pub gitea_name: Option<String>,
}

pub fn capacity_of(
    local: Option<&LocalInstall>,
    gitea: Option<&GiteaRunnerView>,
) -> RunnerCapacity {
    let local_labels = local
        .map(|l| render::label_names(&l.labels))
        .unwrap_or_default();
    RunnerCapacity {
        managed: local.map(|l| l.managed),
        capacity: local.and_then(|l| l.capacity),
        labels: if local_labels.is_empty() {
            gitea.map(|g| g.labels.clone()).unwrap_or_default()
        } else {
            local_labels
        },
        container_options: local.and_then(|l| l.container_options.clone()),
        gitea_id: gitea.map(|g| g.id).or(local.and_then(|l| l.registered_id)),
        gitea_name: gitea.map(|g| g.name.clone()),
    }
}

#[derive(Debug, Clone, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "camelCase")]
pub struct RunnerView {
    pub name: String,
    #[serde(flatten)]
    pub summary: RunnerCapacity,
    /// Gitea's view (online, busy, labels). `None` when Gitea does not know it
    /// or was not asked.
    pub gitea: Option<GiteaRunnerView>,
    /// The install on THIS host. `None` for a runner that lives elsewhere.
    pub local: Option<LocalInstall>,
}

#[derive(Debug, Clone, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "camelCase")]
pub struct RunnerListOutput {
    pub runners: Vec<RunnerView>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub gitea_error: Option<String>,
    pub note: String,
}

fn join(locals: Vec<LocalInstall>, gitea: &[GiteaRunnerView]) -> Vec<RunnerView> {
    let mut claimed = vec![false; gitea.len()];
    let mut out: Vec<RunnerView> = locals
        .into_iter()
        .map(|l| {
            let idx = gitea
                .iter()
                .position(|g| Some(g.id) == l.registered_id)
                .or_else(|| gitea.iter().position(|g| g.name == l.name));
            if let Some(i) = idx {
                claimed[i] = true;
            }
            let g = idx.map(|i| gitea[i].clone());
            RunnerView {
                name: l.name.clone(),
                summary: capacity_of(Some(&l), g.as_ref()),
                gitea: g,
                local: Some(l),
            }
        })
        .collect();
    out.extend(
        gitea
            .iter()
            .zip(claimed)
            .filter(|(_, c)| !c)
            .map(|(g, _)| RunnerView {
                name: g.name.clone(),
                summary: capacity_of(None, Some(g)),
                gitea: Some(g.clone()),
                local: None,
            }),
    );
    out
}

#[orca_tool(
    id = "d52cc311-120a-75ff-bfee-b363471085a6",
    domain = "gitea",
    verb = "runner.list",
    role = "read",
    description = "Runners Gitea knows, joined with the installs on this host."
)]
pub async fn gitea_runner_list(args: RunnerListArgs, _ctx: &ToolCtx) -> Result<RunnerListOutput> {
    let host = LocalHost::current()?;
    let mut locals = Vec::new();
    for l in host.discover() {
        locals.push(host.inspect(&l).await);
    }
    let (gitea, gitea_error) = match &args.endpoint {
        Some(ep) => match async { api::list_runners(&gitea_config(ep).await?).await }.await {
            Ok(g) => (g, None),
            Err(e) => (Vec::new(), Some(format!("{e:#}"))),
        },
        None => (
            Vec::new(),
            Some("no endpoint given; Gitea was not asked".to_string()),
        ),
    };
    Ok(RunnerListOutput {
        runners: join(locals, &gitea),
        gitea_error,
        note: "`local` describes the system this call ran on; installs on other systems are \
               reported by the gitea plugin there"
            .to_string(),
    })
}

// ═══════════════════════════════════════════════════════════════════════════
// gitea.runner.health
// ═══════════════════════════════════════════════════════════════════════════

#[derive(clap::Args, Serialize, Deserialize, JsonSchema)]
pub struct RunnerHealthArgs {
    /// Registered Gitea endpoint.
    #[arg(long)]
    pub endpoint: String,
    /// Only this runner. Omit for every runner on this host.
    #[arg(long)]
    #[serde(default)]
    pub name: Option<String>,
    /// How long a matching job may wait on an idle runner before the runner
    /// counts as starved.
    #[arg(long)]
    #[serde(default)]
    pub stall_after_secs: Option<i64>,
}

#[derive(Debug, Clone, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "camelCase")]
pub struct RunnerHealth {
    pub name: String,
    #[serde(flatten)]
    pub summary: RunnerCapacity,
    pub status: HealthStatus,
    pub findings: Vec<Finding>,
    pub local: LocalInstall,
    pub gitea: Option<GiteaRunnerView>,
}

#[derive(Debug, Clone, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "camelCase")]
pub struct RunnerHealthOutput {
    pub runners: Vec<RunnerHealth>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub notes: Vec<String>,
}

/// Gitea's runner list and job queue, gathered once per call.
struct GiteaSnapshot {
    runners: std::result::Result<Vec<GiteaRunnerView>, String>,
    waiting: Vec<WaitingJob>,
    running: Vec<ActiveJob>,
    running_known: bool,
    notes: Vec<String>,
}

async fn gitea_snapshot(cfg: &Config) -> GiteaSnapshot {
    let runners = api::list_runners(cfg).await.map_err(|e| format!("{e:#}"));
    let mut notes = Vec::new();
    let waiting = match api::waiting_jobs(cfg).await {
        Ok(w) => w,
        Err(e) => {
            notes.push(format!("starvation check skipped: {e:#}"));
            Vec::new()
        }
    };
    let (running, running_known) = match api::running_jobs(cfg).await {
        Ok((r, complete)) => {
            if !complete {
                notes.push(format!(
                    "running-job list stopped at {} jobs; stalled-job checks may miss some",
                    r.len()
                ));
            }
            (r, true)
        }
        Err(e) => {
            notes.push(format!("stalled-job check skipped: {e:#}"));
            (Vec::new(), false)
        }
    };
    GiteaSnapshot {
        runners,
        waiting,
        running,
        running_known,
        notes,
    }
}

fn observe(local: &LocalInstall, snap: &GiteaSnapshot) -> (Observation, Option<GiteaRunnerView>) {
    let gitea = match &snap.runners {
        Err(e) => GiteaSide::Unavailable(e.clone()),
        Ok(list) => match local
            .registered_id
            .and_then(|id| list.iter().find(|g| g.id == id))
        {
            Some(g) => GiteaSide::Found(g.clone()),
            None => GiteaSide::Missing,
        },
    };
    let found = match &gitea {
        GiteaSide::Found(g) => Some(g.clone()),
        _ => None,
    };
    let obs = Observation {
        service: local.service_state,
        mode: local.mode,
        capacity: local.capacity,
        launchd: (local.init == Init::Launchd).then(|| LaunchdPriority {
            plist_process_type: local.process_type.clone(),
            loaded_spawn_type: local.loaded_spawn_type.clone(),
        }),
        gitea,
        waiting_jobs: snap.waiting.clone(),
        last_fetch_error: local.last_fetch_error.clone(),
        running_jobs: snap
            .running
            .iter()
            .filter(|j| local.registered_id == Some(j.runner_id))
            .cloned()
            .collect(),
        job_dirs: local.job_dirs.clone(),
        config_drift: false,
    };
    (obs, found)
}

/// Unknown counts as in progress: a wrong guess restarts the runner mid-job.
fn job_in_progress(obs: &Observation, running_known: bool) -> bool {
    !running_known
        || !obs.running_jobs.is_empty()
        || matches!(&obs.gitea, GiteaSide::Found(g) if g.busy)
}

fn managed_config(l: &Layout, local: &LocalInstall) -> Result<Option<String>> {
    if !l.managed {
        return Ok(None);
    }
    let mode = local.mode.unwrap_or_else(|| default_mode(l.init));
    let recorded = RunnerState::read(&l.state_file());
    let options = container_options(
        recorded
            .as_ref()
            .and_then(|r| r.container_options.as_deref()),
    )?;
    Ok(Some(render::render_config(&render::RunnerConfig {
        layout: l,
        mode,
        capacity: render::effective_capacity(mode, local.capacity, cores()).value,
        labels: &local.labels,
        container_options: options.as_deref(),
        force_pull: recorded.as_ref().is_some_and(|r| r.force_pull),
        fetch_timeout_secs: render::DEFAULT_FETCH_TIMEOUT_SECS,
        envs: &render::default_envs(mode, l),
    })))
}

fn config_drifted(on_disk: Option<&str>, rendered: Option<&str>) -> bool {
    rendered.is_some_and(|r| on_disk != Some(r))
}

#[orca_tool(
    id = "f708e0a7-c770-71c1-b674-5a2b31298420",
    domain = "gitea",
    verb = "runner.health",
    role = "read",
    description = "Classify each runner on this host: service state, Gitea liveness, task starvation, stalled host jobs, launchd priority, and host-executor capacity."
)]
pub async fn gitea_runner_health(
    args: RunnerHealthArgs,
    _ctx: &ToolCtx,
) -> Result<RunnerHealthOutput> {
    let host = LocalHost::current()?;
    let cfg = gitea_config(&args.endpoint).await?;
    let snap = gitea_snapshot(&cfg).await;
    let stall = args.stall_after_secs.unwrap_or(DEFAULT_STALL_AFTER_SECS);
    let mut runners = Vec::new();
    let mut drift_notes = Vec::new();
    for l in host.discover() {
        if args.name.as_deref().is_some_and(|n| n != l.name) {
            continue;
        }
        let local = host.inspect(&l).await;
        let (mut obs, gitea) = observe(&local, &snap);
        match managed_config(&l, &local) {
            Ok(rendered) => {
                obs.config_drift = config_drifted(
                    std::fs::read_to_string(&l.config).ok().as_deref(),
                    rendered.as_deref(),
                )
            }
            Err(e) => drift_notes.push(format!("{}: config drift check skipped: {e:#}", l.name)),
        }
        let (status, findings) = health::classify(&obs, stall);
        runners.push(RunnerHealth {
            name: l.name,
            summary: capacity_of(Some(&local), gitea.as_ref()),
            status,
            findings,
            local,
            gitea,
        });
    }
    let mut notes = snap.notes;
    notes.extend(drift_notes);
    if runners.is_empty() {
        notes.push(match &args.name {
            Some(n) => format!("no runner named '{n}' is installed on this host"),
            None => "no runners are installed on this host".to_string(),
        });
    }
    Ok(RunnerHealthOutput { runners, notes })
}

// ═══════════════════════════════════════════════════════════════════════════
// gitea.runner.install
// ═══════════════════════════════════════════════════════════════════════════

#[derive(clap::Args, Serialize, Deserialize, JsonSchema)]
pub struct RunnerInstallArgs {
    /// Registered Gitea endpoint the runner registers with.
    #[arg(long)]
    pub endpoint: String,
    /// Runner name in Gitea; also names its directory and service.
    #[arg(long)]
    pub name: String,
    /// Picks the default labels when none are given: `host` or `docker`.
    /// The executor mode itself follows the labels. Default: host on macOS,
    /// docker on Linux.
    #[arg(long)]
    #[serde(default)]
    pub mode: Option<String>,
    /// act_runner label spec (`name:host`, `name:docker://image`). Repeatable.
    #[arg(long = "label")]
    #[serde(default)]
    pub labels: Vec<String>,
    /// Concurrent jobs. Forced to 1 whenever any label runs on the host;
    /// docker-only runners default from the core count.
    #[arg(long)]
    #[serde(default)]
    pub capacity: Option<u32>,
    /// Peak memory one job needs, in MiB. Given, install refuses a capacity
    /// whose concurrent jobs would exceed this system's memory.
    #[arg(long)]
    #[serde(default)]
    pub job_memory_mib: Option<u64>,
    /// Runner release version; must be one this plugin pins a checksum for.
    #[arg(long, default_value = DEFAULT_VERSION)]
    #[serde(default = "default_install_version")]
    pub version: String,
    /// `instance`, `org:<org>` or `repo:<owner>/<repo>`.
    #[arg(long, default_value = "instance")]
    #[serde(default = "default_scope")]
    pub scope: String,
    /// Gitea URL the runner dials. Must be one of the endpoint's routes.
    /// Default: the endpoint's resolved address, as seen from this system.
    #[arg(long)]
    #[serde(default)]
    pub instance_url: Option<String>,
    /// launchd only: PATH for host-executor jobs.
    #[arg(long)]
    #[serde(default)]
    pub path_env: Option<String>,
    /// Allow host-executor labels on a runner that would run as root. Host
    /// jobs then run as root on this system.
    #[arg(long)]
    #[serde(default)]
    pub force_host_as_root: bool,
    /// Resource limits for job containers, e.g. "--cpus=8 --memory=8g". Only
    /// --cpus, --memory, --memory-swap, --pids-limit and --shm-size.
    #[arg(long)]
    #[serde(default)]
    pub container_options: Option<String>,
    /// Pull job images on every job.
    #[arg(long)]
    #[serde(default)]
    pub force_pull: bool,
    /// Permit a plain-http instance_url. Only private (RFC1918, 100.64.0.0/10)
    /// or loopback IP addresses qualify.
    #[arg(long)]
    #[serde(default)]
    pub allow_plaintext_origin: bool,
    /// Return the plan and change nothing. Omitted, applies.
    #[arg(long)]
    #[serde(default)]
    pub dry_run: bool,
}

fn container_options(given: Option<&str>) -> Result<Option<String>> {
    Ok(given
        .map(render::validate_container_options)
        .transpose()?
        .filter(|o| !o.is_empty()))
}

fn account_facts(l: &Layout, docker: bool) -> Result<plan::AccountFacts> {
    Ok(match &l.user {
        Some(u) => plan::AccountFacts {
            user_exists: lookup_user(u)?.is_some(),
            group_exists: lookup_group(u)?.is_some(),
            in_docker_group: docker && user_in_group(u, "docker")?,
        },
        None => plan::AccountFacts::default(),
    })
}

/// Host-executor jobs run as the service's account. Refuse that being root
/// unless explicitly forced.
pub fn check_host_as_root(mode: Mode, runs_as_root: bool, force: bool) -> Result<()> {
    if mode == Mode::Host && runs_as_root && !force {
        bail!(
            "host-executor labels would run CI jobs as root on this system; use docker labels, \
             run the orca daemon unprivileged, or pass force_host_as_root"
        );
    }
    Ok(())
}

/// The recorded account changes still in effect, judged by the local
/// `passwd` and `group` databases.
fn account_still_applied(
    user: Option<&str>,
    recorded: Option<&RunnerState>,
    passwd: &str,
    groups: &str,
) -> plan::AccountRecord {
    let record = plan::AccountRecord::from_state(recorded);
    match user {
        Some(u) => record.observed_locally(u, passwd, groups),
        None => record,
    }
}

/// `account_still_applied` against this host's `/etc/passwd` and `/etc/group`.
fn account_still_applied_here(
    user: Option<&str>,
    recorded: Option<&RunnerState>,
) -> Result<plan::AccountRecord> {
    if user.is_none() || plan::AccountRecord::from_state(recorded) == plan::AccountRecord::default()
    {
        return Ok(plan::AccountRecord::from_state(recorded));
    }
    Ok(account_still_applied(
        user,
        recorded,
        &read_local_db(std::path::Path::new(ETC_PASSWD))?,
        &read_local_db(std::path::Path::new(ETC_GROUP))?,
    ))
}

#[orca_tool(
    id = "cfebbe14-b14d-71ce-87e4-e0afbe51d149",
    domain = "gitea",
    verb = "runner.install",
    role = "admin",
    core_planned = false,
    dry_run_aware = true,
    description = "Install, register and supervise a Gitea Actions runner on this system."
)]
pub async fn gitea_runner_install(args: RunnerInstallArgs, ctx: &ToolCtx) -> Result<RunnerChange> {
    const TOOL: &str = "gitea.runner.install";
    guard(TOOL, ctx)?;
    layout::validate_name(&args.name)?;
    let options = container_options(args.container_options.as_deref())?;
    let host = LocalHost::current()?;
    let locks = runner_locks(&host, &[&args.name], !args.dry_run)?;
    if let Some(existing) = host.find(&args.name) {
        if existing.managed && !existing.config.exists() && !existing.runner_file.exists() {
            bail!(
                "runner '{}' has a partial install recorded at {} — uninstall it first",
                args.name,
                existing.state_file().display()
            );
        }
        bail!(
            "runner '{}' is already installed at {} — use gitea.runner.upgrade, or uninstall first",
            args.name,
            existing.dir.display()
        );
    }
    let target = release_target()?;
    let artifact = release::artifact(&Source::configured()?, &args.version, target)?;
    let label_mode = match &args.mode {
        Some(m) => m.parse()?,
        None => default_mode(host.init),
    };
    let labels = if args.labels.is_empty() {
        render::default_labels(label_mode, target)
    } else {
        args.labels.clone()
    };
    render::validate_labels(&labels)?;
    let mode = mode_from_labels(&labels).unwrap_or(label_mode);
    if mode == Mode::Docker && host.init == Init::Launchd {
        bail!("docker labels are not supported for launchd (macOS) runners; use host labels");
    }
    if host.init != Init::Launchd {
        layout::account_for(&args.name)?;
    }
    let l = Layout::managed(host.init, &args.name, &host.home);
    let runs_as_root = l.user.is_none() && host.is_root();
    check_host_as_root(mode, runs_as_root, args.force_host_as_root)?;

    let scope: Scope = args.scope.parse()?;
    let cfg = gitea_config(&args.endpoint).await?;
    let mut endpoint_origins: Vec<String> = crate::tools::endpoint_route_urls(&args.endpoint)?
        .iter()
        .filter_map(|u| origin(u))
        .collect();
    endpoint_origins.extend(origin(&cfg.base_url));
    let instance_url = check_instance_url(
        &args
            .instance_url
            .clone()
            .unwrap_or_else(|| api::instance_url(&cfg)),
        &endpoint_origins,
        args.allow_plaintext_origin,
    )?;

    let capacity = render::effective_capacity(mode, args.capacity, cores());
    let memory_note = check_job_memory(capacity.value, args.job_memory_mib, host_memory_bytes())?;
    let path_env = args
        .path_env
        .clone()
        .unwrap_or_else(|| render::default_launchd_path(&host.home));
    let config_yaml = render::render_config(&render::RunnerConfig {
        layout: &l,
        mode,
        capacity: capacity.value,
        labels: &labels,
        container_options: options.as_deref(),
        force_pull: args.force_pull,
        fetch_timeout_secs: render::DEFAULT_FETCH_TIMEOUT_SECS,
        envs: &render::default_envs(mode, &l),
    });
    let unit = render::render_service(&l, mode, &host.home, &path_env);
    let docker = mode == Mode::Docker;
    // A failed lookup (directory outage) aborts here rather than reading as
    // "no such account" and creating a local shadow of a directory account.
    let facts = account_facts(&l, docker)?;
    let account = plan::account_plan(host.init, l.user.as_deref(), &l.data, docker, facts);
    let mut summary = format!(
        "install runner '{}' {} ({} executor, capacity {}, {}) from {} registering with {instance_url} as {}",
        args.name,
        artifact.version,
        format!("{mode:?}").to_lowercase(),
        capacity.value,
        format!("{:?}", host.init).to_lowercase(),
        artifact.host,
        scope.label()
    );
    if let Some(line) = l
        .user
        .as_deref()
        .and_then(|u| plan::account_summary(&account, u))
    {
        summary.push_str("; ");
        summary.push_str(&line);
    }
    let steps = plan::install_steps(&plan::InstallSpec {
        layout: &l,
        uid: host.uid,
        artifact,
        config_yaml,
        unit,
        labels: labels.clone(),
        instance_url,
        scope,
        account,
        container_options: options,
        force_pull: args.force_pull,
    });
    let exec = Executor {
        host: &host,
        gitea: Some(&cfg),
    };
    let mut notes: Vec<String> = capacity.note.into_iter().chain(memory_note).collect();
    notes.push(
        "Gitea reuses one registration token per scope and offers no API to rotate it; \
         reset it in Gitea after installs if it may have been exposed"
            .to_string(),
    );
    plan_or_apply(
        TOOL,
        &args,
        !args.dry_run,
        ctx.relay_caller().as_ref(),
        &args.name,
        summary,
        steps,
        None,
        locks,
        exec,
        Vec::new(),
        notes,
    )
    .await
}

// ═══════════════════════════════════════════════════════════════════════════
// gitea.runner.uninstall
// ═══════════════════════════════════════════════════════════════════════════

#[derive(clap::Args, Serialize, Deserialize, JsonSchema)]
pub struct RunnerUninstallArgs {
    /// Registered Gitea endpoint to deregister from.
    #[arg(long)]
    pub endpoint: String,
    #[arg(long)]
    pub name: String,
    /// Scope the runner was registered in. Normally read from the install's
    /// own record; if given, it must agree with that record.
    #[arg(long)]
    #[serde(default)]
    pub scope: Option<String>,
    /// Keep the runner's directory (cache, logs, registration).
    #[arg(long)]
    #[serde(default)]
    pub keep_files: bool,
    /// Return the plan and change nothing. Omitted, applies.
    #[arg(long)]
    #[serde(default)]
    pub dry_run: bool,
}

#[orca_tool(
    id = "805728ab-cf0f-714b-accc-3368a7baa93c",
    domain = "gitea",
    verb = "runner.uninstall",
    role = "admin",
    core_planned = false,
    dry_run_aware = true,
    description = "Stop and remove a runner's service, deregister it from Gitea, and delete its files."
)]
pub async fn gitea_runner_uninstall(
    args: RunnerUninstallArgs,
    ctx: &ToolCtx,
) -> Result<RunnerChange> {
    const TOOL: &str = "gitea.runner.uninstall";
    guard(TOOL, ctx)?;
    let host = LocalHost::current()?;
    let locks = runner_locks(&host, &[&args.name], !args.dry_run)?;
    let l = host.find(&args.name).ok_or_else(|| {
        anyhow!(
            "no runner named '{}' is installed on this system",
            args.name
        )
    })?;
    if !l.managed {
        bail!(
            "runner '{}' is a hand-placed install at {}; this plugin only removes installs it created",
            args.name,
            l.dir.display()
        );
    }
    let recorded = RunnerState::read(&l.state_file());
    let (scope, scope_known) = plan::deregister_scope(
        recorded.as_ref().map(|r| r.scope.as_str()),
        args.scope.as_deref(),
    )?;
    let (state, _) = host.service_state(&l).await;
    // Only the root-owned record is trusted: `.runner` is writable by the
    // runner account, so a job could aim deregistration at another runner.
    let runner_id = recorded.as_ref().and_then(|r| r.runner_id);
    let cfg = gitea_config(&args.endpoint).await?;
    let steps = plan::uninstall_steps(
        &l,
        host.uid,
        state,
        runner_id,
        &scope,
        scope_known,
        args.keep_files,
        account_still_applied_here(l.user.as_deref(), recorded.as_ref())?,
    );
    let mut notes = Vec::new();
    if runner_id.is_none() {
        notes.push(
            "no recorded Gitea runner id; nothing is deregistered — delete it in Gitea if it exists"
                .to_string(),
        );
    }
    let exec = Executor {
        host: &host,
        gitea: Some(&cfg),
    };
    plan_or_apply(
        TOOL,
        &args,
        !args.dry_run,
        ctx.relay_caller().as_ref(),
        &args.name,
        format!("uninstall runner '{}'", args.name),
        steps,
        None,
        locks,
        exec,
        Vec::new(),
        notes,
    )
    .await
}

// ═══════════════════════════════════════════════════════════════════════════
// gitea.runner.upgrade
// ═══════════════════════════════════════════════════════════════════════════

#[derive(clap::Args, Serialize, Deserialize, JsonSchema)]
pub struct RunnerUpgradeArgs {
    #[arg(long)]
    pub name: String,
    /// Target runner version; must be pinned in this plugin. Defaults to the
    /// newest pinned version for installs this plugin created; required for
    /// hand-placed ones.
    #[arg(long)]
    #[serde(default)]
    pub version: Option<String>,
    /// Permit upgrading a hand-placed install this plugin did not create.
    #[arg(long)]
    #[serde(default)]
    pub allow_unmanaged: bool,
    /// Permit a hand-placed install to cross a major version.
    #[arg(long)]
    #[serde(default)]
    pub allow_major_upgrade: bool,
    /// Return the plan and change nothing. Omitted, applies.
    #[arg(long)]
    #[serde(default)]
    pub dry_run: bool,
}

/// Version and major-version guard for an upgrade.
pub fn upgrade_target(
    managed: bool,
    requested: Option<&str>,
    allow_unmanaged: bool,
    allow_major_upgrade: bool,
) -> Result<(String, Option<u64>)> {
    if managed {
        return Ok((requested.unwrap_or(DEFAULT_VERSION).to_string(), None));
    }
    if !allow_unmanaged {
        bail!("this runner is a hand-placed install; pass allow_unmanaged to upgrade it");
    }
    let version = requested
        .ok_or_else(|| anyhow!("upgrading a hand-placed install needs an explicit version"))?;
    let check = if allow_major_upgrade {
        None
    } else {
        release::major(&release::validate_version(version)?)
    };
    Ok((version.to_string(), check))
}

#[orca_tool(
    id = "915c830f-27e9-7215-85c6-8b31cca10c12",
    domain = "gitea",
    verb = "runner.upgrade",
    role = "admin",
    core_planned = false,
    dry_run_aware = true,
    description = "Replace a runner's binary with a pinned, checksum-verified release and restart it."
)]
pub async fn gitea_runner_upgrade(args: RunnerUpgradeArgs, ctx: &ToolCtx) -> Result<RunnerChange> {
    const TOOL: &str = "gitea.runner.upgrade";
    guard(TOOL, ctx)?;
    let host = LocalHost::current()?;
    let locks = runner_locks(&host, &[&args.name], !args.dry_run)?;
    let l = host.find(&args.name).ok_or_else(|| {
        anyhow!(
            "no runner named '{}' is installed on this system",
            args.name
        )
    })?;
    let (version, check_major) = upgrade_target(
        l.managed,
        args.version.as_deref(),
        args.allow_unmanaged,
        args.allow_major_upgrade,
    )?;
    let artifact = release::artifact(&Source::configured()?, &version, release_target()?)?;
    let (state, _) = host.service_state(&l).await;
    let recorded = RunnerState::read(&l.state_file());
    let steps = plan::upgrade_steps(
        &l,
        host.uid,
        state,
        &artifact,
        recorded.as_ref(),
        check_major,
    );
    let summary = format!(
        "upgrade runner '{}' from {} to {} ({})",
        args.name,
        recorded
            .as_ref()
            .map(|r| r.version.as_str())
            .unwrap_or("an unrecorded version"),
        artifact.version,
        artifact.url
    );
    let exec = Executor {
        host: &host,
        gitea: None,
    };
    plan_or_apply(
        TOOL,
        &args,
        !args.dry_run,
        ctx.relay_caller().as_ref(),
        &args.name,
        summary,
        steps,
        None,
        locks,
        exec,
        Vec::new(),
        Vec::new(),
    )
    .await
}

// ═══════════════════════════════════════════════════════════════════════════
// gitea.runner.heal
// ═══════════════════════════════════════════════════════════════════════════

#[derive(clap::Args, Serialize, Deserialize, JsonSchema)]
pub struct RunnerHealArgs {
    /// Registered Gitea endpoint (to see what Gitea sees).
    #[arg(long)]
    pub endpoint: String,
    #[arg(long)]
    pub name: String,
    /// See `gitea.runner.health`.
    #[arg(long)]
    #[serde(default)]
    pub stall_after_secs: Option<i64>,
    /// launchd only: PATH used when re-rendering a managed plist.
    #[arg(long)]
    #[serde(default)]
    pub path_env: Option<String>,
    /// Return the plan and change nothing. Omitted, applies.
    #[arg(long)]
    #[serde(default)]
    pub dry_run: bool,
}

#[orca_tool(
    id = "96e4cb2f-bab8-7815-808a-e33f3cfba4ac",
    domain = "gitea",
    verb = "runner.heal",
    role = "admin",
    core_planned = false,
    dry_run_aware = true,
    description = "Diagnose a runner and fix what can be fixed: restart a crashed or non-polling runner, re-apply launchd's interactive priority, pin a host executor to capacity 1, bypass sccache for a stalled host job. Every step names the finding that caused it."
)]
pub async fn gitea_runner_heal(args: RunnerHealArgs, ctx: &ToolCtx) -> Result<RunnerChange> {
    const TOOL: &str = "gitea.runner.heal";
    guard(TOOL, ctx)?;
    let host = LocalHost::current()?;
    let locks = runner_locks(&host, &[&args.name], !args.dry_run)?;
    let l = host.find(&args.name).ok_or_else(|| {
        anyhow!(
            "no runner named '{}' is installed on this system",
            args.name
        )
    })?;
    let cfg = gitea_config(&args.endpoint).await?;
    let snap = gitea_snapshot(&cfg).await;
    let local = host.inspect(&l).await;
    let (mut obs, _) = observe(&local, &snap);
    let config = managed_config(&l, &local)?;
    obs.config_drift = config_drifted(
        std::fs::read_to_string(&l.config).ok().as_deref(),
        config.as_deref(),
    );
    let stall = args.stall_after_secs.unwrap_or(DEFAULT_STALL_AFTER_SECS);
    let (status, findings) = health::classify(&obs, stall);

    let rerender = if l.managed {
        let mode = local.mode.unwrap_or_else(|| default_mode(l.init));
        let path_env = args
            .path_env
            .clone()
            .unwrap_or_else(|| render::default_launchd_path(&host.home));
        Rerender {
            unit: Some(render::render_service(&l, mode, &host.home, &path_env)),
            config,
            job_running: job_in_progress(&obs, snap.running_known),
        }
    } else {
        Rerender::default()
    };
    let steps = plan::heal_steps(&l, host.uid, local.service_state, &findings, &rerender);

    let reasons: Vec<String> = findings
        .iter()
        .map(|f| format!("{:?}: {}", f.kind, f.detail))
        .collect();
    let status = format!("{status:?}").to_lowercase();
    let summary = if reasons.is_empty() {
        format!("runner '{}' is {status}", args.name)
    } else {
        format!(
            "runner '{}' is {status}: {}",
            args.name,
            reasons.join(" | ")
        )
    };
    let mut notes = snap.notes;
    notes.extend(plan::config_rewrite_deferral(&findings, &rerender));
    if !l.managed
        && findings
            .iter()
            .any(|f| f.remedy == health::Remedy::RewriteConfig)
    {
        notes.push(
            "hand-placed install: config.yaml is not rewritten; reinstall via gitea.runner.install to manage it"
                .to_string(),
        );
    }
    let exec = Executor {
        host: &host,
        gitea: Some(&cfg),
    };
    plan_or_apply(
        TOOL,
        &args,
        !args.dry_run,
        ctx.relay_caller().as_ref(),
        &args.name,
        summary,
        steps,
        None,
        locks,
        exec,
        findings,
        notes,
    )
    .await
}

// ═══════════════════════════════════════════════════════════════════════════
// gitea.runner.drain / gitea.runner.adopt — moving a runner between hosts
// ═══════════════════════════════════════════════════════════════════════════

fn default_drain_timeout() -> u64 {
    3600
}
fn default_online_timeout() -> u64 {
    180
}
fn default_offline_timeout() -> u64 {
    180
}

#[derive(clap::Args, Serialize, Deserialize, JsonSchema)]
pub struct RunnerDrainArgs {
    /// Registered Gitea endpoint (to see whether the runner holds a job).
    #[arg(long)]
    pub endpoint: String,
    #[arg(long)]
    pub name: String,
    /// Scope the runner was registered in. Normally read from the install's
    /// own record; if given, it must agree with that record.
    #[arg(long)]
    #[serde(default)]
    pub scope: Option<String>,
    /// How long to wait for a running job to finish.
    #[arg(long, default_value_t = default_drain_timeout())]
    #[serde(default = "default_drain_timeout")]
    pub timeout_secs: u64,
    /// Return the plan and change nothing. Omitted, applies.
    #[arg(long)]
    #[serde(default)]
    pub dry_run: bool,
}

#[orca_tool(
    id = "d96a75c6-91d5-78ff-adac-3f197d599a98",
    domain = "gitea",
    verb = "runner.drain",
    role = "admin",
    core_planned = false,
    dry_run_aware = true,
    description = "First half of a host move: disable the runner in Gitea so it takes no new job, wait for the running one, then stop it so it cannot restart. Its `.runner` and Gitea record are kept for `gitea.runner.adopt` on the replacement system. If the wait or the stop fails, the runner is re-enabled before the error is returned."
)]
pub async fn gitea_runner_drain(args: RunnerDrainArgs, ctx: &ToolCtx) -> Result<RunnerChange> {
    const TOOL: &str = "gitea.runner.drain";
    guard(TOOL, ctx)?;
    let host = LocalHost::current()?;
    let locks = runner_locks(&host, &[&args.name], !args.dry_run)?;
    let l = host.find(&args.name).ok_or_else(|| {
        anyhow!(
            "no runner named '{}' is installed on this system",
            args.name
        )
    })?;
    // The root-owned record is preferred; a hand-placed install has only `.runner`.
    let recorded = RunnerState::read(&l.state_file());
    let runner_id = recorded
        .as_ref()
        .and_then(|r| r.runner_id)
        .or_else(|| host::read_registration(&l.runner_file).map(|r| r.id))
        .ok_or_else(|| anyhow!("runner '{}' has no Gitea runner id to drain", args.name))?;
    let (scope, _) = plan::deregister_scope(
        recorded.as_ref().map(|r| r.scope.as_str()),
        args.scope.as_deref(),
    )?;
    let cfg = gitea_config(&args.endpoint).await?;
    if !api::runner_in_scope(&cfg, &scope, runner_id).await? {
        bail!(
            "Gitea has no runner {runner_id} under scope '{}'",
            scope.label()
        );
    }
    let (state, _) = host.service_state(&l).await;
    let steps = plan::drain_steps(&l, host.uid, state, runner_id, &scope, args.timeout_secs);
    let exec = Executor {
        host: &host,
        gitea: Some(&cfg),
    };
    plan_or_apply(
        TOOL,
        &args,
        !args.dry_run,
        ctx.relay_caller().as_ref(),
        &args.name,
        format!(
            "drain runner '{}' (gitea id {runner_id}) and stop it; copy {} to the replacement system, then run gitea.runner.adopt there",
            args.name,
            l.runner_file.display()
        ),
        steps,
        None,
        locks,
        exec,
        Vec::new(),
        Vec::new(),
    )
    .await
}

/// A `--stale-id`: a bare id (JSON number or string) or `ID@SCOPE`.
#[derive(Debug, Clone, Serialize, Deserialize, JsonSchema)]
#[serde(untagged)]
pub enum StaleIdArg {
    Id(i64),
    Spec(String),
}

impl std::str::FromStr for StaleIdArg {
    type Err = std::convert::Infallible;
    fn from_str(s: &str) -> std::result::Result<Self, Self::Err> {
        Ok(StaleIdArg::Spec(s.to_string()))
    }
}

impl StaleIdArg {
    fn to_record(&self) -> Result<plan::StaleRecord> {
        match self {
            StaleIdArg::Id(id) => Ok(plan::StaleRecord {
                id: *id,
                scope: String::new(),
            }),
            StaleIdArg::Spec(s) => s.parse(),
        }
    }
}

#[derive(clap::Args, Serialize, Deserialize, JsonSchema)]
pub struct RunnerAdoptArgs {
    /// Registered Gitea endpoint (to verify and delete records).
    #[arg(long)]
    pub endpoint: String,
    /// With `registration`: the managed runner on this system whose
    /// registration is replaced. Without it: the hand-placed install on this
    /// system to take over in place.
    #[arg(long)]
    pub name: String,
    /// The drained source runner's `.runner`, already copied onto this system.
    /// Omit to take over the hand-placed install `name` instead.
    #[arg(long)]
    #[serde(default)]
    pub registration: Option<std::path::PathBuf>,
    /// Takeover: name of the managed install. Default: `name`.
    #[arg(long)]
    #[serde(default)]
    pub as_name: Option<String>,
    /// Takeover: scope the runner is registered under.
    #[arg(long, default_value = "instance")]
    #[serde(default = "default_scope")]
    pub scope: String,
    /// Takeover: pinned runner release to install. Default: the newest pinned.
    #[arg(long)]
    #[serde(default)]
    pub version: Option<String>,
    /// Takeover: concurrent jobs. Default: the hand-placed config's capacity.
    #[arg(long)]
    #[serde(default)]
    pub capacity: Option<u32>,
    /// Takeover: resource limits for job containers, e.g. "--cpus=8
    /// --memory=8g". Only --cpus, --memory, --memory-swap, --pids-limit and
    /// --shm-size. Default: the hand-placed config's options.
    #[arg(long)]
    #[serde(default)]
    pub container_options: Option<String>,
    /// Takeover: pull job images on every job. Default: the hand-placed
    /// config's setting.
    #[arg(long)]
    #[serde(default)]
    pub force_pull: Option<bool>,
    /// Takeover, launchd only: PATH for host-executor jobs.
    #[arg(long)]
    #[serde(default)]
    pub path_env: Option<String>,
    /// Takeover: allow host-executor labels on a runner that would run as root.
    #[arg(long)]
    #[serde(default)]
    pub force_host_as_root: bool,
    /// Further stale Gitea runner records to delete once the moved runner is
    /// online, as `ID` (this install's scope) or `ID@SCOPE`. The id this
    /// install registered itself is always deleted.
    #[arg(long = "stale-id")]
    #[serde(default)]
    pub stale_ids: Vec<StaleIdArg>,
    /// How long to wait for Gitea to show the moved runner online.
    #[arg(long, default_value_t = default_online_timeout())]
    #[serde(default = "default_online_timeout")]
    pub timeout_secs: u64,
    /// How long to wait for Gitea to show the moved runner offline before
    /// starting it here. Values below 90 are raised to 90.
    #[arg(long, default_value_t = default_offline_timeout())]
    #[serde(default = "default_offline_timeout")]
    pub offline_timeout_secs: u64,
    /// Return the plan and change nothing. Omitted, applies.
    #[arg(long)]
    #[serde(default)]
    pub dry_run: bool,
}

pub fn takeover_only_args(args: &RunnerAdoptArgs) -> Vec<&'static str> {
    [
        ("as_name", args.as_name.is_some()),
        ("version", args.version.is_some()),
        ("capacity", args.capacity.is_some()),
        ("container_options", args.container_options.is_some()),
        ("force_pull", args.force_pull.is_some()),
        ("path_env", args.path_env.is_some()),
        ("force_host_as_root", args.force_host_as_root),
    ]
    .into_iter()
    .filter_map(|(n, set)| set.then_some(n))
    .collect()
}

#[orca_tool(
    id = "cd51bd13-6f5c-7093-a780-1759728ad28c",
    domain = "gitea",
    verb = "runner.adopt",
    role = "admin",
    core_planned = false,
    dry_run_aware = true,
    description = "Adopt a runner without re-registering it. With `registration`, the second half of a host move: give a runner installed here the drained source's registration, start it, verify Gitea shows that id online, then delete stale records. Without it, take over a hand-placed install on this system: install a pinned binary and managed config and service, move its `.runner` in, retire the hand-placed service, and verify the same Gitea id online."
)]
pub async fn gitea_runner_adopt(args: RunnerAdoptArgs, ctx: &ToolCtx) -> Result<RunnerChange> {
    const TOOL: &str = "gitea.runner.adopt";
    guard(TOOL, ctx)?;
    match args.registration.clone() {
        Some(registration) => {
            let extra = takeover_only_args(&args);
            if !extra.is_empty() {
                bail!(
                    "{TOOL}: [{}] apply only when taking over a hand-placed install (no registration)",
                    extra.join(", ")
                );
            }
            adopt_moved(TOOL, &args, &registration, ctx).await
        }
        None => adopt_in_place(TOOL, &args, ctx).await,
    }
}

fn prior_account_in_effect(
    user: &str,
    recorded: Option<&RunnerState>,
    passwd: &str,
    groups: &str,
) -> (plan::AccountRecord, Option<u32>) {
    let seen = account_still_applied(Some(user), recorded, passwd, groups);
    let recorded_uid = recorded.and_then(|r| r.account_uid);
    let local = host::local_uid(passwd, user);
    let same = match recorded_uid {
        Some(r) => local == Some(r),
        None => true,
    };
    if seen == plan::AccountRecord::default() || !same {
        return (plan::AccountRecord::default(), None);
    }
    (seen, recorded_uid)
}

fn takeover_resume(
    existing: Option<&Layout>,
    recorded: Option<&RunnerState>,
    runner_id: i64,
) -> Result<bool> {
    let Some(existing) = existing else {
        return Ok(false);
    };
    match recorded.map(|r| r.runner_id) {
        Some(Some(id)) if id == runner_id => return Ok(true),
        Some(None)
            if recorded.is_some_and(|r| r.rolled_back)
                && !existing.config.exists()
                && !existing.runner_file.exists() =>
        {
            return Ok(true);
        }
        _ => {}
    }
    bail!(
        "a managed runner '{}' already exists at {}; pass a different as_name",
        existing.name,
        existing.dir.display()
    )
}

async fn adopt_in_place(tool: &str, args: &RunnerAdoptArgs, ctx: &ToolCtx) -> Result<RunnerChange> {
    let host = LocalHost::current()?;
    let target_name = args.as_name.clone().unwrap_or_else(|| args.name.clone());
    layout::validate_name(&target_name)?;
    let locks = runner_locks(&host, &[&args.name, &target_name], !args.dry_run)?;
    let installs = host.discover();
    let legacy = installs
        .iter()
        .find(|l| !l.managed && l.name == args.name)
        .cloned()
        .ok_or_else(|| {
            if installs.iter().any(|l| l.managed && l.name == args.name) {
                anyhow!("runner '{}' is already managed by this plugin", args.name)
            } else {
                anyhow!(
                    "no runner named '{}' is installed on this system",
                    args.name
                )
            }
        })?;
    if host.init != Init::Launchd {
        layout::account_for(&target_name)?;
    }
    let reg = host::read_registration(&legacy.runner_file).ok_or_else(|| {
        anyhow!(
            "no readable act_runner registration at {}",
            legacy.runner_file.display()
        )
    })?;
    let existing = installs.iter().find(|l| l.managed && l.name == target_name);
    let prior = existing.and_then(|l| RunnerState::read(&l.state_file()));
    let resume = takeover_resume(existing, prior.as_ref(), reg.id)?;
    let scope: Scope = args.scope.parse()?;
    let cfg = gitea_config(&args.endpoint).await?;
    if !api::runner_in_scope(&cfg, &scope, reg.id).await? {
        bail!(
            "Gitea has no runner {} under scope '{}' — the install cannot be taken over",
            reg.id,
            scope.label()
        );
    }
    let target = release_target()?;
    let version = args.version.as_deref().unwrap_or(DEFAULT_VERSION);
    let artifact = release::artifact(&Source::configured()?, version, target)?;
    let labels = reg.labels.clone();
    render::validate_labels(&labels)?;
    let mode = mode_from_labels(&labels).unwrap_or_else(|| default_mode(host.init));
    if mode == Mode::Docker && host.init == Init::Launchd {
        bail!("docker labels are not supported for launchd (macOS) runners");
    }
    let l = Layout::managed(host.init, &target_name, &host.home);
    check_host_as_root(
        mode,
        l.user.is_none() && host.is_root(),
        args.force_host_as_root,
    )?;
    let legacy_cfg = std::fs::read_to_string(&legacy.config).unwrap_or_default();
    let capacity = render::effective_capacity(
        mode,
        args.capacity
            .or_else(|| render::config_capacity(&legacy_cfg)),
        cores(),
    );
    let options = container_options(
        args.container_options
            .clone()
            .or_else(|| render::config_container_options(&legacy_cfg))
            .as_deref(),
    )?;
    let force_pull = args
        .force_pull
        .or_else(|| render::config_force_pull(&legacy_cfg))
        .unwrap_or(false);
    let path_env = args
        .path_env
        .clone()
        .unwrap_or_else(|| render::default_launchd_path(&host.home));
    let config_yaml = render::render_config(&render::RunnerConfig {
        layout: &l,
        mode,
        capacity: capacity.value,
        labels: &labels,
        container_options: options.as_deref(),
        force_pull,
        fetch_timeout_secs: render::DEFAULT_FETCH_TIMEOUT_SECS,
        envs: &render::default_envs(mode, &l),
    });
    let unit = render::render_service(&l, mode, &host.home, &path_env);
    let (prior_account, prior_uid) = match l.user.as_deref() {
        Some(user) if prior.is_some() => prior_account_in_effect(
            user,
            prior.as_ref(),
            &read_local_db(std::path::Path::new(ETC_PASSWD))?,
            &read_local_db(std::path::Path::new(ETC_GROUP))?,
        ),
        _ => (plan::AccountRecord::default(), None),
    };
    let account = plan::account_plan(
        host.init,
        l.user.as_deref(),
        &l.data,
        mode == Mode::Docker,
        account_facts(&l, mode == Mode::Docker)?,
    );
    let state = RunnerState {
        scope: scope.label(),
        version: artifact.version.clone(),
        runner_id: Some(reg.id),
        created_account: account.record.created || prior_account.created,
        added_docker_group: account.record.added_docker_group || prior_account.added_docker_group,
        pending_stale: Vec::new(),
        container_options: options.clone(),
        force_pull,
        account_uid: prior_uid,
        rolled_back: false,
    };
    let (legacy_state, _) = host.service_state(&legacy).await;
    let summary = format!(
        "take over hand-placed runner '{}' (gitea id {}) at {} as managed '{target_name}' {} \
         ({} executor, capacity {}{}); retire {}",
        args.name,
        reg.id,
        legacy.dir.display(),
        artifact.version,
        format!("{mode:?}").to_lowercase(),
        capacity.value,
        options
            .as_deref()
            .map(|o| format!(", container options {o}"))
            .unwrap_or_default(),
        legacy.service
    );
    let takeover = plan::takeover_steps(&plan::TakeoverSpec {
        layout: &l,
        legacy: &legacy,
        legacy_state,
        uid: host.uid,
        artifact,
        config_yaml,
        unit,
        state,
        account,
        timeout_secs: args.timeout_secs,
        resume,
        prior_account,
    })?;
    let exec = Executor {
        host: &host,
        gitea: Some(&cfg),
    };
    plan_or_apply(
        tool,
        args,
        !args.dry_run,
        ctx.relay_caller().as_ref(),
        &target_name,
        summary,
        takeover.steps,
        Some(takeover.rollback),
        locks,
        exec,
        Vec::new(),
        capacity.note.into_iter().collect(),
    )
    .await
}

async fn adopt_moved(
    tool: &str,
    args: &RunnerAdoptArgs,
    registration: &std::path::Path,
    ctx: &ToolCtx,
) -> Result<RunnerChange> {
    let host = LocalHost::current()?;
    let locks = runner_locks(&host, &[&args.name], !args.dry_run)?;
    let l = host.find(&args.name).ok_or_else(|| {
        anyhow!(
            "no runner named '{}' is installed on this system; install it first",
            args.name
        )
    })?;
    if !l.managed {
        bail!(
            "runner '{}' is a hand-placed install at {}; adopt only into installs this plugin created",
            args.name,
            l.dir.display()
        );
    }
    let record = RunnerState::read(&l.state_file())
        .ok_or_else(|| anyhow!("no state record at {}", l.state_file().display()))?;
    let migrated = host::read_registration(registration).ok_or_else(|| {
        anyhow!(
            "no readable act_runner registration at {}",
            registration.display()
        )
    })?;
    let given = args
        .stale_ids
        .iter()
        .map(StaleIdArg::to_record)
        .collect::<Result<Vec<plan::StaleRecord>>>()?;
    let candidates = plan::stale_ids(&record, &given, migrated.id)?;
    let scope: Scope = record.scope.parse()?;
    let cfg = gitea_config(&args.endpoint).await?;
    if !api::runner_in_scope(&cfg, &scope, migrated.id).await? {
        bail!(
            "Gitea has no runner {} under scope '{}' — the registration cannot be adopted",
            migrated.id,
            scope.label()
        );
    }
    let mut notes = Vec::new();
    let mut stale = Vec::new();
    for s in candidates {
        let s_scope: Scope = s.scope.parse()?;
        if api::runner_in_scope(&cfg, &s_scope, s.id).await? {
            stale.push(s);
        } else if given.iter().any(|g| g.id == s.id) {
            bail!(
                "stale id {} is not a runner under scope '{}'",
                s.id,
                s_scope.label()
            );
        } else {
            notes.push(format!("stale id {} is already gone from Gitea", s.id));
        }
    }
    let local = host.inspect(&l).await;
    let mut want: Vec<&str> = migrated.labels.iter().map(String::as_str).collect();
    let mut have: Vec<&str> = local.labels.iter().map(String::as_str).collect();
    want.sort_unstable();
    have.sort_unstable();
    if want != have {
        notes.push(format!(
            "labels differ: moved registration [{}], this install's config [{}]",
            want.join(", "),
            have.join(", ")
        ));
    }
    let steps = plan::adopt_steps(
        &l,
        host.uid,
        local.service_state,
        registration,
        record,
        migrated.id,
        &stale,
        &scope,
        args.timeout_secs,
        args.offline_timeout_secs,
    )?;
    let exec = Executor {
        host: &host,
        gitea: Some(&cfg),
    };
    plan_or_apply(
        tool,
        args,
        !args.dry_run,
        ctx.relay_caller().as_ref(),
        &args.name,
        format!(
            "adopt gitea runner id {} as '{}', then delete stale ids [{}]",
            migrated.id,
            args.name,
            stale
                .iter()
                .map(|s| format!("{}@{}", s.id, s.scope))
                .collect::<Vec<_>>()
                .join(", ")
        ),
        steps,
        None,
        locks,
        exec,
        Vec::new(),
        notes,
    )
    .await
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::runner::health::ServiceState;

    const PASSWD: &str = "root:x:0:0::/root:/bin/sh\ngitea-runner-r1:x:990:990::/x:/sbin/nologin\n";
    const GROUP: &str = "root:x:0:\ndocker:x:999:gitea-runner-r1\n";

    fn state(created: bool, added: bool) -> RunnerState {
        RunnerState {
            scope: "instance".into(),
            version: "4.1.0".into(),
            runner_id: Some(5),
            created_account: created,
            added_docker_group: added,
            pending_stale: Vec::new(),
            container_options: None,
            force_pull: false,
            account_uid: None,
            rolled_back: false,
        }
    }

    #[test]
    fn meminfo_total_is_read_in_bytes() {
        let m = "MemFree:  100 kB\nMemTotal:       12288000 kB\n";
        assert_eq!(parse_meminfo_total(m), Some(12_288_000 * 1024));
        assert_eq!(parse_meminfo_total("MemFree: 1 kB\n"), None);
    }

    #[test]
    fn job_memory_check_refuses_overcommit_only() {
        const GIB: u64 = 1024 * 1024 * 1024;
        assert_eq!(check_job_memory(4, None, Some(GIB)).unwrap(), None);
        assert_eq!(
            check_job_memory(4, Some(2048), Some(8 * GIB)).unwrap(),
            None
        );
        let err = check_job_memory(5, Some(2048), Some(8 * GIB)).unwrap_err();
        assert!(err.to_string().contains("needs 10240 MiB"), "{err}");
        assert!(
            check_job_memory(4, Some(2048), None)
                .unwrap()
                .unwrap()
                .contains("unchecked")
        );
        assert!(check_job_memory(u32::MAX, Some(u64::MAX), Some(8 * GIB)).is_err());
    }

    #[test]
    fn stale_ids_accept_json_numbers_and_strings() {
        let args: RunnerAdoptArgs = plugin_toolkit::serde_json::from_str(
            r#"{"endpoint":"e","name":"n","registration":"/r","stale_ids":[4,"5","6@org:a"]}"#,
        )
        .unwrap();
        let got: Vec<plan::StaleRecord> = args
            .stale_ids
            .iter()
            .map(|s| s.to_record().unwrap())
            .collect();
        assert_eq!(
            got.iter()
                .map(|s| (s.id, s.scope.as_str()))
                .collect::<Vec<_>>(),
            vec![(4, ""), (5, ""), (6, "org:a")]
        );
        assert_eq!(args.offline_timeout_secs, 180);
    }

    #[test]
    fn account_still_applied_follows_the_local_databases() {
        let u = Some("gitea-runner-r1");
        let rec = |created, added| plan::AccountRecord {
            created,
            added_docker_group: added,
        };
        // (recorded, passwd, group, expected)
        let cases = [
            (Some(state(true, false)), PASSWD, GROUP, rec(true, false)),
            (Some(state(true, false)), "", GROUP, rec(false, false)),
            (Some(state(false, true)), PASSWD, GROUP, rec(false, true)),
            (
                Some(state(false, true)),
                PASSWD,
                "docker:x:999:\n",
                rec(false, false),
            ),
            (Some(state(false, false)), PASSWD, GROUP, rec(false, false)),
            (None, PASSWD, GROUP, rec(false, false)),
        ];
        for (recorded, passwd, group, want) in cases {
            assert_eq!(
                account_still_applied(u, recorded.as_ref(), passwd, group),
                want,
                "{recorded:?} / {passwd:?} / {group:?}"
            );
        }
        assert_eq!(
            account_still_applied(None, Some(&state(true, true)), "", ""),
            rec(true, true)
        );
    }

    fn local(name: &str, id: Option<i64>) -> LocalInstall {
        LocalInstall {
            name: name.into(),
            managed: true,
            init: Init::Launchd,
            dir: String::new(),
            binary: String::new(),
            service: String::new(),
            unit_path: String::new(),
            version: None,
            mode: Some(Mode::Host),
            capacity: Some(1),
            container_options: None,
            force_pull: None,
            registered_id: id,
            address: None,
            labels: vec![],
            service_state: ServiceState::Running,
            process_type: None,
            loaded_spawn_type: None,
            last_fetch_error: None,
            job_dirs: vec![],
        }
    }

    fn remote(id: i64, name: &str) -> GiteaRunnerView {
        GiteaRunnerView {
            id,
            name: name.into(),
            status: "idle".into(),
            online: true,
            busy: false,
            disabled: false,
            labels: vec![],
        }
    }

    #[test]
    fn join_matches_by_id_then_name_and_keeps_remote_runners() {
        let views = join(
            vec![
                local("mint", Some(3)),
                local("renamed-locally", Some(9)),
                local("fresh", None),
            ],
            &[
                remote(3, "mint-macos-arm64"),
                remote(9, "x"),
                remote(5, "baldur-runner"),
                remote(6, "fresh"),
            ],
        );
        let names: Vec<(&str, Option<i64>, bool)> = views
            .iter()
            .map(|v| {
                (
                    v.name.as_str(),
                    v.gitea.as_ref().map(|g| g.id),
                    v.local.is_some(),
                )
            })
            .collect();
        assert_eq!(
            names,
            vec![
                ("mint", Some(3), true),
                ("renamed-locally", Some(9), true),
                ("fresh", Some(6), true),
                ("baldur-runner", Some(5), false),
            ]
        );
    }

    #[test]
    fn observe_marks_a_missing_registration() {
        let snap = GiteaSnapshot {
            runners: Ok(vec![remote(1, "other")]),
            waiting: vec![],
            running: vec![],
            running_known: true,
            notes: vec![],
        };
        let (obs, found) = observe(&local("mint", Some(3)), &snap);
        assert_eq!(obs.gitea, GiteaSide::Missing);
        assert!(found.is_none());
        let snap = GiteaSnapshot {
            runners: Err("403".into()),
            waiting: vec![],
            running: vec![],
            running_known: true,
            notes: vec![],
        };
        assert!(matches!(
            observe(&local("mint", Some(3)), &snap).0.gitea,
            GiteaSide::Unavailable(_)
        ));
    }

    #[test]
    fn observe_attaches_only_this_runners_running_jobs_and_job_dirs() {
        let job = |id, runner_id| ActiveJob {
            id,
            runner_id,
            run_id: 41,
            run_attempt: 1,
            name: "build".into(),
            running_secs: 1_200,
        };
        let snap = GiteaSnapshot {
            runners: Ok(vec![remote(3, "mint")]),
            waiting: vec![],
            running: vec![job(1, 7), job(2, 3), job(4, 3)],
            running_known: true,
            notes: vec![],
        };
        let mut l = local("mint", Some(3));
        l.job_dirs = vec![health::JobDir {
            dir: "/w/abc".into(),
            run_id: Some(41),
            run_attempt: Some(1),
            heartbeat_age_secs: Some(5),
        }];
        let obs = observe(&l, &snap).0;
        assert_eq!(
            obs.running_jobs.iter().map(|j| j.id).collect::<Vec<_>>(),
            vec![2, 4]
        );
        assert_eq!(obs.job_dirs, l.job_dirs);
        assert!(
            observe(&local("mint", Some(5)), &snap)
                .0
                .running_jobs
                .is_empty()
        );
    }

    #[test]
    fn a_running_or_unknown_job_holds_back_config_rewrites() {
        let snap = GiteaSnapshot {
            runners: Ok(vec![remote(3, "mint")]),
            waiting: vec![],
            running: vec![],
            running_known: true,
            notes: vec![],
        };
        let mut obs = observe(&local("mint", Some(3)), &snap).0;
        assert!(!job_in_progress(&obs, true));
        assert!(job_in_progress(&obs, false));
        obs.running_jobs.push(ActiveJob {
            id: 1,
            runner_id: 3,
            run_id: 41,
            run_attempt: 1,
            name: "build".into(),
            running_secs: 5,
        });
        assert!(job_in_progress(&obs, true));
        obs.running_jobs.clear();
        obs.gitea = GiteaSide::Found(GiteaRunnerView {
            busy: true,
            ..remote(3, "mint")
        });
        assert!(job_in_progress(&obs, true));

        obs.config_drift = true;
        obs.launchd = None;
        let findings = health::classify(&obs, 600).1;
        assert_eq!(findings.len(), 1, "{findings:?}");
        let busy = Rerender {
            config: Some("x".into()),
            job_running: true,
            ..Rerender::default()
        };
        let l = Layout::managed(Init::Launchd, "mint", std::path::Path::new("/Users/op"));
        assert!(plan::heal_steps(&l, 501, ServiceState::Running, &findings, &busy).is_empty());
        assert!(
            plan::config_rewrite_deferral(&findings, &busy)
                .unwrap()
                .contains("deferred")
        );
    }

    #[test]
    fn config_drift_is_only_judged_for_managed_renders() {
        assert!(!config_drifted(Some("a"), Some("a")));
        assert!(config_drifted(Some("a"), Some("b")));
        assert!(config_drifted(None, Some("b")));
        assert!(!config_drifted(Some("a"), None));
    }

    #[test]
    fn managed_config_renders_host_envs_and_skips_hand_placed_installs() {
        let home = std::env::temp_dir().join(format!("gitea-drift-{}", std::process::id()));
        let l = Layout::managed(Init::Launchd, "mint", &home);
        let yaml = managed_config(&l, &local("mint", Some(3)))
            .unwrap()
            .unwrap();
        assert!(yaml.contains("  fetch_timeout: 30s\n"), "{yaml}");
        assert!(yaml.contains("\"SCCACHE_WRAP_TIMEOUT\": \"600\""), "{yaml}");
        let mut hand = l.clone();
        hand.managed = false;
        assert_eq!(
            managed_config(&hand, &local("mint", Some(3))).unwrap(),
            None
        );
    }

    fn admin() -> CallerIdentity {
        CallerIdentity {
            user_id: "u1".into(),
            username: "scott".into(),
            role: "admin".into(),
            can_mutate: true,
        }
    }

    fn upgrade_args(dry_run: bool) -> RunnerUpgradeArgs {
        RunnerUpgradeArgs {
            name: "r1".into(),
            version: Some("4.1.0".into()),
            allow_unmanaged: false,
            allow_major_upgrade: false,
            dry_run,
        }
    }

    fn artifact() -> release::Artifact {
        release::artifact(
            &Source::parse(release::DEFAULT_SOURCE, &[]).unwrap(),
            "4.1.0",
            "darwin-arm64",
        )
        .unwrap()
    }

    #[tokio::test]
    async fn dispatched_dry_run_without_a_verified_caller_is_refused_before_anything_runs() {
        let plain = plugin_toolkit::tool_manifest::minimal_ctx(
            plugin_toolkit::contract::config::OrcaEnv::default(),
        );
        let mut relayed = plugin_toolkit::tool_manifest::minimal_ctx(
            plugin_toolkit::contract::config::OrcaEnv::default(),
        )
        .with_auth(admin());
        relayed.register_service(plugin_toolkit::contract::mesh_relay::RelayingPeer(
            "peer".into(),
        ));
        for (tool, args) in [
            (
                "gitea.runner.upgrade",
                json!({"name": "r1", "dryRun": true}),
            ),
            (
                "gitea.runner.heal",
                json!({"endpoint": "e", "name": "r1", "dryRun": true}),
            ),
            (
                "gitea.runner.uninstall",
                json!({"endpoint": "e", "name": "r1", "dryRun": true}),
            ),
            (
                "gitea.runner.install",
                json!({"endpoint": "e", "name": "r1", "dryRun": true}),
            ),
            (
                "gitea.runner.drain",
                json!({"endpoint": "e", "name": "r1", "dryRun": true}),
            ),
            (
                "gitea.runner.adopt",
                json!({"endpoint": "e", "name": "r1", "dryRun": true}),
            ),
            (
                "gitea.runner.adopt",
                json!({"endpoint": "e", "name": "r1", "registration": "/r", "dryRun": true}),
            ),
            ("gitea.signing", json!({"endpoint": "e", "dryRun": true})),
            (
                "gitea.signing.key",
                json!({"endpoint": "e", "dryRun": true}),
            ),
            ("gitea.signing.status", json!({"endpoint": "e"})),
            (
                "gitea.update_style",
                json!({"endpoint": "e", "style": "s", "dryRun": true}),
            ),
            (
                "gitea.bot.create",
                json!({"endpoint": "e", "username": "u", "email": "u@e", "dryRun": true}),
            ),
            (
                "gitea.token.create",
                json!({"endpoint": "e", "username": "u", "token_name": "t", "scopes": [], "dryRun": true}),
            ),
            ("gitea.storage.detail", json!({"endpoint": "e"})),
            (
                "gitea.storage.remediate",
                json!({"endpoint": "e", "dryRun": true}),
            ),
            (
                "gitea.actions.artifacts.prune",
                json!({"endpoint": "e", "dryRun": true}),
            ),
            (
                "gitea.actions.artifacts.delete",
                json!({"endpoint": "e", "dryRun": true}),
            ),
            (
                "gitea.admin.cron.exec",
                json!({"endpoint": "e", "task": "cleanup_actions", "dryRun": true}),
            ),
            ("gitea.release.publish", json!({"endpoint": "e"})),
        ] {
            for ctx in [&plain, &relayed] {
                let err = plugin_toolkit::tool_registry::registered_tools()
                    .iter()
                    .find(|t| t.name() == tool)
                    .unwrap()
                    .run_json(args.clone(), ctx)
                    .await
                    .unwrap_err()
                    .to_string();
                assert!(err.contains("permission denied"), "{tool}: {err}");
            }
        }
    }

    // orca's derive marks every write-shaped verb a data mutation, so a
    // `can_mutate` non-admin could pass orca's surface check; the plugin's own
    // check is what refuses them (`require_caller_admin`).
    #[test]
    fn mutating_verbs_require_admin() {
        for verb in ["install", "uninstall", "upgrade", "heal", "drain", "adopt"] {
            let name = format!("gitea.runner.{verb}");
            assert_eq!(
                plugin_toolkit::tool_registry::registered_tools()
                    .iter()
                    .find(|t| t.name() == name)
                    .map(|t| t.required_role()),
                Some("admin"),
                "{name}"
            );
        }
    }

    #[test]
    fn read_verbs_have_their_roles_and_mutate_nothing() {
        let mutations = plugin_toolkit::tool_registry::registered_tools()
            .iter()
            .filter(|t| t.data_mutation())
            .map(|t| t.name())
            .collect::<Vec<_>>();
        for (name, role) in [
            ("gitea.runner.list", "read"),
            ("gitea.runner.health", "read"),
            // Instance-wide metadata (private repos, PR titles, actors),
            // read with the endpoint's admin token.
            ("gitea.ci.status", "admin"),
            ("gitea.pr.list", "admin"),
        ] {
            assert_eq!(
                plugin_toolkit::tool_registry::registered_tools()
                    .iter()
                    .find(|t| t.name() == name)
                    .map(|t| t.required_role()),
                Some(role),
                "{name}"
            );
            assert!(!mutations.contains(&name), "{name}");
        }
    }

    #[test]
    fn instance_url_must_be_an_endpoint_origin_and_https_unless_allowed() {
        let origins = vec![
            "https://gitea.test".to_string(),
            "http://10.0.0.20:3000".to_string(),
        ];
        assert_eq!(
            check_instance_url("https://gitea.test/", &origins, false).unwrap(),
            "https://gitea.test"
        );
        assert!(check_instance_url("https://evil.test", &origins, false).is_err());
        assert!(check_instance_url("https://gitea.test@evil.test", &origins, false).is_err());
        let plain = check_instance_url("http://10.0.0.20:3000", &origins, false).unwrap_err();
        assert!(
            plain.to_string().contains("allow_plaintext_origin"),
            "{plain}"
        );
        assert!(check_instance_url("http://10.0.0.20:3000", &origins, true).is_ok());
        assert!(check_instance_url("ftp://gitea.test", &origins, false).is_err());
        let public = vec![
            "http://gitea.test".to_string(),
            "http://8.8.8.8".to_string(),
        ];
        for u in ["http://gitea.test", "http://8.8.8.8"] {
            let err = check_instance_url(u, &public, true)
                .unwrap_err()
                .to_string();
            assert!(err.contains("non-private"), "{err}");
        }
        assert_eq!(
            origin("HTTPS://Gitea.Test:443/x?y").as_deref(),
            Some("https://gitea.test:443")
        );
    }

    #[test]
    fn plaintext_is_limited_to_private_and_loopback_ips() {
        for ok in [
            "10.0.0.20:3000",
            "172.16.0.1",
            "172.31.255.255",
            "192.168.1.1:80",
            "100.64.0.1",
            "100.127.255.254",
            "127.0.0.1:3000",
            "[::1]:3000",
        ] {
            assert!(is_private_host(ok), "{ok}");
        }
        for bad in [
            "8.8.8.8",
            "172.32.0.1",
            "100.128.0.1",
            "100.63.255.255",
            "gitea.test",
            "localhost",
            "[2001:db8::1]",
            "[fd00::1]",
        ] {
            assert!(!is_private_host(bad), "{bad}");
        }
    }

    #[test]
    fn install_args_carry_container_limits_and_plaintext_opt_in() {
        let args: RunnerInstallArgs = plugin_toolkit::serde_json::from_str(
            r#"{"endpoint":"e","name":"n","container_options":"--cpus=8 --memory=8g","force_pull":true,"allow_plaintext_origin":true}"#,
        )
        .unwrap();
        assert_eq!(
            container_options(args.container_options.as_deref())
                .unwrap()
                .as_deref(),
            Some("--cpus=8 --memory=8g")
        );
        assert!(args.force_pull && args.allow_plaintext_origin);
        assert_eq!(container_options(Some("  ")).unwrap(), None);
        assert!(container_options(Some("--privileged")).is_err());
        let bare: RunnerInstallArgs =
            plugin_toolkit::serde_json::from_str(r#"{"endpoint":"e","name":"n"}"#).unwrap();
        assert!(!bare.force_pull && !bare.allow_plaintext_origin);
        assert!(bare.container_options.is_none());
    }

    #[test]
    fn adopt_without_registration_is_a_takeover_and_refuses_takeover_args_otherwise() {
        let takeover: RunnerAdoptArgs = plugin_toolkit::serde_json::from_str(
            r#"{"endpoint":"e","name":"baldur-runner","as_name":"baldur","container_options":"--cpus=8","force_pull":true}"#,
        )
        .unwrap();
        assert!(takeover.registration.is_none());
        assert_eq!(takeover.scope, "instance");
        assert_eq!(
            takeover_only_args(&takeover),
            vec!["as_name", "container_options", "force_pull"]
        );
        let moved: RunnerAdoptArgs = plugin_toolkit::serde_json::from_str(
            r#"{"endpoint":"e","name":"n","registration":"/r"}"#,
        )
        .unwrap();
        assert!(takeover_only_args(&moved).is_empty());
    }

    #[test]
    fn capacity_summary_joins_local_and_gitea() {
        let mut l = local("baldur", Some(5));
        l.capacity = Some(4);
        l.labels = vec!["ubuntu-latest:docker://node:20".into()];
        l.container_options = Some("--cpus=8".into());
        let mut g = remote(5, "baldur-runner");
        g.labels = vec!["gitea-label".into()];
        let c = capacity_of(Some(&l), Some(&g));
        assert_eq!(c.managed, Some(true));
        assert_eq!(c.capacity, Some(4));
        assert_eq!(c.labels, vec!["ubuntu-latest"]);
        assert_eq!(c.container_options.as_deref(), Some("--cpus=8"));
        assert_eq!(c.gitea_id, Some(5));
        assert_eq!(c.gitea_name.as_deref(), Some("baldur-runner"));
        let remote_only = capacity_of(None, Some(&g));
        assert_eq!(remote_only.managed, None);
        assert_eq!(remote_only.labels, vec!["gitea-label"]);
        let local_only = capacity_of(Some(&l), None);
        assert_eq!(local_only.gitea_id, Some(5));
        assert_eq!(local_only.gitea_name, None);
        let json = plugin_toolkit::serde_json::to_value(RunnerView {
            name: "baldur".into(),
            summary: c,
            gitea: Some(g),
            local: Some(l),
        })
        .unwrap();
        assert_eq!(json["capacity"], 4);
        assert_eq!(json["giteaId"], 5);
        assert_eq!(json["containerOptions"], "--cpus=8");
        assert_eq!(json["managed"], true);
    }

    #[test]
    fn host_labels_as_root_are_refused_unless_forced() {
        assert!(check_host_as_root(Mode::Host, true, false).is_err());
        assert!(check_host_as_root(Mode::Host, true, true).is_ok());
        assert!(check_host_as_root(Mode::Host, false, false).is_ok());
        assert!(check_host_as_root(Mode::Docker, true, false).is_ok());
    }

    #[test]
    fn unmanaged_upgrades_need_opt_in_explicit_version_and_same_major() {
        assert_eq!(
            upgrade_target(true, None, false, false).unwrap(),
            (DEFAULT_VERSION.to_string(), None)
        );
        assert!(upgrade_target(false, Some("4.1.0"), false, false).is_err());
        assert!(upgrade_target(false, None, true, false).is_err());
        assert_eq!(
            upgrade_target(false, Some("4.1.0"), true, false).unwrap().1,
            Some(4)
        );
        assert_eq!(
            upgrade_target(false, Some("4.1.0"), true, true).unwrap().1,
            None
        );
    }

    #[tokio::test]
    async fn dry_run_returns_a_detailed_plan_and_touches_nothing() {
        let home = std::env::temp_dir().join(format!("gitea-plan-{}", std::process::id()));
        let host = LocalHost {
            init: Init::Launchd,
            home: home.clone(),
            uid: 501,
        };
        let l = Layout::managed(Init::Launchd, "r1", &home);
        let steps = plan::upgrade_steps(&l, 501, ServiceState::Running, &artifact(), None, None);
        let exec = Executor {
            host: &host,
            gitea: None,
        };
        let out = plan_or_apply(
            "gitea.runner.upgrade",
            &upgrade_args(true),
            false,
            None,
            "r1",
            "upgrade".into(),
            steps,
            None,
            vec![],
            exec,
            vec![],
            vec![],
        )
        .await
        .unwrap();
        let RunnerChange::Plan(plan) = out else {
            panic!("expected a plan");
        };
        assert!(plan.dry_run && plan.detailed);
        assert_eq!(plan.tool, "gitea.runner.upgrade");
        assert_eq!(plan.changes.len(), 2);
        assert_eq!(plan.changes[0].action, "install-binary");
        assert!(
            plan.changes[0]
                .detail
                .as_deref()
                .unwrap()
                .contains("host gitea.com")
        );
        assert_eq!(
            plan.changes[1].target,
            "launchctl kickstart -k gui/501/com.argyle.gitea-runner.r1"
        );
        assert!(!home.exists(), "dry run must not create anything");
        let json = plugin_toolkit::serde_json::to_string(&RunnerChange::Plan(plan)).unwrap();
        assert!(json.contains("\"dryRun\":true"), "{json}");
    }

    #[tokio::test]
    async fn execute_is_refused_without_admin_even_past_the_verb_guard() {
        let host = LocalHost {
            init: Init::Launchd,
            home: std::env::temp_dir().join("gitea-noexec"),
            uid: 501,
        };
        let exec = Executor {
            host: &host,
            gitea: None,
        };
        let err = plan_or_apply(
            "t",
            &upgrade_args(false),
            true,
            None,
            "r1",
            "s".into(),
            vec![Step::Run {
                argv: vec!["false".into()],
                tolerate_failure: false,
            }],
            None,
            vec![],
            exec,
            vec![],
            vec![],
        )
        .await
        .unwrap_err()
        .to_string();
        assert!(err.contains("permission denied"), "{err}");
    }

    #[tokio::test]
    async fn dry_run_names_a_privilege_blocker_and_execute_refuses() {
        let host = LocalHost {
            init: Init::Systemd,
            home: "/home/orca".into(),
            uid: 1000,
        };
        let l = Layout::managed(Init::Systemd, "r1", &host.home);
        let steps = plan::upgrade_steps(&l, 1000, ServiceState::Running, &artifact(), None, None);
        let mk = || Executor {
            host: &host,
            gitea: None,
        };
        let RunnerChange::Plan(plan) = plan_or_apply(
            "t",
            &upgrade_args(true),
            false,
            None,
            "r1",
            "s".into(),
            steps.clone(),
            None,
            vec![],
            mk(),
            vec![],
            vec![],
        )
        .await
        .unwrap() else {
            panic!("expected plan");
        };
        assert!(plan.summary.contains("need root"), "{}", plan.summary);
        let err = plan_or_apply(
            "t",
            &upgrade_args(false),
            true,
            Some(&admin()),
            "r1",
            "s".into(),
            steps,
            None,
            vec![],
            mk(),
            vec![],
            vec![],
        )
        .await
        .unwrap_err()
        .to_string();
        assert!(err.contains("refusing to execute"), "{err}");
    }

    fn sh(cmd: &str) -> Step {
        Step::Run {
            argv: vec![cmd.into()],
            tolerate_failure: false,
        }
    }

    async fn apply_with_rollback(
        home: &std::path::Path,
        steps: Vec<Step>,
        rollback: plan::Rollback,
    ) -> String {
        let host = LocalHost {
            init: Init::Launchd,
            home: home.to_path_buf(),
            uid: 501,
        };
        let exec = Executor {
            host: &host,
            gitea: None,
        };
        plan_or_apply(
            "gitea.runner.adopt",
            &upgrade_args(false),
            true,
            Some(&admin()),
            "r1",
            "s".into(),
            steps,
            Some(rollback),
            vec![host.lock_runner("r1").unwrap()],
            exec,
            vec![],
            vec![],
        )
        .await
        .unwrap_err()
        .to_string()
    }

    #[tokio::test]
    async fn a_failure_mid_takeover_runs_the_rollback_and_reports_it() {
        let home = std::env::temp_dir().join(format!("gitea-rollback-{}", std::process::id()));
        std::fs::create_dir_all(&home).unwrap();
        let copied = home.join(".runner");
        std::fs::write(&copied, "{}").unwrap();
        let rollback = |steps| plan::Rollback {
            armed: 1..=2,
            steps,
        };
        let undo = vec![
            Step::Remove {
                path: copied.clone(),
                recursive: false,
            },
            sh("true"),
        ];
        let err = apply_with_rollback(
            &home,
            vec![sh("true"), sh("false"), sh("true")],
            rollback(undo.clone()),
        )
        .await;
        assert!(err.contains("Rolled back: [remove-file"), "{err}");
        assert!(!copied.exists());

        std::fs::write(&copied, "{}").unwrap();
        let err = apply_with_rollback(&home, vec![sh("false")], rollback(undo)).await;
        assert!(!err.contains("Rolled back"), "{err}");
        assert!(
            copied.exists(),
            "a failure before the armed range keeps everything"
        );

        let err = apply_with_rollback(
            &home,
            vec![sh("true"), sh("true"), sh("false")],
            rollback(vec![
                sh("false"),
                Step::Remove {
                    path: copied.clone(),
                    recursive: false,
                },
            ]),
        )
        .await;
        assert!(err.contains("ROLLBACK FAILED at `run false`"), "{err}");
        assert!(
            err.contains(&format!("not done: [remove-file {}]", copied.display())),
            "{err}"
        );
        assert!(copied.exists());
        std::fs::remove_dir_all(&home).unwrap();
    }

    #[test]
    fn a_half_finished_takeover_of_the_same_registration_is_redone() {
        let l = Layout::managed(Init::Systemd, "baldur", std::path::Path::new("/root"));
        let state = |id: Option<i64>| RunnerState {
            scope: "instance".into(),
            version: "0.2.13".into(),
            runner_id: id,
            created_account: false,
            added_docker_group: false,
            pending_stale: vec![],
            container_options: None,
            force_pull: false,
            account_uid: None,
            rolled_back: id.is_none(),
        };
        assert!(!takeover_resume(None, None, 12).unwrap());
        let untagged = RunnerState {
            rolled_back: false,
            ..state(None)
        };
        assert!(takeover_resume(Some(&l), Some(&untagged), 12).is_err());
        assert!(takeover_resume(Some(&l), Some(&state(Some(12))), 12).unwrap());
        assert!(takeover_resume(Some(&l), Some(&state(Some(13))), 12).is_err());
        assert!(takeover_resume(Some(&l), Some(&state(None)), 12).unwrap());
        let home = std::env::temp_dir().join(format!("gitea-resume-{}", std::process::id()));
        let configured = Layout::managed(Init::Launchd, "baldur", &home);
        std::fs::create_dir_all(&configured.dir).unwrap();
        std::fs::write(&configured.config, "").unwrap();
        assert!(takeover_resume(Some(&configured), Some(&state(None)), 12).is_err());
        std::fs::remove_dir_all(&home).unwrap();
        assert!(takeover_resume(Some(&l), None, 12).is_err());
    }

    #[test]
    fn earlier_account_flags_count_only_while_the_recorded_account_is_present() {
        let rec = |uid| RunnerState {
            scope: "instance".into(),
            version: "0.2.13".into(),
            runner_id: None,
            created_account: true,
            added_docker_group: false,
            pending_stale: vec![],
            container_options: None,
            force_pull: false,
            account_uid: uid,
            rolled_back: true,
        };
        let passwd = "gitea-runner-r1:x:990:990::/:/sbin/nologin\n";
        let created = plan::AccountRecord {
            created: true,
            added_docker_group: false,
        };
        assert_eq!(
            prior_account_in_effect("gitea-runner-r1", Some(&rec(Some(990))), passwd, ""),
            (created, Some(990))
        );
        assert_eq!(
            prior_account_in_effect("gitea-runner-r1", Some(&rec(None)), passwd, ""),
            (created, None)
        );
        assert_eq!(
            prior_account_in_effect("gitea-runner-r1", Some(&rec(Some(991))), passwd, ""),
            (plan::AccountRecord::default(), None)
        );
        assert_eq!(
            prior_account_in_effect("gitea-runner-r1", Some(&rec(Some(990))), "", ""),
            (plan::AccountRecord::default(), None)
        );
    }

    #[tokio::test]
    async fn verbs_lock_the_runner_before_deciding_and_execute_needs_the_lock() {
        let home = std::env::temp_dir().join(format!("gitea-verb-lock-{}", std::process::id()));
        let host = LocalHost {
            init: Init::Launchd,
            home: home.clone(),
            uid: 501,
        };
        assert!(runner_locks(&host, &["r1"], false).unwrap().is_empty());
        let held = runner_locks(&host, &["r1", "r1", "r2"], true).unwrap();
        assert_eq!(held.len(), 2);
        assert!(
            host.lock_runner_within("r2", std::time::Duration::ZERO)
                .is_err()
        );
        drop(held);
        let exec = Executor {
            host: &host,
            gitea: None,
        };
        let err = plan_or_apply(
            "t",
            &upgrade_args(false),
            true,
            Some(&admin()),
            "r1",
            "s".into(),
            vec![sh("true")],
            None,
            vec![],
            exec,
            vec![],
            vec![],
        )
        .await
        .unwrap_err()
        .to_string();
        assert!(err.contains("without holding the lock"), "{err}");
        std::fs::remove_dir_all(&home).unwrap();
    }
}
