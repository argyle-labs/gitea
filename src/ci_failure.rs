//! Why CI failed, without reading Gitea by hand.
//!
//! `gitea.ci.failure` resolves a PR, commit or run to its failed Actions jobs
//! and returns each with its failed step, link and the error lines pulled from
//! its log ([`crate::log_excerpt`]). `gitea.ci.log` pages one job's cleaned
//! log. [`CiDiagnostics`] reports every open PR whose CI is failing as a
//! `diagnostics` finding naming the failed checks and linking the first one;
//! findings carry no log text.
//!
//! Every string a tool or finding returns passes through [`LogScrubber`] once,
//! at the output boundary.

use std::num::NonZeroUsize;
use std::time::Duration;

use plugin_toolkit::contract::BoxFuture;
use plugin_toolkit::contract::diagnostics::{
    DiagnoseArgs, DiagnosticsProvider, Finding, RepairArgs, RepairOutcome, Severity,
};
use plugin_toolkit::prelude::*;
use plugin_toolkit::time::Timestamp;

use crate::Config;
use crate::ci::{self, PrCheck, split_repo};
use crate::generated::types;
use crate::log_excerpt::{self, ErrorExcerpt, Extracted, LogPage, LogScrubber};
use crate::runner::api::{self as runner_api, status_error_needing};

const PROVIDER: &str = "gitea-ci";
/// The token scope reading statuses, runs, jobs and logs needs.
pub(crate) const READ_SCOPE: &str = "the read:repository scope";
const RUNS_PAGE: i64 = 20;
const JOBS_PAGE: i64 = 50;
/// Logs read per `gitea.ci.failure` call.
const MAX_LOGS: usize = 10;
/// The tail of a job log that is read; errors cluster at the end.
pub const LOG_TAIL_BYTES: u64 = 8 * 1024 * 1024;
const LOG_TAIL_RANGE: &str = "bytes=-8388608";
const DIAGNOSE_PRS: u32 = 30;
const DIAGNOSE_BUDGET: Duration = Duration::from_secs(60);
const DIAGNOSE_CONCURRENCY: NonZeroUsize = NonZeroUsize::MIN.saturating_add(3);

fn is_failed(state: &str) -> bool {
    matches!(state, "failure" | "error")
}

fn same_url(a: &str, b: &str) -> bool {
    a.trim_end_matches('/') == b.trim_end_matches('/')
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "camelCase")]
pub struct CheckFailure {
    /// Commit-status context, or the job name when no status names the job.
    pub context: String,
    pub status: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub description: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub url: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub run_id: Option<i64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub job_id: Option<i64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub job: Option<String>,
    /// The first step that concluded `failure`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub step: Option<String>,
    pub errors: Vec<ErrorExcerpt>,
    /// More errors matched than the excerpt holds, or only the log's tail
    /// was read.
    pub truncated: bool,
    /// Why the errors could not be read.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub error: Option<String>,
}

pub fn failed_step(job: &types::ActionWorkflowJob) -> Option<String> {
    job.steps
        .iter()
        .find(|s| s.conclusion.as_deref() == Some("failure"))
        .and_then(|s| s.name.clone())
}

fn job_failure(job: &types::ActionWorkflowJob, check: Option<&PrCheck>) -> CheckFailure {
    CheckFailure {
        context: check
            .map(|c| c.context.clone())
            .or_else(|| job.name.clone())
            .unwrap_or_default(),
        status: check
            .map(|c| c.status.clone())
            .or_else(|| job.conclusion.clone())
            .unwrap_or_default(),
        description: check.and_then(|c| c.description.clone()),
        url: job
            .html_url
            .clone()
            .or_else(|| check.and_then(|c| c.url.clone())),
        run_id: job.run_id,
        job_id: job.id,
        job: job.name.clone(),
        step: failed_step(job),
        errors: Vec::new(),
        truncated: false,
        error: None,
    }
}

/// Pair each failed check with the job its link points at, then add failed
/// jobs no check names. A failed check with no job is kept with a note.
/// Jobs are tracked by position, so jobs without an id stay distinct.
pub fn match_failures(checks: &[PrCheck], jobs: &[types::ActionWorkflowJob]) -> Vec<CheckFailure> {
    let job_for = |c: &PrCheck| {
        let url = c.url.as_deref()?;
        jobs.iter()
            .position(|j| j.html_url.as_deref().is_some_and(|h| same_url(h, url)))
    };
    let mut out = Vec::new();
    let mut claimed = vec![false; jobs.len()];
    for check in checks.iter().filter(|c| is_failed(&c.status)) {
        match job_for(check).and_then(|i| Some((i, jobs.get(i)?))) {
            Some((i, job)) => {
                if let Some(slot) = claimed.get_mut(i) {
                    *slot = true;
                }
                out.push(job_failure(job, Some(check)));
            }
            None => out.push(CheckFailure {
                context: check.context.clone(),
                status: check.status.clone(),
                description: check.description.clone(),
                url: check.url.clone(),
                run_id: None,
                job_id: None,
                job: None,
                step: None,
                errors: Vec::new(),
                truncated: false,
                error: Some("no Actions job on this commit matches the check's link".to_string()),
            }),
        }
    }
    out.extend(
        jobs.iter()
            .zip(claimed)
            .filter(|(j, taken)| !taken && j.conclusion.as_deref() == Some("failure"))
            .map(|(j, _)| job_failure(j, None)),
    );
    out
}

fn api_error(what: &str, e: &crate::generated::Error<()>) -> anyhow::Error {
    match e.status() {
        Some(s) => status_error_needing(what, s.as_u16(), "", READ_SCOPE),
        None => anyhow!("{what}: {e}"),
    }
}

/// A note when Gitea holds more items than the page read.
fn page_note(what: &str, read: usize, total: Option<i64>) -> Option<String> {
    total
        .filter(|t| usize::try_from(*t).is_ok_and(|t| t > read))
        .map(|t| format!("{what}: read {read} of {t}; the rest are not inspected"))
}

async fn fetch_pr_head(cfg: &Config, repo: &str, number: i64) -> Result<String> {
    let (o, r) = split_repo(repo)?;
    let what = format!("read PR {repo}#{number}");
    runner_api::verified_generated_client(cfg)?
        .repo_get_pull_request(o, r, number)
        .await
        .map_err(|e| api_error(&what, &e))?
        .into_inner()
        .head
        .and_then(|h| h.sha)
        .ok_or_else(|| anyhow!("{what}: PR has no head commit"))
}

async fn fetch_run(cfg: &Config, repo: &str, run: i64) -> Result<types::ActionWorkflowRun> {
    let (o, r) = split_repo(repo)?;
    Ok(runner_api::verified_generated_client(cfg)?
        .get_workflow_run(o, r, run)
        .await
        .map_err(|e| api_error(&format!("read run {run} of {repo}"), &e))?
        .into_inner())
}

async fn fetch_runs_for_sha(
    cfg: &Config,
    repo: &str,
    sha: &str,
) -> Result<types::ActionWorkflowRunsResponse> {
    let (o, r) = split_repo(repo)?;
    Ok(runner_api::verified_generated_client(cfg)?
        .get_workflow_runs(
            o,
            r,
            None,
            None,
            None,
            None,
            Some(sha),
            Some(RUNS_PAGE),
            None,
            None,
        )
        .await
        .map_err(|e| api_error(&format!("list runs of {repo}@{sha}"), &e))?
        .into_inner())
}

async fn fetch_run_jobs(
    cfg: &Config,
    repo: &str,
    run: i64,
) -> Result<types::ActionWorkflowJobsResponse> {
    let (o, r) = split_repo(repo)?;
    Ok(runner_api::verified_generated_client(cfg)?
        .list_workflow_run_jobs(o, r, run, Some(JOBS_PAGE), None, None, None, None)
        .await
        .map_err(|e| api_error(&format!("list jobs of run {run} in {repo}"), &e))?
        .into_inner())
}

pub struct JobLog {
    pub text: String,
    /// Only the last [`LOG_TAIL_BYTES`] were read.
    pub truncated: bool,
}

/// `Content-Range: bytes <start>-<end>/<total>` says the body starts mid-log.
fn starts_mid_log(content_range: Option<&str>) -> bool {
    content_range
        .and_then(|v| v.strip_prefix("bytes "))
        .and_then(|v| v.split_once('-'))
        .and_then(|(start, _)| start.trim().parse::<u64>().ok())
        .is_some_and(|start| start > 0)
}

/// The tail of a log body; a body that starts mid-log loses its partial
/// first line.
pub fn tail_log(body: &[u8], mid_log: bool) -> JobLog {
    let cap = usize::try_from(LOG_TAIL_BYTES).unwrap_or(usize::MAX);
    let cut = body.len().saturating_sub(cap);
    let mut tail = body.get(cut..).unwrap_or_default();
    let truncated = mid_log || cut > 0;
    if truncated && let Some(nl) = tail.iter().position(|b| *b == b'\n') {
        tail = tail.get(nl + 1..).unwrap_or_default();
    }
    JobLog {
        text: String::from_utf8_lossy(tail).into_owned(),
        truncated,
    }
}

/// The log's last [`LOG_TAIL_BYTES`], asked for as a suffix range. The
/// delegated HTTP seam returns whole bodies, so the range plus `max_body`
/// is what bounds the transfer; a server that ignores the range and sends
/// a larger body fails the call instead.
async fn fetch_job_log(cfg: &Config, repo: &str, job: i64) -> Result<JobLog> {
    let (o, r) = split_repo(repo)?;
    let what = format!("read log of job {job} in {repo}");
    let url = format!(
        "{}/repos/{}/{}/actions/jobs/{job}/logs",
        cfg.base_url.trim_end_matches('/'),
        plugin_toolkit::url::encode(o),
        plugin_toolkit::url::encode(r),
    );
    let resp = runner_api::verified_client(cfg)?
        .get(url)
        .header(
            "range",
            plugin_toolkit::reqwest::header::HeaderValue::from_static(LOG_TAIL_RANGE),
        )
        .max_body(LOG_TAIL_BYTES + 64 * 1024)
        .send()
        .await
        .map_err(|e| anyhow!("{what}: {e}"))?;
    let status = resp.status().as_u16();
    let mid_log = starts_mid_log(
        resp.headers()
            .get("content-range")
            .and_then(|v| v.to_str().ok()),
    );
    let body = resp.bytes().await.map_err(|e| anyhow!("{what}: {e}"))?;
    if !(200..300).contains(&status) {
        let text = scrubber(cfg).scrub(&String::from_utf8_lossy(&body));
        return Err(status_error_needing(&what, status, &text, READ_SCOPE));
    }
    Ok(tail_log(&body, mid_log))
}

pub(crate) fn scrubber(cfg: &Config) -> LogScrubber {
    LogScrubber::new([cfg.token.clone()])
}

#[derive(Debug, Clone, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "camelCase")]
pub struct CiFailureOutput {
    pub repo: String,
    pub sha: String,
    /// Combined commit status; absent when looked up by run.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub state: Option<String>,
    pub failures: Vec<CheckFailure>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub notes: Vec<String>,
}

impl CiFailureOutput {
    /// Excerpts are scrubbed by [`log_excerpt::extract`]; this covers every
    /// other string.
    fn scrubbed(mut self, s: &LogScrubber) -> Self {
        let opt = |v: &mut Option<String>| {
            if let Some(t) = v.as_mut() {
                *t = s.scrub(t);
            }
        };
        for n in &mut self.notes {
            *n = s.scrub(n);
        }
        for f in &mut self.failures {
            f.context = s.scrub(&f.context);
            opt(&mut f.description);
            opt(&mut f.url);
            opt(&mut f.job);
            opt(&mut f.step);
            opt(&mut f.error);
        }
        self
    }
}

enum Target {
    Sha(String),
    Run(i64),
}

/// The failed checks of `target` with up to `max_logs` job logs read for
/// their errors.
async fn failures(
    cfg: &Config,
    repo: &str,
    target: Target,
    max_logs: usize,
) -> Result<CiFailureOutput> {
    let mut notes = Vec::new();
    let (sha, runs, checks, state) = match target {
        Target::Run(id) => {
            let run = fetch_run(cfg, repo, id).await?;
            (
                run.head_sha.clone().unwrap_or_default(),
                vec![run],
                Vec::new(),
                None,
            )
        }
        Target::Sha(sha) => {
            let (raw, total) = ci::fetch_combined_status(cfg, repo, &sha).await?;
            let status = ci::pr_ci(raw, total);
            notes.extend(status.note);
            let runs = fetch_runs_for_sha(cfg, repo, &sha).await?;
            notes.extend(page_note(
                &format!("runs of {sha}"),
                runs.workflow_runs.len(),
                runs.total_count,
            ));
            (sha, runs.workflow_runs, status.checks, Some(status.state))
        }
    };
    let mut jobs = Vec::new();
    for run in runs.iter().filter_map(|r| r.id) {
        match fetch_run_jobs(cfg, repo, run).await {
            Ok(page) => {
                notes.extend(page_note(
                    &format!("jobs of run {run}"),
                    page.jobs.len(),
                    page.total_count,
                ));
                jobs.extend(page.jobs);
            }
            Err(e) => notes.push(format!("{e:#}")),
        }
    }
    let mut failures = match_failures(&checks, &jobs);
    let scrub = scrubber(cfg);
    let mut read = 0;
    for f in failures.iter_mut().filter(|_| max_logs > 0) {
        let Some(job) = f.job_id else { continue };
        if read >= max_logs {
            f.error = Some(format!(
                "log not read: only {max_logs} logs are read per call; use gitea.ci.log --job {job}"
            ));
            continue;
        }
        read += 1;
        match fetch_job_log(cfg, repo, job).await {
            Ok(log) => {
                let Extracted { errors, truncated } = log_excerpt::extract(&log.text, &scrub);
                if errors.is_empty() {
                    f.error = Some(format!(
                        "no known error pattern in the log; use gitea.ci.log --job {job}"
                    ));
                }
                f.errors = errors;
                f.truncated = truncated || log.truncated;
            }
            Err(e) => f.error = Some(format!("{e:#}")),
        }
    }
    Ok(CiFailureOutput {
        repo: repo.to_string(),
        sha,
        state,
        failures,
        notes,
    }
    .scrubbed(&scrub))
}

#[derive(clap::Args, Serialize, Deserialize, JsonSchema)]
pub struct CiFailureArgs {
    /// Registered Gitea endpoint.
    #[arg(long)]
    pub endpoint: String,
    /// Repository (`owner/name`).
    #[arg(long)]
    pub repo: String,
    /// Pull request number; its head commit is inspected.
    #[arg(long)]
    #[serde(default)]
    pub pr: Option<i64>,
    /// Commit SHA.
    #[arg(long)]
    #[serde(default)]
    pub sha: Option<String>,
    /// Actions run id.
    #[arg(long)]
    #[serde(default)]
    pub run: Option<i64>,
}

#[orca_tool(
    id = "019b5b2c-4a10-7d4e-9f1a-6c2e8d0b3a71",
    domain = "gitea",
    verb = "ci.failure",
    role = "admin",
    description = "Why CI failed for a PR, commit or Actions run: each failed check with its job, failed step, link and the error lines from its log (scrubbed, bounded)."
)]
pub async fn gitea_ci_failure(args: CiFailureArgs, _ctx: &ToolCtx) -> Result<CiFailureOutput> {
    let cfg = crate::tools::resolve_config(&args.endpoint).await?;
    let target = match (args.pr, args.sha, args.run) {
        (Some(pr), None, None) => Target::Sha(fetch_pr_head(&cfg, &args.repo, pr).await?),
        (None, Some(sha), None) => Target::Sha(sha),
        (None, None, Some(run)) => Target::Run(run),
        _ => bail!("give exactly one of --pr, --sha or --run"),
    };
    failures(&cfg, &args.repo, target, MAX_LOGS).await
}

#[derive(clap::Args, Serialize, Deserialize, JsonSchema)]
pub struct CiLogArgs {
    /// Registered Gitea endpoint.
    #[arg(long)]
    pub endpoint: String,
    /// Repository (`owner/name`).
    #[arg(long)]
    pub repo: String,
    /// Actions job id (`jobId` in `gitea.ci.failure`).
    #[arg(long)]
    pub job: i64,
    /// First line to return, 0-based, within the log tail that is read.
    #[arg(long)]
    #[serde(default)]
    pub offset: Option<usize>,
    /// Lines to return (1-2000, default 500).
    #[arg(long)]
    #[serde(default)]
    pub limit: Option<usize>,
}

#[derive(Debug, Clone, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "camelCase")]
pub struct CiLogOutput {
    pub job_id: i64,
    /// Only the log's last 8 MiB were read; line numbers count from there.
    pub truncated: bool,
    #[serde(flatten)]
    pub page: LogPage,
}

#[orca_tool(
    id = "019b5b2c-4a10-7f02-8b3d-1e5a9c7f2d48",
    domain = "gitea",
    verb = "ci.log",
    role = "admin",
    description = "One page of an Actions job log (its last 8 MiB) with runner timestamps and colour removed and secrets scrubbed."
)]
pub async fn gitea_ci_log(args: CiLogArgs, _ctx: &ToolCtx) -> Result<CiLogOutput> {
    let cfg = crate::tools::resolve_config(&args.endpoint).await?;
    let log = fetch_job_log(&cfg, &args.repo, args.job).await?;
    Ok(CiLogOutput {
        job_id: args.job,
        truncated: log.truncated,
        page: log_excerpt::page(
            &log.text,
            args.offset.unwrap_or(0),
            args.limit,
            &scrubber(&cfg),
        ),
    })
}

/// A failing PR as a finding: the failed checks and a link, never log text,
/// since diagnostics are read by callers that may not see private logs.
pub fn pr_finding(endpoint: &str, pr: &ci::PrView, out: &CiFailureOutput) -> Finding {
    let contexts: Vec<&str> = out.failures.iter().map(|f| f.context.as_str()).collect();
    let link = out
        .failures
        .first()
        .and_then(|f| f.url.as_deref())
        .or(pr.url.as_deref())
        .unwrap_or_default();
    let checks = if contexts.is_empty() {
        "unknown check".to_string()
    } else {
        contexts.join(", ")
    };
    Finding {
        id: format!("pr-ci:{endpoint}:{}#{}", pr.repo, pr.number),
        provider: PROVIDER.to_string(),
        severity: Severity::Warn,
        title: format!("{}#{} CI failing: {checks}", pr.repo, pr.number),
        detail: format!(
            "failed: {checks}; run gitea.ci.failure --repo {} --pr {} for the errors, or open {link}",
            pr.repo, pr.number
        ),
        repair: None,
    }
}

fn scan_error(id: String, title: String, e: &anyhow::Error, s: &LogScrubber) -> Finding {
    Finding {
        id,
        provider: PROVIDER.to_string(),
        severity: Severity::Warn,
        title,
        detail: s.scrub(&format!("{e:#}")),
        repair: None,
    }
}

fn deadline_finding(endpoint: &str, checked: usize, total: usize) -> Finding {
    Finding {
        id: format!("pr-ci-deadline:{endpoint}"),
        provider: PROVIDER.to_string(),
        severity: Severity::Info,
        title: format!("Gitea {endpoint}: PR CI scan hit its deadline"),
        detail: format!(
            "stopped after {}s; {checked} of {total} failing PR(s) inspected, findings are partial",
            DIAGNOSE_BUDGET.as_secs()
        ),
        repair: None,
    }
}

struct PastDeadline;

async fn diagnose_endpoint(endpoint: &str, deadline: tokio::time::Instant) -> Vec<Finding> {
    let cfg = match crate::tools::resolve_config(endpoint).await {
        Ok(c) => c,
        Err(e) => {
            return vec![scan_error(
                format!("pr-ci-scan:{endpoint}"),
                format!("Gitea {endpoint} PR CI could not be scanned"),
                &e,
                &LogScrubber::new(Vec::<String>::new()),
            )];
        }
    };
    let scrub = scrubber(&cfg);
    let listed = tokio::time::timeout_at(
        deadline,
        ci::list_open_prs(
            &cfg,
            None,
            None,
            DIAGNOSE_PRS,
            Timestamp::now().unix_seconds(),
        ),
    )
    .await;
    let prs = match listed {
        Ok(Ok(prs)) => prs,
        Ok(Err(e)) => {
            return vec![scan_error(
                format!("pr-ci-scan:{endpoint}"),
                format!("Gitea {endpoint} PR CI could not be scanned"),
                &e,
                &scrub,
            )];
        }
        Err(_) => return vec![deadline_finding(endpoint, 0, 0)],
    };
    let failing: Vec<&ci::PrView> = prs
        .iter()
        .filter(|pr| pr.head_sha.is_some() && pr.ci.as_ref().is_some_and(|c| is_failed(&c.state)))
        .collect();
    let (cfg, scrub, failing_ref) = (&cfg, &scrub, &failing);
    let done = plugin_toolkit::reactor::fan_out(
        0..failing.len(),
        DIAGNOSE_CONCURRENCY,
        |i: usize| async move {
            let Some(pr) = failing_ref.get(i).copied() else {
                return Err(PastDeadline);
            };
            let sha = pr.head_sha.clone().unwrap_or_default();
            match tokio::time::timeout_at(deadline, failures(cfg, &pr.repo, Target::Sha(sha), 0))
                .await
            {
                Ok(Ok(f)) => Ok(pr_finding(endpoint, pr, &f)),
                Ok(Err(e)) => Ok(scan_error(
                    format!("pr-ci:{endpoint}:{}#{}", pr.repo, pr.number),
                    format!(
                        "{}#{} CI failing; failure detail unavailable",
                        pr.repo, pr.number
                    ),
                    &e,
                    scrub,
                )),
                Err(_) => Err(PastDeadline),
            }
        },
    )
    .await;
    let mut out: Vec<Finding> = done.ok.into_iter().map(|(_, f)| f).collect();
    if !done.errors.is_empty() {
        out.push(deadline_finding(endpoint, out.len(), failing.len()));
    }
    if failing.is_empty() {
        out.push(Finding {
            id: format!("pr-ci:{endpoint}"),
            provider: PROVIDER.to_string(),
            severity: Severity::Ok,
            title: format!("Gitea {endpoint}: no open PR has failing CI"),
            detail: format!("{} open PR(s) checked", prs.len()),
            repair: None,
        });
    }
    out
}

async fn diagnose() -> Vec<Finding> {
    let endpoints = match crate::tools::endpoint_db::list() {
        Ok(e) => e,
        Err(e) => {
            return vec![scan_error(
                "pr-ci-scan".to_string(),
                "Gitea endpoints could not be listed".to_string(),
                &e,
                &LogScrubber::new(Vec::<String>::new()),
            )];
        }
    };
    let deadline = tokio::time::Instant::now() + DIAGNOSE_BUDGET;
    let mut out = Vec::new();
    for ep in endpoints.into_iter().filter(|e| e.enabled) {
        out.extend(diagnose_endpoint(&ep.name, deadline).await);
    }
    out
}

pub struct CiDiagnostics;

impl DiagnosticsProvider for CiDiagnostics {
    fn name(&self) -> &str {
        PROVIDER
    }

    fn diagnose(&self, _args: DiagnoseArgs) -> BoxFuture<'_, anyhow::Result<Vec<Finding>>> {
        Box::pin(async move { Ok(diagnose().await) })
    }

    fn repair(&self, args: RepairArgs) -> BoxFuture<'_, anyhow::Result<RepairOutcome>> {
        Box::pin(async move {
            Ok(RepairOutcome {
                id: args.repair_id.clone(),
                provider: PROVIDER.to_string(),
                ok: false,
                message: format!(
                    "gitea-ci has no repair '{}'; failing CI is fixed by a new push",
                    args.repair_id
                ),
            })
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn job(id: i64, name: &str, conclusion: &str, url: &str) -> types::ActionWorkflowJob {
        plugin_toolkit::serde_json::from_value(plugin_toolkit::serde_json::json!({
            "id": id,
            "run_id": 9,
            "name": name,
            "conclusion": conclusion,
            "html_url": url,
            "steps": [
                {"name": "checkout", "conclusion": "success"},
                {"name": "clippy", "conclusion": "failure"},
                {"name": "test", "conclusion": "skipped"}
            ]
        }))
        .unwrap()
    }

    fn check(context: &str, status: &str, url: Option<&str>) -> PrCheck {
        PrCheck {
            context: context.into(),
            status: status.into(),
            description: Some("Failing after 1m".into()),
            url: url.map(Into::into),
        }
    }

    #[test]
    fn failed_checks_pair_with_their_jobs() {
        let jobs = [
            job(
                1,
                "lint",
                "failure",
                "https://g.test/o/r/actions/runs/5/jobs/0",
            ),
            job(
                2,
                "build",
                "success",
                "https://g.test/o/r/actions/runs/5/jobs/1",
            ),
            job(
                3,
                "deny",
                "failure",
                "https://g.test/o/r/actions/runs/5/jobs/2",
            ),
        ];
        let checks = [
            check(
                "ci / lint (pull_request)",
                "failure",
                Some("https://g.test/o/r/actions/runs/5/jobs/0/"),
            ),
            check(
                "ci / build (pull_request)",
                "success",
                Some("https://g.test/o/r/actions/runs/5/jobs/1"),
            ),
            check("external", "error", None),
        ];
        let f = match_failures(&checks, &jobs);
        assert_eq!(f.len(), 3);
        assert_eq!(f[0].context, "ci / lint (pull_request)");
        assert_eq!(f[0].job_id, Some(1));
        assert_eq!(f[0].step.as_deref(), Some("clippy"));
        assert_eq!(f[1].context, "external");
        assert!(f[1].job_id.is_none() && f[1].error.is_some());
        assert_eq!(f[2].context, "deny");
        assert_eq!(f[2].status, "failure");
        assert_eq!(f[2].job_id, Some(3));
    }

    #[test]
    fn pr_finding_carries_cause_and_link() {
        let mut failure = job_failure(
            &job(
                1,
                "lint",
                "failure",
                "https://g.test/o/r/actions/runs/5/jobs/0",
            ),
            None,
        );
        failure.errors = vec![ErrorExcerpt {
            kind: log_excerpt::ErrorKind::Compiler,
            line: 12,
            text: "error[E0425]: cannot find function `x`\n --> src/lib.rs:1:1".into(),
        }];
        let out = CiFailureOutput {
            repo: "o/r".into(),
            sha: "abc".into(),
            state: Some("failure".into()),
            failures: vec![failure],
            notes: Vec::new(),
        };
        let pr: ci::PrView =
            plugin_toolkit::serde_json::from_value(plugin_toolkit::serde_json::json!({
                "repo": "o/r", "number": 4, "title": null, "author": null, "headBranch": null,
                "headSha": "abc", "baseBranch": null, "draft": false, "mergeable": null,
                "updatedSecsAgo": null, "url": "https://g.test/o/r/pulls/4", "ci": null
            }))
            .unwrap();
        let f = pr_finding("home", &pr, &out);
        assert_eq!(f.id, "pr-ci:home:o/r#4");
        assert_eq!(f.severity, Severity::Warn);
        assert_eq!(f.title, "o/r#4 CI failing: lint");
        assert_eq!(
            f.detail,
            "failed: lint; run gitea.ci.failure --repo o/r --pr 4 for the errors, or open https://g.test/o/r/actions/runs/5/jobs/0"
        );
        assert!(!f.detail.contains("E0425"));
    }

    #[test]
    fn jobs_without_ids_stay_distinct() {
        let mut a = job(
            0,
            "a",
            "failure",
            "https://g.test/o/r/actions/runs/5/jobs/0",
        );
        let mut b = job(
            0,
            "b",
            "failure",
            "https://g.test/o/r/actions/runs/5/jobs/1",
        );
        a.id = None;
        b.id = None;
        let checks = [check(
            "ci / a",
            "failure",
            Some("https://g.test/o/r/actions/runs/5/jobs/0"),
        )];
        let f = match_failures(&checks, &[a, b]);
        let names: Vec<_> = f.iter().map(|f| f.context.as_str()).collect();
        assert_eq!(names, ["ci / a", "b"]);
    }

    #[test]
    fn page_notes_flag_unread_items() {
        assert_eq!(
            page_note("runs of abc", 20, Some(31)).as_deref(),
            Some("runs of abc: read 20 of 31; the rest are not inspected")
        );
        assert_eq!(page_note("runs", 3, Some(3)), None);
        assert_eq!(page_note("runs", 3, None), None);
    }

    #[test]
    fn range_header_asks_for_the_tail_cap() {
        assert_eq!(LOG_TAIL_RANGE, format!("bytes=-{LOG_TAIL_BYTES}"));
    }

    #[test]
    fn log_tail_drops_the_partial_first_line() {
        assert!(starts_mid_log(Some("bytes 100-199/200")));
        assert!(!starts_mid_log(Some("bytes 0-199/200")));
        assert!(!starts_mid_log(None));
        let whole = tail_log(b"a\nb\n", false);
        assert_eq!((whole.text.as_str(), whole.truncated), ("a\nb\n", false));
        let tail = tail_log(b"rtial\nnext\n", true);
        assert_eq!((tail.text.as_str(), tail.truncated), ("next\n", true));
    }

    #[test]
    fn output_strings_are_scrubbed() {
        let mut f = job_failure(&job(1, "lint", "failure", "https://g.test/x"), None);
        f.error = Some("HTTP 500: token sekret-endpoint-token at op://vault/gitea/token".into());
        f.description = Some("uses sekret-endpoint-token".into());
        let out = CiFailureOutput {
            repo: "o/r".into(),
            sha: "abc".into(),
            state: None,
            failures: vec![f],
            notes: vec!["note sekret-endpoint-token".into()],
        }
        .scrubbed(&LogScrubber::new(["sekret-endpoint-token"]));
        let json = plugin_toolkit::serde_json::to_string(&out).unwrap();
        assert!(!json.contains("sekret-endpoint-token"), "{json}");
        assert!(!json.contains("op://"), "{json}");
    }
}
