//! Why CI failed, without reading Gitea by hand.
//!
//! `gitea.ci.failure` resolves a PR, commit or run to its failed Actions jobs
//! and returns each with its failed step, link and the error lines pulled from
//! its log ([`crate::log_excerpt`]). `gitea.ci.log` pages one job's cleaned
//! log. [`CiDiagnostics`] reports every open PR whose CI is failing as a
//! `diagnostics` finding carrying the first error as its cause.

use plugin_toolkit::Scrubber;
use plugin_toolkit::contract::BoxFuture;
use plugin_toolkit::contract::diagnostics::{
    DiagnoseArgs, DiagnosticsProvider, Finding, RepairArgs, RepairOutcome, Severity,
};
use plugin_toolkit::prelude::*;
use plugin_toolkit::time::Timestamp;

use crate::Config;
use crate::ci::{self, PrCheck, split_repo};
use crate::generated::types;
use crate::log_excerpt::{self, ErrorExcerpt, Extracted, LogPage};
use crate::runner::api::{self as runner_api, status_error};

const PROVIDER: &str = "gitea-ci";
const RUNS_PAGE: i64 = 20;
const JOBS_PAGE: i64 = 50;
/// Logs read per `gitea.ci.failure` call; each can be megabytes.
const MAX_LOGS: usize = 10;
const DIAGNOSE_PRS: u32 = 30;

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
    pub truncated: bool,
    /// Why the errors could not be read.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub error: Option<String>,
}

impl CheckFailure {
    fn cause(&self) -> String {
        self.errors
            .first()
            .and_then(|e| e.text.lines().find(|l| !l.trim().is_empty()))
            .map(str::to_owned)
            .or_else(|| self.error.clone())
            .or_else(|| self.description.clone())
            .unwrap_or_else(|| format!("{} {}", self.context, self.status))
    }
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
pub fn match_failures(checks: &[PrCheck], jobs: &[types::ActionWorkflowJob]) -> Vec<CheckFailure> {
    let failed_jobs: Vec<&types::ActionWorkflowJob> = jobs
        .iter()
        .filter(|j| j.conclusion.as_deref() == Some("failure"))
        .collect();
    let job_for = |c: &PrCheck| {
        let url = c.url.as_deref()?;
        jobs.iter()
            .find(|j| j.html_url.as_deref().is_some_and(|h| same_url(h, url)))
    };
    let mut out = Vec::new();
    let mut claimed = Vec::new();
    for check in checks.iter().filter(|c| is_failed(&c.status)) {
        match job_for(check) {
            Some(job) => {
                claimed.push(job.id);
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
        failed_jobs
            .into_iter()
            .filter(|j| !claimed.contains(&j.id))
            .map(|j| job_failure(j, None)),
    );
    out
}

fn api_error(what: &str, e: &crate::generated::Error<()>) -> anyhow::Error {
    match e.status() {
        Some(s) => status_error(what, s.as_u16(), ""),
        None => anyhow!("{what}: {e}"),
    }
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
) -> Result<Vec<types::ActionWorkflowRun>> {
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
        .into_inner()
        .workflow_runs)
}

async fn fetch_run_jobs(
    cfg: &Config,
    repo: &str,
    run: i64,
) -> Result<Vec<types::ActionWorkflowJob>> {
    let (o, r) = split_repo(repo)?;
    Ok(runner_api::verified_generated_client(cfg)?
        .list_workflow_run_jobs(o, r, run, Some(JOBS_PAGE), None, None, None, None)
        .await
        .map_err(|e| api_error(&format!("list jobs of run {run} in {repo}"), &e))?
        .into_inner()
        .jobs)
}

async fn fetch_job_log(cfg: &Config, repo: &str, job: i64) -> Result<String> {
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
        .send()
        .await
        .map_err(|e| anyhow!("{what}: {e}"))?;
    let status = resp.status().as_u16();
    let body = resp.text().await.map_err(|e| anyhow!("{what}: {e}"))?;
    if !(200..300).contains(&status) {
        return Err(status_error(&what, status, &body));
    }
    Ok(body)
}

fn scrubber(cfg: &Config) -> Scrubber {
    Scrubber::new([cfg.token.clone()])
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
            (sha, runs, status.checks, Some(status.state))
        }
    };
    let mut jobs = Vec::new();
    for run in runs.iter().filter_map(|r| r.id) {
        match fetch_run_jobs(cfg, repo, run).await {
            Ok(j) => jobs.extend(j),
            Err(e) => notes.push(format!("{e:#}")),
        }
    }
    let mut failures = match_failures(&checks, &jobs);
    let scrub = scrubber(cfg);
    let mut read = 0;
    for f in &mut failures {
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
                let Extracted { errors, truncated } = log_excerpt::extract(&log, &scrub);
                if errors.is_empty() {
                    f.error = Some(format!(
                        "no known error pattern in the log; use gitea.ci.log --job {job}"
                    ));
                }
                f.errors = errors;
                f.truncated = truncated;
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
    })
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
    /// First line to return, 0-based.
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
    #[serde(flatten)]
    pub page: LogPage,
}

#[orca_tool(
    id = "019b5b2c-4a10-7f02-8b3d-1e5a9c7f2d48",
    domain = "gitea",
    verb = "ci.log",
    role = "admin",
    description = "One page of an Actions job log with runner timestamps and colour removed and secrets scrubbed."
)]
pub async fn gitea_ci_log(args: CiLogArgs, _ctx: &ToolCtx) -> Result<CiLogOutput> {
    let cfg = crate::tools::resolve_config(&args.endpoint).await?;
    let log = fetch_job_log(&cfg, &args.repo, args.job).await?;
    Ok(CiLogOutput {
        job_id: args.job,
        page: log_excerpt::page(&log, args.offset.unwrap_or(0), args.limit, &scrubber(&cfg)),
    })
}

pub fn pr_finding(endpoint: &str, pr: &ci::PrView, out: &CiFailureOutput) -> Finding {
    let contexts: Vec<&str> = out.failures.iter().map(|f| f.context.as_str()).collect();
    let first = out.failures.first();
    let cause = first.map_or_else(|| "CI reports failure".to_string(), CheckFailure::cause);
    let link = first
        .and_then(|f| f.url.as_deref())
        .or(pr.url.as_deref())
        .unwrap_or_default();
    Finding {
        id: format!("pr-ci:{endpoint}:{}#{}", pr.repo, pr.number),
        provider: PROVIDER.to_string(),
        severity: Severity::Warn,
        title: format!(
            "{}#{} CI failing: {}",
            pr.repo,
            pr.number,
            if contexts.is_empty() {
                "unknown check".to_string()
            } else {
                contexts.join(", ")
            }
        ),
        detail: format!("{cause}; fix and push, details at {link}"),
        repair: None,
    }
}

fn scan_error(id: String, title: String, e: &anyhow::Error) -> Finding {
    Finding {
        id,
        provider: PROVIDER.to_string(),
        severity: Severity::Warn,
        title,
        detail: format!("{e:#}"),
        repair: None,
    }
}

async fn diagnose_endpoint(endpoint: &str) -> Result<Vec<Finding>> {
    let cfg = crate::tools::resolve_config(endpoint).await?;
    let prs = ci::list_open_prs(
        &cfg,
        None,
        None,
        DIAGNOSE_PRS,
        Timestamp::now().unix_seconds(),
    )
    .await?;
    let mut out = Vec::new();
    for pr in &prs {
        let (Some(status), Some(sha)) = (pr.ci.as_ref(), pr.head_sha.as_deref()) else {
            continue;
        };
        if !is_failed(&status.state) {
            continue;
        }
        out.push(
            match failures(&cfg, &pr.repo, Target::Sha(sha.to_string()), 1).await {
                Ok(f) => pr_finding(endpoint, pr, &f),
                Err(e) => scan_error(
                    format!("pr-ci:{endpoint}:{}#{}", pr.repo, pr.number),
                    format!(
                        "{}#{} CI failing; failure detail unavailable",
                        pr.repo, pr.number
                    ),
                    &e,
                ),
            },
        );
    }
    if out.is_empty() {
        out.push(Finding {
            id: format!("pr-ci:{endpoint}"),
            provider: PROVIDER.to_string(),
            severity: Severity::Ok,
            title: format!("Gitea {endpoint}: no open PR has failing CI"),
            detail: format!("{} open PR(s) checked", prs.len()),
            repair: None,
        });
    }
    Ok(out)
}

async fn diagnose() -> Vec<Finding> {
    let endpoints = match crate::tools::endpoint_db::list() {
        Ok(e) => e,
        Err(e) => {
            return vec![scan_error(
                "pr-ci-scan".to_string(),
                "Gitea endpoints could not be listed".to_string(),
                &e,
            )];
        }
    };
    let mut out = Vec::new();
    for ep in endpoints.into_iter().filter(|e| e.enabled) {
        match diagnose_endpoint(&ep.name).await {
            Ok(f) => out.extend(f),
            Err(e) => out.push(scan_error(
                format!("pr-ci-scan:{}", ep.name),
                format!("Gitea {} PR CI could not be scanned", ep.name),
                &e,
            )),
        }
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
            "error[E0425]: cannot find function `x`; fix and push, details at https://g.test/o/r/actions/runs/5/jobs/0"
        );
    }
}
