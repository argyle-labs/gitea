//! Which PRs are open and whether their CI is green.
//!
//! Fetching lives in the `fetch_*` functions; everything that shapes or judges
//! the data is pure so it is unit-tested without a Gitea.

use plugin_toolkit::prelude::*;
use plugin_toolkit::time::Timestamp;

use crate::Config;
use crate::generated::types;
use crate::runner::api::{self as runner_api, status_error, status_error_needing};

const CHECKS_PAGE: i64 = 50;

fn age(now: i64, t: Option<&Timestamp>) -> Option<i64> {
    t.map(|t| (now - t.unix_seconds()).max(0))
}

/// `owner/repo` from a Gitea Actions URL (`.../owner/repo/actions/runs/N...`).
/// Jobs carry no repository field, only URLs.
pub fn repo_from_actions_url(url: &str) -> Option<String> {
    let (before, _) = url.split_once("/actions/runs/")?;
    let mut parts = before.rsplit('/');
    let repo = parts.next().filter(|s| !s.is_empty())?;
    let owner = parts.next().filter(|s| !s.is_empty() && !s.contains(':'))?;
    Some(format!("{owner}/{repo}"))
}

// ═══════════════════════════════════════════════════════════════════════════
// Runs and jobs
// ═══════════════════════════════════════════════════════════════════════════

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "camelCase")]
pub struct CiRun {
    pub id: i64,
    pub repo: Option<String>,
    pub title: Option<String>,
    /// Workflow file path.
    pub workflow: Option<String>,
    pub branch: Option<String>,
    pub event: Option<String>,
    /// `queued`, `waiting` (blocked on `needs`), `in_progress` or `completed`.
    pub status: String,
    /// Set once completed: `success`, `failure`, `cancelled` or `skipped`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub conclusion: Option<String>,
    pub run_number: Option<i64>,
    pub actor: Option<String>,
    /// Seconds since the run started.
    pub age_secs: Option<i64>,
    /// Wall time of a completed run.
    pub duration_secs: Option<i64>,
    pub url: Option<String>,
}

/// Commit-status rollup for a PR head, as Gitea Actions reports it.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "camelCase")]
pub struct PrCi {
    /// `success`, `pending`, `failure`, `error`, `warning`, `skipped`, or
    /// `none` when nothing has reported on the head commit.
    pub state: String,
    pub checks: Vec<PrCheck>,
    /// Set when Gitea has more checks than one page holds.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub note: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "camelCase")]
pub struct PrCheck {
    pub context: String,
    pub status: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub description: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub url: Option<String>,
}

/// The combined-status body. For a commit nothing has reported on, Gitea
/// answers `pending` with a null list, which reads as `none` here.
#[derive(Debug, Default, Deserialize)]
pub struct RawCombinedStatus {
    #[serde(default)]
    pub state: Option<String>,
    #[serde(default)]
    pub statuses: Option<Vec<RawCommitStatus>>,
}

#[derive(Debug, Deserialize)]
pub struct RawCommitStatus {
    #[serde(default)]
    pub context: Option<String>,
    #[serde(default)]
    pub status: Option<String>,
    #[serde(default)]
    pub description: Option<String>,
    #[serde(default)]
    pub target_url: Option<String>,
}

/// `total` is Gitea's `X-Total-Count`: the body's own count is only the page
/// length, and its `state` is rolled up from that page alone.
pub fn pr_ci(raw: RawCombinedStatus, total: Option<i64>) -> PrCi {
    let checks: Vec<PrCheck> = raw
        .statuses
        .unwrap_or_default()
        .into_iter()
        .map(|s| PrCheck {
            context: s.context.unwrap_or_default(),
            status: s.status.unwrap_or_default(),
            description: s.description.filter(|d| !d.is_empty()),
            url: s.target_url.filter(|u| !u.is_empty()),
        })
        .collect();
    let state = match raw.state.filter(|s| !s.is_empty()) {
        Some(s) if !checks.is_empty() => s,
        _ => "none".to_string(),
    };
    let note = total.filter(|t| *t > checks.len() as i64).map(|t| {
        format!(
            "showing {} of {t} checks; the state covers only these",
            checks.len()
        )
    });
    PrCi {
        state,
        checks,
        note,
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "camelCase")]
pub struct PrView {
    pub repo: String,
    pub number: i64,
    pub title: Option<String>,
    pub author: Option<String>,
    pub head_branch: Option<String>,
    pub head_sha: Option<String>,
    pub base_branch: Option<String>,
    pub draft: bool,
    pub mergeable: Option<bool>,
    /// Seconds since the PR last changed.
    pub updated_secs_ago: Option<i64>,
    pub url: Option<String>,
    /// Absent when the status could not be read; see `ci_error`.
    pub ci: Option<PrCi>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub ci_error: Option<String>,
    /// Set when the PR itself could not be read; only the search fields are
    /// filled in.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub error: Option<String>,
}

pub fn pr_view(repo: &str, pr: &types::PullRequest, now: i64) -> PrView {
    PrView {
        repo: repo.to_string(),
        number: pr.number.unwrap_or_default(),
        title: pr.title.clone(),
        author: pr.user.as_ref().and_then(|u| u.login.clone()),
        head_branch: pr.head.as_ref().and_then(|h| h.ref_.clone()),
        head_sha: pr.head.as_ref().and_then(|h| h.sha.clone()),
        base_branch: pr.base.as_ref().and_then(|b| b.ref_.clone()),
        draft: pr.draft.unwrap_or(false),
        mergeable: pr.mergeable,
        updated_secs_ago: age(now, pr.updated_at.as_ref()),
        url: pr.html_url.clone(),
        ci: None,
        ci_error: None,
        error: None,
    }
}

/// A PR found by listing or search, and its full record or why that could
/// not be read.
pub struct FetchedPr {
    pub repo: String,
    pub number: i64,
    pub title: Option<String>,
    pub url: Option<String>,
    pub pr: std::result::Result<types::PullRequest, String>,
}

pub fn fetched_view(f: &FetchedPr, now: i64) -> PrView {
    match &f.pr {
        Ok(pr) => pr_view(&f.repo, pr, now),
        Err(e) => PrView {
            repo: f.repo.clone(),
            number: f.number,
            title: f.title.clone(),
            author: None,
            head_branch: None,
            head_sha: None,
            base_branch: None,
            draft: false,
            mergeable: None,
            updated_secs_ago: None,
            url: f.url.clone(),
            ci: None,
            ci_error: None,
            error: Some(e.clone()),
        },
    }
}

/// `(owner, repo)` of an `owner/repo` string.
pub fn split_repo(full: &str) -> Result<(&str, &str)> {
    let segment = |s: &str| !s.is_empty() && s != "." && s != ".." && !s.contains('/');
    match full.split_once('/') {
        Some((o, r)) if segment(o) && segment(r) => Ok((o, r)),
        _ => bail!("repo must be 'owner/name', got {full:?}"),
    }
}

/// `owner/repo` and number of each open PR, newest first. With `repo`, that
/// repository's PRs; otherwise a search across every repository the token
/// can see, optionally limited to one owner.
async fn fetch_open_prs(
    cfg: &Config,
    repo: Option<&str>,
    owner: Option<&str>,
    limit: u32,
) -> Result<Vec<FetchedPr>> {
    let client = runner_api::verified_generated_client(cfg)?;
    if let Some(full) = repo {
        let (o, r) = split_repo(full)?;
        let prs = client
            .repo_list_pull_requests(
                o,
                r,
                None,
                None,
                Some(limit.into()),
                None,
                None,
                None,
                None,
                Some(types::RepoListPullRequestsState::Open),
            )
            .await
            .map_err(|e| match e.status() {
                Some(s) => status_error(&format!("list PRs in {full}"), s.as_u16(), ""),
                None => anyhow!("list PRs in {full}: {e}"),
            })?
            .into_inner();
        return Ok(prs
            .into_iter()
            .map(|p| FetchedPr {
                repo: full.to_string(),
                number: p.number.unwrap_or_default(),
                title: p.title.clone(),
                url: p.html_url.clone(),
                pr: Ok(p),
            })
            .collect());
    }
    let issues = client
        .issue_search_issues(
            None,
            None,
            None,
            None,
            None,
            Some(limit.into()),
            None,
            None,
            owner,
            None,
            None,
            None,
            None,
            None,
            Some(types::IssueSearchIssuesState::Open),
            None,
            Some(types::IssueSearchIssuesType::Pulls),
        )
        .await
        .map_err(|e| match e.status() {
            Some(s) => status_error("search open PRs", s.as_u16(), ""),
            None => anyhow!("search open PRs: {e}"),
        })?
        .into_inner();
    let mut out = Vec::new();
    for issue in issues {
        let (Some(full), Some(number)) = (
            issue.repository.as_ref().and_then(|r| r.full_name.clone()),
            issue.number,
        ) else {
            continue;
        };
        let pr = match split_repo(&full) {
            Ok((o, r)) => client
                .repo_get_pull_request(o, r, number)
                .await
                .map(|p| p.into_inner())
                .map_err(|e| format!("read PR {full}#{number}: {e}")),
            Err(e) => Err(format!("{e:#}")),
        };
        out.push(FetchedPr {
            repo: full,
            number,
            title: issue.title.clone(),
            url: issue.html_url.clone(),
            pr,
        });
    }
    Ok(out)
}

/// The head commit's statuses (one page) and Gitea's total count.
pub(crate) async fn fetch_combined_status(
    cfg: &Config,
    repo: &str,
    sha: &str,
) -> Result<(RawCombinedStatus, Option<i64>)> {
    let (o, r) = split_repo(repo)?;
    let url = format!(
        "{}/repos/{}/{}/commits/{}/status?limit={CHECKS_PAGE}&page=1",
        cfg.base_url.trim_end_matches('/'),
        plugin_toolkit::url::encode(o),
        plugin_toolkit::url::encode(r),
        plugin_toolkit::url::encode(sha),
    );
    let resp = runner_api::verified_client(cfg)?
        .get(url)
        .send()
        .await
        .map_err(|e| anyhow!("read CI status of {repo}@{sha}: {e}"))?;
    let status = resp.status().as_u16();
    let total = resp
        .headers()
        .get("x-total-count")
        .and_then(|v| v.to_str().ok())
        .and_then(|v| v.trim().parse::<i64>().ok());
    let body = resp
        .text()
        .await
        .map_err(|e| anyhow!("read CI status of {repo}@{sha}: {e}"))?;
    if !(200..300).contains(&status) {
        return Err(status_error_needing(
            &format!("CI status of {repo}@{sha}"),
            status,
            &crate::ci_failure::scrubber(cfg).scrub(&body),
            crate::ci_failure::READ_SCOPE,
        ));
    }
    Ok((plugin_toolkit::serde_json::from_str(&body)?, total))
}

/// Open PRs as views, each with its head commit's CI state. A PR or status
/// that cannot be read is reported on its own entry.
pub async fn list_open_prs(
    cfg: &Config,
    repo: Option<&str>,
    owner: Option<&str>,
    limit: u32,
    now: i64,
) -> Result<Vec<PrView>> {
    let mut prs = Vec::new();
    for f in fetch_open_prs(cfg, repo, owner, limit).await? {
        let mut view = fetched_view(&f, now);
        if view.error.is_none() {
            match view.head_sha.as_deref() {
                Some(sha) => match fetch_combined_status(cfg, &f.repo, sha).await {
                    Ok((raw, total)) => view.ci = Some(pr_ci(raw, total)),
                    Err(e) => view.ci_error = Some(format!("{e:#}")),
                },
                None => view.ci_error = Some("PR has no head commit".to_string()),
            }
        }
        prs.push(view);
    }
    Ok(prs)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn repo_is_read_from_actions_urls() {
        assert_eq!(
            repo_from_actions_url("https://git.test/argyle/orca/actions/runs/12/jobs/0"),
            Some("argyle/orca".into())
        );
        assert_eq!(
            repo_from_actions_url("https://git.test/sub/path/o/r/actions/runs/1"),
            Some("o/r".into())
        );
        assert_eq!(
            repo_from_actions_url("https://git.test/actions/runs/1"),
            None
        );
        assert_eq!(repo_from_actions_url("https://git.test/o/r/pulls/1"), None);
    }

    #[test]
    fn pr_ci_reads_an_empty_state_as_none() {
        let empty: RawCombinedStatus =
            plugin_toolkit::serde_json::from_str(r#"{"state":"","statuses":null}"#).unwrap();
        assert_eq!(pr_ci(empty, Some(0)).state, "none");
        let raw: RawCombinedStatus = plugin_toolkit::serde_json::from_str(
            r#"{"state":"failure","statuses":[{"context":"CI / test (pull_request)","status":"failure","description":"","target_url":"https://git.test/o/r/actions/runs/2"}]}"#,
        )
        .unwrap();
        let ci = pr_ci(raw, Some(1));
        assert_eq!(ci.note, None);
        assert_eq!(ci.state, "failure");
        assert_eq!(ci.checks[0].context, "CI / test (pull_request)");
        assert_eq!(ci.checks[0].description, None);
    }

    #[test]
    fn repo_argument_must_be_owner_slash_name() {
        assert_eq!(split_repo("o/r").unwrap(), ("o", "r"));
        for bad in [
            "o", "o/", "/r", "o/r/x", "./r", "../r", "o/.", "o/..", "../..",
        ] {
            assert!(split_repo(bad).is_err(), "{bad}");
        }
    }

    /// Run `f` with HTTP answered by `route(url) -> (status, headers, body)`,
    /// returning the request URLs in order.
    fn with_http(
        route: impl Fn(&str) -> (u16, Vec<(&'static str, &'static str)>, String) + Send + 'static,
        f: impl std::future::Future<Output = ()>,
    ) -> Vec<String> {
        let urls = std::sync::Arc::new(std::sync::Mutex::new(Vec::<String>::new()));
        let seen = urls.clone();
        plugin_toolkit::capsink::with_cap_sink(
            Box::new(move |_c: &str, json: &str| {
                let req: plugin_toolkit::serde_json::Value =
                    plugin_toolkit::serde_json::from_str(json).unwrap();
                let url = req["url"].as_str().unwrap_or_default().to_string();
                assert!(req["insecure"] == false, "{json}");
                let (status, headers, body) = route(&url);
                seen.lock().unwrap().push(url);
                Ok(plugin_toolkit::serde_json::json!({
                    "status": status,
                    "headers": headers,
                    "body": plugin_toolkit::base64::base64_encode(body.as_bytes()),
                })
                .to_string())
            }),
            || {
                tokio::runtime::Builder::new_current_thread()
                    .enable_all()
                    .build()
                    .unwrap()
                    .block_on(f)
            },
        );
        urls.lock().unwrap().clone()
    }

    fn cfg() -> Config {
        Config::new("https://git.test/api/v1", "k").insecure(true)
    }

    #[test]
    fn combined_status_is_paged_and_flags_truncation() {
        let urls = with_http(
            |_| {
                (
                    200,
                    vec![("X-Total-Count", "60")],
                    r#"{"state":"success","statuses":[{"context":"ci","status":"success"}]}"#
                        .into(),
                )
            },
            async {
                let (raw, total) = fetch_combined_status(&cfg(), "o/r x", "abc").await.unwrap();
                assert_eq!(total, Some(60));
                let ci = pr_ci(raw, total);
                assert_eq!(ci.state, "success");
                assert!(ci.note.unwrap().contains("1 of 60"));
            },
        );
        assert!(
            urls[0].ends_with("/repos/o/r%20x/commits/abc/status?limit=50&page=1"),
            "{}",
            urls[0]
        );
    }
}
