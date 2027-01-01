//! Gitea as a forge: the core `forge`, `change_host` and `release_host` seams.
//!
//! Every request names a repository or forge by web URL; the endpoint whose
//! routes serve that origin answers it.

use plugin_toolkit::contract::BoxFuture;
use plugin_toolkit::contract::change_host::{
    ChangeHost, ChangeProposal, ChangeRef, ChangeRequest, ChangeStatus,
};
use plugin_toolkit::contract::forge::{
    ChangeQuery, ChangeSummary, CiRun, CiState, ForgeHost, ForgeIssue, ForgeRepo, ForgeRunner,
    IssueDraft, IssueQuery, IssueRef, IssueState, IssueStateChange, ReleaseQuery, RepoQuery,
    RepoVisibility, RunQuery, RunnerQuery, StateFilter,
};
use plugin_toolkit::contract::paging::{Page, PageParams};
use plugin_toolkit::contract::release_host::{
    ForgeRelease, ReleaseHost, ReleaseState, SetPrerelease,
};
use plugin_toolkit::prelude::*;

use crate::Config;
use crate::generated::{Client, types};
use crate::runner::status::{activity, same_origin};

pub struct GiteaForge;

const NAME: &str = "gitea";

struct Repo {
    origin: String,
    owner: String,
    name: String,
}

impl Repo {
    fn parse(repo_url: &str) -> Result<Self> {
        let trimmed = repo_url
            .trim()
            .trim_end_matches('/')
            .trim_end_matches(".git");
        let (rest, name) = trimmed
            .rsplit_once('/')
            .ok_or_else(|| anyhow!("repository URL {repo_url:?} has no repository name"))?;
        let (origin, owner) = rest
            .rsplit_once('/')
            .ok_or_else(|| anyhow!("repository URL {repo_url:?} has no owner"))?;
        if !origin.contains("://") || owner.is_empty() || name.is_empty() {
            bail!("repository URL must be `scheme://host/owner/name`, got {repo_url:?}");
        }
        Ok(Self {
            origin: origin.to_owned(),
            owner: owner.to_owned(),
            name: name.to_owned(),
        })
    }

    fn url(&self) -> String {
        format!("{}/{}/{}", self.origin, self.owner, self.name)
    }

    fn full_name(&self) -> String {
        format!("{}/{}", self.owner, self.name)
    }
}

async fn config_for(origin: &str) -> Result<Config> {
    for row in crate::tools::endpoint_db::list()?
        .into_iter()
        .filter(|e| e.enabled)
    {
        if crate::tools::endpoint_route_urls(&row.name)?
            .iter()
            .any(|r| same_origin(r, origin))
        {
            return crate::tools::resolve_config(&row.name).await;
        }
    }
    bail!("no enabled Gitea endpoint serves {origin}")
}

async fn client_for(origin: &str) -> Result<Client> {
    Ok(config_for(origin).await?.build_generated_client()?)
}

fn failed(what: &str, e: crate::generated::Error<()>) -> anyhow::Error {
    match e.status() {
        Some(s) => crate::runner::api::status_error_needing(what, s.as_u16(), "", "repo scope"),
        None => anyhow!("{what}: {e}"),
    }
}

fn page_number(page: &PageParams) -> (i64, usize) {
    (
        i64::try_from(page.page_number()).unwrap_or(i64::MAX),
        page.effective_limit(),
    )
}

fn limit_i64(limit: usize) -> i64 {
    i64::try_from(limit).unwrap_or(i64::MAX)
}

fn number_u64(n: Option<i64>) -> u64 {
    u64::try_from(n.unwrap_or_default()).unwrap_or_default()
}

fn ci_state(raw: &str) -> CiState {
    match raw {
        "success" | "skipped" => CiState::Success,
        "failure" | "error" => CiState::Failure,
        "pending" | "waiting" | "queued" | "blocked" => CiState::Pending,
        "running" | "in_progress" => CiState::Running,
        "cancelled" => CiState::Cancelled,
        _ => CiState::None,
    }
}

fn change_status(pr: &types::PullRequest) -> ChangeStatus {
    if pr.merged.unwrap_or(false) {
        ChangeStatus::Merged
    } else if matches!(pr.state, Some(types::PullRequestState::Closed)) {
        ChangeStatus::Closed
    } else {
        ChangeStatus::Open
    }
}

fn change_request(repo_url: &str, pr: &types::PullRequest) -> ChangeRequest {
    ChangeRequest {
        change: ChangeRef {
            repo_url: repo_url.to_owned(),
            number: number_u64(pr.number),
        },
        url: pr.html_url.clone().unwrap_or_default(),
        status: change_status(pr),
    }
}

fn branch(info: Option<&types::PrBranchInfo>) -> String {
    info.and_then(|b| b.ref_.clone()).unwrap_or_default()
}

fn forge_issue(repo_url: &str, issue: types::Issue) -> ForgeIssue {
    ForgeIssue {
        issue: IssueRef {
            repo_url: repo_url.to_owned(),
            number: number_u64(issue.number),
        },
        url: issue.html_url.unwrap_or_default(),
        title: issue.title.unwrap_or_default(),
        state: match issue.state {
            Some(types::IssueState::Closed) => IssueState::Closed,
            _ => IssueState::Open,
        },
        labels: issue.labels.into_iter().filter_map(|l| l.name).collect(),
    }
}

fn release_state(repo_url: &str, r: &types::Release) -> ReleaseState {
    ReleaseState {
        release: ForgeRelease {
            repo_url: repo_url.to_owned(),
            tag: r.tag_name.clone().unwrap_or_default(),
        },
        prerelease: r.prerelease.unwrap_or(false),
        draft: r.draft.unwrap_or(false),
        assets: u32::try_from(r.assets.len()).unwrap_or(u32::MAX),
    }
}

fn forge_repo(origin: &str, r: types::Repository) -> ForgeRepo {
    let full_name = r.full_name.unwrap_or_default();
    ForgeRepo {
        repo_url: r
            .html_url
            .unwrap_or_else(|| format!("{}/{full_name}", origin.trim_end_matches('/'))),
        full_name,
        default_branch: r.default_branch.unwrap_or_default(),
        visibility: if r.private.unwrap_or(false) {
            RepoVisibility::Private
        } else {
            RepoVisibility::Public
        },
        archived: r.archived.unwrap_or(false),
    }
}

fn issue_number(n: u64) -> Result<i64> {
    i64::try_from(n).map_err(|_| anyhow!("issue number {n} is out of range"))
}

impl ForgeHost for GiteaForge {
    fn name(&self) -> &str {
        NAME
    }

    fn list_repos(&self, query: RepoQuery) -> BoxFuture<'_, Result<Page<ForgeRepo>>> {
        Box::pin(async move {
            let client = client_for(&query.forge_url).await?;
            let (number, limit) = page_number(&query.page);
            let found = if let Some(owner) = query.owner.as_deref()
                && query.search.is_none()
            {
                client
                    .org_list_repos(owner, Some(limit_i64(limit)), Some(number))
                    .await
                    .map_err(|e| failed("list repositories", e))?
                    .into_inner()
            } else {
                client
                    .repo_search(
                        None,
                        None,
                        None,
                        None,
                        Some(limit_i64(limit)),
                        None,
                        None,
                        Some(number),
                        None,
                        None,
                        query.search.as_deref(),
                        None,
                        None,
                        None,
                        None,
                        None,
                        None,
                    )
                    .await
                    .map_err(|e| failed("search repositories", e))?
                    .into_inner()
                    .data
                    .into_iter()
                    .filter(|r| {
                        query.owner.as_deref().is_none_or(|o| {
                            r.owner.as_ref().and_then(|u| u.login.as_deref()) == Some(o)
                        })
                    })
                    .collect()
            };
            let repos = found
                .into_iter()
                .map(|r| forge_repo(&query.forge_url, r))
                .collect();
            Ok(Page::from_fetched(repos, &query.page))
        })
    }

    fn list_changes(&self, query: ChangeQuery) -> BoxFuture<'_, Result<Page<ChangeSummary>>> {
        Box::pin(async move {
            let repo = Repo::parse(&query.repo_url)?;
            let cfg = config_for(&repo.origin).await?;
            let client = cfg.build_generated_client()?;
            let (number, limit) = page_number(&query.page);
            let state = match query.state {
                StateFilter::Open => types::RepoListPullRequestsState::Open,
                StateFilter::Closed => types::RepoListPullRequestsState::Closed,
                StateFilter::All => types::RepoListPullRequestsState::All,
            };
            let prs = client
                .repo_list_pull_requests(
                    &repo.owner,
                    &repo.name,
                    None,
                    None,
                    u64::try_from(limit).ok(),
                    None,
                    u64::try_from(number)
                        .ok()
                        .and_then(std::num::NonZeroU64::new),
                    None,
                    None,
                    Some(state),
                )
                .await
                .map_err(|e| failed("list pull requests", e))?
                .into_inner();
            let full_name = repo.full_name();
            let repo_url = repo.url();
            let mut out = Vec::with_capacity(prs.len());
            for pr in prs {
                let sha = pr.head.as_ref().and_then(|h| h.sha.clone());
                let ci = match sha {
                    Some(sha) => {
                        let (raw, total) =
                            crate::ci::fetch_combined_status(&cfg, &full_name, &sha).await?;
                        ci_state(&crate::ci::pr_ci(raw, total).state)
                    }
                    None => CiState::None,
                };
                out.push(ChangeSummary {
                    request: change_request(&repo_url, &pr),
                    title: pr.title.clone().unwrap_or_default(),
                    head: branch(pr.head.as_ref()),
                    base: branch(pr.base.as_ref()),
                    ci,
                });
            }
            Ok(Page::from_fetched(out, &query.page))
        })
    }

    fn list_issues(&self, query: IssueQuery) -> BoxFuture<'_, Result<Page<ForgeIssue>>> {
        Box::pin(async move {
            let repo = Repo::parse(&query.repo_url)?;
            let client = client_for(&repo.origin).await?;
            let (number, limit) = page_number(&query.page);
            let state = match query.state {
                StateFilter::Open => types::IssueListIssuesState::Open,
                StateFilter::Closed => types::IssueListIssuesState::Closed,
                StateFilter::All => types::IssueListIssuesState::All,
            };
            let issues = client
                .issue_list_issues(
                    &repo.owner,
                    &repo.name,
                    None,
                    None,
                    None,
                    None,
                    Some(limit_i64(limit)),
                    None,
                    None,
                    Some(number),
                    query.search.as_deref(),
                    None,
                    Some(state),
                    Some(types::IssueListIssuesType::Issues),
                )
                .await
                .map_err(|e| failed("list issues", e))?
                .into_inner();
            let repo_url = repo.url();
            let items = issues
                .into_iter()
                .map(|i| forge_issue(&repo_url, i))
                .collect();
            Ok(Page::from_fetched(items, &query.page))
        })
    }

    fn open_issue(&self, draft: IssueDraft) -> BoxFuture<'_, Result<ForgeIssue>> {
        Box::pin(async move {
            let repo = Repo::parse(&draft.repo_url)?;
            let client = client_for(&repo.origin).await?;
            let body = types::CreateIssueOption {
                assignee: None,
                assignees: Vec::new(),
                body: Some(draft.body),
                closed: None,
                due_date: None,
                labels: Vec::new(),
                milestone: None,
                projects: Vec::new(),
                ref_: None,
                title: draft.title,
            };
            let issue = client
                .issue_create_issue(&repo.owner, &repo.name, &body)
                .await
                .map_err(|e| failed("open issue", e))?
                .into_inner();
            Ok(forge_issue(&repo.url(), issue))
        })
    }

    fn set_issue_state(&self, change: IssueStateChange) -> BoxFuture<'_, Result<ForgeIssue>> {
        Box::pin(async move {
            let repo = Repo::parse(&change.issue.repo_url)?;
            let client = client_for(&repo.origin).await?;
            let state = match change.state {
                IssueState::Open => "open",
                IssueState::Closed => "closed",
            };
            let body = types::EditIssueOption {
                state: Some(state.to_owned()),
                ..Default::default()
            };
            let issue = client
                .issue_edit_issue(
                    &repo.owner,
                    &repo.name,
                    issue_number(change.issue.number)?,
                    &body,
                )
                .await
                .map_err(|e| failed("set issue state", e))?
                .into_inner();
            Ok(forge_issue(&repo.url(), issue))
        })
    }

    fn list_releases(&self, query: ReleaseQuery) -> BoxFuture<'_, Result<Page<ReleaseState>>> {
        Box::pin(async move {
            let repo = Repo::parse(&query.repo_url)?;
            let client = client_for(&repo.origin).await?;
            let (number, limit) = page_number(&query.page);
            let releases = client
                .repo_list_releases(
                    &repo.owner,
                    &repo.name,
                    None,
                    Some(limit_i64(limit)),
                    Some(number),
                    None,
                )
                .await
                .map_err(|e| failed("list releases", e))?
                .into_inner();
            let repo_url = repo.url();
            let items = releases
                .iter()
                .map(|r| release_state(&repo_url, r))
                .collect();
            Ok(Page::from_fetched(items, &query.page))
        })
    }

    fn list_runs(&self, query: RunQuery) -> BoxFuture<'_, Result<Page<CiRun>>> {
        Box::pin(async move {
            let repo = Repo::parse(&query.repo_url)?;
            let client = client_for(&repo.origin).await?;
            let (number, limit) = page_number(&query.page);
            let runs = client
                .get_workflow_runs(
                    &repo.owner,
                    &repo.name,
                    None,
                    query.branch.as_deref(),
                    None,
                    None,
                    None,
                    Some(limit_i64(limit)),
                    Some(number),
                    None,
                )
                .await
                .map_err(|e| failed("list CI runs", e))?
                .into_inner()
                .workflow_runs;
            let items = runs
                .into_iter()
                .map(|r| {
                    let raw = r
                        .conclusion
                        .as_deref()
                        .filter(|c| !c.is_empty())
                        .or(r.status.as_deref())
                        .unwrap_or_default()
                        .to_owned();
                    CiRun {
                        run_id: r.id.unwrap_or_default(),
                        title: r.display_title.unwrap_or_default(),
                        branch: r.head_branch.unwrap_or_default(),
                        head_sha: r.head_sha.unwrap_or_default(),
                        state: ci_state(&raw),
                        url: r.html_url.unwrap_or_default(),
                    }
                })
                .collect();
            Ok(Page::from_fetched(items, &query.page))
        })
    }

    fn list_runners(&self, query: RunnerQuery) -> BoxFuture<'_, Result<Page<ForgeRunner>>> {
        Box::pin(async move {
            let cfg = config_for(&query.forge_url).await?;
            let runners = crate::runner::api::list_runners(&cfg)
                .await?
                .into_iter()
                .map(|r| ForgeRunner {
                    runner_id: r.id,
                    activity: activity(&r),
                    name: r.name,
                    labels: r.labels,
                })
                .collect();
            Ok(Page::from_slice(runners, &query.page))
        })
    }
}

impl ChangeHost for GiteaForge {
    fn name(&self) -> &str {
        NAME
    }

    fn open(&self, proposal: ChangeProposal) -> BoxFuture<'_, Result<ChangeRequest>> {
        Box::pin(async move {
            let repo = Repo::parse(&proposal.repo_url)?;
            let client = client_for(&repo.origin).await?;
            let body = types::CreatePullRequestOption {
                base: Some(proposal.base),
                head: Some(proposal.head),
                title: Some(proposal.title),
                body: Some(proposal.body),
                ..Default::default()
            };
            let pr = client
                .repo_create_pull_request(&repo.owner, &repo.name, &body)
                .await
                .map_err(|e| failed("open pull request", e))?
                .into_inner();
            Ok(change_request(&repo.url(), &pr))
        })
    }

    fn status(&self, change: ChangeRef) -> BoxFuture<'_, Result<ChangeRequest>> {
        Box::pin(async move {
            let repo = Repo::parse(&change.repo_url)?;
            let client = client_for(&repo.origin).await?;
            let pr = client
                .repo_get_pull_request(&repo.owner, &repo.name, issue_number(change.number)?)
                .await
                .map_err(|e| failed("read pull request", e))?
                .into_inner();
            Ok(change_request(&repo.url(), &pr))
        })
    }
}

async fn release_by_tag(client: &Client, repo: &Repo, tag: &str) -> Result<types::Release> {
    Ok(client
        .repo_get_release_by_tag(&repo.owner, &repo.name, tag)
        .await
        .map_err(|e| failed(&format!("read release {tag}"), e))?
        .into_inner())
}

impl ReleaseHost for GiteaForge {
    fn name(&self) -> &str {
        NAME
    }

    fn release(&self, release: ForgeRelease) -> BoxFuture<'_, Result<ReleaseState>> {
        Box::pin(async move {
            let repo = Repo::parse(&release.repo_url)?;
            let client = client_for(&repo.origin).await?;
            let found = release_by_tag(&client, &repo, &release.tag).await?;
            Ok(release_state(&repo.url(), &found))
        })
    }

    fn set_prerelease(&self, request: SetPrerelease) -> BoxFuture<'_, Result<ReleaseState>> {
        Box::pin(async move {
            let repo = Repo::parse(&request.release.repo_url)?;
            let client = client_for(&repo.origin).await?;
            let found = release_by_tag(&client, &repo, &request.release.tag).await?;
            let id = found
                .id
                .ok_or_else(|| anyhow!("release {} has no id", request.release.tag))?;
            let body = types::EditReleaseOption {
                prerelease: Some(request.prerelease),
                ..Default::default()
            };
            let edited = client
                .repo_edit_release(&repo.owner, &repo.name, id, &body)
                .await
                .map_err(|e| failed(&format!("edit release {}", request.release.tag), e))?
                .into_inner();
            Ok(release_state(&repo.url(), &edited))
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_repository_url_splits_into_origin_owner_and_name() {
        let repo = Repo::parse("https://gitea.example/argyle-labs/orca.git/").unwrap();
        assert_eq!(repo.origin, "https://gitea.example");
        assert_eq!(repo.full_name(), "argyle-labs/orca");
        assert_eq!(repo.url(), "https://gitea.example/argyle-labs/orca");
        assert!(Repo::parse("https://gitea.example/orca").is_err());
        assert!(Repo::parse("argyle-labs/orca").is_err());
    }

    #[test]
    fn gitea_states_map_onto_the_ci_rollup() {
        assert_eq!(ci_state("success"), CiState::Success);
        assert_eq!(ci_state("error"), CiState::Failure);
        assert_eq!(ci_state("in_progress"), CiState::Running);
        assert_eq!(ci_state("waiting"), CiState::Pending);
        assert_eq!(ci_state("cancelled"), CiState::Cancelled);
        assert_eq!(ci_state("none"), CiState::None);
    }
}
