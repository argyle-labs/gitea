use plugin_toolkit::contract::BoxFuture;
use plugin_toolkit::contract::change_host::{
    ChangeHost, ChangeProposal, ChangeRef, ChangeRequest, ChangeStatus,
};
use plugin_toolkit::contract::release_host::{
    ForgeRelease, ReleaseHost, ReleaseState, SetPrerelease,
};
use plugin_toolkit::prelude::*;

use crate::generated::{Client, types};
use crate::runner::status::same_origin;

const NAME: &str = "gitea";

pub struct GiteaReleaseHost;

pub struct GiteaChangeHost;

#[derive(Debug, PartialEq, Eq)]
pub struct RepoAddress {
    pub origin: String,
    pub owner: String,
    pub repo: String,
}

pub fn parse_repo_url(repo_url: &str) -> Result<RepoAddress> {
    let trimmed = repo_url.trim().trim_end_matches('/');
    let trimmed = trimmed.strip_suffix(".git").unwrap_or(trimmed);
    let (scheme, rest) = trimmed
        .split_once("://")
        .ok_or_else(|| anyhow!("repo URL must be scheme://host/owner/repo, got {repo_url:?}"))?;
    let (host, path) = rest
        .split_once('/')
        .ok_or_else(|| anyhow!("repo URL names no repository: {repo_url:?}"))?;
    let (owner, repo) = crate::ci::split_repo(path)?;
    Ok(RepoAddress {
        origin: format!("{scheme}://{host}"),
        owner: owner.to_string(),
        repo: repo.to_string(),
    })
}

async fn open_repo(repo_url: &str) -> Result<(Client, RepoAddress)> {
    let address = parse_repo_url(repo_url)?;
    let endpoint = crate::tools::endpoint_db::list()?
        .into_iter()
        .filter(|e| e.enabled)
        .find(|e| {
            crate::tools::endpoint_route_urls(&e.name)
                .is_ok_and(|urls| urls.iter().any(|u| same_origin(u, &address.origin)))
        })
        .ok_or_else(|| anyhow!("no enabled Gitea endpoint serves {}", address.origin))?;
    Ok((crate::tools::make_client(&endpoint.name).await?, address))
}

fn release_state(release: ForgeRelease, found: &types::Release) -> ReleaseState {
    ReleaseState {
        release,
        prerelease: found.prerelease.unwrap_or(false),
        draft: found.draft.unwrap_or(false),
        assets: u32::try_from(found.assets.len()).unwrap_or(u32::MAX),
    }
}

async fn fetch_release(
    client: &Client,
    address: &RepoAddress,
    tag: &str,
) -> Result<types::Release> {
    client
        .repo_get_release_by_tag(&address.owner, &address.repo, tag)
        .await
        .map(|r| r.into_inner())
        .map_err(|e| anyhow!("read release {tag} of {}/{}: {e}", address.owner, address.repo))
}

pub fn change_status(pr: &types::PullRequest) -> ChangeStatus {
    if pr.merged.unwrap_or(false) {
        ChangeStatus::Merged
    } else if pr.state == Some(types::PullRequestState::Closed) {
        ChangeStatus::Closed
    } else {
        ChangeStatus::Open
    }
}

fn change_request(repo_url: String, pr: &types::PullRequest) -> Result<ChangeRequest> {
    let number = pr
        .number
        .and_then(|n| u64::try_from(n).ok())
        .ok_or_else(|| anyhow!("Gitea returned a pull request with no number"))?;
    Ok(ChangeRequest {
        change: ChangeRef { repo_url, number },
        url: pr.html_url.clone().unwrap_or_default(),
        status: change_status(pr),
    })
}

impl ReleaseHost for GiteaReleaseHost {
    fn name(&self) -> &str {
        NAME
    }

    fn release(&self, release: ForgeRelease) -> BoxFuture<'_, Result<ReleaseState>> {
        Box::pin(async move {
            let (client, address) = open_repo(&release.repo_url).await?;
            let found = fetch_release(&client, &address, &release.tag).await?;
            Ok(release_state(release, &found))
        })
    }

    fn set_prerelease(&self, request: SetPrerelease) -> BoxFuture<'_, Result<ReleaseState>> {
        Box::pin(async move {
            let (client, address) = open_repo(&request.release.repo_url).await?;
            let found = fetch_release(&client, &address, &request.release.tag).await?;
            let id = found
                .id
                .ok_or_else(|| anyhow!("release {} has no id", request.release.tag))?;
            let edit = types::EditReleaseOption {
                prerelease: Some(request.prerelease),
                ..Default::default()
            };
            let edited = client
                .repo_edit_release(&address.owner, &address.repo, id, &edit)
                .await
                .map(|r| r.into_inner())
                .map_err(|e| {
                    anyhow!(
                        "edit release {} of {}/{}: {e}",
                        request.release.tag,
                        address.owner,
                        address.repo
                    )
                })?;
            Ok(release_state(request.release, &edited))
        })
    }
}

impl ChangeHost for GiteaChangeHost {
    fn name(&self) -> &str {
        NAME
    }

    fn open(&self, proposal: ChangeProposal) -> BoxFuture<'_, Result<ChangeRequest>> {
        Box::pin(async move {
            let (client, address) = open_repo(&proposal.repo_url).await?;
            let body = types::CreatePullRequestOption {
                base: Some(proposal.base),
                head: Some(proposal.head),
                title: Some(proposal.title),
                body: Some(proposal.body),
                ..Default::default()
            };
            let pr = client
                .repo_create_pull_request(&address.owner, &address.repo, &body)
                .await
                .map(|r| r.into_inner())
                .map_err(|e| anyhow!("open PR on {}/{}: {e}", address.owner, address.repo))?;
            change_request(proposal.repo_url, &pr)
        })
    }

    fn status(&self, change: ChangeRef) -> BoxFuture<'_, Result<ChangeRequest>> {
        Box::pin(async move {
            let (client, address) = open_repo(&change.repo_url).await?;
            let index = i64::try_from(change.number)?;
            let pr = client
                .repo_get_pull_request(&address.owner, &address.repo, index)
                .await
                .map(|r| r.into_inner())
                .map_err(|e| {
                    anyhow!(
                        "read PR {}/{}#{}: {e}",
                        address.owner,
                        address.repo,
                        change.number
                    )
                })?;
            change_request(change.repo_url, &pr)
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn repo_url_splits_into_origin_owner_and_repo() {
        assert_eq!(
            parse_repo_url("https://gitea.example/org/repo.git/").unwrap(),
            RepoAddress {
                origin: "https://gitea.example".to_string(),
                owner: "org".to_string(),
                repo: "repo".to_string(),
            }
        );
        assert!(parse_repo_url("gitea.example/org/repo").is_err());
        assert!(parse_repo_url("https://gitea.example").is_err());
        assert!(parse_repo_url("https://gitea.example/org").is_err());
    }

    #[test]
    fn a_merged_pull_request_reads_merged_even_when_closed() {
        let pr = |merged, state| types::PullRequest {
            merged: Some(merged),
            state: Some(state),
            ..Default::default()
        };
        assert_eq!(
            change_status(&pr(true, types::PullRequestState::Closed)),
            ChangeStatus::Merged
        );
        assert_eq!(
            change_status(&pr(false, types::PullRequestState::Closed)),
            ChangeStatus::Closed
        );
        assert_eq!(
            change_status(&pr(false, types::PullRequestState::Open)),
            ChangeStatus::Open
        );
    }
}
