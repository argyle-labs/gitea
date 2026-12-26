//! Pending (draft) releases: `gitea.release.pending` lists them and
//! `gitea.release.publish` publishes the newest non-stale draft per channel.

use std::time::{Duration, Instant};

use plugin_toolkit::contract::plan::{ExecutionPlan, PlannedChange};
use plugin_toolkit::prelude::*;
use plugin_toolkit::time::Timestamp;

use crate::Config;
use crate::generated::types;
use crate::releases::{
    DEFAULT_ORG, ReleaseKind, bounded, get_json, json_array, org_repos, real_time, release_kind,
    repo_path,
};
use crate::runner::api::verified_client;

const MAIN: &str = "main";
const DEFAULT_WAIT_SECS: u64 = 600;
const MAX_WAIT_SECS: u64 = 1800;
const POLL: Duration = Duration::from_secs(15);

#[derive(
    Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize, JsonSchema, clap::ValueEnum,
)]
#[serde(rename_all = "lowercase")]
pub enum ChannelFilter {
    Rc,
    Stable,
    #[default]
    Both,
}

impl ChannelFilter {
    pub fn includes(self, kind: ReleaseKind) -> bool {
        match self {
            ChannelFilter::Both => true,
            ChannelFilter::Rc => kind == ReleaseKind::Rc,
            ChannelFilter::Stable => kind == ReleaseKind::Stable,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "camelCase")]
pub struct PendingRelease {
    pub repo: String,
    pub tag: String,
    pub channel: ReleaseKind,
    pub release_id: i64,
    pub created_at: Option<Timestamp>,
    /// `None` when main's head or the tag's commit could not be read.
    pub at_main_head: Option<bool>,
    /// Combined CI state of the target commit; `None` when it could not be read.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub ci_state: Option<String>,
    pub has_notes: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub target: Option<String>,
    /// Why the head or CI facts could not be read.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub unverified: Option<String>,
}

/// Every release of a repo, drafts and published, newest first as Gitea returns them.
async fn all_releases(cfg: &Config, repo: &str) -> Result<Vec<types::Release>> {
    crate::releases::get_pages(
        cfg,
        &format!("{}/releases", repo_path(repo)?),
        json_array,
        |_| true,
    )
    .await
}

fn secs(t: &Option<Timestamp>) -> i64 {
    t.as_ref().map(|t| t.unix_seconds()).unwrap_or(0)
}

fn pending_of(repo: &str, r: &types::Release) -> Option<PendingRelease> {
    if !r.draft.unwrap_or(false) {
        return None;
    }
    let tag = r.tag_name.clone().unwrap_or_default();
    Some(PendingRelease {
        repo: repo.to_string(),
        channel: release_kind(&tag, r.prerelease.unwrap_or(false)),
        tag,
        release_id: r.id?,
        created_at: real_time(r.created_at.as_ref()),
        at_main_head: None,
        ci_state: None,
        has_notes: r.body.as_deref().is_some_and(|b| !b.trim().is_empty()),
        target: r.target_commitish.clone(),
        unverified: None,
    })
}

#[derive(Deserialize)]
struct RawBranch {
    commit: RawCommit,
}

#[derive(Deserialize)]
struct RawCommit {
    #[serde(alias = "sha")]
    id: String,
}

#[derive(Deserialize)]
struct RawTag {
    commit: RawCommit,
}

/// A draft's tag usually does not exist until it is published, so fall back
/// to the commit the draft targets.
async fn tag_commit(cfg: &Config, repo: &str, tag: &str, target: Option<&str>) -> Option<String> {
    let path = format!(
        "{}/tags/{}",
        repo_path(repo).ok()?,
        plugin_toolkit::url::encode(tag)
    );
    match get_json::<RawTag>(cfg, &path).await {
        Ok(t) => Some(t.commit.id),
        Err(_) => target.map(str::to_string),
    }
}

async fn ci_state(cfg: &Config, repo: &str, sha: &str) -> Result<Option<String>> {
    let path = format!(
        "{}/commits/{}/status",
        repo_path(repo)?,
        plugin_toolkit::url::encode(sha)
    );
    Ok(get_json::<crate::ci::RawCombinedStatus>(cfg, &path)
        .await?
        .state)
}

async fn main_head(cfg: &Config, repo: &str) -> std::result::Result<String, String> {
    let path = format!(
        "{}/branches/{MAIN}",
        repo_path(repo).map_err(|e| format!("{e:#}"))?
    );
    get_json::<RawBranch>(cfg, &path)
        .await
        .map(|b| b.commit.id)
        .map_err(|e| format!("{e:#}"))
}

/// Fill in the facts `select_publish` gates on: head of main and CI state.
async fn vet_draft(
    cfg: &Config,
    p: &mut PendingRelease,
    target: Option<&str>,
    head: &std::result::Result<String, String>,
) {
    let Some(commit) = tag_commit(cfg, &p.repo, &p.tag, target).await else {
        p.unverified = Some("cannot resolve the target commit".into());
        return;
    };
    match head {
        Ok(head) => p.at_main_head = points_at_head(&commit, head),
        Err(e) => p.unverified = Some(format!("reading the head of {MAIN}: {e}")),
    }
    if is_sha(&commit) {
        match ci_state(cfg, &p.repo, &commit).await {
            Ok(state) => p.ci_state = state,
            Err(e) => {
                p.unverified
                    .get_or_insert_with(|| format!("reading CI status: {e:#}"));
            }
        }
    }
}

fn with_cause(msg: String, p: &PendingRelease) -> String {
    match &p.unverified {
        Some(cause) => format!("{msg} ({cause})"),
        None => msg,
    }
}

/// A branch target names no commit until publish, so whether it is at head is unknown.
pub fn points_at_head(commit: &str, head: &str) -> Option<bool> {
    is_sha(commit).then(|| commit == head)
}

async fn repo_pending(
    cfg: &Config,
    repo: &str,
) -> Result<(Vec<types::Release>, Vec<PendingRelease>)> {
    let releases = all_releases(cfg, repo).await?;
    let drafts: Vec<(PendingRelease, Option<String>)> = releases
        .iter()
        .filter_map(|r| pending_of(repo, r).map(|p| (p, r.target_commitish.clone())))
        .collect();
    if drafts.is_empty() {
        return Ok((releases, vec![]));
    }
    let head = main_head(cfg, repo).await;
    let mut out = Vec::with_capacity(drafts.len());
    for (mut p, target) in drafts {
        vet_draft(cfg, &mut p, target.as_deref(), &head).await;
        out.push(p);
    }
    Ok((releases, out))
}

fn qualify(repo: &str, org: &str) -> String {
    if repo.contains('/') {
        repo.to_string()
    } else {
        format!("{org}/{repo}")
    }
}

async fn target_repos(cfg: &Config, org: &str, repo: Option<&str>) -> Result<Vec<String>> {
    match repo {
        Some(r) => Ok(vec![qualify(r, org)]),
        None => org_repos(cfg, org).await,
    }
}

struct RepoScan {
    repo: String,
    releases: Vec<types::Release>,
    pending: Vec<PendingRelease>,
}

async fn scan(cfg: &Config, repos: Vec<String>) -> (Vec<RepoScan>, Vec<String>) {
    let fetched = bounded(repos, |repo| async move {
        let got = repo_pending(cfg, &repo).await;
        (repo, got)
    })
    .await;
    let mut scans = Vec::new();
    let mut notes = Vec::new();
    for (repo, got) in fetched {
        match got {
            Ok((releases, pending)) => scans.push(RepoScan {
                repo,
                releases,
                pending,
            }),
            Err(e) => notes.push(format!("{repo}: {e:#}")),
        }
    }
    (scans, notes)
}

#[derive(clap::Args, Serialize, Deserialize, JsonSchema)]
pub struct PendingArgs {
    /// Registered Gitea endpoint.
    #[arg(long)]
    pub endpoint: String,
    /// Organization to scan (default argyle-labs).
    #[arg(long)]
    #[serde(default)]
    pub org: Option<String>,
    /// One repo (`name` or `owner/name`); omitted, every repo in the org.
    #[arg(long)]
    #[serde(default)]
    pub repo: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "camelCase")]
pub struct PendingOutput {
    pub releases: Vec<PendingRelease>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub notes: Vec<String>,
}

pub async fn list_pending(cfg: &Config, org: &str, repo: Option<&str>) -> Result<PendingOutput> {
    let (scans, notes) = scan(cfg, target_repos(cfg, org, repo).await?).await;
    let mut releases: Vec<PendingRelease> = scans.into_iter().flat_map(|s| s.pending).collect();
    releases.sort_by(|a, b| {
        a.repo
            .cmp(&b.repo)
            .then(secs(&b.created_at).cmp(&secs(&a.created_at)))
    });
    Ok(PendingOutput { releases, notes })
}

#[orca_tool(
    id = "7ce26dcd-4865-7403-b6c5-b55ca0067cb2",
    domain = "gitea",
    verb = "release.pending",
    role = "read",
    description = "Draft releases awaiting publication, with their channel and whether they would tag main's head."
)]
pub async fn gitea_release_pending(args: PendingArgs, _ctx: &ToolCtx) -> Result<PendingOutput> {
    let cfg = crate::tools::resolve_config(&args.endpoint).await?;
    list_pending(
        &cfg,
        args.org.as_deref().unwrap_or(DEFAULT_ORG),
        args.repo.as_deref(),
    )
    .await
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "lowercase")]
pub enum PublishAction {
    Publish,
    Skip,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "camelCase")]
pub struct PublishResult {
    pub repo: String,
    pub tag: String,
    pub channel: ReleaseKind,
    pub release_id: i64,
    pub action: PublishAction,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub reason: Option<String>,
    pub published: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub error: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub target_sha: Option<String>,
}

impl PublishResult {
    fn skip(&mut self, reason: String) {
        self.action = PublishAction::Skip;
        self.reason = Some(reason);
    }

    fn approval(&self) -> Option<ApprovedRelease> {
        Some(ApprovedRelease {
            repo: self.repo.clone(),
            release_id: self.release_id,
            target_sha: self.target_sha.clone()?,
        })
    }

    fn new(p: &PendingRelease, action: PublishAction, reason: Option<String>) -> Self {
        Self {
            repo: p.repo.clone(),
            tag: p.tag.clone(),
            channel: p.channel,
            release_id: p.release_id,
            action,
            reason,
            published: false,
            error: None,
            target_sha: p.target.clone(),
        }
    }
}

fn version(tag: &str) -> Option<semver::Version> {
    semver::Version::parse(tag.strip_prefix('v').unwrap_or(tag)).ok()
}

/// Highest published version per channel; unparseable tags cannot be ordered and are ignored.
fn newest_published(releases: &[types::Release], channel: ReleaseKind) -> Option<semver::Version> {
    releases
        .iter()
        .filter(|r| !r.draft.unwrap_or(false))
        .filter(|r| {
            release_kind(
                r.tag_name.as_deref().unwrap_or(""),
                r.prerelease.unwrap_or(false),
            ) == channel
        })
        .filter_map(|r| version(r.tag_name.as_deref()?))
        .max()
}

/// Per channel, publish only the highest-versioned draft; lower drafts, drafts at
/// or below the newest published version, and unparseable tags are skipped.
pub fn select_publish(
    releases: &[types::Release],
    pending: &[PendingRelease],
    channel: ChannelFilter,
    tag: Option<&str>,
) -> Vec<PublishResult> {
    let mut out = Vec::new();
    for kind in [ReleaseKind::Rc, ReleaseKind::Stable] {
        if !channel.includes(kind) {
            continue;
        }
        let mut drafts = Vec::new();
        for p in pending
            .iter()
            .filter(|p| p.channel == kind && tag.is_none_or(|t| p.tag == t))
        {
            match version(&p.tag) {
                _ if !targets_a_commit(releases, p) => out.push(PublishResult::new(
                    p,
                    PublishAction::Skip,
                    Some("draft must target a commit SHA, not a branch".into()),
                )),
                _ if p.at_main_head != Some(true) => out.push(PublishResult::new(
                    p,
                    PublishAction::Skip,
                    Some(with_cause(
                        format!("target commit is not confirmed as the head of {MAIN}"),
                        p,
                    )),
                )),
                _ if p.ci_state.as_deref() != Some("success") => out.push(PublishResult::new(
                    p,
                    PublishAction::Skip,
                    Some(with_cause(
                        format!(
                            "CI on the target commit is {}, not success",
                            p.ci_state.as_deref().unwrap_or("unknown")
                        ),
                        p,
                    )),
                )),
                _ if !p.has_notes => out.push(PublishResult::new(
                    p,
                    PublishAction::Skip,
                    Some("release notes are empty".into()),
                )),
                Some(v) => drafts.push((v, p)),
                None => out.push(PublishResult::new(
                    p,
                    PublishAction::Skip,
                    Some(format!("tag {:?} is not a semver version", p.tag)),
                )),
            }
        }
        drafts.sort_by(|a, b| b.0.cmp(&a.0));
        let published = newest_published(releases, kind);
        // An rc is obsolete once a stable at or above its release version exists.
        let stable = match kind {
            ReleaseKind::Rc => newest_published(releases, ReleaseKind::Stable),
            ReleaseKind::Stable => None,
        };
        for (i, (v, p)) in drafts.into_iter().enumerate() {
            let base = semver::Version::new(v.major, v.minor, v.patch);
            let result = if let Some(at) = published.as_ref().filter(|at| *at >= &v) {
                PublishResult::new(
                    p,
                    PublishAction::Skip,
                    Some(format!("stale: v{at} of this channel is already published")),
                )
            } else if let Some(at) = stable.as_ref().filter(|at| *at >= &base) {
                PublishResult::new(
                    p,
                    PublishAction::Skip,
                    Some(format!("stale: stable v{at} is already published")),
                )
            } else if i > 0 {
                PublishResult::new(
                    p,
                    PublishAction::Skip,
                    Some("superseded by a newer draft".into()),
                )
            } else {
                PublishResult::new(p, PublishAction::Publish, None)
            };
            out.push(result);
        }
    }
    out
}

/// Publishing a branch-target draft tags the branch head at that moment, which may
/// not be the commit its artifacts were built from.
fn targets_a_commit(releases: &[types::Release], p: &PendingRelease) -> bool {
    releases
        .iter()
        .find(|r| r.id == Some(p.release_id))
        .and_then(|r| r.target_commitish.as_deref())
        .is_some_and(is_sha)
}

async fn publish_one(cfg: &Config, repo: &str, id: i64) -> Result<()> {
    let path = format!("{}/releases/{id}", repo_path(repo)?);
    let url = format!("{}{path}", cfg.base_url.trim_end_matches('/'));
    let resp = verified_client(cfg)?
        .patch(url)
        .json(&json!({ "draft": false }))
        .send()
        .await
        .map_err(|e| anyhow!("PATCH {path}: {e}"))?;
    let status = resp.status().as_u16();
    if !(200..300).contains(&status) {
        let body = resp.text().await.unwrap_or_default();
        let excerpt: String = body.trim().chars().take(300).collect();
        bail!("PATCH {path}: HTTP {status}: {excerpt}");
    }
    Ok(())
}

/// Re-reads the draft right before the PATCH so a retarget after vetting is caught.
async fn apply(cfg: &Config, r: &mut PublishResult) {
    let path = match repo_path(&r.repo) {
        Ok(repo) => format!("{repo}/releases/{}", r.release_id),
        Err(e) => return r.error = Some(format!("{e:#}")),
    };
    let current = match get_json::<types::Release>(cfg, &path).await {
        Ok(current) => current,
        Err(e) => return r.skip(format!("re-reading the draft before publishing: {e:#}")),
    };
    if !current.draft.unwrap_or(false) {
        return r.skip("no longer a draft".into());
    }
    if current.target_commitish != r.target_sha {
        return r.skip(format!(
            "target changed to {} after it was vetted",
            current.target_commitish.as_deref().unwrap_or("nothing")
        ));
    }
    match publish_one(cfg, &r.repo, r.release_id).await {
        Ok(()) => r.published = true,
        Err(e) => r.error = Some(format!("{e:#}")),
    }
}

/// `v1.2.3-rc.4` -> `v1.2.3`: the stable tag `release.yml` drafts for an rc.
pub fn stable_tag_for(rc_tag: &str) -> &str {
    rc_tag.split_once("-rc").map_or(rc_tag, |(base, _)| base)
}

fn is_sha(s: &str) -> bool {
    matches!(s.len(), 40 | 64) && s.chars().all(|c| c.is_ascii_hexdigit())
}

/// The commit a release ships: its tag's commit, else its target resolved to a SHA.
async fn release_commit(
    cfg: &Config,
    repo: &str,
    tag: &str,
    target: Option<&str>,
) -> Option<String> {
    let c = tag_commit(cfg, repo, tag, target).await?;
    if is_sha(&c) {
        return Some(c);
    }
    let path = format!(
        "{}/branches/{}",
        repo_path(repo).ok()?,
        plugin_toolkit::url::encode(&c)
    );
    get_json::<RawBranch>(cfg, &path)
        .await
        .ok()
        .map(|b| b.commit.id)
}

/// Accept a stable draft only when it is the sole draft with its tag, ships the
/// rc's commit, and passes `select_publish`; otherwise a leftover draft could ship
/// code the rc never validated. `Ok(None)` means no candidate yet.
pub fn vet_stable(
    releases: &[types::Release],
    candidates: &[(PendingRelease, Option<String>)],
    rc_commit: &str,
) -> std::result::Result<Option<PendingRelease>, String> {
    let (p, commit) = match candidates {
        [] => return Ok(None),
        [one] => one,
        many => {
            return Err(format!(
                "{} drafts are tagged {}; refusing to pick one",
                many.len(),
                many[0].0.tag
            ));
        }
    };
    if commit.as_deref() != Some(rc_commit) {
        return Err(format!(
            "stable draft {} targets {}, not the rc's commit {rc_commit}",
            p.tag,
            commit.as_deref().unwrap_or("an unknown commit")
        ));
    }
    let verdict = select_publish(
        releases,
        std::slice::from_ref(p),
        ChannelFilter::Stable,
        Some(&p.tag),
    );
    match verdict.first() {
        Some(r) if r.action == PublishAction::Publish => Ok(Some(p.clone())),
        r => Err(format!(
            "stable draft {} skipped: {}",
            p.tag,
            r.and_then(|r| r.reason.clone()).unwrap_or_default()
        )),
    }
}

/// Poll until the stable draft `release.yml` makes for `rc` appears; `Err` carries
/// the note explaining why nothing is published.
async fn await_stable(
    cfg: &Config,
    rc: &PublishResult,
    deadline: Instant,
    poll: Duration,
) -> Result<std::result::Result<PendingRelease, String>> {
    let want = stable_tag_for(&rc.tag);
    let Some(rc_commit) = release_commit(cfg, &rc.repo, &rc.tag, None).await else {
        return Ok(Err(format!("cannot resolve the commit of {}", rc.tag)));
    };
    loop {
        let releases = all_releases(cfg, &rc.repo).await?;
        let head = main_head(cfg, &rc.repo).await;
        let mut candidates = Vec::new();
        for r in &releases {
            if let Some(mut p) = pending_of(&rc.repo, r)
                .filter(|p| p.channel == ReleaseKind::Stable && p.tag == want)
            {
                vet_draft(cfg, &mut p, r.target_commitish.as_deref(), &head).await;
                let commit =
                    release_commit(cfg, &rc.repo, &p.tag, r.target_commitish.as_deref()).await;
                candidates.push((p, commit));
            }
        }
        match vet_stable(&releases, &candidates, &rc_commit) {
            Ok(Some(p)) => return Ok(Ok(p)),
            Err(note) => return Ok(Err(note)),
            Ok(None) => {}
        }
        if Instant::now() + poll > deadline {
            return Ok(Err(format!(
                "no stable draft for {} before the wait ran out",
                rc.tag
            )));
        }
        plugin_toolkit::time::sleep(poll).await;
    }
}

#[derive(clap::Args, Serialize, Deserialize, JsonSchema)]
pub struct PublishArgs {
    /// Registered Gitea endpoint.
    #[arg(long)]
    pub endpoint: String,
    /// Organization to scan (default argyle-labs).
    #[arg(long)]
    #[serde(default)]
    pub org: Option<String>,
    /// One repo (`name` or `owner/name`); omitted, every repo in the org.
    #[arg(long)]
    #[serde(default)]
    pub repo: Option<String>,
    /// Which channels to publish.
    #[arg(long, value_enum, default_value_t = ChannelFilter::Both)]
    #[serde(default)]
    pub channel: ChannelFilter,
    /// Only the draft with this tag.
    #[arg(long)]
    #[serde(default)]
    pub tag: Option<String>,
    /// After publishing an rc, wait for its stable draft and publish that too
    /// when the channel includes stable.
    #[arg(long)]
    #[serde(default)]
    pub wait: bool,
    /// Upper bound on `--wait`, in seconds (default 600, max 1800).
    #[arg(long)]
    #[serde(default)]
    pub wait_secs: Option<u64>,
    /// The drafts a dry run listed, as `owner/repo#id@sha`; execute publishes only
    /// these and refuses without them. A dry run with them plans only these.
    #[arg(long = "release", value_parser = parse_approved)]
    #[serde(default)]
    pub releases: Vec<ApprovedRelease>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "camelCase")]
pub struct ApprovedRelease {
    pub repo: String,
    pub release_id: i64,
    pub target_sha: String,
}

fn parse_approved(s: &str) -> std::result::Result<ApprovedRelease, String> {
    let bad = || format!("expected owner/repo#id@sha, got {s:?}");
    let (repo, rest) = s.split_once('#').ok_or_else(bad)?;
    let (id, sha) = rest.split_once('@').ok_or_else(bad)?;
    Ok(ApprovedRelease {
        repo: repo.to_string(),
        release_id: id.parse().map_err(|_| bad())?,
        target_sha: sha.to_string(),
    })
}

fn approved<'a>(list: &'a [ApprovedRelease], r: &PublishResult) -> Option<&'a ApprovedRelease> {
    list.iter()
        .find(|a| a.repo == r.repo && a.release_id == r.release_id)
}

fn follow_up_approved(list: &[ApprovedRelease], f: &PublishResult) -> bool {
    matches!((approved(list, f), &f.target_sha), (Some(a), Some(t)) if &a.target_sha == t)
}

/// Keeps only the approved drafts; one whose target moved since approval is skipped.
fn bind_to_approved(
    results: Vec<PublishResult>,
    list: &[ApprovedRelease],
    notes: &mut Vec<String>,
) -> Vec<PublishResult> {
    for a in list {
        if !results
            .iter()
            .any(|r| r.repo == a.repo && r.release_id == a.release_id)
        {
            notes.push(format!("{}#{}: not a pending draft", a.repo, a.release_id));
        }
    }
    results
        .into_iter()
        .filter_map(|mut r| {
            let a = approved(list, &r)?;
            if r.action == PublishAction::Publish && r.target_sha.as_deref() != Some(&a.target_sha)
            {
                r.skip(format!(
                    "target is now {}, not the approved {}",
                    r.target_sha.as_deref().unwrap_or("nothing"),
                    a.target_sha
                ));
            }
            Some(r)
        })
        .collect()
}

#[derive(Debug, Clone, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "camelCase")]
pub struct PublishOutput {
    pub dry_run: bool,
    pub plan: ExecutionPlan,
    pub results: Vec<PublishResult>,
    /// The drafts to pass as `releases` to apply this plan.
    pub releases: Vec<ApprovedRelease>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub notes: Vec<String>,
}

fn approvals(results: &[PublishResult]) -> Vec<ApprovedRelease> {
    results
        .iter()
        .filter(|r| r.action == PublishAction::Publish)
        .filter_map(PublishResult::approval)
        .collect()
}

pub async fn publish_pending(
    cfg: &Config,
    args: &PublishArgs,
    tool: &str,
    dry_run: bool,
    poll: Duration,
) -> Result<PublishOutput> {
    if !dry_run && args.releases.is_empty() {
        bail!("dry run first, then apply the listed releases");
    }
    let org = args.org.as_deref().unwrap_or(DEFAULT_ORG);
    let in_scope = target_repos(cfg, org, args.repo.as_deref()).await?;
    let mut notes = Vec::new();
    let (approved_list, outside): (Vec<ApprovedRelease>, Vec<ApprovedRelease>) = args
        .releases
        .iter()
        .cloned()
        .partition(|a| in_scope.contains(&a.repo));
    for a in outside {
        notes.push(format!(
            "{}#{}: outside the org/repo being published; refused",
            a.repo, a.release_id
        ));
    }
    let repos = if args.releases.is_empty() {
        in_scope
    } else {
        let mut repos: Vec<String> = approved_list.iter().map(|a| a.repo.clone()).collect();
        repos.sort();
        repos.dedup();
        repos
    };
    let (scans, scan_notes) = scan(cfg, repos).await;
    notes.extend(scan_notes);
    let mut results: Vec<PublishResult> = scans
        .iter()
        .flat_map(|s| select_publish(&s.releases, &s.pending, args.channel, args.tag.as_deref()))
        .collect();
    if !args.releases.is_empty() {
        results = bind_to_approved(results, &approved_list, &mut notes);
    }
    let mut plan = publish_plan(tool, args, &results)?;
    plan.how_to_execute =
        format!("re-invoke {tool} without `dryRun`, passing `releases` from this output");
    if dry_run {
        return Ok(PublishOutput {
            dry_run: true,
            plan,
            releases: approvals(&results),
            results,
            notes,
        });
    }
    let deadline = Instant::now()
        + Duration::from_secs(
            args.wait_secs
                .unwrap_or(DEFAULT_WAIT_SECS)
                .min(MAX_WAIT_SECS),
        );
    let mut followups = Vec::new();
    for r in results
        .iter_mut()
        .filter(|r| r.action == PublishAction::Publish)
    {
        apply(cfg, r).await;
        if !(args.wait
            && r.published
            && r.channel == ReleaseKind::Rc
            && args.channel.includes(ReleaseKind::Stable))
        {
            continue;
        }
        let already = scans.iter().any(|s| {
            s.repo == r.repo
                && s.pending
                    .iter()
                    .any(|p| p.channel == ReleaseKind::Stable && p.tag == stable_tag_for(&r.tag))
        });
        if already {
            continue;
        }
        match await_stable(cfg, r, deadline, poll).await {
            Ok(Ok(p)) => {
                let mut f = PublishResult::new(
                    &p,
                    PublishAction::Publish,
                    Some(format!("stable draft for {}", r.tag)),
                );
                if follow_up_approved(&approved_list, &f) {
                    apply(cfg, &mut f).await;
                } else {
                    f.skip(format!(
                        "stable draft for {} is not in the approved releases; dry run again to publish it",
                        r.tag
                    ));
                }
                followups.push(f);
            }
            Ok(Err(note)) => notes.push(format!("{}: {note}", r.repo)),
            Err(e) => notes.push(format!("{}: waiting for the stable draft: {e:#}", r.repo)),
        }
    }
    results.extend(followups);
    Ok(PublishOutput {
        dry_run: false,
        plan,
        releases: approvals(&results),
        results,
        notes,
    })
}

/// Skipped drafts are listed as `skip` changes, not plan refusals: a refusal
/// blocks `plan.apply` for the whole plan, and stale drafts are routine.
fn publish_plan(
    tool: &str,
    args: &PublishArgs,
    results: &[PublishResult],
) -> Result<ExecutionPlan> {
    let changes: Vec<PlannedChange> = results
        .iter()
        .map(|r| {
            let channel = format!("{:?}", r.channel).to_lowercase();
            let target = r.target_sha.as_deref().unwrap_or("unknown commit");
            let (action, detail) = match r.action {
                PublishAction::Publish => (
                    "publish-release",
                    format!("{} ({channel}) at {target}", r.tag),
                ),
                PublishAction::Skip => (
                    "skip",
                    format!(
                        "{} ({channel}) at {target}: {}",
                        r.tag,
                        r.reason.as_deref().unwrap_or_default()
                    ),
                ),
            };
            PlannedChange::new(format!("{}#{}", r.repo, r.release_id), action).with_detail(detail)
        })
        .collect();
    let publishing = results
        .iter()
        .filter(|r| r.action == PublishAction::Publish)
        .count();
    Ok(
        ExecutionPlan::generic(tool, plugin_toolkit::serde_json::to_value(args)?.into())
            .detailed(format!("publish {publishing} draft release(s)"), changes),
    )
}

// TODO(mfa): declare the fresh-MFA requirement here once core supports it.
#[orca_tool(
    id = "7a589973-853e-7003-a2e0-1d41fd31b592",
    domain = "gitea",
    verb = "release.publish",
    data_mutation = true,
    role = "admin",
    execute_gated = true,
    dry_run_aware = true,
    description = "Publish pending draft releases: per repo, the newest non-stale draft of each selected channel. `dryRun` returns the plan: each draft to publish (repo, tag, channel, target commit) and each skipped draft with its reason."
)]
pub async fn gitea_release_publish(args: PublishArgs, ctx: &ToolCtx) -> Result<PublishOutput> {
    const TOOL: &str = "gitea.release.publish";
    // The plan enumerates every draft, so a dry run needs admin too.
    require_admin(TOOL, ctx)?;
    let cfg = crate::tools::resolve_config(&args.endpoint).await?;
    publish_pending(&cfg, &args, TOOL, ctx.dry_run(), POLL).await
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::{Arc, Mutex};

    fn rel(id: i64, tag: &str, draft: bool, pre: bool, created: &str) -> types::Release {
        plugin_toolkit::serde_json::from_value(json!({
            "id": id, "tag_name": tag, "draft": draft, "prerelease": pre,
            "created_at": created, "target_commitish": SHA, "body": "notes",
        }))
        .unwrap()
    }

    const SHA: &str = "0123456789abcdef0123456789abcdef01234567";

    fn pending(repo: &str, releases: &[types::Release]) -> Vec<PendingRelease> {
        releases
            .iter()
            .filter_map(|r| pending_of(repo, r))
            .map(|mut p| {
                p.at_main_head = Some(true);
                p.ci_state = Some("success".into());
                p
            })
            .collect()
    }

    #[test]
    fn channel_is_rc_when_prerelease_otherwise_stable() {
        let p = pending(
            "o/r",
            &[
                rel(1, "v1.0.0-rc.1", true, true, "2026-12-01T00:00:00Z"),
                rel(2, "v1.0.0", true, false, "2026-12-01T00:00:00Z"),
                rel(3, "v0.9.0", false, false, "2026-11-01T00:00:00Z"),
            ],
        );
        assert_eq!(p.len(), 2);
        assert_eq!(p[0].channel, ReleaseKind::Rc);
        assert_eq!(p[1].channel, ReleaseKind::Stable);
        assert_eq!(p[1].release_id, 2);
    }

    #[test]
    fn newest_draft_per_channel_and_stale_skipped() {
        let releases = vec![
            rel(1, "v1.1.0-rc.2", true, true, "2026-12-02T00:00:00Z"),
            rel(2, "v1.1.0-rc.1", true, true, "2026-12-01T00:00:00Z"),
            rel(3, "v1.0.0", true, false, "2026-11-01T00:00:00Z"),
            rel(4, "v1.0.1", false, false, "2026-11-15T00:00:00Z"),
        ];
        let got = select_publish(
            &releases,
            &pending("o/r", &releases),
            ChannelFilter::Both,
            None,
        );
        let by_id = |id| got.iter().find(|r| r.release_id == id).unwrap();
        assert_eq!(by_id(1).action, PublishAction::Publish);
        assert_eq!(by_id(2).action, PublishAction::Skip);
        assert!(by_id(2).reason.as_deref().unwrap().contains("superseded"));
        assert_eq!(by_id(3).action, PublishAction::Skip);
        assert!(by_id(3).reason.as_deref().unwrap().starts_with("stale"));
    }

    fn decide(releases: &[types::Release]) -> Vec<PublishResult> {
        select_publish(
            releases,
            &pending("o/r", releases),
            ChannelFilter::Both,
            None,
        )
    }

    #[test]
    fn redrafted_older_rc_after_newer_published_rc_is_stale() {
        let got = decide(&[
            rel(1, "v1.1.0-rc.2", true, true, "2026-12-03T00:00:00Z"),
            rel(2, "v1.2.0-rc.1", false, true, "2026-12-02T00:00:00Z"),
        ]);
        assert_eq!(got.len(), 1);
        assert_eq!(got[0].action, PublishAction::Skip);
        assert!(got[0].reason.as_deref().unwrap().starts_with("stale"));
    }

    #[test]
    fn backport_below_published_stable_is_stale() {
        let got = decide(&[
            rel(1, "v1.0.2", true, false, "2026-12-03T00:00:00Z"),
            rel(2, "v1.1.0", false, false, "2026-12-01T00:00:00Z"),
        ]);
        assert_eq!(got[0].action, PublishAction::Skip);
        assert!(got[0].reason.as_deref().unwrap().contains("v1.1.0"));
    }

    #[test]
    fn rc_after_its_stable_is_published_is_stale() {
        let got = decide(&[
            rel(1, "v1.0.0-rc.3", true, true, "2026-12-03T00:00:00Z"),
            rel(2, "v1.0.0", false, false, "2026-12-02T00:00:00Z"),
        ]);
        assert_eq!(got[0].action, PublishAction::Skip);
        assert_eq!(
            got[0].reason.as_deref(),
            Some("stale: stable v1.0.0 is already published")
        );
    }

    #[test]
    fn rc_below_a_higher_published_stable_is_stale() {
        let got = decide(&[
            rel(1, "v1.0.0-rc.3", true, true, "2026-12-03T00:00:00Z"),
            rel(2, "v1.1.0", false, false, "2026-12-02T00:00:00Z"),
        ]);
        assert_eq!(got[0].action, PublishAction::Skip);
        assert!(got[0].reason.as_deref().unwrap().contains("stable v1.1.0"));
    }

    #[test]
    fn rc_above_the_published_stable_is_published() {
        let got = decide(&[
            rel(1, "v1.1.0-rc.1", true, true, "2026-12-03T00:00:00Z"),
            rel(2, "v1.0.0", false, false, "2026-12-02T00:00:00Z"),
        ]);
        assert_eq!(got[0].action, PublishAction::Publish);
    }

    #[test]
    fn rc_ordering_is_numeric_and_ignores_created_at() {
        let got = decide(&[
            rel(1, "v1.0.0-rc.9", true, true, "2026-12-03T00:00:00Z"),
            rel(2, "v1.0.0-rc.10", true, true, "2026-11-01T00:00:00Z"),
        ]);
        let by_id = |id| got.iter().find(|r| r.release_id == id).unwrap();
        assert_eq!(by_id(2).action, PublishAction::Publish);
        assert_eq!(by_id(1).action, PublishAction::Skip);
    }

    #[test]
    fn unparseable_tag_is_skipped_with_a_reason() {
        let got = decide(&[rel(1, "nightly", true, false, "2026-12-03T00:00:00Z")]);
        assert_eq!(got[0].action, PublishAction::Skip);
        assert!(got[0].reason.as_deref().unwrap().contains("not a semver"));
    }

    #[test]
    fn channel_and_tag_filters_narrow_the_selection() {
        let releases = vec![
            rel(1, "v1.1.0-rc.2", true, true, "2026-12-02T00:00:00Z"),
            rel(2, "v1.1.0-rc.1", true, true, "2026-12-01T00:00:00Z"),
            rel(3, "v1.0.0", true, false, "2026-11-01T00:00:00Z"),
        ];
        let p = pending("o/r", &releases);
        let stable = select_publish(&releases, &p, ChannelFilter::Stable, None);
        assert_eq!(
            stable.iter().map(|r| r.release_id).collect::<Vec<_>>(),
            vec![3]
        );
        let tagged = select_publish(&releases, &p, ChannelFilter::Both, Some("v1.1.0-rc.1"));
        assert_eq!(tagged.len(), 1);
        assert_eq!(tagged[0].release_id, 2);
        assert_eq!(tagged[0].action, PublishAction::Publish);
    }

    #[test]
    fn stable_tag_strips_the_rc_suffix_and_head_matches() {
        assert_eq!(stable_tag_for("v1.2.3-rc.4"), "v1.2.3");
        assert_eq!(stable_tag_for("v1.2.3"), "v1.2.3");
        let other = "f".repeat(40);
        assert_eq!(points_at_head(SHA, SHA), Some(true));
        assert_eq!(points_at_head(&other, SHA), Some(false));
        assert_eq!(points_at_head("main", SHA), None);
        assert_eq!(qualify("r", "o"), "o/r");
        assert_eq!(qualify("x/r", "o"), "x/r");
    }

    fn caller(role: &str) -> plugin_toolkit::contract::CallerIdentity {
        plugin_toolkit::contract::CallerIdentity {
            user_id: "u".into(),
            username: "op".into(),
            role: role.into(),
            can_mutate: true,
        }
    }

    #[test]
    fn publish_requires_admin_and_refusal_reveals_nothing() {
        assert_eq!(
            plugin_toolkit::tool_registry::registered_tools()
                .iter()
                .find(|t| t.name() == "gitea.release.publish")
                .map(|t| t.required_role()),
            Some("admin")
        );
        let mut ctx = plugin_toolkit::tool_manifest::minimal_ctx(
            plugin_toolkit::contract::config::OrcaEnv::default(),
        );
        ctx.set_caller(Some(caller("user")));
        let args: PublishArgs =
            plugin_toolkit::serde_json::from_value(json!({"endpoint": "e"})).unwrap();
        assert_eq!(args.channel, ChannelFilter::Both);
        let err = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .unwrap()
            .block_on(gitea_release_publish(args, &ctx))
            .unwrap_err()
            .to_string();
        assert!(err.contains("permission denied"), "{err}");
        assert!(!err.contains("admin") && !err.contains("op"), "{err}");
    }

    const RELEASES: &str = r#"[
        {"id":1,"tag_name":"v1.1.0-rc.1","draft":true,"prerelease":true,"created_at":"2026-12-02T00:00:00Z","target_commitish":"0123456789abcdef0123456789abcdef01234567","body":"notes"},
        {"id":2,"tag_name":"v1.0.0","draft":false,"prerelease":false,"created_at":"2026-11-01T00:00:00Z"}
    ]"#;

    const CI_GREEN: &str = r#"{"state":"success"}"#;

    type MockBody =
        Box<dyn FnOnce(Config) -> std::pin::Pin<Box<dyn std::future::Future<Output = ()>>>>;

    fn run_mock(
        stable_after_publish: bool,
        f: impl FnOnce(Config) -> std::pin::Pin<Box<dyn std::future::Future<Output = ()>>> + 'static,
    ) -> Vec<String> {
        run_mock_with(
            RELEASES.to_string(),
            CI_GREEN.into(),
            true,
            stable_after_publish,
            Box::new(f),
        )
    }

    fn run_mock_with(
        releases: String,
        ci: String,
        rc_tagged: bool,
        stable_after_publish: bool,
        f: MockBody,
    ) -> Vec<String> {
        let calls = Arc::new(Mutex::new(Vec::<String>::new()));
        let seen = calls.clone();
        plugin_toolkit::capsink::with_cap_sink(
            Box::new(move |_c: &str, json: &str| {
                let req: plugin_toolkit::serde_json::Value =
                    plugin_toolkit::serde_json::from_str(json).unwrap();
                let method = req["method"].as_str().unwrap_or("GET").to_uppercase();
                let url = req["url"].as_str().unwrap_or_default().to_string();
                let published = seen.lock().unwrap().iter().any(|c| c.starts_with("PATCH"));
                seen.lock().unwrap().push(format!("{method} {url}"));
                let (status, body) = if method == "PATCH" {
                    (200, "{}".to_string())
                } else if url.contains("/commits/") {
                    (200, ci.clone())
                } else if url.contains("/releases") {
                    let body = if stable_after_publish && published {
                        r#"[{"id":5,"tag_name":"v1.1.0","draft":true,"prerelease":false,"created_at":"2026-12-02T01:00:00Z","target_commitish":"0123456789abcdef0123456789abcdef01234567","body":"notes"}]"#.to_string()
                    } else {
                        releases.clone()
                    };
                    match url.rsplit_once("/releases/") {
                        Some((_, id)) => {
                            let list: Vec<plugin_toolkit::serde_json::Value> =
                                plugin_toolkit::serde_json::from_str(&body).unwrap();
                            list.into_iter()
                                .find(|r| r["id"].as_i64() == id.parse().ok())
                                .map_or((404, "{}".to_string()), |r| (200, r.to_string()))
                        }
                        None => (200, body),
                    }
                } else if (rc_tagged && url.contains("/tags/v1.1.0-rc.1"))
                    || url.contains("/branches/main")
                {
                    (
                        200,
                        r#"{"commit":{"id":"0123456789abcdef0123456789abcdef01234567"}}"#
                            .to_string(),
                    )
                } else {
                    (404, "{}".to_string())
                };
                Ok(json!({"status": status, "headers": [], "body": plugin_toolkit::base64::base64_encode(body.as_bytes())}).to_string())
            }),
            || {
                tokio::runtime::Builder::new_current_thread()
                    .enable_all()
                    .build()
                    .unwrap()
                    .block_on(f(Config::new("https://rel.test/api/v1", "k")))
            },
        );
        calls.lock().unwrap().clone()
    }

    fn args(wait: bool) -> PublishArgs {
        PublishArgs {
            endpoint: "e".into(),
            org: None,
            repo: Some("o/r".into()),
            channel: ChannelFilter::Both,
            tag: None,
            wait,
            wait_secs: Some(5),
            releases: Vec::new(),
        }
    }

    fn approving(wait: bool, list: &[(i64, &str)]) -> PublishArgs {
        PublishArgs {
            releases: list
                .iter()
                .map(|(id, sha)| ApprovedRelease {
                    repo: "o/r".into(),
                    release_id: *id,
                    target_sha: (*sha).into(),
                })
                .collect(),
            ..args(wait)
        }
    }

    #[test]
    fn pending_list_reports_head_from_the_draft_target() {
        run_mock(false, |cfg| {
            Box::pin(async move {
                let out = list_pending(&cfg, "o", Some("r")).await.unwrap();
                assert_eq!(out.releases.len(), 1);
                assert_eq!(out.releases[0].at_main_head, Some(true));
                assert_eq!(out.releases[0].channel, ReleaseKind::Rc);
            })
        });
    }

    #[test]
    fn branch_target_draft_is_not_reported_at_head_and_is_not_published() {
        let mut releases = vec![rel(1, "v1.1.0-rc.1", true, true, "2026-12-02T00:00:00Z")];
        releases[0].target_commitish = Some(MAIN.into());
        let got = decide(&releases);
        assert_eq!(got[0].action, PublishAction::Skip);
        assert!(got[0].reason.as_deref().unwrap().contains("commit SHA"));
        run_mock_with(
            RELEASES.replace(SHA, MAIN),
            CI_GREEN.into(),
            false,
            false,
            Box::new(|cfg| {
                Box::pin(async move {
                    let out = list_pending(&cfg, "o", Some("r")).await.unwrap();
                    assert_eq!(out.releases[0].at_main_head, None);
                })
            }),
        );
    }

    #[test]
    fn dry_run_patches_nothing() {
        let calls = run_mock(false, |cfg| {
            Box::pin(async move {
                let out = publish_pending(&cfg, &args(false), "t", true, Duration::ZERO)
                    .await
                    .unwrap();
                assert!(out.dry_run);
                assert_eq!(out.results.len(), 1);
                assert!(!out.results[0].published);
                assert!(out.plan.detailed);
                assert_eq!(out.plan.changes.len(), 1);
                let c = &out.plan.changes[0];
                assert_eq!(
                    (c.target.as_str(), c.action.as_str()),
                    ("o/r#1", "publish-release")
                );
                assert_eq!(
                    c.detail.as_deref(),
                    Some(format!("v1.1.0-rc.1 (rc) at {SHA}").as_str())
                );
            })
        });
        assert!(!calls.iter().any(|c| c.starts_with("PATCH")), "{calls:?}");
    }

    #[test]
    fn dry_run_plan_lists_skipped_drafts_with_their_reason() {
        let calls = run_mock_with(
            RELEASES.replace(SHA, MAIN),
            CI_GREEN.into(),
            false,
            false,
            Box::new(|cfg| {
                Box::pin(async move {
                    let out = publish_pending(&cfg, &args(false), "t", true, Duration::ZERO)
                        .await
                        .unwrap();
                    assert_eq!(out.plan.summary, "publish 0 draft release(s)");
                    assert_eq!(out.plan.changes[0].action, "skip");
                    assert!(
                        out.plan.changes[0]
                            .detail
                            .as_deref()
                            .unwrap()
                            .contains("commit SHA")
                    );
                })
            }),
        );
        assert!(!calls.iter().any(|c| c.starts_with("PATCH")), "{calls:?}");
    }

    fn skip_reason(edit: impl FnOnce(&mut PendingRelease)) -> String {
        let releases = [rel(1, "v1.1.0-rc.1", true, true, "2026-12-02T00:00:00Z")];
        let mut p = pending("o/r", &releases);
        edit(&mut p[0]);
        let got = select_publish(&releases, &p, ChannelFilter::Both, None);
        assert_eq!(got[0].action, PublishAction::Skip);
        got[0].reason.clone().unwrap()
    }

    #[test]
    fn draft_not_at_main_head_is_skipped() {
        assert!(skip_reason(|p| p.at_main_head = Some(false)).contains("head of main"));
        assert!(skip_reason(|p| p.at_main_head = None).contains("head of main"));
    }

    #[test]
    fn draft_whose_ci_is_not_green_is_skipped() {
        let reason = skip_reason(|p| p.ci_state = Some("failure".into()));
        assert!(
            reason.contains("CI on the target commit is failure"),
            "{reason}"
        );
        assert!(skip_reason(|p| p.ci_state = None).contains("unknown"));
    }

    #[test]
    fn draft_without_release_notes_is_skipped() {
        assert_eq!(
            skip_reason(|p| p.has_notes = false),
            "release notes are empty"
        );
    }

    #[test]
    fn red_ci_skips_in_both_plan_and_execute() {
        for dry_run in [true, false] {
            let calls = run_mock_with(
                RELEASES.to_string(),
                r#"{"state":"failure"}"#.into(),
                true,
                false,
                Box::new(move |cfg| {
                    Box::pin(async move {
                        let out = publish_pending(
                            &cfg,
                            &approving(false, &[(1, SHA)]),
                            "t",
                            dry_run,
                            Duration::ZERO,
                        )
                        .await
                        .unwrap();
                        assert_eq!(out.results[0].action, PublishAction::Skip);
                        assert_eq!(out.plan.changes[0].action, "skip");
                    })
                }),
            );
            assert!(!calls.iter().any(|c| c.starts_with("PATCH")), "{calls:?}");
        }
    }

    fn execute(args: PublishArgs) -> (PublishOutput, Vec<String>) {
        let out = Arc::new(Mutex::new(None));
        let slot = out.clone();
        let calls = run_mock(true, move |cfg| {
            Box::pin(async move {
                let got = publish_pending(&cfg, &args, "t", false, Duration::ZERO).await;
                *slot.lock().unwrap() = Some(got.unwrap());
            })
        });
        let out = out.lock().unwrap().take().unwrap();
        (out, calls)
    }

    fn patches(calls: &[String]) -> Vec<&String> {
        calls.iter().filter(|c| c.starts_with("PATCH")).collect()
    }

    #[test]
    fn execute_without_approved_releases_is_refused() {
        let calls = run_mock(false, |cfg| {
            Box::pin(async move {
                let err = publish_pending(&cfg, &args(false), "t", false, Duration::ZERO)
                    .await
                    .unwrap_err();
                assert!(err.to_string().contains("dry run first"), "{err}");
            })
        });
        assert!(calls.is_empty(), "{calls:?}");
    }

    #[test]
    fn dry_run_lists_the_releases_to_approve() {
        run_mock(false, |cfg| {
            Box::pin(async move {
                let out = publish_pending(&cfg, &args(false), "t", true, Duration::ZERO)
                    .await
                    .unwrap();
                assert_eq!(out.releases, approving(false, &[(1, SHA)]).releases);
            })
        });
    }

    #[test]
    fn approved_draft_whose_target_changed_is_skipped() {
        let other = "f".repeat(40);
        let (out, calls) = execute(approving(false, &[(1, &other)]));
        assert!(patches(&calls).is_empty(), "{calls:?}");
        assert_eq!(out.results[0].action, PublishAction::Skip);
        assert!(
            out.results[0]
                .reason
                .as_deref()
                .unwrap()
                .contains("approved")
        );
    }

    #[test]
    fn draft_outside_the_approved_list_is_never_published() {
        let (out, calls) = execute(approving(false, &[(99, SHA)]));
        assert!(patches(&calls).is_empty(), "{calls:?}");
        assert!(out.results.is_empty());
        assert!(out.notes[0].contains("o/r#99"), "{:?}", out.notes);
    }

    #[test]
    fn unapproved_stable_follow_up_is_not_published() {
        let (out, calls) = execute(approving(true, &[(1, SHA)]));
        let patched = patches(&calls);
        assert_eq!(patched.len(), 1, "{calls:?}");
        assert!(patched[0].ends_with("/releases/1"));
        assert_eq!(out.results[1].release_id, 5);
        assert_eq!(out.results[1].action, PublishAction::Skip);
        assert!(!out.results[1].published);
    }

    #[test]
    fn approved_release_outside_the_scope_is_refused() {
        let mut args = approving(false, &[(1, SHA)]);
        args.releases[0].repo = "x/y".into();
        let (out, calls) = execute(args);
        assert!(patches(&calls).is_empty(), "{calls:?}");
        assert!(!calls.iter().any(|c| c.contains("/repos/x/y")), "{calls:?}");
        assert!(out.notes[0].contains("x/y#1"), "{:?}", out.notes);
    }

    #[test]
    fn follow_up_without_a_target_is_never_approved() {
        let releases = [rel(5, "v1.1.0", true, false, "2026-12-02T00:00:00Z")];
        let mut f = PublishResult::new(&pending("o/r", &releases)[0], PublishAction::Publish, None);
        let list = approving(false, &[(5, SHA)]).releases;
        assert!(follow_up_approved(&list, &f));
        f.target_sha = None;
        assert!(!follow_up_approved(&list, &f));
        assert!(!follow_up_approved(&[], &f));
    }

    #[test]
    fn unreadable_ci_puts_the_read_error_in_the_reason() {
        let reason = skip_reason(|p| {
            p.ci_state = None;
            p.unverified = Some("reading CI status: HTTP 500".into());
        });
        assert!(reason.contains("HTTP 500"), "{reason}");
    }

    #[test]
    fn execute_patches_the_selected_draft() {
        let calls = run_mock(false, |cfg| {
            Box::pin(async move {
                let out = publish_pending(
                    &cfg,
                    &approving(false, &[(1, SHA)]),
                    "t",
                    false,
                    Duration::ZERO,
                )
                .await
                .unwrap();
                assert!(!out.dry_run);
                assert!(out.results[0].published);
            })
        });
        let patches: Vec<_> = calls.iter().filter(|c| c.starts_with("PATCH")).collect();
        assert_eq!(patches.len(), 1);
        assert!(patches[0].ends_with("/repos/o/r/releases/1"), "{patches:?}");
    }

    #[test]
    fn wait_publishes_the_stable_draft_that_follows_an_rc() {
        let calls = run_mock(true, |cfg| {
            Box::pin(async move {
                let out = publish_pending(
                    &cfg,
                    &approving(true, &[(1, SHA), (5, SHA)]),
                    "t",
                    false,
                    Duration::ZERO,
                )
                .await
                .unwrap();
                assert_eq!(out.results.len(), 2, "{:?}", out.results);
                assert_eq!(out.results[1].release_id, 5);
                assert!(out.results[1].published);
            })
        });
        assert!(
            calls
                .iter()
                .any(|c| c == "PATCH https://rel.test/api/v1/repos/o/r/releases/5")
        );
    }

    fn stable(id: i64) -> PendingRelease {
        pending(
            "o/r",
            &[rel(id, "v1.1.0", true, false, "2026-12-02T00:00:00Z")],
        )
        .remove(0)
    }

    const PUBLISHED_RC: &str = "2026-12-01T00:00:00Z";

    #[test]
    fn leftover_stable_draft_on_another_commit_is_refused() {
        let releases = [rel(1, "v1.1.0-rc.2", false, true, PUBLISHED_RC)];
        let got = vet_stable(&releases, &[(stable(5), Some("old".into()))], "abc");
        assert!(got.unwrap_err().contains("not the rc's commit"));
    }

    #[test]
    fn two_drafts_with_the_wanted_tag_are_refused() {
        let releases = [rel(1, "v1.1.0-rc.2", false, true, PUBLISHED_RC)];
        let c = Some("abc".to_string());
        let got = vet_stable(&releases, &[(stable(5), c.clone()), (stable(6), c)], "abc");
        assert!(got.unwrap_err().contains("2 drafts"));
    }

    #[test]
    fn stable_draft_on_the_rc_commit_is_accepted() {
        let releases = [
            rel(1, "v1.1.0-rc.2", false, true, PUBLISHED_RC),
            rel(5, "v1.1.0", true, false, PUBLISHED_RC),
        ];
        let got = vet_stable(&releases, &[(stable(5), Some("abc".into()))], "abc");
        assert_eq!(got.unwrap().unwrap().release_id, 5);
    }

    #[test]
    fn stale_stable_candidate_is_skipped() {
        let releases = [
            rel(2, "v1.2.0", false, false, PUBLISHED_RC),
            rel(5, "v1.1.0", true, false, PUBLISHED_RC),
        ];
        let got = vet_stable(&releases, &[(stable(5), Some("abc".into()))], "abc");
        assert!(got.unwrap_err().contains("stale"));
    }
}
