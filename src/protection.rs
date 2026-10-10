//! `gitea.branch_protection` / `gitea.branch_protection.status`: one branch
//! protection policy applied across an org's repos. Gitea has no org-level
//! protection, so orca holds the policy and converges each repo to it.
//!
//! Only the fields the policy names are managed; anything else on a rule
//! (push allowlists, approvals, file patterns) is left as found.

use plugin_toolkit::prelude::*;
use plugin_toolkit::serde_json::{Map, Value};

use crate::Config;
use crate::runner::api::verified_client;
use crate::runner::tools::authorize_execute;

pub const DEFAULT_STATUS_CHECKS: [&str; 3] = ["build", "test", "lint"];

/// A verb that needs admin to execute needs it to dry-run too: the plan
/// reveals every repo's protection.
fn require_admin(tool: &str, ctx: &ToolCtx) -> Result<()> {
    authorize_execute(tool, ctx.caller().as_ref())
}

fn default_branch() -> String {
    "main".into()
}
fn default_status_checks() -> Vec<String> {
    DEFAULT_STATUS_CHECKS
        .iter()
        .map(|s| s.to_string())
        .collect()
}
fn default_merge_style() -> String {
    "rebase".into()
}

/// The org policy. Every switch defaults to the strict setting.
#[derive(clap::Args, Debug, Clone, Serialize, Deserialize, JsonSchema)]
pub struct Policy {
    #[arg(long, default_value = "main")]
    #[serde(default = "default_branch")]
    pub branch: String,
    /// Required status check contexts (repeatable). Empty disables the check.
    #[arg(long = "status-check", default_values_t = default_status_checks())]
    #[serde(default = "default_status_checks")]
    pub status_checks: Vec<String>,
    #[arg(long)]
    #[serde(default)]
    pub allow_unsigned_commits: bool,
    #[arg(long)]
    #[serde(default)]
    pub allow_force_push: bool,
    /// Let admins merge past the protection.
    #[arg(long)]
    #[serde(default)]
    pub allow_admin_override: bool,
    #[arg(long)]
    #[serde(default)]
    pub keep_stale_approvals: bool,
    /// Repo setting `default_merge_style` (`merge`, `rebase`, `rebase-merge`,
    /// `squash`, `fast-forward-only`).
    #[arg(long, default_value = "rebase")]
    #[serde(default = "default_merge_style")]
    pub merge_style: String,
}

const MERGE_STYLES: [&str; 5] = [
    "merge",
    "rebase",
    "rebase-merge",
    "squash",
    "fast-forward-only",
];

impl Policy {
    fn validate(&self) -> Result<()> {
        if self.branch.trim().is_empty() {
            bail!("branch is empty");
        }
        if !MERGE_STYLES.contains(&self.merge_style.as_str()) {
            bail!(
                "merge_style must be one of {}, not '{}'",
                MERGE_STYLES.join(", "),
                self.merge_style
            );
        }
        Ok(())
    }

    /// The rule fields this policy manages, as Gitea names them.
    pub fn rule(&self) -> Map<String, Value> {
        let mut checks = self.status_checks.clone();
        checks.sort();
        checks.dedup();
        let mut m = Map::new();
        m.insert("enable_status_check".into(), json!(!checks.is_empty()));
        m.insert("status_check_contexts".into(), json!(checks));
        m.insert(
            "require_signed_commits".into(),
            json!(!self.allow_unsigned_commits),
        );
        m.insert("enable_force_push".into(), json!(self.allow_force_push));
        m.insert(
            "block_admin_merge_override".into(),
            json!(!self.allow_admin_override),
        );
        m.insert(
            "dismiss_stale_approvals".into(),
            json!(!self.keep_stale_approvals),
        );
        m
    }
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize, JsonSchema)]
pub struct FieldDiff {
    pub field: String,
    /// `null` when the repo has no rule for the branch.
    pub current: Value,
    pub desired: Value,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "lowercase")]
pub enum RuleAction {
    Create,
    Update,
    None,
}

#[derive(Debug, Clone, Serialize, Deserialize, JsonSchema)]
pub struct RepoPlan {
    pub repo: String,
    pub rule: RuleAction,
    /// Rule fields and the repo's `default_merge_style` that differ.
    pub diffs: Vec<FieldDiff>,
}

impl RepoPlan {
    pub fn in_policy(&self) -> bool {
        self.diffs.is_empty()
    }
}

/// Status contexts compare as sets.
fn same(field: &str, a: &Value, b: &Value) -> bool {
    if field == "status_check_contexts" {
        let set = |v: &Value| {
            let mut s: Vec<String> = v
                .as_array()
                .map(|a| {
                    a.iter()
                        .filter_map(|x| x.as_str().map(str::to_string))
                        .collect()
                })
                .unwrap_or_default();
            s.sort();
            s.dedup();
            s
        };
        return set(a) == set(b);
    }
    a == b
}

/// Diff one repo's current rule (`None` = no rule) and merge style against
/// the policy.
pub fn diff_repo(
    repo: &str,
    policy: &Policy,
    current_rule: Option<&Value>,
    merge_style: Option<&str>,
) -> RepoPlan {
    let mut diffs = Vec::new();
    for (field, desired) in policy.rule() {
        let current = current_rule
            .and_then(|r| r.get(&field))
            .cloned()
            .unwrap_or(Value::Null);
        if !same(&field, &current, &desired) {
            diffs.push(FieldDiff {
                field,
                current,
                desired,
            });
        }
    }
    let rule = match (current_rule, diffs.is_empty()) {
        (None, _) => RuleAction::Create,
        (Some(_), false) => RuleAction::Update,
        (Some(_), true) => RuleAction::None,
    };
    if merge_style != Some(policy.merge_style.as_str()) {
        diffs.push(FieldDiff {
            field: "default_merge_style".into(),
            current: merge_style.map_or(Value::Null, |s| json!(s)),
            desired: json!(policy.merge_style),
        });
    }
    RepoPlan {
        repo: repo.into(),
        rule,
        diffs,
    }
}

/// Repo selection within the org. An empty `include` means every repo.
#[derive(clap::Args, Debug, Clone, Serialize, Deserialize, JsonSchema)]
pub struct Scope {
    /// Registered Gitea endpoint.
    #[arg(long)]
    pub endpoint: String,
    #[arg(long)]
    pub org: String,
    /// Only these repo names (repeatable).
    #[arg(long)]
    #[serde(default)]
    pub include: Vec<String>,
    /// Skip these repo names (repeatable).
    #[arg(long)]
    #[serde(default)]
    pub exclude: Vec<String>,
}

impl Scope {
    fn selects(&self, name: &str) -> bool {
        (self.include.is_empty() || self.include.iter().any(|i| i == name))
            && !self.exclude.iter().any(|e| e == name)
    }
}

// ── Gitea ───────────────────────────────────────────────────────────────────

fn url(cfg: &Config, path: &str) -> String {
    format!("{}{path}", cfg.base_url.trim_end_matches('/'))
}

fn enc(s: &str) -> String {
    plugin_toolkit::url::encode(s)
}

async fn send(
    cfg: &Config,
    method: &str,
    path: &str,
    body: Option<&Value>,
) -> Result<(u16, String)> {
    let client = verified_client(cfg)?;
    let target = url(cfg, path);
    let req = match method {
        "GET" => client.get(target),
        "POST" => client.post(target),
        "PATCH" => client.patch(target),
        other => bail!("unsupported method {other}"),
    };
    let req = match body {
        Some(b) => req.json(b),
        None => req,
    };
    let resp = req
        .send()
        .await
        .map_err(|e| anyhow!("{method} {path}: {e}"))?;
    let status = resp.status().as_u16();
    Ok((status, resp.text().await.unwrap_or_default()))
}

fn http_error(what: &str, status: u16, body: &str) -> anyhow::Error {
    let hint = match status {
        401 | 403 => " (the endpoint token needs repo admin rights)",
        _ => "",
    };
    let body: String = body.trim().chars().take(200).collect();
    anyhow!("{what}: HTTP {status}{hint}: {body}")
}

#[derive(Debug, Clone, Deserialize)]
struct Repo {
    name: String,
    full_name: String,
    #[serde(default)]
    archived: bool,
    #[serde(default)]
    default_merge_style: Option<String>,
}

/// The org's unarchived repos the scope selects, by name. Archived repos
/// cannot be changed and are left out.
async fn org_repos(cfg: &Config, scope: &Scope) -> Result<Vec<Repo>> {
    let mut out = Vec::new();
    for page in 1.. {
        let path = format!("/orgs/{}/repos?limit=50&page={page}", enc(&scope.org));
        let (status, body) = send(cfg, "GET", &path, None).await?;
        if !(200..300).contains(&status) {
            return Err(http_error(
                &format!("list repos of '{}'", scope.org),
                status,
                &body,
            ));
        }
        let repos: Vec<Repo> = plugin_toolkit::serde_json::from_str(&body)
            .map_err(|e| anyhow!("list repos of '{}': {e}", scope.org))?;
        if repos.is_empty() {
            break;
        }
        out.extend(
            repos
                .into_iter()
                .filter(|r| !r.archived && scope.selects(&r.name)),
        );
    }
    if let Some(missing) = scope
        .include
        .iter()
        .find(|i| !out.iter().any(|r| &r.name == *i))
    {
        bail!(
            "'{}/{missing}' is not an unarchived repo of the org",
            scope.org
        );
    }
    out.sort_by(|a, b| a.full_name.cmp(&b.full_name));
    Ok(out)
}

fn rule_path(full: &str, branch: &str) -> String {
    format!("/repos/{full}/branch_protections/{}", enc(branch))
}

async fn get_rule(cfg: &Config, full: &str, branch: &str) -> Result<Option<Value>> {
    let (status, body) = send(cfg, "GET", &rule_path(full, branch), None).await?;
    match status {
        200..=299 => Ok(Some(
            plugin_toolkit::serde_json::from_str(&body)
                .map_err(|e| anyhow!("{full} protection for '{branch}': {e}"))?,
        )),
        404 => Ok(None),
        _ => Err(http_error(
            &format!("{full} protection for '{branch}'"),
            status,
            &body,
        )),
    }
}

async fn merge_style_of(cfg: &Config, full: &str) -> Result<Option<String>> {
    let (status, body) = send(cfg, "GET", &format!("/repos/{full}"), None).await?;
    if !(200..300).contains(&status) {
        return Err(http_error(&format!("read {full}"), status, &body));
    }
    let repo: Repo =
        plugin_toolkit::serde_json::from_str(&body).map_err(|e| anyhow!("read {full}: {e}"))?;
    Ok(repo.default_merge_style)
}

/// Each selected repo's diff against the policy.
pub async fn survey(cfg: &Config, scope: &Scope, policy: &Policy) -> Result<Vec<RepoPlan>> {
    policy.validate()?;
    let mut plans = Vec::new();
    for repo in org_repos(cfg, scope).await? {
        let rule = get_rule(cfg, &repo.full_name, &policy.branch).await?;
        plans.push(diff_repo(
            &repo.full_name,
            policy,
            rule.as_ref(),
            repo.default_merge_style.as_deref(),
        ));
    }
    Ok(plans)
}

async fn apply_repo(cfg: &Config, policy: &Policy, plan: &RepoPlan) -> Result<()> {
    let full = &plan.repo;
    let rule = Value::Object(policy.rule());
    match plan.rule {
        RuleAction::Create => {
            let mut body = policy.rule();
            body.insert("rule_name".into(), json!(policy.branch));
            let (status, text) = send(
                cfg,
                "POST",
                &format!("/repos/{full}/branch_protections"),
                Some(&Value::Object(body)),
            )
            .await?;
            if !(200..300).contains(&status) {
                return Err(http_error(
                    &format!("create {full} protection"),
                    status,
                    &text,
                ));
            }
        }
        RuleAction::Update => {
            let (status, text) =
                send(cfg, "PATCH", &rule_path(full, &policy.branch), Some(&rule)).await?;
            if !(200..300).contains(&status) {
                return Err(http_error(
                    &format!("update {full} protection"),
                    status,
                    &text,
                ));
            }
        }
        RuleAction::None => {}
    }
    if plan.diffs.iter().any(|d| d.field == "default_merge_style") {
        let (status, text) = send(
            cfg,
            "PATCH",
            &format!("/repos/{full}"),
            Some(&json!({ "default_merge_style": policy.merge_style })),
        )
        .await?;
        if !(200..300).contains(&status) {
            return Err(http_error(
                &format!("set {full} merge style"),
                status,
                &text,
            ));
        }
    }
    let after = get_rule(cfg, full, &policy.branch).await?;
    let style = merge_style_of(cfg, full).await?;
    let check = diff_repo(full, policy, after.as_ref(), style.as_deref());
    if !check.in_policy() {
        let fields: Vec<_> = check.diffs.iter().map(|d| d.field.as_str()).collect();
        bail!(
            "read back after applying, still differs on: {}",
            fields.join(", ")
        );
    }
    Ok(())
}

// ═══════════════════════════════════════════════════════════════════════════
// gitea.branch_protection
// ═══════════════════════════════════════════════════════════════════════════

#[derive(clap::Args, Serialize, Deserialize, JsonSchema)]
pub struct BranchProtectionArgs {
    #[command(flatten)]
    #[serde(flatten)]
    pub scope: Scope,
    #[command(flatten)]
    #[serde(flatten)]
    pub policy: Policy,
    /// Apply. Omitted, returns the per-repo diff and changes nothing.
    #[arg(long)]
    #[serde(default)]
    pub execute: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "camelCase")]
pub struct RepoResult {
    pub repo: String,
    pub ok: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub error: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "camelCase")]
pub struct BranchProtectionOutput {
    pub dry_run: bool,
    pub org: String,
    pub branch: String,
    /// Repos out of policy, with what differs.
    pub changes: Vec<RepoPlan>,
    /// Repos already in policy.
    pub in_policy: Vec<String>,
    /// Per-repo outcome; empty on a dry run.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub applied: Vec<RepoResult>,
}

/// Converge the org's repos to `plans`. A repo that fails does not stop the
/// rest; the call fails if any did, naming them.
pub async fn converge(cfg: &Config, policy: &Policy, plans: &[RepoPlan]) -> Vec<RepoResult> {
    let mut out = Vec::new();
    for plan in plans.iter().filter(|p| !p.in_policy()) {
        let r = apply_repo(cfg, policy, plan).await;
        out.push(RepoResult {
            repo: plan.repo.clone(),
            ok: r.is_ok(),
            error: r.err().map(|e| format!("{e:#}")),
        });
    }
    out
}

fn split(plans: Vec<RepoPlan>) -> (Vec<RepoPlan>, Vec<String>) {
    let (ok, changes): (Vec<_>, Vec<_>) = plans.into_iter().partition(RepoPlan::in_policy);
    (changes, ok.into_iter().map(|p| p.repo).collect())
}

/// Apply one branch protection policy (and merge style) to an org's repos.
#[orca_tool(
    domain = "gitea",
    verb = "branch_protection",
    role = "admin",
    execute_gated = false
)]
pub async fn gitea_branch_protection(
    args: BranchProtectionArgs,
    ctx: &ToolCtx,
) -> Result<BranchProtectionOutput> {
    const TOOL: &str = "gitea.branch_protection";
    require_admin(TOOL, ctx)?;
    let cfg = crate::tools::resolve_config(&args.scope.endpoint).await?;
    run(&cfg, &args).await
}

pub async fn run(cfg: &Config, args: &BranchProtectionArgs) -> Result<BranchProtectionOutput> {
    let plans = survey(cfg, &args.scope, &args.policy).await?;
    let applied = if args.execute {
        converge(cfg, &args.policy, &plans).await
    } else {
        vec![]
    };
    let failed: Vec<String> = applied
        .iter()
        .filter(|r| !r.ok)
        .map(|r| format!("{}: {}", r.repo, r.error.as_deref().unwrap_or_default()))
        .collect();
    if !failed.is_empty() {
        let done: Vec<_> = applied
            .iter()
            .filter(|r| r.ok)
            .map(|r| r.repo.as_str())
            .collect();
        bail!(
            "gitea.branch_protection failed on {} repo(s): {}. Applied: [{}]",
            failed.len(),
            failed.join("; "),
            done.join(", ")
        );
    }
    let (changes, in_policy) = split(plans);
    Ok(BranchProtectionOutput {
        dry_run: !args.execute,
        org: args.scope.org.clone(),
        branch: args.policy.branch.clone(),
        changes,
        in_policy,
        applied,
    })
}

// ═══════════════════════════════════════════════════════════════════════════
// gitea.branch_protection.status
// ═══════════════════════════════════════════════════════════════════════════

#[derive(clap::Args, Serialize, Deserialize, JsonSchema)]
pub struct BranchProtectionStatusArgs {
    #[command(flatten)]
    #[serde(flatten)]
    pub scope: Scope,
    #[command(flatten)]
    #[serde(flatten)]
    pub policy: Policy,
}

#[derive(Debug, Clone, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "camelCase")]
pub struct BranchProtectionStatus {
    pub org: String,
    pub branch: String,
    pub drifted: Vec<RepoPlan>,
    pub in_policy: Vec<String>,
}

/// Which of the org's repos drift from the policy, and how. Read-only.
#[orca_tool(domain = "gitea", verb = "branch_protection.status", role = "read")]
pub async fn gitea_branch_protection_status(
    args: BranchProtectionStatusArgs,
    _ctx: &ToolCtx,
) -> Result<BranchProtectionStatus> {
    let cfg = crate::tools::resolve_config(&args.scope.endpoint).await?;
    status(&cfg, &args).await
}

pub async fn status(
    cfg: &Config,
    args: &BranchProtectionStatusArgs,
) -> Result<BranchProtectionStatus> {
    let (drifted, in_policy) = split(survey(cfg, &args.scope, &args.policy).await?);
    Ok(BranchProtectionStatus {
        org: args.scope.org.clone(),
        branch: args.policy.branch.clone(),
        drifted,
        in_policy,
    })
}

#[cfg(test)]
mod tests {
    use std::collections::BTreeMap;
    use std::sync::{Arc, Mutex};

    use super::*;

    fn policy() -> Policy {
        Policy {
            branch: "main".into(),
            status_checks: default_status_checks(),
            allow_unsigned_commits: false,
            allow_force_push: false,
            allow_admin_override: false,
            keep_stale_approvals: false,
            merge_style: "rebase".into(),
        }
    }

    fn scope() -> Scope {
        Scope {
            endpoint: "home".into(),
            org: "acme".into(),
            include: vec![],
            exclude: vec![],
        }
    }

    fn compliant_rule() -> Value {
        let mut r = policy().rule();
        r.insert("rule_name".into(), json!("main"));
        r.insert("enable_push".into(), json!(true));
        Value::Object(r)
    }

    #[test]
    fn default_policy_requires_build_test_lint_signed_no_force_no_override() {
        let r = policy().rule();
        assert_eq!(r["status_check_contexts"], json!(["build", "lint", "test"]));
        assert_eq!(r["enable_status_check"], json!(true));
        assert_eq!(r["require_signed_commits"], json!(true));
        assert_eq!(r["enable_force_push"], json!(false));
        assert_eq!(r["block_admin_merge_override"], json!(true));
        assert_eq!(r["dismiss_stale_approvals"], json!(true));
    }

    #[test]
    fn diff_reports_only_what_differs_and_ignores_unmanaged_fields() {
        let mut rule = compliant_rule();
        rule["status_check_contexts"] = json!(["test", "build", "lint"]);
        let p = diff_repo("acme/a", &policy(), Some(&rule), Some("rebase"));
        assert!(p.in_policy(), "{p:?}");
        assert_eq!(p.rule, RuleAction::None);

        rule["require_signed_commits"] = json!(false);
        let p = diff_repo("acme/a", &policy(), Some(&rule), Some("merge"));
        let fields: Vec<_> = p.diffs.iter().map(|d| d.field.as_str()).collect();
        assert_eq!(fields, ["require_signed_commits", "default_merge_style"]);
        assert_eq!(p.rule, RuleAction::Update);

        let p = diff_repo("acme/b", &policy(), None, Some("rebase"));
        assert_eq!(p.rule, RuleAction::Create);
        assert!(p.diffs.iter().all(|d| d.current.is_null()));
    }

    #[test]
    fn admin_override_is_configurable_and_bad_styles_are_refused() {
        let mut p = policy();
        p.allow_admin_override = true;
        assert_eq!(p.rule()["block_admin_merge_override"], json!(false));
        p.merge_style = "octopus".into();
        assert!(p.validate().is_err());
    }

    #[test]
    fn scope_include_and_exclude() {
        let mut s = scope();
        assert!(s.selects("x"));
        s.include = vec!["a".into(), "b".into()];
        s.exclude = vec!["b".into()];
        assert!(s.selects("a") && !s.selects("b") && !s.selects("c"));
    }

    /// In-memory Gitea for one org: repos, their rules and merge styles.
    #[derive(Default)]
    struct FakeGitea {
        repos: Vec<(String, bool)>,
        rules: BTreeMap<String, Value>,
        styles: BTreeMap<String, String>,
        writes: Vec<String>,
        /// Repos whose writes Gitea accepts but ignores.
        sticky: Vec<String>,
    }

    impl FakeGitea {
        fn handle(&mut self, req: &Value) -> (u16, Value) {
            let method = req["method"].as_str().unwrap();
            let url = req["url"].as_str().unwrap();
            let path = url.split("/api/v1").nth(1).unwrap();
            let (path, query) = path.split_once('?').unwrap_or((path, ""));
            let body: Value = req["body"]
                .as_array()
                .filter(|b| !b.is_empty())
                .map(|b| {
                    let bytes: Vec<u8> = b.iter().map(|x| x.as_u64().unwrap() as u8).collect();
                    plugin_toolkit::serde_json::from_slice(&bytes).unwrap()
                })
                .unwrap_or(Value::Null);
            if method != "GET" {
                self.writes.push(format!("{method} {path}"));
            }
            let seg: Vec<&str> = path.trim_matches('/').split('/').collect();
            match (method, seg.as_slice()) {
                ("GET", ["orgs", _, "repos"]) => {
                    if query.contains("page=1") {
                        let list: Vec<Value> = self
                            .repos
                            .iter()
                            .map(|(n, archived)| json!({"name": n, "full_name": format!("acme/{n}"), "archived": archived, "default_merge_style": self.styles.get(n)}))
                            .collect();
                        (200, json!(list))
                    } else {
                        (200, json!([]))
                    }
                }
                ("GET", ["repos", _, r]) => (
                    200,
                    json!({"name": r, "full_name": format!("acme/{r}"), "default_merge_style": self.styles.get(*r)}),
                ),
                ("PATCH", ["repos", _, r]) => {
                    if !self.sticky.iter().any(|s| s == r) {
                        self.styles.insert(
                            r.to_string(),
                            body["default_merge_style"].as_str().unwrap().into(),
                        );
                    }
                    (200, json!({}))
                }
                ("GET", ["repos", _, r, "branch_protections", _]) => match self.rules.get(*r) {
                    Some(rule) => (200, rule.clone()),
                    None => (404, json!({"message": "not found"})),
                },
                ("POST", ["repos", _, r, "branch_protections"]) => {
                    if !self.sticky.iter().any(|s| s == r) {
                        self.rules.insert(r.to_string(), body.clone());
                    }
                    (201, body)
                }
                ("PATCH", ["repos", _, r, "branch_protections", _]) => {
                    if !self.sticky.iter().any(|s| s == r) {
                        let rule = self.rules.get_mut(*r).unwrap();
                        for (k, v) in body.as_object().unwrap() {
                            rule[k] = v.clone();
                        }
                    }
                    (200, self.rules[*r].clone())
                }
                other => panic!("unexpected request {other:?}"),
            }
        }
    }

    fn with_fake<T>(fake: Arc<Mutex<FakeGitea>>, f: impl FnOnce(Config) -> T) -> T {
        let state = fake.clone();
        let mut out = None;
        plugin_toolkit::capsink::with_cap_sink(
            Box::new(move |cap: &str, json: &str| {
                assert_eq!(cap, "http.request");
                let req: Value = plugin_toolkit::serde_json::from_str(json).unwrap();
                let (status, body) = state.lock().unwrap().handle(&req);
                Ok(
                    json!({"status": status, "headers": [], "body": body.to_string().into_bytes()})
                        .to_string(),
                )
            }),
            || {
                let cfg = Config::new("https://gitea.test/api/v1", "tok");
                out = Some(f(cfg));
            },
        );
        out.unwrap()
    }

    fn block_on<F: std::future::Future>(f: F) -> F::Output {
        tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .unwrap()
            .block_on(f)
    }

    fn fake() -> Arc<Mutex<FakeGitea>> {
        let mut g = FakeGitea {
            repos: vec![
                ("good".into(), false),
                ("bare".into(), false),
                ("loose".into(), false),
                ("old".into(), true),
            ],
            ..Default::default()
        };
        g.rules.insert("good".into(), compliant_rule());
        let mut loose = compliant_rule();
        loose["enable_force_push"] = json!(true);
        loose["status_check_contexts"] = json!(["ci-ok"]);
        g.rules.insert("loose".into(), loose);
        for r in ["good", "loose"] {
            g.styles.insert(r.into(), "rebase".into());
        }
        g.styles.insert("bare".into(), "merge".into());
        Arc::new(Mutex::new(g))
    }

    fn args(execute: bool) -> BranchProtectionArgs {
        BranchProtectionArgs {
            scope: scope(),
            policy: policy(),
            execute,
        }
    }

    #[test]
    fn dry_run_diffs_every_repo_and_writes_nothing() {
        let g = fake();
        let out = with_fake(g.clone(), |cfg| block_on(run(&cfg, &args(false)))).unwrap();
        assert!(out.dry_run);
        assert_eq!(out.in_policy, ["acme/good"]);
        let repos: Vec<_> = out
            .changes
            .iter()
            .map(|p| (p.repo.as_str(), p.rule))
            .collect();
        assert_eq!(
            repos,
            [
                ("acme/bare", RuleAction::Create),
                ("acme/loose", RuleAction::Update)
            ]
        );
        let loose: Vec<_> = out.changes[1]
            .diffs
            .iter()
            .map(|d| d.field.as_str())
            .collect();
        assert_eq!(loose, ["enable_force_push", "status_check_contexts"]);
        assert!(
            g.lock().unwrap().writes.is_empty(),
            "archived and dry run untouched"
        );
    }

    #[test]
    fn execute_converges_and_reads_back() {
        let g = fake();
        let out = with_fake(g.clone(), |cfg| block_on(run(&cfg, &args(true)))).unwrap();
        assert!(!out.dry_run);
        assert!(out.applied.iter().all(|r| r.ok), "{:?}", out.applied);
        let after = with_fake(g.clone(), |cfg| {
            block_on(status(
                &cfg,
                &BranchProtectionStatusArgs {
                    scope: scope(),
                    policy: policy(),
                },
            ))
        })
        .unwrap();
        assert!(after.drifted.is_empty(), "{:?}", after.drifted);
        let writes = g.lock().unwrap().writes.clone();
        assert!(writes.contains(&"POST /repos/acme/bare/branch_protections".to_string()));
        assert!(writes.contains(&"PATCH /repos/acme/loose/branch_protections/main".to_string()));
        assert!(writes.contains(&"PATCH /repos/acme/bare".to_string()));
        assert!(
            !writes
                .iter()
                .any(|w| w.contains("/good") || w.contains("/old"))
        );
    }

    #[test]
    fn a_write_gitea_ignores_fails_the_read_back() {
        let g = fake();
        g.lock().unwrap().sticky = vec!["loose".into()];
        let err = with_fake(g, |cfg| block_on(run(&cfg, &args(true))))
            .unwrap_err()
            .to_string();
        assert!(
            err.contains("acme/loose: read back after applying"),
            "{err}"
        );
        assert!(err.contains("Applied: [acme/bare]"), "{err}");
    }

    #[test]
    fn include_names_a_repo_the_org_lacks() {
        let mut a = args(false);
        a.scope.include = vec!["nope".into()];
        let err = with_fake(fake(), |cfg| block_on(run(&cfg, &a)))
            .unwrap_err()
            .to_string();
        assert!(err.contains("acme/nope"), "{err}");
    }

    #[tokio::test]
    async fn dry_run_without_an_admin_caller_is_refused() {
        let ctx = plugin_toolkit::tool_manifest::minimal_ctx();
        for execute in [false, true] {
            let err = plugin_toolkit::dispatch::dispatch(
                "gitea.branch_protection",
                json!({"endpoint": "home", "org": "acme", "execute": execute}),
                &ctx,
            )
            .await
            .unwrap_err()
            .to_string();
            assert!(err.contains("no caller identity"), "{err}");
        }
    }

    #[test]
    fn verbs_have_their_roles() {
        assert_eq!(
            plugin_toolkit::dispatch::required_role("gitea.branch_protection"),
            Some("admin")
        );
        assert_eq!(
            plugin_toolkit::dispatch::required_role("gitea.branch_protection.status"),
            Some("read")
        );
    }
}
