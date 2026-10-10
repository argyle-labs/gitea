//! Gitea's side of runner management: the runner list, the waiting-job queue,
//! registration tokens, and deregistration.

use plugin_toolkit::prelude::*;
use plugin_toolkit::time::Timestamp;

use super::health::{GiteaRunnerView, WaitingJob};
use super::plan::Scope;
use crate::Config;

/// Turn a Gitea HTTP status into an actionable message. 401/403 almost always
/// mean the endpoint token lacks the admin scope runner administration needs.
pub(crate) fn status_error(what: &str, status: u16, body: &str) -> anyhow::Error {
    let hint = match status {
        401 | 403 => " — the endpoint token needs admin scope (write:admin) to manage runners",
        404 => " — not found",
        _ => "",
    };
    let body: String = body.trim().chars().take(300).collect();
    anyhow!("{what}: HTTP {status}{hint}: {body}")
}

/// Every instance-level runner.
pub async fn list_runners(cfg: &Config) -> Result<Vec<GiteaRunnerView>> {
    let client = verified_generated_client(cfg)?;
    let resp = client
        .get_admin_runners(None)
        .await
        .map_err(|e| match e.status() {
            Some(s) => status_error("list runners", s.as_u16(), ""),
            None => anyhow!("list runners: {e}"),
        })?;
    Ok(resp
        .into_inner()
        .runners
        .into_iter()
        .map(|r| {
            let status = r.status.unwrap_or_default();
            GiteaRunnerView {
                id: r.id.unwrap_or_default(),
                name: r.name.unwrap_or_default(),
                online: GiteaRunnerView::is_online_status(&status),
                status,
                busy: r.busy.unwrap_or(false),
                disabled: r.disabled.unwrap_or(false),
                labels: r.labels.into_iter().filter_map(|l| l.name).collect(),
            }
        })
        .collect())
}

/// Jobs Gitea is holding for a runner, newest first, with how long each has
/// waited. The API's `queued` filter is the runner queue; its `waiting` filter
/// is jobs blocked on `needs`, which no runner can take yet.
pub async fn waiting_jobs(cfg: &Config) -> Result<Vec<WaitingJob>> {
    let client = verified_generated_client(cfg)?;
    let resp = client
        .list_admin_workflow_jobs(Some(50), None, None, None, Some("queued"))
        .await
        .map_err(|e| match e.status() {
            Some(s) => status_error("list queued jobs", s.as_u16(), ""),
            None => anyhow!("list queued jobs: {e}"),
        })?;
    let now = Timestamp::now().unix_seconds();
    Ok(resp
        .into_inner()
        .jobs
        .into_iter()
        .map(|j| WaitingJob {
            id: j.id.unwrap_or_default(),
            labels: j.labels,
            waited_secs: j
                .created_at
                .map(|t| now - t.unix_seconds())
                .unwrap_or_default(),
        })
        .collect())
}

fn api_url(cfg: &Config, path: &str) -> String {
    format!("{}{path}", cfg.base_url.trim_end_matches('/'))
}

/// Every runner-administration call carries an admin token, so it always
/// verifies TLS, whatever the endpoint's `insecure` flag says for ordinary
/// API use.
pub(crate) fn verified_client(cfg: &Config) -> Result<plugin_toolkit::reqwest::Client> {
    Ok(cfg.clone().insecure(false).build_reqwest_client()?)
}

pub(crate) fn verified_generated_client(cfg: &Config) -> Result<crate::generated::Client> {
    Ok(cfg.clone().insecure(false).build_generated_client()?)
}

#[derive(Deserialize)]
struct TokenBody {
    token: String,
}

/// Fetch the scope's runner registration token. The generated client discards
/// this endpoint's body (the spec declares no schema for it), so it is read raw.
/// Gitea returns the scope's current reusable token here and has no API to
/// rotate it.
pub async fn registration_token(cfg: &Config, scope: &Scope) -> Result<String> {
    let url = api_url(cfg, &format!("{}/registration-token", scope.runners_path()));
    let resp = verified_client(cfg)?
        .post(url)
        .send()
        .await
        .map_err(|e| anyhow!("mint registration token: {e}"))?;
    let status = resp.status().as_u16();
    let body = resp
        .text()
        .await
        .map_err(|e| anyhow!("read token response: {e}"))?;
    if !(200..300).contains(&status) {
        return Err(status_error("mint registration token", status, &body));
    }
    let parsed: TokenBody = plugin_toolkit::serde_json::from_str(&body)
        .map_err(|_| anyhow!("registration-token response had no `token` field"))?;
    Ok(parsed.token)
}

/// Delete a runner in Gitea. Already-gone is success: the goal state holds.
pub async fn deregister(cfg: &Config, scope: &Scope, runner_id: i64) -> Result<bool> {
    let url = api_url(cfg, &format!("{}/{runner_id}", scope.runners_path()));
    let resp = verified_client(cfg)?
        .delete(url)
        .send()
        .await
        .map_err(|e| anyhow!("deregister runner {runner_id}: {e}"))?;
    let status = resp.status().as_u16();
    match status {
        200..=299 => Ok(true),
        404 => Ok(false),
        _ => {
            let body = resp.text().await.unwrap_or_default();
            Err(status_error(
                &format!("deregister runner {runner_id}"),
                status,
                &body,
            ))
        }
    }
}

#[derive(Deserialize)]
struct RunnerBody {
    #[serde(default)]
    id: i64,
    #[serde(default)]
    name: String,
    #[serde(default)]
    status: String,
    #[serde(default)]
    busy: bool,
    #[serde(default)]
    disabled: bool,
    #[serde(default)]
    labels: Vec<LabelBody>,
}

#[derive(Deserialize)]
struct LabelBody {
    #[serde(default)]
    name: Option<String>,
}

/// One runner record under `scope`; `None` when Gitea has no such record.
pub async fn get_runner(
    cfg: &Config,
    scope: &Scope,
    runner_number: i64,
) -> Result<Option<GiteaRunnerView>> {
    let what = format!("get runner {runner_number}");
    let url = api_url(cfg, &format!("{}/{runner_number}", scope.runners_path()));
    let resp = verified_client(cfg)?
        .get(url)
        .send()
        .await
        .map_err(|e| anyhow!("{what}: {e}"))?;
    let status = resp.status().as_u16();
    let body = resp.text().await.map_err(|e| anyhow!("{what}: {e}"))?;
    match status {
        200..=299 => {}
        404 => return Ok(None),
        _ => return Err(status_error(&what, status, &body)),
    }
    let r: RunnerBody = plugin_toolkit::serde_json::from_str(&body)
        .map_err(|e| anyhow!("{what}: unreadable response: {e}"))?;
    Ok(Some(GiteaRunnerView {
        id: r.id,
        name: r.name,
        online: GiteaRunnerView::is_online_status(&r.status),
        status: r.status,
        busy: r.busy,
        disabled: r.disabled,
        labels: r.labels.into_iter().filter_map(|l| l.name).collect(),
    }))
}

/// Set a runner record's `disabled` flag. A disabled runner keeps polling and
/// finishes the jobs it holds, but Gitea assigns it no new ones.
pub async fn set_runner_disabled(
    cfg: &Config,
    scope: &Scope,
    runner_number: i64,
    disabled: bool,
) -> Result<()> {
    let what = format!("set runner {runner_number} disabled={disabled}");
    let url = api_url(cfg, &format!("{}/{runner_number}", scope.runners_path()));
    let resp = verified_client(cfg)?
        .patch(url)
        .json(&json!({ "disabled": disabled }))
        .send()
        .await
        .map_err(|e| anyhow!("{what}: {e}"))?;
    let status = resp.status().as_u16();
    if !(200..300).contains(&status) {
        let body = resp.text().await.unwrap_or_default();
        return Err(status_error(&what, status, &body));
    }
    Ok(())
}

/// A job a runner is executing.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "camelCase")]
pub struct RunningJob {
    /// Gitea's job number.
    pub number: i64,
    pub name: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub url: Option<String>,
}

/// In-progress jobs held by runner `runner_number`.
pub async fn running_jobs(cfg: &Config, runner_number: i64) -> Result<Vec<RunningJob>> {
    let client = verified_generated_client(cfg)?;
    let resp = client
        .list_admin_workflow_jobs(Some(50), None, None, None, Some("in_progress"))
        .await
        .map_err(|e| match e.status() {
            Some(s) => status_error("list running jobs", s.as_u16(), ""),
            None => anyhow!("list running jobs: {e}"),
        })?;
    Ok(resp
        .into_inner()
        .jobs
        .into_iter()
        .filter(|j| j.runner_id == Some(runner_number))
        .map(|j| RunningJob {
            number: j.id.unwrap_or_default(),
            name: j.name.unwrap_or_default(),
            url: j.html_url,
        })
        .collect())
}

/// The Gitea root URL a runner registers against (the API root minus
/// `/api/v1`).
pub fn instance_url(cfg: &Config) -> String {
    cfg.base_url
        .trim_end_matches('/')
        .trim_end_matches("/api/v1")
        .to_string()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn instance_url_strips_the_api_root() {
        let cfg = Config::new("http://gitea.test:3000/api/v1", "t");
        assert_eq!(instance_url(&cfg), "http://gitea.test:3000");
    }

    #[test]
    fn credential_calls_ignore_the_insecure_flag() {
        let captured = std::sync::Arc::new(std::sync::Mutex::new(Vec::<String>::new()));
        let cap = captured.clone();
        let reply = plugin_toolkit::serde_json::json!({"status": 200, "headers": [], "body": b"{\"token\":\"t\"}".to_vec()}).to_string();
        plugin_toolkit::capsink::with_cap_sink(
            Box::new(move |_c: &str, json: &str| {
                cap.lock().unwrap().push(json.to_string());
                Ok(reply.clone())
            }),
            || {
                let rt = tokio::runtime::Builder::new_current_thread()
                    .enable_all()
                    .build()
                    .unwrap();
                rt.block_on(async {
                    let cfg = Config::new("https://gitea.test/api/v1", "k").insecure(true);
                    let t = registration_token(&cfg, &Scope::Org("a b".into()))
                        .await
                        .unwrap();
                    assert_eq!(t, "t");
                });
            },
        );
        let reqs = captured.lock().unwrap();
        assert!(reqs[0].contains("\"insecure\":false"), "{}", reqs[0]);
        assert!(
            reqs[0].contains("/orgs/a%20b/actions/runners/registration-token"),
            "{}",
            reqs[0]
        );
    }

    #[test]
    fn starvation_reads_the_runner_queue_not_blocked_jobs() {
        let captured = std::sync::Arc::new(std::sync::Mutex::new(Vec::<String>::new()));
        let cap = captured.clone();
        let reply = plugin_toolkit::serde_json::json!({"status": 200, "headers": [], "body": b"{\"jobs\":[],\"total_count\":0}".to_vec()}).to_string();
        plugin_toolkit::capsink::with_cap_sink(
            Box::new(move |_c: &str, json: &str| {
                cap.lock().unwrap().push(json.to_string());
                Ok(reply.clone())
            }),
            || {
                let rt = tokio::runtime::Builder::new_current_thread()
                    .enable_all()
                    .build()
                    .unwrap();
                rt.block_on(async {
                    let cfg = Config::new("https://gitea.test/api/v1", "k");
                    assert!(waiting_jobs(&cfg).await.unwrap().is_empty());
                });
            },
        );
        let reqs = captured.lock().unwrap();
        assert!(reqs[0].contains("status=queued"), "{}", reqs[0]);
    }

    fn capture<T>(
        reply_body: &[u8],
        f: impl FnOnce() -> std::pin::Pin<Box<dyn std::future::Future<Output = T>>>,
    ) -> (T, Vec<String>) {
        let captured = std::sync::Arc::new(std::sync::Mutex::new(Vec::<String>::new()));
        let cap = captured.clone();
        let reply = plugin_toolkit::serde_json::json!({"status": 200, "headers": [], "body": reply_body.to_vec()}).to_string();
        let mut out = None;
        plugin_toolkit::capsink::with_cap_sink(
            Box::new(move |_c: &str, json: &str| {
                cap.lock().unwrap().push(json.to_string());
                Ok(reply.clone())
            }),
            || {
                let rt = tokio::runtime::Builder::new_current_thread()
                    .enable_all()
                    .build()
                    .unwrap();
                out = Some(rt.block_on(f()));
            },
        );
        let reqs = captured.lock().unwrap().clone();
        (out.unwrap(), reqs)
    }

    #[test]
    fn disabling_patches_the_scoped_runner() {
        let (res, reqs) = capture(b"{}", || {
            Box::pin(async {
                let cfg = Config::new("https://gitea.test/api/v1", "k");
                set_runner_disabled(&cfg, &Scope::Org("a".into()), 7, true).await
            })
        });
        assert!(res.is_ok());
        assert!(reqs[0].contains("PATCH"), "{}", reqs[0]);
        assert!(reqs[0].contains("/orgs/a/actions/runners/7"), "{}", reqs[0]);
    }

    #[test]
    fn get_runner_reads_busy_and_disabled() {
        let body = br#"{"id":7,"name":"freyr","status":"active","busy":true,"disabled":true,"labels":[{"name":"ubuntu-latest"}]}"#;
        let (res, reqs) = capture(body, || {
            Box::pin(async {
                let cfg = Config::new("https://gitea.test/api/v1", "k");
                get_runner(&cfg, &Scope::Instance, 7).await
            })
        });
        let r = res.unwrap().unwrap();
        assert!(r.busy && r.disabled && r.online);
        assert_eq!(r.labels, vec!["ubuntu-latest"]);
        assert!(reqs[0].contains("/admin/actions/runners/7"), "{}", reqs[0]);
    }

    #[test]
    fn running_jobs_keeps_only_this_runners_jobs() {
        let body = br#"{"jobs":[{"id":1,"name":"build","runner_id":7},{"id":2,"name":"test","runner_id":9}],"total_count":2}"#;
        let (res, reqs) = capture(body, || {
            Box::pin(async {
                let cfg = Config::new("https://gitea.test/api/v1", "k");
                running_jobs(&cfg, 7).await
            })
        });
        let jobs = res.unwrap();
        assert_eq!(jobs.len(), 1);
        assert_eq!(jobs[0].name, "build");
        assert!(reqs[0].contains("status=in_progress"), "{}", reqs[0]);
    }

    #[test]
    fn forbidden_names_the_missing_scope() {
        let e = status_error(
            "list runners",
            403,
            "{\"message\":\"token does not have at least one of required scope(s): [read:admin]\"}",
        );
        assert!(e.to_string().contains("admin scope"), "{e}");
    }
}
