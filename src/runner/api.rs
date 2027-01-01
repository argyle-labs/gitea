//! Gitea's runner list and the authenticated clients every API call uses.

use plugin_toolkit::prelude::*;

use crate::Config;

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

/// Turn a Gitea HTTP status into an actionable message. 401/403 almost always
/// mean the endpoint token lacks the admin scope runner administration needs.
pub(crate) fn status_error(what: &str, status: u16, body: &str) -> anyhow::Error {
    status_error_needing(
        what,
        status,
        body,
        "admin scope (write:admin) to manage runners",
    )
}

/// [`status_error`] for a call whose token needs `scope` rather than admin.
pub(crate) fn status_error_needing(
    what: &str,
    status: u16,
    body: &str,
    scope: &str,
) -> anyhow::Error {
    let hint = match status {
        401 | 403 => format!(" — the endpoint token needs {scope}"),
        404 => " — not found".to_string(),
        _ => String::new(),
    };
    let body: String = body.trim().chars().take(300).collect();
    anyhow!("{what}: HTTP {status}{hint}: {body}")
}

/// Marks an API failure worth retrying: no response, 429, or 5xx.
#[derive(Debug)]
pub(crate) struct Transient(pub String);

impl std::fmt::Display for Transient {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(&self.0)
    }
}

impl std::error::Error for Transient {}

fn classify(what: &str, status: Option<u16>, detail: &str) -> anyhow::Error {
    match status {
        Some(s @ (429 | 500..=599)) => {
            anyhow::Error::new(Transient(status_error(what, s, detail).to_string()))
        }
        Some(s) => status_error(what, s, detail),
        None => anyhow::Error::new(Transient(format!("{what}: {detail}"))),
    }
}

/// Every instance-level runner.
pub async fn list_runners(cfg: &Config) -> Result<Vec<GiteaRunnerView>> {
    let client = verified_generated_client(cfg)?;
    let resp = client
        .get_admin_runners(None)
        .await
        .map_err(|e| match e.status() {
            Some(s) => classify("list runners", Some(s.as_u16()), ""),
            None => classify("list runners", None, &e.to_string()),
        })?;
    Ok(resp
        .into_inner()
        .runners
        .into_iter()
        .map(runner_view)
        .collect())
}

pub(crate) fn runner_view(r: crate::generated::types::ActionRunner) -> GiteaRunnerView {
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

#[cfg(test)]
mod tests {
    use super::*;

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
