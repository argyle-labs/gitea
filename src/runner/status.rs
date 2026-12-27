use plugin_toolkit::contract::BoxFuture;
use plugin_toolkit::contract::runner_host::{
    RunnerActivity, RunnerHost, RunnerStatus, RunnerStatusRequest,
};
use plugin_toolkit::prelude::*;

use super::api;
use super::health::GiteaRunnerView;

pub struct GiteaRunnerHost;

pub fn activity(runner: &GiteaRunnerView) -> RunnerActivity {
    if !runner.online {
        RunnerActivity::Offline
    } else if runner.busy {
        RunnerActivity::Active
    } else {
        RunnerActivity::Idle
    }
}

impl RunnerHost for GiteaRunnerHost {
    fn name(&self) -> &str {
        "gitea"
    }

    fn runner_status(&self, request: RunnerStatusRequest) -> BoxFuture<'_, Result<RunnerStatus>> {
        Box::pin(async move {
            let cfg = crate::tools::resolve_config(&request.endpoint).await?;
            let runners = api::list_runners(&cfg).await?;
            let runner = runners
                .iter()
                .find(|r| r.id == request.runner_id)
                .ok_or_else(|| {
                    anyhow!(
                        "Gitea endpoint '{}' has no runner {}",
                        request.endpoint,
                        request.runner_id
                    )
                })?;
            Ok(RunnerStatus {
                runner_id: request.runner_id,
                activity: activity(runner),
            })
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn view(online: bool, busy: bool) -> GiteaRunnerView {
        GiteaRunnerView {
            id: 7,
            name: "r".to_string(),
            status: String::new(),
            online,
            busy,
            disabled: false,
            labels: Vec::new(),
        }
    }

    #[test]
    fn only_an_online_runner_with_no_job_is_idle() {
        assert_eq!(activity(&view(true, false)), RunnerActivity::Idle);
        assert_eq!(activity(&view(true, true)), RunnerActivity::Active);
        assert_eq!(activity(&view(false, false)), RunnerActivity::Offline);
        assert_eq!(activity(&view(false, true)), RunnerActivity::Offline);
    }
}
