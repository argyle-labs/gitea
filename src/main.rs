//! Dynamic (subprocess) entrypoint for the gitea plugin.
//!
//! The plugin registers no tools: it serves typed seams only (release_host,
//! change_host, runner_host, diagnostics and a `notification_source` backend
//! for release failures and stale drafts), wired through the toolkit's
//! [`Plugin`] builder.
plugin_toolkit::instrument::bootstrap!();
use plugin_toolkit::plugin::Plugin;

fn main() -> plugin_toolkit::anyhow::Result<()> {
    gitea::link_anchor();
    Plugin::named("gitea")
        .tool_calls(&["system.health"])
        .backend(
            gitea::release_watch::backend_def(),
            Box::new(gitea::release_watch::dispatcher),
        )
        .diagnostics(gitea::storage::GiteaDiagnostics)
        .release_host(gitea::forge::GiteaReleaseHost)
        .change_host(gitea::forge::GiteaChangeHost)
        .runner_host(gitea::runner::status::GiteaRunnerHost)
        .serve()
}
