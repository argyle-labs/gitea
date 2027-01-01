//! Subprocess entrypoint for the gitea plugin: the endpoint registry plus the
//! forge, change, release and runner host seams, a release notification source
//! and a diagnostics provider.
plugin_toolkit::instrument::bootstrap!();
use plugin_toolkit::plugin::PluginServer;

fn main() -> plugin_toolkit::anyhow::Result<()> {
    gitea::link_anchor();
    PluginServer::named("gitea", plugin_toolkit::plugin_version!())
        .tools(["gitea."])
        .backend(
            gitea::release_watch::backend_def(),
            Box::new(gitea::release_watch::dispatcher),
        )
        .diagnostics(gitea::storage::GiteaDiagnostics)
        .runner_host(gitea::runner::status::GiteaRunnerHost)
        .forge(gitea::forge::GiteaForge)
        .change_host(gitea::forge::GiteaForge)
        .release_host(gitea::forge::GiteaForge)
        .serve()
}
