//! Execute a step list on this host, recording what each step did.

use std::path::Path;

use plugin_toolkit::prelude::*;

use super::api;
use super::host::{self, LocalHost};
use super::layout::managed_root;
use super::plan::{AccountRecord, RunnerState, Step};
use super::release;
use crate::Config;

#[derive(Debug, Clone, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "camelCase")]
pub struct StepOutcome {
    pub target: String,
    pub action: String,
    pub ok: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub detail: Option<String>,
}

pub struct Executor<'a> {
    pub host: &'a LocalHost,
    /// Needed only by register/deregister steps.
    pub gitea: Option<&'a Config>,
}

/// Write `contents` to a fresh temp file beside `path`, fsync it, and rename
/// over `path`, so a reader (launchd, a running runner) never sees a partial
/// file and a crash never leaves one. `create_new` refuses to reuse a temp
/// path someone else planted.
fn write_atomic(path: &Path, contents: &[u8], mode: u32) -> Result<()> {
    use std::io::Write;
    use std::os::unix::fs::{OpenOptionsExt, PermissionsExt};
    let parent = path
        .parent()
        .ok_or_else(|| anyhow!("{} has no parent", path.display()))?;
    std::fs::create_dir_all(parent).with_context(|| format!("create {}", parent.display()))?;
    let file_name = path
        .file_name()
        .ok_or_else(|| anyhow!("{} has no file name", path.display()))?;
    let nonce = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_nanos())
        .unwrap_or_default();
    let tmp = parent.join(format!(
        ".{}.orca-new.{}.{nonce}",
        file_name.to_string_lossy(),
        std::process::id()
    ));
    let result = (|| -> Result<()> {
        let mut f = std::fs::OpenOptions::new()
            .write(true)
            .create_new(true)
            .mode(mode)
            .open(&tmp)
            .with_context(|| format!("create {}", tmp.display()))?;
        f.write_all(contents)
            .with_context(|| format!("write {}", tmp.display()))?;
        // `mode` above is filtered by the umask; set it exactly.
        f.set_permissions(std::fs::Permissions::from_mode(mode))
            .with_context(|| format!("chmod {}", tmp.display()))?;
        f.sync_all()
            .with_context(|| format!("fsync {}", tmp.display()))?;
        std::fs::rename(&tmp, path).with_context(|| format!("rename onto {}", path.display()))?;
        if let Ok(dir) = std::fs::File::open(parent) {
            dir.sync_all().ok();
        }
        Ok(())
    })();
    if result.is_err() {
        std::fs::remove_file(&tmp).ok();
    }
    result
}

fn create_dir_mode(path: &Path, mode: u32) -> Result<()> {
    use std::os::unix::fs::PermissionsExt;
    std::fs::create_dir_all(path).with_context(|| format!("create {}", path.display()))?;
    std::fs::set_permissions(path, std::fs::Permissions::from_mode(mode))
        .with_context(|| format!("chmod {}", path.display()))
}

fn chown(path: &Path, uid: Option<u32>, gid: u32, recursive: bool) -> Result<()> {
    std::os::unix::fs::lchown(path, uid, Some(gid))
        .with_context(|| format!("chown {}", path.display()))?;
    if recursive && std::fs::symlink_metadata(path)?.is_dir() {
        for entry in std::fs::read_dir(path)? {
            chown(&entry?.path(), uid, gid, true)?;
        }
    }
    Ok(())
}

fn scrub(text: &str, secret: &str) -> String {
    if secret.is_empty() {
        text.to_string()
    } else {
        text.replace(secret, "<redacted>")
    }
}

/// `act_runner register` argv. Takes no token: it travels only in
/// `GITEA_RUNNER_REGISTRATION_TOKEN`, so it is never visible in `ps`.
fn register_argv(
    binary: &Path,
    instance_url: &str,
    name: &str,
    labels: &[String],
    config: &Path,
) -> Vec<String> {
    vec![
        binary.display().to_string(),
        "register".into(),
        "--no-interactive".into(),
        "--instance".into(),
        instance_url.to_string(),
        "--name".into(),
        name.to_string(),
        "--labels".into(),
        labels.join(","),
        "--config".into(),
        config.display().to_string(),
    ]
}

/// A 404 proves the runner is gone only under the scope it was registered
/// in; under a caller-supplied scope it may be the wrong collection.
fn deregister_outcome(
    existed: bool,
    scope_known: bool,
    scope: &super::plan::Scope,
    runner_id: i64,
) -> Result<Option<String>> {
    match (existed, scope_known) {
        (true, _) => Ok(None),
        (false, true) => Ok(Some("already absent in Gitea".to_string())),
        (false, false) => bail!(
            "runner {runner_id} not found under scope '{}', and the scope it was registered in is not recorded",
            scope.label()
        ),
    }
}

impl Executor<'_> {
    fn gitea(&self) -> Result<&Config> {
        self.gitea
            .ok_or_else(|| anyhow!("this step needs a Gitea endpoint (pass `endpoint`)"))
    }

    async fn step(&self, step: &Step) -> Result<Option<String>> {
        match step {
            Step::CreateDir { path, mode } => {
                create_dir_mode(path, *mode)?;
                Ok(None)
            }
            Step::InstallBinary { artifact, dest } => {
                let bytes = release::download(artifact)?;
                write_atomic(dest, &bytes, 0o755)?;
                Ok(Some(format!(
                    "installed {} from {} (sha256 {} verified)",
                    artifact.version, artifact.host, artifact.sha256
                )))
            }
            Step::CheckMajor { binary, major } => {
                let found =
                    self.host.binary_version(binary).await.ok_or_else(|| {
                        anyhow!("could not read the version of {}", binary.display())
                    })?;
                if release::major(&found) != Some(*major) {
                    bail!(
                        "installed runner is {found}, target major is {major}; pass allow_major_upgrade to cross a major version"
                    );
                }
                Ok(Some(format!("installed {found}")))
            }
            Step::Chmod { path, mode } => {
                use std::os::unix::fs::PermissionsExt;
                std::fs::set_permissions(path, std::fs::Permissions::from_mode(*mode))
                    .with_context(|| format!("chmod {}", path.display()))?;
                Ok(None)
            }
            Step::Chown {
                path,
                user,
                group,
                recursive,
            } => {
                let (gid, _) = host::lookup_group(group)?
                    .ok_or_else(|| anyhow!("group '{group}' does not exist"))?;
                let uid = match user {
                    Some(u) => Some(
                        host::lookup_user(u)?
                            .ok_or_else(|| anyhow!("user '{u}' does not exist"))?
                            .0,
                    ),
                    None => None,
                };
                chown(path, uid, gid, *recursive)?;
                Ok(None)
            }
            Step::RecordState {
                path,
                state,
                runner_file,
            } => {
                let mut state = state.clone();
                if runner_file.is_some() {
                    // The account flags on disk are the reconciled ones; the
                    // planned flags may overstate what exists.
                    let disk = RunnerState::read(path).ok_or_else(|| {
                        anyhow!(
                            "no readable state record at {} to update after register",
                            path.display()
                        )
                    })?;
                    state.created_account = disk.created_account;
                    state.added_docker_group = disk.added_docker_group;
                }
                if let Some(rf) = runner_file {
                    state.runner_id = Some(
                        host::read_registration(rf)
                            .ok_or_else(|| {
                                anyhow!("no registration at {} after register", rf.display())
                            })?
                            .id,
                    );
                }
                write_atomic(path, state.to_json().as_bytes(), 0o600)?;
                Ok(state.runner_id.map(|id| format!("gitea runner id {id}")))
            }
            Step::WriteFile {
                path,
                contents,
                mode,
                ..
            } => {
                write_atomic(path, contents.as_bytes(), *mode)?;
                Ok(None)
            }
            Step::ReconcileAccount { path, user } => {
                let mut state = RunnerState::read(path)
                    .ok_or_else(|| anyhow!("no readable state record at {}", path.display()))?;
                let record = AccountRecord::from_state(Some(&state)).observed_locally(
                    user,
                    &host::read_local_db(Path::new(host::ETC_PASSWD))?,
                    &host::read_local_db(Path::new(host::ETC_GROUP))?,
                );
                state.created_account = record.created;
                state.added_docker_group = record.added_docker_group;
                write_atomic(path, state.to_json().as_bytes(), 0o600)?;
                Ok(Some(format!(
                    "created account {}, added docker group {}",
                    record.created, record.added_docker_group
                )))
            }
            Step::Register {
                binary,
                config,
                dir,
                name,
                labels,
                instance_url,
                scope,
            } => {
                let token = api::registration_token(self.gitea()?, scope).await?;
                let argv = register_argv(binary, instance_url, name, labels, config);
                let out = self
                    .host
                    .run_with_env(
                        &argv,
                        Some(dir),
                        &[("GITEA_RUNNER_REGISTRATION_TOKEN", token.as_str())],
                    )
                    .await?;
                if !out.ok {
                    bail!(
                        "act_runner register exited {:?}: {}",
                        out.code,
                        scrub(&format!("{} {}", out.stderr, out.stdout), &token).trim()
                    );
                }
                Ok(Some(format!("registered {name} ({})", scope.label())))
            }
            Step::Run {
                argv,
                tolerate_failure,
            } => {
                let out = self.host.run(argv, None).await?;
                if out.ok {
                    return Ok(None);
                }
                let why = format!(
                    "exit {:?}: {}",
                    out.code,
                    if out.stderr.is_empty() {
                        &out.stdout
                    } else {
                        &out.stderr
                    }
                );
                if *tolerate_failure {
                    Ok(Some(format!("tolerated {why}")))
                } else {
                    bail!("{why}")
                }
            }
            Step::Deregister {
                runner_id,
                scope,
                scope_known,
            } => {
                let existed = api::deregister(self.gitea()?, scope, *runner_id).await?;
                deregister_outcome(existed, *scope_known, scope, *runner_id)
            }
            Step::Remove { path, recursive } => {
                let result = if *recursive {
                    // Recursive removal is confined to the managed root so a bad
                    // layout can never take out anything else on the host.
                    let root = managed_root(self.host.init, &self.host.home);
                    if !path.starts_with(&root) || path == &root {
                        bail!(
                            "refusing to remove {} (outside {})",
                            path.display(),
                            root.display()
                        );
                    }
                    std::fs::remove_dir_all(path)
                } else {
                    std::fs::remove_file(path)
                };
                match result {
                    Ok(()) => Ok(None),
                    Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
                        Ok(Some("already absent".to_string()))
                    }
                    Err(e) => Err(anyhow!("remove {}: {e}", path.display())),
                }
            }
            Step::Drain {
                runner_number,
                scope,
                disable: _,
                timeout_secs,
                poll_secs,
                stop,
                handoff,
            } => {
                let cfg = self.gitea()?;
                // The plan's view of `disabled` may be stale; an operator who
                // disabled the record since must find it still disabled after.
                let disable = !api::get_runner(cfg, scope, *runner_number)
                    .await?
                    .ok_or_else(|| anyhow!("runner {runner_number} no longer exists in Gitea"))?
                    .disabled;
                let mut guard = None;
                if disable {
                    api::set_runner_disabled(cfg, scope, *runner_number, true).await?;
                    guard = Some(ReenableGuard {
                        cfg: cfg.clone(),
                        scope: scope.clone(),
                        runner_number: *runner_number,
                        armed: true,
                    });
                }
                let result = self
                    .drain_and_stop(*runner_number, scope, *timeout_secs, *poll_secs, stop)
                    .await;
                let Some(mut guard) = guard else {
                    return result
                        .map(|r| r.map(|r| format!("{r}; was already disabled, left so")));
                };
                if *handoff && result.is_ok() {
                    guard.armed = false;
                    return result.map(|r| {
                        r.map(|r| format!("{r}; left disabled in Gitea for the destination"))
                    });
                }
                guard.armed = false;
                let restore = api::set_runner_disabled(cfg, scope, *runner_number, false).await;
                match (result, restore) {
                    (Ok(report), Ok(())) => Ok(report.map(|r| format!("{r}; re-enabled in Gitea"))),
                    (Ok(_), Err(e)) => Err(e.context(format!(
                        "drained and stopped, but runner {runner_number} is still DISABLED in Gitea"
                    ))),
                    (Err(e), Ok(())) => Err(e.context("re-enabled in Gitea")),
                    (Err(e), Err(r)) => Err(e.context(format!(
                        "runner {runner_number} is still DISABLED in Gitea; re-enable failed: {r:#}"
                    ))),
                }
            }
            Step::ClearRunnerId { path } => {
                let mut state = RunnerState::read(path)
                    .ok_or_else(|| anyhow!("no readable state record at {}", path.display()))?;
                let was = state.runner_id.take();
                write_atomic(path, state.to_json().as_bytes(), 0o600)?;
                Ok(was.map(|id| format!("forgot gitea runner id {id}")))
            }
            Step::PruneRunner { runner_id, scope } => {
                let cfg = self.gitea()?;
                let Some(r) = api::get_runner(cfg, scope, *runner_id).await? else {
                    return Ok(Some("already absent in Gitea".to_string()));
                };
                if r.online || r.busy {
                    bail!(
                        "runner {runner_id} came back ({}{}); not deleted",
                        r.status,
                        if r.busy { ", busy" } else { "" }
                    );
                }
                api::deregister(cfg, scope, *runner_id).await?;
                Ok(None)
            }
            Step::EnableOnline {
                runner_number,
                scope,
                timeout_secs,
                poll_secs,
            } => {
                let cfg = self.gitea()?;
                api::set_runner_disabled(cfg, scope, *runner_number, false).await?;
                let deadline = plugin_toolkit::time::Deadline::after(
                    std::time::Duration::from_secs(*timeout_secs),
                );
                loop {
                    let runner = api::get_runner(cfg, scope, *runner_number)
                        .await?
                        .ok_or_else(|| {
                            anyhow!("runner {runner_number} no longer exists in Gitea")
                        })?;
                    if runner.online {
                        return Ok(Some(format!("enabled; online ({})", runner.status)));
                    }
                    if deadline.reached() {
                        bail!(
                            "runner {runner_number} re-enabled but still {} after {timeout_secs}s",
                            runner.status
                        );
                    }
                    plugin_toolkit::time::sleep(std::time::Duration::from_secs(
                        (*poll_secs).max(1),
                    ))
                    .await;
                }
            }
        }
    }

    /// Wait for the record to go idle, then run the `Run` steps in `stop`.
    async fn drain_and_stop(
        &self,
        runner_number: i64,
        scope: &super::plan::Scope,
        timeout_secs: u64,
        poll_secs: u64,
        stop: &[Step],
    ) -> Result<Option<String>> {
        let report = self
            .wait_idle(runner_number, scope, timeout_secs, poll_secs)
            .await?;
        for s in stop {
            let Step::Run { argv, .. } = s else {
                bail!("drain can only stop the service with commands");
            };
            let out = self.host.run(argv, None).await?;
            if !out.ok {
                bail!(
                    "idle, but `{}` failed (exit {:?}): {}; service may still be running",
                    argv.join(" "),
                    out.code,
                    if out.stderr.is_empty() {
                        &out.stdout
                    } else {
                        &out.stderr
                    }
                );
            }
        }
        Ok(Some(report))
    }

    async fn wait_idle(
        &self,
        runner_number: i64,
        scope: &super::plan::Scope,
        timeout_secs: u64,
        poll_secs: u64,
    ) -> Result<String> {
        let cfg = self.gitea()?;
        let started = std::time::Instant::now();
        let deadline =
            plugin_toolkit::time::Deadline::after(std::time::Duration::from_secs(timeout_secs));
        let mut seen = std::collections::BTreeMap::new();
        let mut jobs_error = None;
        loop {
            // Job names are a report nicety; `busy` alone decides the drain.
            match api::running_jobs(cfg, runner_number).await {
                Ok(jobs) => seen.extend(jobs.into_iter().map(|j| (j.number, j.name))),
                Err(e) => jobs_error = Some(format!("{e:#}")),
            }
            let runner = api::get_runner(cfg, scope, runner_number)
                .await?
                .ok_or_else(|| anyhow!("runner {runner_number} no longer exists in Gitea"))?;
            if !runner.busy {
                return Ok(drain_report(
                    &seen,
                    started.elapsed().as_secs(),
                    jobs_error.as_deref(),
                ));
            }
            if deadline.reached() {
                bail!(
                    "runner {runner_number} still busy after {timeout_secs}s; service left running. {}",
                    drain_report(&seen, started.elapsed().as_secs(), jobs_error.as_deref())
                );
            }
            plugin_toolkit::time::sleep(std::time::Duration::from_secs(poll_secs.max(1))).await;
        }
    }

    /// Run `steps` in order, stopping at the first failure. Returns every
    /// outcome so far plus the error, if one stopped the run.
    pub async fn run(&self, steps: &[Step]) -> (Vec<StepOutcome>, Option<anyhow::Error>) {
        let mut outcomes = Vec::new();
        for step in steps {
            let change = step.to_change();
            match self.step(step).await {
                Ok(detail) => outcomes.push(StepOutcome {
                    target: change.target,
                    action: change.action,
                    ok: true,
                    detail,
                }),
                Err(e) => {
                    outcomes.push(StepOutcome {
                        target: change.target,
                        action: change.action,
                        ok: false,
                        detail: Some(format!("{e:#}")),
                    });
                    return (outcomes, Some(e));
                }
            }
        }
        (outcomes, None)
    }
}

/// Re-enables a record the drain disabled when the drain future is dropped
/// before finishing (the caller timed out or cancelled), by spawning the
/// PATCH onto the runtime. Disarmed once the drain restores it itself.
struct ReenableGuard {
    cfg: Config,
    scope: super::plan::Scope,
    runner_number: i64,
    armed: bool,
}

impl Drop for ReenableGuard {
    fn drop(&mut self) {
        if !self.armed {
            return;
        }
        let Ok(rt) = tokio::runtime::Handle::try_current() else {
            return;
        };
        let (cfg, scope, n) = (self.cfg.clone(), self.scope.clone(), self.runner_number);
        rt.spawn(async move {
            api::set_runner_disabled(&cfg, &scope, n, false).await.ok();
        });
    }
}

fn drain_report(
    seen: &std::collections::BTreeMap<i64, String>,
    elapsed_secs: u64,
    jobs_error: Option<&str>,
) -> String {
    let jobs: Vec<String> = seen
        .iter()
        .map(|(id, name)| format!("#{id} {name}"))
        .collect();
    let mut out = if jobs.is_empty() {
        format!("idle after {elapsed_secs}s; no in-flight jobs seen")
    } else {
        format!(
            "idle after {elapsed_secs}s; drained {} job(s): {}",
            jobs.len(),
            jobs.join(", ")
        )
    };
    if let Some(e) = jobs_error {
        out.push_str(&format!(" (job names unavailable: {e})"));
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::runner::layout::Init;
    use std::path::PathBuf;

    fn scratch(tag: &str) -> PathBuf {
        let d = std::env::temp_dir().join(format!("gitea-exec-{tag}-{}", std::process::id()));
        std::fs::create_dir_all(&d).unwrap();
        d
    }

    #[test]
    fn atomic_write_sets_mode_and_leaves_no_temp() {
        use std::os::unix::fs::PermissionsExt;
        let d = scratch("write");
        let p = d.join("nested/unit");
        write_atomic(&p, b"x", 0o755).unwrap();
        assert_eq!(std::fs::read(&p).unwrap(), b"x");
        assert_eq!(
            std::fs::metadata(&p).unwrap().permissions().mode() & 0o777,
            0o755
        );
        assert_eq!(std::fs::read_dir(d.join("nested")).unwrap().count(), 1);
        std::fs::remove_dir_all(&d).unwrap();
    }

    #[test]
    fn atomic_write_replaces_and_never_reuses_a_planted_temp() {
        let d = scratch("planted");
        let p = d.join("cfg");
        std::fs::write(&p, b"old").unwrap();
        write_atomic(&p, b"new", 0o600).unwrap();
        write_atomic(&p, b"newer", 0o600).unwrap();
        assert_eq!(std::fs::read(&p).unwrap(), b"newer");
        assert_eq!(std::fs::read_dir(&d).unwrap().count(), 1);
        std::fs::remove_dir_all(&d).unwrap();
    }

    #[test]
    fn create_dir_is_private() {
        use std::os::unix::fs::PermissionsExt;
        let d = scratch("mode").join("r1");
        create_dir_mode(&d, 0o700).unwrap();
        assert_eq!(
            std::fs::metadata(&d).unwrap().permissions().mode() & 0o777,
            0o700
        );
        std::fs::remove_dir_all(d.parent().unwrap()).unwrap();
    }

    #[test]
    fn a_404_is_only_success_under_the_recorded_scope() {
        use crate::runner::plan::Scope;
        assert!(
            deregister_outcome(true, false, &Scope::Instance, 1)
                .unwrap()
                .is_none()
        );
        assert!(
            deregister_outcome(false, true, &Scope::Instance, 1)
                .unwrap()
                .is_some()
        );
        let err = deregister_outcome(false, false, &Scope::Org("x".into()), 1).unwrap_err();
        assert!(err.to_string().contains("not recorded"), "{err}");
    }

    #[test]
    fn register_argv_never_carries_the_token() {
        let token = "s3cr3t-registration-token";
        let argv = register_argv(
            Path::new("/r/act_runner"),
            "https://gitea.test",
            "r1",
            &["macos:host".to_string()],
            Path::new("/r/config.yaml"),
        );
        assert!(argv.iter().all(|a| !a.contains(token)));
        assert!(!argv.iter().any(|a| a.starts_with("--token")));
        assert_eq!(argv[1], "register");
    }

    struct DrainRun {
        err: Option<String>,
        /// Values of `disabled` sent, in order.
        patches: Vec<bool>,
    }

    /// Run one drain step against a fake Gitea. The first runner GET (the
    /// execute-time re-read) answers enabled unless `starts_disabled`; later
    /// GETs answer `runner_reply` (status, body). With `cancel_after_ms`, the
    /// drain future is dropped after that long.
    fn drain_against(
        runner_reply: (u16, &'static str),
        stop: Vec<Step>,
        starts_disabled: bool,
        timeout_secs: u64,
        cancel_after_ms: Option<u64>,
        handoff: bool,
    ) -> DrainRun {
        use crate::runner::plan::Scope;
        let patches = std::sync::Arc::new(std::sync::Mutex::new(Vec::new()));
        let gets = std::sync::Arc::new(std::sync::Mutex::new(0usize));
        let (p, g) = (patches.clone(), gets.clone());
        let first = if starts_disabled {
            r#"{"id":7,"name":"r","status":"active","busy":true,"disabled":true}"#
        } else {
            r#"{"id":7,"name":"r","status":"active","busy":true,"disabled":false}"#
        };
        let mut err = None;
        plugin_toolkit::capsink::with_cap_sink(
            Box::new(move |_c: &str, json: &str| {
                let (status, body): (u16, &[u8]) = if json.contains("PATCH") {
                    let req: plugin_toolkit::serde_json::Value =
                        plugin_toolkit::serde_json::from_str(json).unwrap();
                    let body: Vec<u8> =
                        plugin_toolkit::serde_json::from_value(req["body"].clone()).unwrap();
                    p.lock()
                        .unwrap()
                        .push(String::from_utf8(body).unwrap().contains("true"));
                    (200, b"{}")
                } else if json.contains("/admin/actions/jobs") {
                    (200, b"{\"jobs\":[],\"total_count\":0}")
                } else {
                    let mut n = g.lock().unwrap();
                    *n += 1;
                    if *n == 1 {
                        (200, first.as_bytes())
                    } else {
                        (runner_reply.0, runner_reply.1.as_bytes())
                    }
                };
                Ok(json!({"status": status, "headers": [], "body": body.to_vec()}).to_string())
            }),
            || {
                let rt = tokio::runtime::Builder::new_current_thread()
                    .enable_all()
                    .build()
                    .unwrap();
                rt.block_on(async {
                    let host = LocalHost {
                        init: Init::Openrc,
                        home: std::env::temp_dir(),
                        uid: 0,
                    };
                    let cfg = Config::new("https://gitea.test/api/v1", "k");
                    let exec = Executor {
                        host: &host,
                        gitea: Some(&cfg),
                    };
                    let steps = [Step::Drain {
                        runner_number: 7,
                        scope: Scope::Instance,
                        disable: true,
                        timeout_secs,
                        poll_secs: 1,
                        stop,
                        handoff,
                    }];
                    match cancel_after_ms {
                        None => {
                            let (_, e) = exec.run(&steps).await;
                            err = e.map(|e| format!("{e:#}"));
                        }
                        Some(ms) => {
                            let cancelled = tokio::time::timeout(
                                std::time::Duration::from_millis(ms),
                                exec.run(&steps),
                            )
                            .await;
                            assert!(cancelled.is_err(), "drain finished before the cancel");
                            // Let the guard's spawned re-enable run.
                            for _ in 0..10 {
                                tokio::task::yield_now().await;
                            }
                        }
                    }
                });
            },
        );
        let patches = patches.lock().unwrap().clone();
        DrainRun { err, patches }
    }

    #[test]
    fn drain_reenables_when_gitea_errors_mid_poll() {
        let r = drain_against((500, "boom"), vec![], false, 0, None, false);
        let err = r.err.expect("poll error must fail the step");
        assert!(err.contains("re-enabled in Gitea"), "{err}");
        assert_eq!(r.patches, [true, false], "disable then re-enable");
    }

    #[test]
    fn drain_reenables_when_the_stop_fails() {
        let idle = r#"{"id":7,"name":"r","status":"idle","busy":false}"#;
        let stop = vec![Step::Run {
            argv: vec!["false".into()],
            tolerate_failure: false,
        }];
        let r = drain_against((200, idle), stop, false, 0, None, false);
        let err = r.err.expect("failed stop must fail the step");
        assert!(err.contains("service may still be running"), "{err}");
        assert_eq!(r.patches, [true, false]);
        let r = drain_against((200, idle), vec![], false, 0, None, false);
        assert!(r.err.is_none(), "{:?}", r.err);
        assert_eq!(r.patches, [true, false]);
    }

    #[test]
    fn drain_rereads_disabled_at_execute_and_leaves_it() {
        let idle = r#"{"id":7,"name":"r","status":"idle","busy":false,"disabled":true}"#;
        let r = drain_against((200, idle), vec![], true, 0, None, false);
        assert!(r.err.is_none(), "{:?}", r.err);
        assert!(r.patches.is_empty(), "{:?}", r.patches);
    }

    #[test]
    fn handoff_leaves_the_record_disabled_only_on_success() {
        let idle = r#"{"id":7,"name":"r","status":"idle","busy":false}"#;
        let r = drain_against((200, idle), vec![], false, 0, None, true);
        assert!(r.err.is_none(), "{:?}", r.err);
        assert_eq!(r.patches, [true]);
        let r = drain_against((500, "boom"), vec![], false, 0, None, true);
        assert!(r.err.is_some());
        assert_eq!(r.patches, [true, false]);
    }

    #[test]
    fn clearing_the_runner_id_keeps_the_rest_of_the_record() {
        let dir = std::env::temp_dir().join(format!("gitea-clear-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let path = dir.join("state.json");
        let st = RunnerState {
            scope: "instance".into(),
            version: "1".into(),
            runner_id: Some(7),
            created_account: true,
            added_docker_group: false,
        };
        std::fs::write(&path, st.to_json()).unwrap();
        let host = LocalHost {
            init: Init::Openrc,
            home: std::env::temp_dir(),
            uid: 0,
        };
        let exec = Executor {
            host: &host,
            gitea: None,
        };
        let rt = tokio::runtime::Builder::new_current_thread()
            .build()
            .unwrap();
        let (_, err) = rt.block_on(exec.run(&[Step::ClearRunnerId { path: path.clone() }]));
        let after = RunnerState::read(&path).unwrap();
        std::fs::remove_dir_all(&dir).ok();
        assert!(err.is_none(), "{err:?}");
        assert_eq!(
            after,
            RunnerState {
                runner_id: None,
                ..st
            }
        );
    }

    #[test]
    fn cancelled_drain_still_reenables() {
        let busy = r#"{"id":7,"name":"r","status":"active","busy":true}"#;
        let r = drain_against((200, busy), vec![], false, 60, Some(200), false);
        assert_eq!(r.patches, [true, false]);
    }

    #[test]
    fn drain_report_names_each_job_once() {
        let mut seen = std::collections::BTreeMap::new();
        seen.insert(4, "build".to_string());
        seen.insert(9, "test".to_string());
        assert_eq!(
            drain_report(&seen, 30, None),
            "idle after 30s; drained 2 job(s): #4 build, #9 test"
        );
        let none = drain_report(&Default::default(), 0, Some("HTTP 403"));
        assert!(none.contains("no in-flight jobs") && none.contains("HTTP 403"));
    }

    #[test]
    fn scrub_redacts_the_token() {
        assert_eq!(scrub("bad token abc123", "abc123"), "bad token <redacted>");
    }

    #[tokio::test]
    async fn reconcile_account_keeps_only_locally_visible_changes() {
        let home = scratch("reconcile");
        let host = LocalHost {
            init: Init::Launchd,
            home: home.clone(),
            uid: 501,
        };
        let exec = Executor {
            host: &host,
            gitea: None,
        };
        let path = home.join(".orca/r1.json");
        let state = RunnerState {
            scope: "instance".into(),
            version: "4.1.0".into(),
            runner_id: Some(9),
            created_account: true,
            added_docker_group: true,
        };
        write_atomic(&path, state.to_json().as_bytes(), 0o600).unwrap();
        let (_, err) = exec
            .run(&[Step::ReconcileAccount {
                path: path.clone(),
                user: "no-such-orca-test-user".into(),
            }])
            .await;
        let after = RunnerState::read(&path).unwrap();
        std::fs::remove_dir_all(&home).ok();
        assert!(err.is_none(), "{err:?}");
        assert!(!after.created_account && !after.added_docker_group);
        assert_eq!(after.runner_id, Some(9));
    }

    #[tokio::test]
    async fn post_registration_record_keeps_the_reconciled_account_flags() {
        let home = scratch("rerecord");
        let host = LocalHost {
            init: Init::Launchd,
            home: home.clone(),
            uid: 501,
        };
        let exec = Executor {
            host: &host,
            gitea: None,
        };
        let path = home.join(".orca/r1.json");
        let runner_file = home.join(".runner");
        std::fs::write(&runner_file, r#"{"id":77,"name":"r1","labels":[]}"#).unwrap();
        let planned = RunnerState {
            scope: "instance".into(),
            version: "4.1.0".into(),
            runner_id: None,
            created_account: true,
            added_docker_group: true,
        };
        let (_, err) = exec
            .run(&[
                Step::RecordState {
                    path: path.clone(),
                    state: planned.clone(),
                    runner_file: None,
                },
                Step::ReconcileAccount {
                    path: path.clone(),
                    user: "no-such-orca-test-user".into(),
                },
                Step::RecordState {
                    path: path.clone(),
                    state: planned,
                    runner_file: Some(runner_file),
                },
            ])
            .await;
        let after = RunnerState::read(&path).unwrap();
        std::fs::remove_dir_all(&home).ok();
        assert!(err.is_none(), "{err:?}");
        assert_eq!(after.runner_id, Some(77));
        assert!(!after.created_account && !after.added_docker_group);
    }

    #[tokio::test]
    async fn post_registration_record_needs_the_earlier_record() {
        let home = scratch("norecord");
        let host = LocalHost {
            init: Init::Launchd,
            home: home.clone(),
            uid: 501,
        };
        let exec = Executor {
            host: &host,
            gitea: None,
        };
        let runner_file = home.join(".runner");
        std::fs::write(&runner_file, r#"{"id":77,"name":"r1","labels":[]}"#).unwrap();
        let path = home.join(".orca/r1.json");
        let (_, err) = exec
            .run(&[Step::RecordState {
                path: path.clone(),
                state: RunnerState {
                    scope: "instance".into(),
                    version: "4.1.0".into(),
                    runner_id: None,
                    created_account: true,
                    added_docker_group: true,
                },
                runner_file: Some(runner_file),
            }])
            .await;
        let written = path.exists();
        std::fs::remove_dir_all(&home).ok();
        let err = err.expect("must refuse to fall back to the planned flags");
        assert!(
            format!("{err:#}").contains("no readable state record"),
            "{err:#}"
        );
        assert!(!written);
    }

    #[tokio::test]
    async fn recursive_remove_is_confined_to_the_managed_root() {
        let home = scratch("home");
        let host = LocalHost {
            init: Init::Launchd,
            home: home.clone(),
            uid: 501,
        };
        let exec = Executor {
            host: &host,
            gitea: None,
        };
        let outside = home.join("precious");
        std::fs::create_dir_all(&outside).unwrap();
        let (out, err) = exec
            .run(&[Step::Remove {
                path: outside.clone(),
                recursive: true,
            }])
            .await;
        assert!(err.is_some() && !out[0].ok);
        assert!(outside.exists());

        let inside = managed_root(Init::Launchd, &home).join("r1");
        std::fs::create_dir_all(inside.join("work")).unwrap();
        let (out, err) = exec
            .run(&[
                Step::Remove {
                    path: inside.clone(),
                    recursive: true,
                },
                Step::Remove {
                    path: inside.clone(),
                    recursive: true,
                },
            ])
            .await;
        assert!(err.is_none(), "{err:?}");
        assert!(!inside.exists());
        assert_eq!(out[1].detail.as_deref(), Some("already absent"));
        std::fs::remove_dir_all(&home).unwrap();
    }

    #[tokio::test]
    async fn a_failed_step_stops_the_run_and_tolerated_ones_do_not() {
        let home = scratch("run");
        let host = LocalHost {
            init: Init::Launchd,
            home: home.clone(),
            uid: 501,
        };
        let exec = Executor {
            host: &host,
            gitea: None,
        };
        let steps = vec![
            Step::Run {
                argv: vec!["false".into()],
                tolerate_failure: true,
            },
            Step::Run {
                argv: vec!["false".into()],
                tolerate_failure: false,
            },
            Step::Run {
                argv: vec!["true".into()],
                tolerate_failure: false,
            },
        ];
        let (out, err) = exec.run(&steps).await;
        assert_eq!(out.len(), 2);
        assert!(out[0].ok && out[0].detail.as_deref().unwrap().starts_with("tolerated"));
        assert!(!out[1].ok);
        assert!(err.is_some());
        std::fs::remove_dir_all(&home).unwrap();
    }
}
