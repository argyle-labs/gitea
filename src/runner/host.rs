//! The host this plugin process runs on: who it runs as, which runners are
//! installed here, and what state each one is in.
//!
//! Everything here is LOCAL. Acting on a runner on another host means orca
//! routing the `gitea.runner.*` call to the gitea plugin on that host; the
//! plugin has no capability to reach across hosts itself.

use std::path::{Path, PathBuf};
use std::time::Duration;

use plugin_toolkit::prelude::*;
use plugin_toolkit::process::Command;

use super::health::{JobDir, ServiceState, mode_from_labels};
use super::layout::{Init, Layout, Mode, managed_root, validate_name};
use super::plan::RunnerState;
use super::render::{
    config_capacity, config_container_options, config_force_pull, plist_process_type,
    workdir_parent,
};

const CMD_TIMEOUT: Duration = Duration::from_secs(120);
const LOG_TAIL_BYTES: u64 = 64 * 1024;

#[derive(Debug, Clone)]
pub struct LocalHost {
    pub init: Init,
    pub home: PathBuf,
    pub uid: u32,
}

#[derive(Debug, Clone)]
pub struct CmdOut {
    pub ok: bool,
    pub code: Option<i32>,
    pub stdout: String,
    pub stderr: String,
}

impl LocalHost {
    pub fn current() -> Result<Self> {
        let init = Init::detect().ok_or_else(|| {
            anyhow!("no supported service manager on this host (need launchd, systemd or OpenRC)")
        })?;
        let home = std::env::var_os("HOME")
            .map(PathBuf::from)
            .unwrap_or_else(|| PathBuf::from("/root"));
        let uid = effective_uid(&home)?;
        Ok(Self { init, home, uid })
    }

    pub fn is_root(&self) -> bool {
        self.uid == 0
    }

    /// Why this process cannot write `paths`, if it cannot. Linux runner
    /// layouts live under `/etc` and `/var/lib`; a non-root orca daemon has no
    /// way to write them, and orca offers plugins no privileged seam for it.
    pub fn write_blocker(&self, paths: &[&Path]) -> Option<String> {
        if self.is_root() {
            return None;
        }
        let outside: Vec<String> = paths
            .iter()
            .filter(|p| !p.starts_with(&self.home))
            .map(|p| p.display().to_string())
            .collect();
        (!outside.is_empty()).then(|| {
            format!(
                "this plugin runs as uid {} and would need root to write {}; orca offers plugins no \
                 privileged service-install seam",
                self.uid,
                outside.join(", ")
            )
        })
    }

    pub async fn run(&self, argv: &[String], cwd: Option<&Path>) -> Result<CmdOut> {
        self.run_with_env(argv, cwd, &[]).await
    }

    pub async fn run_with_env(
        &self,
        argv: &[String],
        cwd: Option<&Path>,
        env: &[(&str, &str)],
    ) -> Result<CmdOut> {
        let (prog, args) = argv.split_first().ok_or_else(|| anyhow!("empty command"))?;
        let mut cmd = Command::new(prog).args(args);
        if let Some(dir) = cwd {
            cmd = cmd.current_dir(dir);
        }
        for (k, v) in env {
            cmd = cmd.env(k, v);
        }
        let out = plugin_toolkit::time::timeout(CMD_TIMEOUT, cmd.output())
            .await
            .ok_or_else(|| anyhow!("`{prog}` timed out after {}s", CMD_TIMEOUT.as_secs()))?
            .with_context(|| format!("spawn `{prog}`"))?;
        Ok(CmdOut {
            ok: out.status.success,
            code: out.status.code,
            stdout: String::from_utf8_lossy(&out.stdout).trim().to_string(),
            stderr: String::from_utf8_lossy(&out.stderr).trim().to_string(),
        })
    }

    /// Runner installs on this host: managed ones under the managed root, plus
    /// hand-placed installs at the fleet's historical paths. A managed name
    /// with only a state record counts, so an install that failed before
    /// writing its config can still be uninstalled.
    pub fn discover(&self) -> Vec<Layout> {
        let mut found = Vec::new();
        let root = managed_root(self.init, &self.home);
        let mut names = std::collections::BTreeSet::new();
        if let Ok(entries) = std::fs::read_dir(&root) {
            names.extend(
                entries
                    .flatten()
                    .filter(|e| e.path().is_dir())
                    .filter_map(|e| e.file_name().to_str().map(str::to_string))
                    .filter(|n| !n.starts_with('.')),
            );
        }
        if let Ok(entries) = std::fs::read_dir(root.join(".orca")) {
            names.extend(
                entries
                    .flatten()
                    .filter_map(|e| {
                        e.file_name()
                            .to_str()
                            .and_then(|f| f.strip_suffix(".json"))
                            .map(str::to_string)
                    })
                    .filter(|n| validate_name(n).is_ok()),
            );
        }
        found.extend(
            names
                .iter()
                .map(|n| Layout::managed(self.init, n, &self.home))
                .filter(|l| {
                    l.config.exists() || l.runner_file.exists() || l.state_file().is_file()
                }),
        );
        for mut legacy in Layout::legacy_candidates(self.init, &self.home) {
            if legacy.runner_file.exists() || legacy.unit_path.exists() {
                legacy.name = read_registration(&legacy.runner_file)
                    .map(|r| r.name)
                    .unwrap_or_else(|| legacy.service.clone());
                found.push(legacy);
            }
        }
        found
    }

    pub fn lock_runner(&self, name: &str) -> Result<std::fs::File> {
        self.lock_runner_within(name, LOCK_WAIT)
    }

    pub fn lock_runner_within(&self, name: &str, wait: Duration) -> Result<std::fs::File> {
        use std::os::unix::fs::{DirBuilderExt, OpenOptionsExt};
        let dir = managed_root(self.init, &self.home).join(".orca");
        std::fs::DirBuilder::new()
            .recursive(true)
            .mode(0o700)
            .create(&dir)
            .with_context(|| format!("create {}", dir.display()))?;
        let path = dir.join(lock_file_name(name));
        let file = std::fs::OpenOptions::new()
            .read(true)
            .write(true)
            .create(true)
            .truncate(false)
            .mode(0o600)
            .custom_flags(libc::O_NOFOLLOW)
            .open(&path)
            .with_context(|| format!("open {}", path.display()))?;
        let deadline = std::time::Instant::now() + wait;
        loop {
            match file.try_lock() {
                Ok(()) => return Ok(file),
                Err(std::fs::TryLockError::WouldBlock) if std::time::Instant::now() < deadline => {
                    std::thread::sleep(Duration::from_millis(20));
                }
                Err(std::fs::TryLockError::WouldBlock) => {
                    bail!(
                        "another gitea.runner verb holds runner '{name}' ({})",
                        path.display()
                    )
                }
                Err(std::fs::TryLockError::Error(e)) => {
                    return Err(e).with_context(|| format!("lock {}", path.display()));
                }
            }
        }
    }

    /// Find the install for runner `name`.
    pub fn find(&self, name: &str) -> Option<Layout> {
        self.discover().into_iter().find(|l| l.name == name)
    }

    /// The service manager's view: state, plus launchd's loaded spawn type.
    pub async fn service_state(&self, layout: &Layout) -> (ServiceState, Option<String>) {
        let argv: Vec<String> = match layout.init {
            Init::Launchd => vec![
                "launchctl".into(),
                "print".into(),
                layout.launchd_target(self.uid),
            ],
            Init::Systemd => vec![
                "systemctl".into(),
                "is-active".into(),
                layout.service.clone(),
            ],
            Init::Openrc => {
                if !layout.unit_path.exists() {
                    return (ServiceState::NotLoaded, None);
                }
                vec!["rc-service".into(), layout.service.clone(), "status".into()]
            }
        };
        let Ok(out) = self.run(&argv, None).await else {
            return (ServiceState::Unknown, None);
        };
        match layout.init {
            Init::Launchd if !out.ok => (ServiceState::NotLoaded, None),
            Init::Launchd => parse_launchctl_print(&out.stdout),
            Init::Systemd => (parse_systemctl_active(&out.stdout), None),
            Init::Openrc => (
                parse_openrc_status(&format!("{}\n{}", out.stdout, out.stderr)),
                None,
            ),
        }
    }

    /// Runs the binary. Only for execute-time checks: reads (list, health,
    /// dry runs) never execute on-disk binaries.
    pub async fn binary_version(&self, binary: &Path) -> Option<String> {
        if !binary.exists() {
            return None;
        }
        let out = self
            .run(&[binary.display().to_string(), "--version".into()], None)
            .await
            .ok()?;
        out.ok.then(|| parse_version(&out.stdout)).flatten()
    }

    pub async fn inspect(&self, layout: &Layout) -> LocalInstall {
        let reg = read_registration(&layout.runner_file);
        let state = layout
            .managed
            .then(|| RunnerState::read(&layout.state_file()))
            .flatten();
        let config = std::fs::read_to_string(&layout.config).ok();
        let (service_state, loaded_spawn_type) = self.service_state(layout).await;
        let process_type = (layout.init == Init::Launchd)
            .then(|| std::fs::read_to_string(&layout.unit_path).ok())
            .flatten()
            .and_then(|p| plist_process_type(&p));
        let labels = reg.as_ref().map(|r| r.labels.clone()).unwrap_or_default();
        LocalInstall {
            name: layout.name.clone(),
            managed: layout.managed,
            init: layout.init,
            dir: layout.dir.display().to_string(),
            binary: layout.binary.display().to_string(),
            service: layout.service.clone(),
            unit_path: layout.unit_path.display().to_string(),
            version: state.as_ref().map(|st| st.version.clone()),
            mode: mode_from_labels(&labels),
            capacity: config.as_deref().and_then(config_capacity),
            container_options: config.as_deref().and_then(config_container_options),
            force_pull: config.as_deref().and_then(config_force_pull),
            registered_id: if layout.managed {
                state.as_ref().and_then(|st| st.runner_id)
            } else {
                reg.as_ref().map(|r| r.id)
            },
            address: reg.as_ref().map(|r| r.address.clone()),
            labels,
            service_state,
            process_type,
            loaded_spawn_type,
            last_fetch_error: read_tail(&layout.log).as_deref().and_then(last_fetch_error),
            job_dirs: job_dirs(&workdir_parent(layout), unix_now()),
        }
    }
}

/// One install on this host as the host sees it.
#[derive(Debug, Clone, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "camelCase")]
pub struct LocalInstall {
    pub name: String,
    /// False for a hand-placed install found at a historical path.
    pub managed: bool,
    pub init: Init,
    pub dir: String,
    pub binary: String,
    pub service: String,
    pub unit_path: String,
    /// From the plugin's state file; `None` for hand-placed installs, whose
    /// version is not read by executing their binary.
    pub version: Option<String>,
    pub mode: Option<Mode>,
    pub capacity: Option<u32>,
    pub container_options: Option<String>,
    pub force_pull: Option<bool>,
    /// Gitea runner id from the local registration file.
    pub registered_id: Option<i64>,
    /// Gitea address the runner registered against.
    pub address: Option<String>,
    pub labels: Vec<String>,
    pub service_state: ServiceState,
    /// launchd only: `ProcessType` in the plist.
    pub process_type: Option<String>,
    /// launchd only: the scheduling class the loaded job actually has.
    pub loaded_spawn_type: Option<String>,
    pub last_fetch_error: Option<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub job_dirs: Vec<JobDir>,
}

fn unix_now() -> i64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_secs() as i64)
        .unwrap_or_default()
}

/// `<run_id>[:<run_attempt>]`, both positive.
pub fn parse_job_tag(s: &str) -> Option<(i64, Option<i64>)> {
    let pos = |v: &str| v.parse::<i64>().ok().filter(|n| *n > 0);
    match s.trim().split_once(':') {
        Some((r, a)) => Some((pos(r)?, Some(pos(a)?))),
        None => Some((pos(s.trim())?, None)),
    }
}

fn real_dir(path: &Path) -> bool {
    std::fs::symlink_metadata(path).is_ok_and(|m| m.is_dir())
}

/// Every `<hash>` directory with a real `tmp` under `workdir_parent`.
/// Symlinks are not followed.
pub fn job_dirs(workdir_parent: &Path, now: i64) -> Vec<JobDir> {
    if !real_dir(workdir_parent) {
        return Vec::new();
    }
    let Ok(entries) = std::fs::read_dir(workdir_parent) else {
        return Vec::new();
    };
    let mut dirs: Vec<JobDir> = entries
        .flatten()
        .filter(|e| e.file_type().is_ok_and(|t| t.is_dir()))
        .map(|e| e.path())
        .filter(|d| real_dir(&d.join("tmp")))
        .map(|dir| {
            let tmp = dir.join("tmp");
            let (run_id, run_attempt) =
                read_regular_nofollow_max(&tmp.join("sccache-wrap.job"), MAX_JOB_TAG_BYTES)
                    .ok()
                    .and_then(|b| parse_job_tag(&String::from_utf8_lossy(&b)))
                    .map_or((None, None), |(r, a)| (Some(r), a));
            JobDir {
                run_id,
                run_attempt,
                heartbeat_age_secs: std::fs::symlink_metadata(tmp.join("sccache-wrap.alive"))
                    .ok()
                    .filter(|m| m.is_file())
                    .and_then(|m| m.modified().ok())
                    .and_then(|t| t.duration_since(std::time::UNIX_EPOCH).ok())
                    .map(|t| (now - t.as_secs() as i64).max(0)),
                dir,
            }
        })
        .collect();
    dirs.sort_by(|a, b| a.dir.cmp(&b.dir));
    dirs
}

/// The parts of act_runner's `.runner` file this plugin reads. The file also
/// holds the runner's secret token, which is deliberately not deserialized.
#[derive(Debug, Clone, Deserialize)]
pub struct Registration {
    pub id: i64,
    #[serde(default)]
    pub name: String,
    #[serde(default)]
    pub address: String,
    #[serde(default)]
    pub labels: Vec<String>,
}

pub const MAX_REGISTRATION_BYTES: u64 = 1 << 20;

/// Read `path` once without following a final symlink, refusing anything but
/// a regular file of at most [`MAX_REGISTRATION_BYTES`]. `.runner` lives in
/// runner-writable directories, so a planted symlink or FIFO must not redirect
/// or stall a root read.
pub fn read_regular_nofollow(path: &Path) -> Result<Vec<u8>> {
    read_regular_nofollow_max(path, MAX_REGISTRATION_BYTES)
}

pub const MAX_JOB_TAG_BYTES: u64 = 64;

pub fn read_regular_nofollow_max(path: &Path, max: u64) -> Result<Vec<u8>> {
    use std::io::Read;
    use std::os::unix::fs::OpenOptionsExt;
    let f = std::fs::OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK)
        .open(path)
        .with_context(|| format!("open {} (symlinks refused)", path.display()))?;
    let meta = f
        .metadata()
        .with_context(|| format!("stat {}", path.display()))?;
    if !meta.file_type().is_file() {
        bail!("{} is not a regular file", path.display());
    }
    let mut bytes = Vec::new();
    f.take(max + 1)
        .read_to_end(&mut bytes)
        .with_context(|| format!("read {}", path.display()))?;
    if bytes.len() as u64 > max {
        bail!("{} is larger than {max} bytes", path.display());
    }
    Ok(bytes)
}

pub fn parse_registration(bytes: &[u8]) -> Option<Registration> {
    plugin_toolkit::serde_json::from_slice(bytes).ok()
}

pub fn read_registration(path: &Path) -> Option<Registration> {
    parse_registration(&read_regular_nofollow(path).ok()?)
}

#[cfg(target_os = "linux")]
fn effective_uid(_home: &Path) -> Result<u32> {
    let status = std::fs::read_to_string("/proc/self/status").context("read /proc/self/status")?;
    parse_proc_euid(&status).ok_or_else(|| anyhow!("no Uid line in /proc/self/status"))
}

/// macOS has no procfs. launchd's per-user domain is keyed by the uid owning
/// `$HOME`, which is the uid this LaunchAgent-scoped plugin acts as.
#[cfg(not(target_os = "linux"))]
fn effective_uid(home: &Path) -> Result<u32> {
    use std::os::unix::fs::MetadataExt;
    Ok(std::fs::metadata(home)
        .with_context(|| format!("stat {}", home.display()))?
        .uid())
}

const NSS_INITIAL_BUF: usize = 1024;
const NSS_MAX_BUF: usize = 1 << 20;

/// Run a reentrant `get*nam_r` lookup through NSS (so LDAP/sssd accounts
/// count) without spawning a subprocess, growing the scratch buffer on
/// `ERANGE`. `Ok(None)` means NSS answered "no such entry" with rc 0. glibc
/// also reports a miss as ENOENT/ESRCH/EBADF/EPERM, but it returns the same
/// codes when a directory source (sssd, LDAP) is unreachable, so those are
/// errors: install must not create a local shadow of a directory account.
fn nss_lookup<T>(
    what: &str,
    name: &str,
    initial_buf: usize,
    call: impl Fn(*const libc::c_char, &mut [libc::c_char]) -> (libc::c_int, Option<T>),
) -> Result<Option<T>> {
    let cname = std::ffi::CString::new(name)
        .map_err(|_| anyhow!("{what} name {name:?} contains a NUL byte"))?;
    let mut buf = vec![0 as libc::c_char; initial_buf.max(1)];
    loop {
        let (rc, found) = call(cname.as_ptr(), &mut buf);
        match rc {
            0 => return Ok(found),
            libc::ERANGE if buf.len() < NSS_MAX_BUF => {
                let next = (buf.len() * 2).min(NSS_MAX_BUF);
                buf.resize(next, 0);
            }
            libc::ERANGE => bail!("NSS entry for {what} '{name}' exceeds {NSS_MAX_BUF} bytes"),
            rc => bail!(
                "{what} lookup of '{name}' failed ({}): is sssd or the directory behind \
                 /etc/nsswitch.conf running? Refusing to treat this as a missing {what}",
                std::io::Error::from_raw_os_error(rc)
            ),
        }
    }
}

/// `(uid, gid)` of an account.
pub fn lookup_user(user: &str) -> Result<Option<(u32, u32)>> {
    lookup_user_with_buf(user, NSS_INITIAL_BUF)
}

pub(crate) fn lookup_user_with_buf(user: &str, initial_buf: usize) -> Result<Option<(u32, u32)>> {
    nss_lookup("user", user, initial_buf, |name, buf| {
        // SAFETY: `pwd` and `buf` outlive the call; on success `result` points
        // at `pwd`, whose numeric fields are read before `buf` is reused.
        unsafe {
            let mut pwd: libc::passwd = std::mem::zeroed();
            let mut result: *mut libc::passwd = std::ptr::null_mut();
            let rc = libc::getpwnam_r(name, &mut pwd, buf.as_mut_ptr(), buf.len(), &mut result);
            (rc, (!result.is_null()).then_some((pwd.pw_uid, pwd.pw_gid)))
        }
    })
}

/// `(gid, member names)` of a group.
pub fn lookup_group(group: &str) -> Result<Option<(u32, Vec<String>)>> {
    lookup_group_with_buf(group, NSS_INITIAL_BUF)
}

pub(crate) fn lookup_group_with_buf(
    group: &str,
    initial_buf: usize,
) -> Result<Option<(u32, Vec<String>)>> {
    nss_lookup("group", group, initial_buf, |name, buf| {
        // SAFETY: as in `lookup_user_with_buf`; `gr_mem` is a NULL-terminated
        // array of C strings inside `buf`, copied out before returning.
        unsafe {
            let mut grp: libc::group = std::mem::zeroed();
            let mut result: *mut libc::group = std::ptr::null_mut();
            let rc = libc::getgrnam_r(name, &mut grp, buf.as_mut_ptr(), buf.len(), &mut result);
            if result.is_null() {
                return (rc, None);
            }
            let mut members = Vec::new();
            let mut p = grp.gr_mem;
            while !p.is_null() && !(*p).is_null() {
                members.push(std::ffi::CStr::from_ptr(*p).to_string_lossy().into_owned());
                p = p.add(1);
            }
            (rc, Some((grp.gr_gid, members)))
        }
    })
}

/// Whether `user` belongs to `group`. Uses `getgrouplist`, which asks every
/// NSS source (including sssd/LDAP initgroups), not just `/etc/group` members.
pub fn user_in_group(user: &str, group: &str) -> Result<bool> {
    let Some((gid, _)) = lookup_group(group)? else {
        return Ok(false);
    };
    let Some((_, primary)) = lookup_user(user)? else {
        return Ok(false);
    };
    Ok(group_list(user, primary)?.contains(&gid))
}

/// Every gid `user` belongs to, `primary` included.
// The gid casts are identity on Linux (`gid_t`) but not on macOS (`c_int`).
#[allow(clippy::unnecessary_cast)]
fn group_list(user: &str, primary: u32) -> Result<Vec<u32>> {
    #[cfg(target_os = "macos")]
    type Gid = libc::c_int;
    #[cfg(not(target_os = "macos"))]
    type Gid = libc::gid_t;
    let cuser = std::ffi::CString::new(user)
        .map_err(|_| anyhow!("user name {user:?} contains a NUL byte"))?;
    let mut cap: libc::c_int = 64;
    loop {
        let mut groups: Vec<Gid> = vec![0; cap as usize];
        let mut n = cap;
        // SAFETY: `groups` holds `n` entries and outlives the call; on return
        // `n` is the count written (or needed, when the call returns -1).
        let rc = unsafe {
            libc::getgrouplist(cuser.as_ptr(), primary as Gid, groups.as_mut_ptr(), &mut n)
        };
        if rc >= 0 {
            groups.truncate(n.max(0) as usize);
            return Ok(groups.into_iter().map(|g| g as u32).collect());
        }
        if cap >= 1 << 16 {
            bail!("user '{user}' belongs to more than {cap} groups");
        }
        cap = (cap * 2).max(n);
    }
}

pub fn lock_file_name(name: &str) -> String {
    let hash = sha256_hex(name.as_bytes());
    format!("{}.lock", &hash[..32])
}

pub const LOCK_WAIT: Duration = Duration::from_secs(2);

pub const ETC_PASSWD: &str = "/etc/passwd";
pub const ETC_GROUP: &str = "/etc/group";

/// Contents of a local account database (`/etc/passwd`, `/etc/group`); a
/// missing file reads as empty.
pub fn read_local_db(path: &Path) -> Result<String> {
    match std::fs::read_to_string(path) {
        Ok(text) => Ok(text),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(String::new()),
        Err(e) => Err(e).with_context(|| format!("read {}", path.display())),
    }
}

/// The `:`-separated fields of every entry for `name` in a local account
/// database; a hand-edited file can repeat a name.
fn local_entries<'a>(db: &'a str, name: &'a str) -> impl Iterator<Item = Vec<&'a str>> {
    db.lines()
        .map(|l| l.split(':').collect::<Vec<_>>())
        .filter(move |f| f.first() == Some(&name))
}

/// Whether `/etc/passwd`-format `passwd` has an entry for `user`.
pub fn local_user_exists(passwd: &str, user: &str) -> bool {
    local_entries(passwd, user).next().is_some()
}

pub fn local_uid(passwd: &str, user: &str) -> Option<u32> {
    let mut entries = local_entries(passwd, user);
    let only = entries.next()?;
    if entries.next().is_some() {
        return None;
    }
    only.get(2)?.parse::<u32>().ok()
}

pub fn account_removable(passwd: &str, user: &str, recorded: Option<u32>) -> Result<u32> {
    let uid = local_uid(passwd, user).ok_or_else(|| {
        anyhow!("refusing to change account {user}: not exactly one well-formed passwd entry")
    })?;
    if uid == 0 {
        bail!("refusing to change account {user}: it has uid 0");
    }
    if let Some(r) = recorded
        && r != uid
    {
        bail!("refusing to change account {user}: uid {uid} is not the recorded uid {r}");
    }
    Ok(uid)
}

/// Whether `/etc/group`-format `groups` lists `user` as a member of `group`:
/// the membership `gpasswd -d` / `delgroup` can remove.
pub fn local_group_lists(groups: &str, group: &str, user: &str) -> bool {
    local_entries(groups, group).any(|f| {
        f.get(3)
            .is_some_and(|members| members.split(',').any(|m| m.trim() == user))
    })
}

/// Effective uid (second field) of `/proc/self/status`'s `Uid:` line.
pub fn parse_proc_euid(status: &str) -> Option<u32> {
    status
        .lines()
        .find_map(|l| l.strip_prefix("Uid:"))
        .and_then(|rest| rest.split_whitespace().nth(1))
        .and_then(|v| v.parse().ok())
}

/// `launchctl print` → (state, spawn type). Only the job's own top-level
/// `state =` line counts; nested endpoint blocks carry their own `state`.
pub fn parse_launchctl_print(out: &str) -> (ServiceState, Option<String>) {
    let mut state = ServiceState::Unknown;
    let mut spawn = None;
    for line in out.lines() {
        let indent = line.len() - line.trim_start().len();
        let line = line.trim();
        if indent <= 1
            && state == ServiceState::Unknown
            && let Some(v) = line.strip_prefix("state = ")
        {
            state = if v.trim() == "running" {
                ServiceState::Running
            } else {
                ServiceState::Stopped
            };
        }
        if spawn.is_none()
            && let Some(v) = line.strip_prefix("spawn type = ")
        {
            spawn = Some(v.trim().to_string());
        }
    }
    (state, spawn)
}

pub fn parse_launchctl_pid(out: &str) -> Option<i32> {
    out.lines()
        .filter(|l| l.len() - l.trim_start().len() <= 1)
        .find_map(|l| l.trim().strip_prefix("pid = "))
        .and_then(|v| v.trim().parse().ok())
        .filter(|&p: &i32| p > 0)
}

pub fn pid_gone(pid: i32) -> bool {
    let r = unsafe { libc::kill(pid, 0) };
    r != 0 && std::io::Error::last_os_error().raw_os_error() == Some(libc::ESRCH)
}

pub fn parse_systemctl_active(out: &str) -> ServiceState {
    match out.lines().next().unwrap_or("").trim() {
        "active" | "reloading" | "activating" | "deactivating" => ServiceState::Running,
        "inactive" => ServiceState::Stopped,
        "failed" => ServiceState::Crashed,
        _ => ServiceState::Unknown,
    }
}

pub fn parse_openrc_status(out: &str) -> ServiceState {
    let out = out.to_ascii_lowercase();
    if out.contains("status: crashed") {
        ServiceState::Crashed
    } else if out.contains("status: started") {
        ServiceState::Running
    } else if out.contains("status: stopped") {
        ServiceState::Stopped
    } else {
        ServiceState::Unknown
    }
}

/// `gitea-runner version v4.1.0` / `act_runner version v0.2.11` → the version.
pub fn parse_version(out: &str) -> Option<String> {
    out.split_whitespace()
        .last()
        .filter(|v| v.chars().any(|c| c.is_ascii_digit()))
        .map(str::to_string)
}

/// The newest "failed to fetch task" line, if it is newer than the newest
/// sign of work. A fetch error the runner has since recovered from is noise.
pub fn last_fetch_error(log: &str) -> Option<String> {
    let mut last_err = None;
    for line in log.lines() {
        if line.contains("failed to fetch task") {
            last_err = Some(line.trim().to_string());
        } else if line.contains("msg=\"task ") || line.contains("declare successfully") {
            last_err = None;
        }
    }
    last_err
}

fn read_tail(path: &Path) -> Option<String> {
    use std::io::{Read, Seek, SeekFrom};
    let mut f = std::fs::File::open(path).ok()?;
    let len = f.metadata().ok()?.len();
    f.seek(SeekFrom::Start(len.saturating_sub(LOG_TAIL_BYTES)))
        .ok()?;
    let mut buf = Vec::new();
    f.read_to_end(&mut buf).ok()?;
    Some(String::from_utf8_lossy(&buf).into_owned())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn job_tags_parse_run_and_optional_attempt() {
        assert_eq!(parse_job_tag("41:2\n"), Some((41, Some(2))));
        assert_eq!(parse_job_tag(" 41 "), Some((41, None)));
        for bad in ["", "x", "41:", ":2", "41:0", "0", "-1", "41:2:3"] {
            assert_eq!(parse_job_tag(bad), None, "{bad:?}");
        }
    }

    #[test]
    fn job_dirs_read_run_ids_and_heartbeats_without_following_symlinks() {
        let root = std::env::temp_dir().join(format!("gitea-jobdir-{}", std::process::id()));
        std::fs::remove_dir_all(&root).ok();
        assert!(job_dirs(&root, 0).is_empty());
        std::fs::create_dir_all(root.join("a/tmp")).unwrap();
        std::fs::write(root.join("a/tmp/sccache-wrap.job"), "41:2\n").unwrap();
        std::fs::write(root.join("a/tmp/sccache-wrap.alive"), "").unwrap();
        let hour_ago = std::time::SystemTime::now() - Duration::from_secs(3600);
        std::fs::File::options()
            .write(true)
            .open(root.join("a/tmp/sccache-wrap.alive"))
            .unwrap()
            .set_modified(hour_ago)
            .unwrap();
        std::fs::create_dir_all(root.join("b/tmp")).unwrap();
        std::fs::create_dir_all(root.join("notmp")).unwrap();
        std::fs::create_dir_all(root.join("elsewhere/tmp")).unwrap();
        std::fs::write(root.join("elsewhere/tmp/sccache-wrap.job"), "41").unwrap();
        std::fs::create_dir_all(root.join("linked")).unwrap();
        std::os::unix::fs::symlink(root.join("elsewhere/tmp"), root.join("linked/tmp")).unwrap();
        std::os::unix::fs::symlink(root.join("a"), root.join("alias")).unwrap();
        std::fs::create_dir_all(root.join("c/tmp")).unwrap();
        std::os::unix::fs::symlink(
            root.join("a/tmp/sccache-wrap.job"),
            root.join("c/tmp/sccache-wrap.job"),
        )
        .unwrap();

        let dirs = job_dirs(&root, unix_now());
        let names: Vec<_> = dirs
            .iter()
            .map(|d| d.dir.file_name().unwrap().to_string_lossy().into_owned())
            .collect();
        assert_eq!(names, vec!["a", "b", "c", "elsewhere"]);
        assert_eq!((dirs[0].run_id, dirs[0].run_attempt), (Some(41), Some(2)));
        assert!((3590..=3700).contains(&dirs[0].heartbeat_age_secs.unwrap()));
        assert_eq!((dirs[1].run_id, dirs[1].heartbeat_age_secs), (None, None));
        assert_eq!(dirs[2].run_id, None);

        std::fs::write(root.join("b/tmp/sccache-wrap.job"), "7".repeat(65)).unwrap();
        assert_eq!(job_dirs(&root, unix_now())[1].run_id, None);

        let parent = root.with_extension("link");
        std::fs::remove_file(&parent).ok();
        std::os::unix::fs::symlink(&root, &parent).unwrap();
        assert!(job_dirs(&parent, 0).is_empty());
        std::fs::remove_file(&parent).unwrap();
        std::fs::remove_dir_all(&root).unwrap();
    }

    #[test]
    fn proc_status_euid() {
        let s = "Name:\torca\nUid:\t1000\t0\t0\t0\nGid:\t1000\t1000\t1000\t1000\n";
        assert_eq!(parse_proc_euid(s), Some(0));
        assert_eq!(parse_proc_euid("Name:\tx\n"), None);
    }

    #[test]
    fn launchctl_print_reads_job_state_and_spawn_type() {
        // Shape captured from mint, 2026-10-03.
        let out = "gui/501/com.argyle.gitea-act-runner = {\n\tactive count = 1\n\tstate = running\n\tprogram = /Users/op/.local/bin/act_runner\n\tendpoints = {\n\t\t\"x\" = {\n\t\t\tstate = active\n\t\t}\n\t}\n\tpid = 57010\n\tspawn type = daemon (3)\n}\n";
        let (state, spawn) = parse_launchctl_print(out);
        assert_eq!(state, ServiceState::Running);
        assert_eq!(spawn.as_deref(), Some("daemon (3)"));
        let (stopped, _) = parse_launchctl_print("x = {\n\tstate = not running\n}\n");
        assert_eq!(stopped, ServiceState::Stopped);
    }

    #[test]
    fn systemctl_and_openrc_states() {
        assert_eq!(parse_systemctl_active("active\n"), ServiceState::Running);
        assert_eq!(parse_systemctl_active("failed"), ServiceState::Crashed);
        assert_eq!(parse_systemctl_active("inactive"), ServiceState::Stopped);
        assert_eq!(
            parse_systemctl_active("deactivating"),
            ServiceState::Running
        );
        assert_eq!(
            parse_openrc_status(" * status: crashed"),
            ServiceState::Crashed
        );
        assert_eq!(
            parse_openrc_status(" * status: started"),
            ServiceState::Running
        );
        assert_eq!(
            parse_openrc_status(" * status: stopped"),
            ServiceState::Stopped
        );
    }

    #[test]
    fn version_from_either_binary_name() {
        assert_eq!(
            parse_version("gitea-runner version v3.1.0").as_deref(),
            Some("v3.1.0")
        );
        assert_eq!(
            parse_version("act_runner version v0.2.11\n").as_deref(),
            Some("v0.2.11")
        );
        assert_eq!(parse_version("usage"), None);
    }

    #[test]
    fn fetch_error_counts_only_when_not_followed_by_work() {
        let stuck = "time=\"t1\" level=info msg=\"task 7 repo is x\"\ntime=\"t2\" level=error msg=\"failed to fetch task\" error=\"connection reset by peer\"\n";
        assert!(
            last_fetch_error(stuck)
                .unwrap()
                .contains("connection reset")
        );
        let recovered = format!("{stuck}time=\"t3\" level=info msg=\"task 8 repo is x\"\n");
        assert_eq!(last_fetch_error(&recovered), None);
    }

    #[test]
    fn registration_file_never_carries_the_token_forward() {
        let dir = std::env::temp_dir().join(format!("gitea-reg-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let p = dir.join(".runner");
        std::fs::write(
            &p,
            r#"{"WARNING":"x","id":3,"uuid":"u","name":"mint","token":"SECRET","address":"http://g:3000","labels":["macos:host"]}"#,
        )
        .unwrap();
        let reg = read_registration(&p).unwrap();
        assert_eq!(reg.id, 3);
        assert_eq!(reg.name, "mint");
        assert!(!format!("{reg:?}").contains("SECRET"));
        std::fs::remove_dir_all(&dir).unwrap();
    }

    #[test]
    fn registration_read_is_capped() {
        let dir = std::env::temp_dir().join(format!("gitea-reg-cap-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let p = dir.join(".runner");
        std::fs::write(&p, vec![b' '; MAX_REGISTRATION_BYTES as usize]).unwrap();
        assert!(read_regular_nofollow(&p).is_ok());
        std::fs::write(&p, vec![b' '; MAX_REGISTRATION_BYTES as usize + 1]).unwrap();
        let err = read_regular_nofollow(&p).unwrap_err().to_string();
        assert!(err.contains("larger than"), "{err}");
        std::fs::remove_dir_all(&dir).unwrap();
    }

    #[test]
    fn nss_lookups_resolve_root_and_miss_cleanly() {
        assert_eq!(lookup_user("root").unwrap().map(|(uid, _)| uid), Some(0));
        let root_group = if cfg!(target_os = "macos") {
            "wheel"
        } else {
            "root"
        };
        assert_eq!(
            lookup_group(root_group).unwrap().map(|(gid, _)| gid),
            Some(0)
        );
        assert!(user_in_group("root", root_group).unwrap());
        assert_eq!(lookup_user("no-such-orca-test-user").unwrap(), None);
        assert_eq!(lookup_group("no-such-orca-test-group").unwrap(), None);
        assert!(!user_in_group("no-such-orca-test-user", root_group).unwrap());
        assert!(lookup_user("bad\0name").is_err());
    }

    #[test]
    fn group_list_includes_the_primary_gid() {
        let (_, primary) = lookup_user("root").unwrap().unwrap();
        assert!(group_list("root", primary).unwrap().contains(&primary));
        assert!(!user_in_group("root", "no-such-orca-test-group").unwrap());
    }

    #[test]
    fn local_db_membership_is_what_gpasswd_can_change() {
        let groups = "root:x:0:\ndocker:x:999:alice,gitea-runner-r1\ndockers:x:5:bob\n";
        assert!(local_group_lists(groups, "docker", "gitea-runner-r1"));
        assert!(!local_group_lists(groups, "docker", "bob"));
        assert!(!local_group_lists(groups, "nope", "alice"));
        let repeated = "docker:x:999:alice\ndocker:x:999:gitea-runner-r1\n";
        assert!(local_group_lists(repeated, "docker", "gitea-runner-r1"));
        let passwd = "root:x:0:0::/root:/bin/sh\ngitea-runner-r1:x:990:990::/x:/sbin/nologin\n";
        assert!(local_user_exists(passwd, "gitea-runner-r1"));
        assert!(!local_user_exists(passwd, "gitea-runner"));
        assert_eq!(read_local_db(Path::new("/no/such/orca/db")).unwrap(), "");
    }

    #[test]
    fn a_state_file_alone_makes_the_install_findable() {
        let home = std::env::temp_dir().join(format!("gitea-state-only-{}", std::process::id()));
        let host = LocalHost {
            init: Init::Launchd,
            home: home.clone(),
            uid: 501,
        };
        let l = Layout::managed(Init::Launchd, "r1", &home);
        assert!(host.find("r1").is_none());
        std::fs::create_dir_all(l.state_file().parent().unwrap()).unwrap();
        std::fs::write(l.state_file(), "{}").unwrap();
        std::fs::write(l.state_file().with_file_name("not a name.json"), "{}").unwrap();
        let found = host.find("r1");
        let names: Vec<String> = host.discover().into_iter().map(|l| l.name).collect();
        std::fs::remove_dir_all(&home).ok();
        assert_eq!(found.map(|f| f.dir), Some(l.dir));
        assert!(!l.config.exists());
        assert_eq!(names, vec!["r1"]);
    }

    #[test]
    fn nss_buffer_grows_from_one_byte() {
        assert_eq!(
            lookup_user_with_buf("root", 1).unwrap().map(|(uid, _)| uid),
            Some(0)
        );
        let root_group = if cfg!(target_os = "macos") {
            "wheel"
        } else {
            "root"
        };
        assert_eq!(
            lookup_group_with_buf(root_group, 1)
                .unwrap()
                .map(|(gid, _)| gid),
            Some(0)
        );
    }

    #[test]
    fn nss_errors_are_errors_not_misses() {
        let eio = nss_lookup::<u32>("user", "x", 8, |_, _| (libc::EIO, None));
        assert!(eio.is_err(), "EIO must not read as 'no such account'");
        let enoent = nss_lookup::<u32>("user", "x", 8, |_, _| (libc::ENOENT, None));
        let msg = enoent.unwrap_err().to_string();
        assert!(msg.contains("sssd") && msg.contains("user lookup"), "{msg}");
        let capped = nss_lookup::<u32>("user", "x", 8, |_, _| (libc::ERANGE, None));
        assert!(capped.unwrap_err().to_string().contains("exceeds"));
        let calls = std::cell::Cell::new(0);
        let grown = nss_lookup("user", "x", 1, |_, buf| {
            calls.set(calls.get() + 1);
            if buf.len() < 64 {
                (libc::ERANGE, None)
            } else {
                (0, Some(buf.len()))
            }
        });
        assert_eq!(grown.unwrap(), Some(64));
        assert_eq!(calls.get(), 7);
        assert_eq!(
            nss_lookup::<u32>("user", "x", 8, |_, _| (0, None)).unwrap(),
            None
        );
    }

    #[test]
    fn write_blocker_only_for_non_root_outside_home() {
        let host = LocalHost {
            init: Init::Systemd,
            home: PathBuf::from("/home/orca"),
            uid: 1000,
        };
        assert!(host.write_blocker(&[Path::new("/home/orca/x")]).is_none());
        let why = host
            .write_blocker(&[Path::new("/etc/systemd/system/a.service")])
            .unwrap();
        assert!(why.contains("need root"), "{why}");
        let root = LocalHost { uid: 0, ..host };
        assert!(root.write_blocker(&[Path::new("/etc/x")]).is_none());
    }

    #[test]
    fn account_changes_need_one_entry_with_the_recorded_non_zero_uid() {
        let passwd = "root:x:0:0::/root:/bin/sh\nevil:x:0:0::/:/bin/sh\nrunner:x:990:990::/:/sbin/nologin\ntwice:x:991:1::/:/bin/sh\ntwice:x:992:1::/:/bin/sh\nbroken:x\nodd:x:-5:1::/:/bin/sh\n";
        assert!(account_removable(passwd, "evil", None).is_err());
        assert!(account_removable(passwd, "root", Some(0)).is_err());
        assert!(account_removable(passwd, "broken", None).is_err());
        assert!(account_removable(passwd, "odd", None).is_err());
        assert!(account_removable(passwd, "twice", None).is_err());
        assert!(account_removable(passwd, "absent", None).is_err());
        assert_eq!(account_removable(passwd, "runner", None).unwrap(), 990);
        assert_eq!(account_removable(passwd, "runner", Some(990)).unwrap(), 990);
        assert!(account_removable(passwd, "runner", Some(1001)).is_err());
    }

    #[test]
    fn launchctl_pid_is_read_from_the_top_level() {
        let out = "gui/501/x = {\n\tstate = running\n\tpid = 4242\n\tendpoints = {\n\t\tpid = 7\n\t}\n}\n";
        assert_eq!(parse_launchctl_pid(out), Some(4242));
        assert_eq!(
            parse_launchctl_pid("gui/501/x = {\n\tstate = not running\n}\n"),
            None
        );
        assert!(!pid_gone(std::process::id() as i32));
    }

    #[test]
    fn a_runner_lock_excludes_a_second_holder_until_dropped() {
        let home = std::env::temp_dir().join(format!("gitea-lock-{}", std::process::id()));
        let host = LocalHost {
            init: Init::Launchd,
            home: home.clone(),
            uid: 501,
        };
        let held = host.lock_runner("r1").unwrap();
        let err = host
            .lock_runner_within("r1", Duration::ZERO)
            .unwrap_err()
            .to_string();
        assert!(
            err.contains("another gitea.runner verb holds runner 'r1'"),
            "{err}"
        );
        let other = host.lock_runner("r2").unwrap();
        drop(held);
        drop(other);
        host.lock_runner("r1").unwrap();
        std::fs::remove_dir_all(&home).unwrap();
    }

    #[test]
    fn any_runner_name_maps_to_a_fixed_shape_lock_file() {
        let home = std::env::temp_dir().join(format!("gitea-lock-names-{}", std::process::id()));
        let host = LocalHost {
            init: Init::Launchd,
            home: home.clone(),
            uid: 501,
        };
        let odd = [
            "../../etc/passwd",
            "Baldur Runner",
            "r/1",
            "",
            ".hidden",
            "ünïcode",
        ];
        let mut seen = std::collections::BTreeSet::new();
        for name in odd {
            let file = lock_file_name(name);
            assert_eq!(file.len(), 32 + ".lock".len());
            assert!(file[..32].chars().all(|c| c.is_ascii_hexdigit()));
            assert!(seen.insert(file));
            let held = host.lock_runner(name).unwrap();
            assert!(host.lock_runner_within(name, Duration::ZERO).is_err());
            drop(held);
        }
        assert_eq!(lock_file_name("r1"), lock_file_name("r1"));
        let dir = managed_root(Init::Launchd, &home).join(".orca");
        assert_eq!(std::fs::read_dir(&dir).unwrap().count(), odd.len());
        std::fs::remove_dir_all(&home).unwrap();
    }
}
