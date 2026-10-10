//! `gitea.backup` / `gitea.restore` — not implemented yet; the missing pieces
//! are listed in [`BACKUP_MISSING`] and [`RESTORE_MISSING`].

use plugin_toolkit::prelude::*;

pub mod coverage;
pub mod prune;
pub mod verify;

const BACKUP_MISSING: &str = "no endpoint → substrate (LXC vmid / docker container) binding; \
     orca's lxc-exec seam does not allow `gitea dump` and cannot copy an archive out of the guest; \
     no `gitea` BackupKindPlugin to write the dump to a backup target with a sha256 checksum \
     (gitea#7, gitea#9)";

const RESTORE_MISSING: &str = "no endpoint → substrate (LXC vmid / docker container) binding; \
     orca's lxc push seam caps a file at 8 MiB, far too small for a dump archive; \
     nothing runs the multi-step restore in the guest (gitea#9)";

#[derive(clap::Args, Serialize, Deserialize, JsonSchema)]
pub struct GiteaBackupArgs {
    /// Registered endpoint whose instance to back up.
    #[arg(long)]
    pub endpoint: String,
}

#[derive(Serialize, Deserialize, JsonSchema)]
pub struct GiteaBackupResult {
    pub endpoint: String,
    /// Path to the produced archive on the backup target.
    pub archive: String,
}

/// Produce an app-consistent `gitea dump` archive. Always fails until the
/// pieces in [`BACKUP_MISSING`] exist. `role = "admin"`.
#[orca_tool(
    domain = "gitea",
    verb = "backup",
    data_mutation = true,
    role = "admin",
    // Ungated so a dry run errors instead of previewing a run that cannot
    // happen. Re-enable the gate once the body is implemented.
    execute_gated = false
)]
pub async fn gitea_backup(args: GiteaBackupArgs, _ctx: &ToolCtx) -> Result<GiteaBackupResult> {
    bail!(
        "gitea.backup {}: not implemented: {BACKUP_MISSING}",
        args.endpoint
    )
}

#[derive(clap::Args, Serialize, Deserialize, JsonSchema)]
pub struct GiteaRestoreArgs {
    /// Registered endpoint whose instance to restore into.
    #[arg(long)]
    pub endpoint: String,
    /// Path to the `gitea dump` archive on the backup target.
    #[arg(long)]
    pub archive: String,
}

#[derive(Serialize, Deserialize, JsonSchema)]
pub struct GiteaRestoreResult {
    pub endpoint: String,
    pub archive: String,
}

/// Restore a `gitea dump` archive into the endpoint's instance. The archive
/// must first pass sha256 verification against its sidecar manifest; the
/// restore itself always fails until the pieces in [`RESTORE_MISSING`] exist.
/// `role = "admin"`.
#[orca_tool(
    domain = "gitea",
    verb = "restore",
    data_mutation = true,
    role = "admin",
    // Ungated so a dry run errors instead of previewing a run that cannot
    // happen. Re-enable the gate once the body is implemented.
    execute_gated = false
)]
pub async fn gitea_restore(args: GiteaRestoreArgs, _ctx: &ToolCtx) -> Result<GiteaRestoreResult> {
    let archive = std::path::PathBuf::from(&args.archive);
    tokio::task::spawn_blocking(move || verify::verify_with_sidecar(&archive))
        .await
        .context("gitea.restore: hashing task failed")?
        .require("restore")?;
    bail!(
        "gitea.restore {}: not implemented: {RESTORE_MISSING}",
        args.endpoint
    )
}

#[derive(clap::Args, Serialize, Deserialize, JsonSchema)]
pub struct GiteaBackupVerifyArgs {
    /// Path to a `gitea dump` archive on this system; its manifest is the
    /// `.manifest.json` sidecar next to it.
    #[arg(long)]
    pub archive: String,
}

/// Check a `gitea dump` archive against its sidecar manifest's sha256. Reads
/// only. `role = "read"`.
#[orca_tool(
    domain = "gitea",
    verb = "backup.verify",
    role = "read",
    // `verify` is not in orca's read-shaped verb list, so it would be gated
    // as a write; it only hashes files.
    execute_gated = false
)]
pub async fn gitea_backup_verify(
    args: GiteaBackupVerifyArgs,
    _ctx: &ToolCtx,
) -> Result<verify::Verification> {
    let archive = std::path::PathBuf::from(&args.archive);
    tokio::task::spawn_blocking(move || verify::verify_with_sidecar(&archive).verification)
        .await
        .context("gitea.backup.verify: hashing task failed")
}

#[cfg(test)]
mod tests {
    use plugin_toolkit::serde_json::json;

    async fn dispatch_err(tool: &str, args: plugin_toolkit::serde_json::Value) -> String {
        let ctx = plugin_toolkit::tool_manifest::minimal_ctx();
        match plugin_toolkit::dispatch::dispatch(tool, args, &ctx).await {
            Ok(out) => panic!("{tool} reported success without doing the work: {out}"),
            Err(e) => e.to_string(),
        }
    }

    #[tokio::test]
    async fn backup_fails_honestly_and_names_no_archive() {
        for args in [
            json!({"endpoint": "home"}),
            json!({"endpoint": "home", "execute": true}),
        ] {
            let err = dispatch_err("gitea.backup", args).await;
            assert!(err.contains("gitea.backup home: not implemented"), "{err}");
            assert!(!err.contains("gitea-dump"), "error names an archive: {err}");
        }
    }

    #[tokio::test]
    async fn restore_refuses_an_unverified_archive() {
        let dir = super::verify::testutil::scratch("restore-unverified");
        let archive = dir.join("gitea-dump-3.zip");
        std::fs::write(&archive, b"bytes").unwrap();
        let m = super::verify::ArchiveManifest::for_file(&archive, 0, None).unwrap();
        std::fs::write(
            super::verify::manifest_path_for(&archive),
            plugin_toolkit::serde_json::to_string(&m).unwrap(),
        )
        .unwrap();
        std::fs::write(&archive, b"bytez").unwrap();
        for execute in [false, true] {
            let err = dispatch_err(
                "gitea.restore",
                json!({"endpoint": "home", "archive": archive.to_str().unwrap(), "execute": execute}),
            )
            .await;
            assert!(err.contains("refusing to restore"), "{err}");
            assert!(err.contains("sha256"), "{err}");
            assert!(!err.contains("not implemented"), "{err}");
        }
    }

    #[tokio::test]
    async fn restore_of_a_verified_archive_still_fails_honestly() {
        let dir = super::verify::testutil::scratch("restore-verified");
        let archive = dir.join("gitea-dump-4.zip");
        std::fs::write(&archive, b"bytes").unwrap();
        let m = super::verify::ArchiveManifest::for_file(&archive, 0, None).unwrap();
        std::fs::write(
            super::verify::manifest_path_for(&archive),
            plugin_toolkit::serde_json::to_string(&m).unwrap(),
        )
        .unwrap();
        let err = dispatch_err(
            "gitea.restore",
            json!({"endpoint": "home", "archive": archive.to_str().unwrap()}),
        )
        .await;
        assert!(err.contains("gitea.restore home: not implemented"), "{err}");
    }

    #[tokio::test]
    async fn verify_tool_reports_verdicts_without_failing() {
        let dir = super::verify::testutil::scratch("verify-tool");
        let archive = dir.join("gitea-dump-2.zip");
        std::fs::write(&archive, b"bytes").unwrap();
        let ctx = plugin_toolkit::tool_manifest::minimal_ctx();
        let call = |a: &std::path::Path| json!({"archive": a.to_str().unwrap()});

        let out = plugin_toolkit::dispatch::dispatch("gitea.backup.verify", call(&archive), &ctx)
            .await
            .unwrap();
        assert_eq!(out["verdict"], "badManifest", "{out}");

        super::verify::testutil::write_verified_archive(&dir, "gitea-dump-2.zip", b"bytes", 0);
        let out = plugin_toolkit::dispatch::dispatch("gitea.backup.verify", call(&archive), &ctx)
            .await
            .unwrap();
        assert_eq!(out["verdict"], "verified", "{out}");
        assert_eq!(
            plugin_toolkit::dispatch::required_role("gitea.backup.verify"),
            Some("read")
        );
    }

    #[test]
    fn backup_and_restore_require_admin() {
        for tool in ["gitea.backup", "gitea.restore"] {
            assert_eq!(
                plugin_toolkit::dispatch::required_role(tool),
                Some("admin"),
                "{tool}"
            );
        }
    }
}
