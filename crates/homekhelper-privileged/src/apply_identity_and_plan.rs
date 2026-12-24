//! Apply identity and plan.

use super::*;

pub fn plan(request: &PrivilegedRequest, paths: &HelperPaths) -> Result<ApplyPlan> {
    let PrivilegedRequest::ApplyShares { shares } = request else {
        bail!("a container request has no share apply plan")
    };
    let shares: Vec<_> = shares
        .iter()
        .map(|share| normalize_share(share, paths))
        .collect::<Result<_>>()?;
    let smb: Vec<_> = shares
        .iter()
        .filter(|share| share.provider == ShareProvider::Smb)
        .collect();
    let nfs: Vec<_> = shares
        .iter()
        .filter(|share| share.provider == ShareProvider::Nfs)
        .collect();
    let webdav: Vec<_> = shares
        .iter()
        .filter(|share| share.provider == ShareProvider::Webdav)
        .collect();
    let mut files = Vec::new();
    // A provider's first configuration must not require another optional provider to be
    // installed or pre-authorized. Existing files are still rendered empty on final-share
    // removal so a previously active provider is reconciled and stopped safely.
    if !smb.is_empty() || samba_include_is_active(paths)? {
        files.push(RenderedFile {
            target: paths.samba_include.clone(),
            content: render_samba(&smb),
        });
    }
    if !nfs.is_empty() || paths.nfs_exports.exists() {
        files.push(RenderedFile {
            target: paths.nfs_exports.clone(),
            content: render_nfs(&nfs),
        });
    }
    if !webdav.is_empty() || paths.webdav_config.exists() {
        files.push(RenderedFile {
            target: paths.webdav_config.clone(),
            content: serde_json::to_string_pretty(&webdav)?,
        });
    }
    Ok(ApplyPlan {
        files,
        reload_samba: !smb.is_empty(),
        reload_nfs: !nfs.is_empty(),
        manage_webdav: !webdav.is_empty(),
    })
}

pub(crate) fn validate_samba_accounts(accounts: &[SambaAccountApply]) -> Result<()> {
    if accounts.is_empty() || accounts.len() > 64 {
        bail!("Samba account request must contain between one and 64 accounts")
    }
    let mut users = BTreeSet::new();
    for account in accounts {
        if !samba_username(&account.username) || !users.insert(&account.username) {
            bail!("Samba account username is invalid or duplicated")
        }
        // Samba accepts passwords through stdin. Bound them here before an implementation can
        // allocate or forward an unbounded secret supplied by a compromised daemon.
        if account.password.is_empty()
            || account.password.len() > 1024
            || account.password.contains(['\0', '\n', '\r'])
        {
            bail!("Samba account password is invalid")
        }
        if account.previous_password.as_ref().is_some_and(|password| {
            password.is_empty() || password.len() > 1024 || password.contains(['\0', '\n', '\r'])
        }) {
            bail!("previous Samba account password is invalid")
        }
        if account.previous_password.is_some() != account.previous_enabled.is_some() {
            bail!("Samba account rotation compensation is incomplete")
        }
    }
    Ok(())
}

pub(crate) fn validate_unix_user_apply(account: &UnixUserApply) -> Result<()> {
    if !valid_unix_identity_username(&account.username) {
        bail!("Unix username is invalid or exceeds the Linux account-name limit")
    }
    if !valid_unix_display_name(&account.display_name) {
        bail!("Unix display name is invalid")
    }
    if account.password.is_empty()
        || account.password.len() > 1024
        || account.password.contains(['\0', '\n', '\r'])
    {
        bail!("Unix password is invalid")
    }
    Ok(())
}

pub(crate) fn valid_unix_identity_username(username: &str) -> bool {
    samba_username(username) && username.len() <= 32
}

pub(crate) fn valid_unix_display_name(display_name: &str) -> bool {
    !display_name.trim().is_empty()
        && display_name.len() <= 128
        && !display_name
            .chars()
            .any(|character| character.is_control() || matches!(character, ':' | '\n' | '\r'))
}

pub(crate) fn valid_homekhelper_group(value: &str) -> bool {
    (3..=96).contains(&value.len())
        && value
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'.' | b'_' | b'-' | b':'))
}

/// Safe local group names keep their readable Unix name; namespaced, long, reserved, and
/// privileged group names receive a stable digest to avoid accidental host privilege grants.
pub fn homekhelper_unix_group_name(value: &str) -> Result<String> {
    if !valid_homekhelper_group(value) {
        bail!("HomeKhelper group name is invalid")
    }
    let direct = value.len() <= 32
        && !value.starts_with("hk-")
        && !matches!(
            value,
            "root"
                | "wheel"
                | "sudo"
                | "admin"
                | "adm"
                | "disk"
                | "docker"
                | "lxd"
                | "libvirt"
                | "kvm"
                | "shadow"
                | "systemd-journal"
                | "video"
                | "audio"
                | "plugdev"
                | "operator"
        )
        && value
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'.' | b'_' | b'-'));
    if direct {
        return Ok(value.to_owned());
    }
    hashed_homekhelper_unix_group_name(value)
}

pub(crate) fn hashed_homekhelper_unix_group_name(value: &str) -> Result<String> {
    if !valid_homekhelper_group(value) {
        bail!("HomeKhelper group name is invalid")
    }
    let digest = Sha256::digest(value.as_bytes());
    Ok(format!("hk-{}", hex::encode(&digest[..12])))
}

pub(crate) fn valid_unix_ssh_public_key(value: &str) -> bool {
    let fields = value.split_ascii_whitespace().collect::<Vec<_>>();
    if !(2..=3).contains(&fields.len()) || fields[0] != "ssh-ed25519" || value.len() > 4096 {
        return false;
    }
    let Ok(decoded) = BASE64.decode(fields[1]) else {
        return false;
    };
    decoded.len() == 51
        && decoded[..4] == 11_u32.to_be_bytes()
        && &decoded[4..15] == b"ssh-ed25519"
        && decoded[15..].len() == 36
}

pub(crate) fn validate_samba_account_removals(usernames: &[String]) -> Result<()> {
    if usernames.is_empty() || usernames.len() > 64 {
        bail!("Samba account removal must contain between one and 64 usernames")
    }
    let mut unique = BTreeSet::new();
    for username in usernames {
        if !samba_username(username) || !unique.insert(username) {
            bail!("Samba account removal contains an invalid or duplicate username")
        }
    }
    Ok(())
}

/// A stale generated include is not evidence that Samba itself was configured to use it. This
/// lets an unrelated provider recover cleanly if an interrupted apply left an empty include
/// behind, while retaining final-SMB-share reconciliation after Samba was actually activated.
pub(crate) fn samba_include_is_active(paths: &HelperPaths) -> Result<bool> {
    let content = match fs::read_to_string(&paths.samba_main) {
        Ok(content) => content,
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => return Ok(false),
        Err(error) => {
            return Err(error).with_context(|| {
                format!(
                    "read administrator-owned Samba configuration {}",
                    paths.samba_main.display()
                )
            });
        }
    };
    Ok(content.lines().any(|line| {
        let Some((key, value)) = line.split_once('=') else {
            return false;
        };
        key.trim().eq_ignore_ascii_case("include") && Path::new(value.trim()) == paths.samba_include
    }))
}

/// Apply one fully validated plan. Existing files are copied to the helper-owned backup
/// directory before replacement. Any service action failure restores both files and the live
/// provider state from those restored files.
pub fn apply(
    request: &PrivilegedRequest,
    paths: &HelperPaths,
    actions: &dyn SystemActions,
) -> Result<()> {
    // Validate and render the complete desired state before querying the live passdb. This keeps
    // malformed or oversized share input from causing privileged account-list subprocesses.
    let plan = plan(request, paths)?;
    if let PrivilegedRequest::ApplyShares { shares } = request {
        // `valid users` is only meaningful when it names an account in Samba's passdb. Verify
        // it in the root helper immediately before publishing the configuration, so stale or
        // fabricated names cannot make a share appear protected while Samba falls back to a
        // different authentication path.
        for username in shares
            .iter()
            .filter(|share| matches!(share.provider, ShareProvider::Smb))
            .flat_map(|share| &share.allowed_users)
        {
            if !actions.samba_account_exists(username)? {
                bail!("Samba account {username} does not exist")
            }
        }
    }
    let mut changed_files = Vec::new();
    for file in &plan.files {
        if file_needs_update(file)? {
            changed_files.push(file);
        }
    }
    if changed_files.is_empty() {
        return Ok(());
    }
    let samba_changed = changed_files
        .iter()
        .any(|file| file.target == paths.samba_include);
    let nfs_changed = changed_files
        .iter()
        .any(|file| file.target == paths.nfs_exports);
    let webdav_changed = changed_files
        .iter()
        .any(|file| file.target == paths.webdav_config);
    // A fresh SMB/NFS-only deployment also renders an empty WebDAV configuration, but it must
    // not require an optional sidecar that was never installed. Conversely, removing the final
    // WebDAV share must notify an already configured sidecar so it stops serving stale routes.
    let webdav_managed = webdav_changed && (plan.manage_webdav || paths.webdav_config.exists());
    if samba_changed {
        let samba = plan
            .files
            .iter()
            .find(|file| file.target == paths.samba_include)
            .context("missing Samba configuration")?;
        verify_samba_include(paths)?;
        let temporary = temporary_path(&samba.target)?;
        write_file_atomic(&temporary, samba.content.as_bytes())?;
        let validation = actions.validate_samba(&temporary);
        let _ = fs::remove_file(&temporary);
        validation?;
    }

    let mut backups = Vec::new();
    for file in &changed_files {
        backups.push((
            file.target.clone(),
            backup_file(&file.target, &paths.backup_directory)?,
        ));
        if let Err(error) = write_file_atomic(&file.target, file.content.as_bytes()) {
            restore_backups(&backups)?;
            return Err(error);
        }
    }
    let result = (|| {
        if samba_changed {
            actions.reload_samba()?;
        }
        if nfs_changed {
            actions.reload_nfs()?;
        }
        if webdav_managed {
            let webdav = plan
                .files
                .iter()
                .find(|file| file.target == paths.webdav_config)
                .context("missing WebDAV configuration")?;
            actions.manage_webdav(&webdav.target)?;
        }
        Ok(())
    })();
    if let Err(error) = result {
        // Attempt both recovery steps even if restoring one file fails. The daemon must receive
        // the original apply error and every rollback error so it can distinguish a clean
        // rollback from a provider that may still need administrator recovery.
        let mut rollback_errors = Vec::new();
        if let Err(restore_error) = restore_backups(&backups) {
            rollback_errors.push(format!("restore share configuration: {restore_error:#}"));
        }
        if let Err(restore_error) =
            restore_live_provider_state(actions, paths, samba_changed, nfs_changed, webdav_managed)
        {
            rollback_errors.push(format!("restore live share providers: {restore_error:#}"));
        }
        if rollback_errors.is_empty() {
            return Err(error);
        }
        return Err(error.context(format!(
            "share apply failed and rollback also failed: {}",
            rollback_errors.join("; ")
        )));
    }
    Ok(())
}
