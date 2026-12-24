//! Apply shares and io.

use super::*;

pub(crate) fn verify_samba_include(paths: &HelperPaths) -> Result<()> {
    let main = fs::read_to_string(&paths.samba_main).with_context(|| {
        format!(
            "read administrator-owned Samba configuration {}",
            paths.samba_main.display()
        )
    })?;
    let included = main.lines().any(|line| {
        let Some((key, value)) = line.split_once('=') else {
            return false;
        };
        key.trim().eq_ignore_ascii_case("include") && Path::new(value.trim()) == paths.samba_include
    });
    if !included {
        bail!(
            "Samba configuration {} must explicitly include {} before HomeKhelper can apply shares",
            paths.samba_main.display(),
            paths.samba_include.display()
        )
    }
    Ok(())
}

pub(crate) fn restore_live_provider_state(
    actions: &dyn SystemActions,
    paths: &HelperPaths,
    samba_changed: bool,
    nfs_changed: bool,
    webdav_managed: bool,
) -> Result<()> {
    let mut failures = Vec::new();
    if samba_changed && let Err(error) = actions.reload_samba() {
        failures.push(format!("reload restored Samba configuration: {error:#}"));
    }
    if nfs_changed && let Err(error) = actions.reload_nfs() {
        failures.push(format!("reload restored NFS configuration: {error:#}"));
    }
    if webdav_managed {
        // The sidecar implementation must treat a missing/empty config as a stop request. This
        // makes deleting the final WebDAV share fail closed instead of leaving it serving stale
        // authorization settings.
        if let Err(error) = actions.manage_webdav(&paths.webdav_config) {
            failures.push(format!(
                "reconcile restored WebDAV configuration: {error:#}"
            ));
        }
    }
    if failures.is_empty() {
        Ok(())
    } else {
        bail!("provider restore failures: {}", failures.join("; "))
    }
}

pub(crate) fn normalize_share(
    share: &ShareDefinition,
    paths: &HelperPaths,
) -> Result<ShareDefinition> {
    const MAX_ALLOWED_CLIENTS: usize = 64;
    const MAX_SMB_USERS: usize = 64;
    if !portable_identifier(&share.id) {
        bail!("share id must be a portable identifier")
    }
    if share.name.trim().is_empty()
        || share.name.len() > 80
        || share.name.contains(['\n', '\r', '[', ']', '"'])
    {
        bail!("share name contains unsafe characters")
    }
    if !share.path.is_absolute()
        || share
            .path
            .components()
            .any(|component| matches!(component, Component::ParentDir | Component::Prefix(_)))
    {
        bail!("share path must be an absolute normalized managed path")
    }
    if share.allowed_clients.len() > MAX_ALLOWED_CLIENTS {
        bail!("share has too many allowed clients")
    }
    if share.allowed_users.len() > MAX_SMB_USERS
        || (!matches!(share.provider, ShareProvider::Smb) && !share.allowed_users.is_empty())
    {
        bail!("share has invalid Samba account restrictions")
    }
    let mut users = BTreeSet::new();
    for user in &share.allowed_users {
        if !samba_username(user) || !users.insert(user) {
            bail!("share has an invalid or duplicate Samba username")
        }
    }
    for client in &share.allowed_clients {
        validate_client(&share.provider, client)?;
    }
    if matches!(share.provider, ShareProvider::Nfs) && share.allowed_clients.is_empty() {
        bail!("NFS shares require at least one explicit client")
    }
    let root =
        fs::canonicalize(&paths.managed_share_root).context("canonicalize managed share root")?;
    let path = fs::canonicalize(&share.path).context("canonicalize share path")?;
    if !path.starts_with(&root) || !path.is_dir() {
        bail!("share path must be a directory inside the managed share root")
    }
    let mut normalized = share.clone();
    normalized.path = path;
    Ok(normalized)
}

pub(crate) fn portable_identifier(value: &str) -> bool {
    !value.is_empty()
        && value.len() <= 96
        && value
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'.' | b'_' | b'-'))
}

pub(crate) fn samba_username(value: &str) -> bool {
    !value.is_empty()
        && value.len() <= 64
        && value != "root"
        && value
            .as_bytes()
            .first()
            .is_some_and(|byte| byte.is_ascii_alphanumeric() || *byte == b'_')
        && value
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'.' | b'_' | b'-'))
}

pub(crate) fn validate_client(provider: &ShareProvider, value: &str) -> Result<()> {
    if value.is_empty()
        || value.len() > 253
        || !value
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'.' | b':' | b'/' | b'-'))
    {
        bail!("share client is not a safe hostname or CIDR")
    }
    if matches!(provider, ShareProvider::Nfs) {
        if matches!(value, "*" | "0.0.0.0/0" | "::/0") {
            bail!("broad NFS exports are refused by default")
        }
        if !nfs_client(value) {
            bail!("NFS clients must be a valid IP address, CIDR, or hostname")
        }
    }
    if matches!(provider, ShareProvider::Webdav) && !ip_or_cidr(value) {
        bail!("WebDAV clients must be IP addresses or CIDRs")
    }
    Ok(())
}

pub(crate) fn nfs_client(value: &str) -> bool {
    // NFS exports accepts either a host address/CIDR or a DNS hostname. The previous character
    // allowlist admitted syntactically broken networks such as `192.0.2.0/999`; exportfs then
    // failed only after the helper had replaced the generated exports file. Parse anything that
    // looks numeric or IPv6 as an IP/CIDR, and validate DNS labels separately.
    let looks_like_ip = value.contains(':')
        || value.contains('/')
        || value
            .bytes()
            .all(|byte| byte.is_ascii_digit() || byte == b'.');
    if looks_like_ip {
        return ip_or_cidr(value);
    }

    let hostname = value.strip_suffix('.').unwrap_or(value);
    !hostname.is_empty()
        && hostname.len() <= 253
        && hostname.split('.').all(|label| {
            !label.is_empty()
                && label.len() <= 63
                && label.as_bytes()[0].is_ascii_alphanumeric()
                && label.as_bytes()[label.len() - 1].is_ascii_alphanumeric()
                && label
                    .bytes()
                    .all(|byte| byte.is_ascii_alphanumeric() || byte == b'-')
        })
}

pub(crate) fn ip_or_cidr(value: &str) -> bool {
    let (address, prefix) = value
        .split_once('/')
        .map_or((value, None), |(address, prefix)| (address, Some(prefix)));
    let Ok(address) = address.parse::<IpAddr>() else {
        return false;
    };
    match prefix {
        None => true,
        Some(prefix) => prefix
            .parse::<u8>()
            .is_ok_and(|prefix| prefix <= if address.is_ipv4() { 32 } else { 128 }),
    }
}

pub(crate) fn render_samba(shares: &[&ShareDefinition]) -> String {
    shares
        .iter()
        .map(|share| {
            let allowed_clients = if share.allowed_clients.is_empty() {
                String::new()
            } else {
                format!("  hosts allow = {}\n", share.allowed_clients.join(" "))
            };
            let allowed_users = if share.allowed_users.is_empty() {
                String::new()
            } else {
                format!("  valid users = {}\n", share.allowed_users.join(" "))
            };
            format!(
                "[{}]\n  path = {}\n  read only = {}\n  browseable = yes\n{allowed_clients}{allowed_users}",
                share.name,
                share.path.display(),
                if share.read_only { "yes" } else { "no" }
            )
        })
        .collect()
}

pub(crate) fn render_nfs(shares: &[&ShareDefinition]) -> String {
    shares
        .iter()
        .map(|share| {
            let options = if share.read_only {
                "ro,sync"
            } else {
                "rw,sync"
            };
            let clients = share
                .allowed_clients
                .iter()
                .map(|client| format!(" {client}({options})"))
                .collect::<String>();
            format!("{}{}\n", share.path.display(), clients)
        })
        .collect()
}

pub(crate) fn temporary_path(target: &Path) -> Result<PathBuf> {
    let parent = target
        .parent()
        .context("configuration path has no parent")?;
    Ok(parent.join(format!(
        ".{}.{}.validate",
        target
            .file_name()
            .context("configuration filename")?
            .to_string_lossy(),
        Uuid::new_v4(),
    )))
}

pub(crate) fn write_file_atomic(target: &Path, content: &[u8]) -> Result<()> {
    reject_symlink(target)?;
    let parent = target
        .parent()
        .context("configuration path has no parent")?;
    fs::create_dir_all(parent)?;
    let temporary = parent.join(format!(
        ".{}.{}.tmp",
        target
            .file_name()
            .context("configuration filename")?
            .to_string_lossy(),
        Uuid::new_v4(),
    ));
    let result = (|| -> Result<()> {
        let mut file = fs::OpenOptions::new()
            .write(true)
            .create_new(true)
            .open(&temporary)?;
        file.write_all(content)?;
        file.sync_all()?;
        fs::rename(&temporary, target)?;
        sync_directory(parent)?;
        Ok(())
    })();
    if result.is_err() {
        let _ = fs::remove_file(&temporary);
    }
    result
}

pub(crate) fn file_needs_update(file: &RenderedFile) -> Result<bool> {
    reject_symlink(&file.target)?;
    match fs::read(&file.target) {
        Ok(current) => Ok(current != file.content.as_bytes()),
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => Ok(true),
        Err(error) => Err(error.into()),
    }
}

pub(crate) fn reject_symlink(path: &Path) -> Result<()> {
    match fs::symlink_metadata(path) {
        Ok(metadata) if metadata.file_type().is_symlink() => {
            bail!("privileged configuration target must not be a symbolic link")
        }
        Ok(metadata) if !metadata.is_file() => {
            bail!("privileged configuration target must be a regular file")
        }
        Ok(_) => Ok(()),
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => Ok(()),
        Err(error) => Err(error.into()),
    }
}

pub(crate) fn sync_directory(path: &Path) -> Result<()> {
    #[cfg(unix)]
    {
        fs::File::open(path)?.sync_all()?;
    }
    #[cfg(not(unix))]
    {
        let _ = path;
    }
    Ok(())
}

pub(crate) fn backup_file(target: &Path, backup_directory: &Path) -> Result<Option<PathBuf>> {
    reject_symlink(target)?;
    if !target.exists() {
        return Ok(None);
    }
    fs::create_dir_all(backup_directory)?;
    let backup = backup_directory.join(format!(
        "{}.bak",
        target
            .file_name()
            .context("configuration filename")?
            .to_string_lossy()
    ));
    fs::copy(target, &backup)?;
    Ok(Some(backup))
}

pub(crate) fn restore_backups(backups: &[(PathBuf, Option<PathBuf>)]) -> Result<()> {
    let mut failures = Vec::new();
    for (target, backup) in backups {
        let result = match backup {
            Some(backup) => fs::read(backup)
                .with_context(|| format!("read rollback backup for {}", target.display()))
                .and_then(|content| {
                    write_file_atomic(target, &content)
                        .with_context(|| format!("restore configuration {}", target.display()))
                }),
            None => match fs::symlink_metadata(target) {
                Ok(metadata) if metadata.file_type().is_symlink() => Err(anyhow!(
                    "privileged configuration target must not be a symbolic link"
                )),
                Ok(_) => fs::remove_file(target).with_context(|| {
                    format!("remove newly created configuration {}", target.display())
                }),
                Err(error) if error.kind() == std::io::ErrorKind::NotFound => Ok(()),
                Err(error) => Err(error.into()),
            },
        };
        if let Err(error) = result {
            failures.push(format!("{}: {error:#}", target.display()));
        }
    }
    if failures.is_empty() {
        Ok(())
    } else {
        bail!(
            "could not restore all configuration backups: {}",
            failures.join("; ")
        )
    }
}
