use anyhow::{Context, Result, bail};
use serde::{Deserialize, Serialize};
use std::{
    fs,
    path::{Component, Path, PathBuf},
};

/// The only share transports understood by the privileged helper. It deliberately
/// does not offer arbitrary command execution or arbitrary file writes.
#[derive(Clone, Debug, Deserialize, Serialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum ShareProvider {
    Smb,
    Nfs,
    Webdav,
}

#[derive(Clone, Debug, Deserialize, Serialize, PartialEq, Eq)]
pub struct ShareDefinition {
    pub id: String,
    pub name: String,
    pub path: PathBuf,
    pub provider: ShareProvider,
    pub read_only: bool,
    #[serde(default)]
    pub allowed_clients: Vec<String>,
}

#[derive(Clone, Debug, Deserialize, Serialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum PrivilegedRequest {
    ApplyShares { shares: Vec<ShareDefinition> },
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct RenderedFile {
    pub target: PathBuf,
    pub content: String,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ApplyPlan {
    pub files: Vec<RenderedFile>,
    pub reload_samba: bool,
    pub reload_nfs: bool,
    pub manage_webdav: bool,
}

#[derive(Clone, Debug)]
pub struct HelperPaths {
    pub samba_include: PathBuf,
    pub nfs_exports: PathBuf,
    pub webdav_config: PathBuf,
    pub backup_directory: PathBuf,
}

impl Default for HelperPaths {
    fn default() -> Self {
        Self {
            samba_include: PathBuf::from("/etc/samba/smb.conf.d/homekhelper.conf"),
            nfs_exports: PathBuf::from("/etc/exports.d/homekhelper.exports"),
            webdav_config: PathBuf::from("/etc/homekhelper/webdav.json"),
            backup_directory: PathBuf::from("/var/lib/homekhelper/privileged-backups"),
        }
    }
}

/// The helper's narrow system boundary. Production implementations may only perform
/// these named actions after a typed share configuration has been rendered and written.
pub trait SystemActions {
    fn validate_samba(&self, configuration: &Path) -> Result<()>;
    fn reload_samba(&self) -> Result<()>;
    fn reload_nfs(&self) -> Result<()>;
    fn manage_webdav(&self, configuration: &Path) -> Result<()>;
}

pub fn plan(request: &PrivilegedRequest, paths: &HelperPaths) -> Result<ApplyPlan> {
    let PrivilegedRequest::ApplyShares { shares } = request;
    for share in shares {
        validate_share(share)?;
    }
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
    Ok(ApplyPlan {
        files: vec![
            RenderedFile {
                target: paths.samba_include.clone(),
                content: render_samba(&smb),
            },
            RenderedFile {
                target: paths.nfs_exports.clone(),
                content: render_nfs(&nfs),
            },
            RenderedFile {
                target: paths.webdav_config.clone(),
                content: serde_json::to_string_pretty(&webdav)?,
            },
        ],
        reload_samba: !smb.is_empty(),
        reload_nfs: !nfs.is_empty(),
        manage_webdav: !webdav.is_empty(),
    })
}

/// Apply one fully validated plan. Existing files are copied to the helper-owned backup
/// directory before replacement. Any service action failure restores all written files.
pub fn apply(
    request: &PrivilegedRequest,
    paths: &HelperPaths,
    actions: &dyn SystemActions,
) -> Result<()> {
    let plan = plan(request, paths)?;
    let samba = plan
        .files
        .iter()
        .find(|file| file.target == paths.samba_include)
        .context("missing Samba configuration")?;
    if plan.reload_samba {
        let temporary = temporary_path(&samba.target)?;
        write_file_atomic(&temporary, samba.content.as_bytes())?;
        let validation = actions.validate_samba(&temporary);
        let _ = fs::remove_file(&temporary);
        validation?;
    }

    let mut backups = Vec::new();
    for file in &plan.files {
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
        if plan.reload_samba {
            actions.reload_samba()?;
        }
        if plan.reload_nfs {
            actions.reload_nfs()?;
        }
        if plan.manage_webdav {
            let webdav = plan
                .files
                .iter()
                .find(|file| file.target == paths.webdav_config)
                .context("missing WebDAV configuration")?;
            actions.manage_webdav(&webdav.target)?;
        }
        Ok(())
    })();
    if result.is_err() {
        restore_backups(&backups)?;
    }
    result
}

fn validate_share(share: &ShareDefinition) -> Result<()> {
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
    for client in &share.allowed_clients {
        validate_client(&share.provider, client)?;
    }
    Ok(())
}

fn portable_identifier(value: &str) -> bool {
    !value.is_empty()
        && value.len() <= 96
        && value
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'.' | b'_' | b'-'))
}

fn validate_client(provider: &ShareProvider, value: &str) -> Result<()> {
    if value.is_empty()
        || value.len() > 253
        || !value
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'.' | b':' | b'/' | b'-'))
    {
        bail!("share client is not a safe hostname or CIDR")
    }
    if matches!(provider, ShareProvider::Nfs) && matches!(value, "*" | "0.0.0.0/0" | "::/0") {
        bail!("broad NFS exports are refused by default")
    }
    Ok(())
}

fn render_samba(shares: &[&ShareDefinition]) -> String {
    shares
        .iter()
        .map(|share| {
            format!(
                "[{}]\n  path = {}\n  read only = {}\n  browseable = yes\n",
                share.name,
                share.path.display(),
                if share.read_only { "yes" } else { "no" }
            )
        })
        .collect()
}

fn render_nfs(shares: &[&ShareDefinition]) -> String {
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

fn temporary_path(target: &Path) -> Result<PathBuf> {
    let parent = target
        .parent()
        .context("configuration path has no parent")?;
    Ok(parent.join(format!(
        ".{}.validate",
        target
            .file_name()
            .context("configuration filename")?
            .to_string_lossy()
    )))
}

fn write_file_atomic(target: &Path, content: &[u8]) -> Result<()> {
    let parent = target
        .parent()
        .context("configuration path has no parent")?;
    fs::create_dir_all(parent)?;
    let temporary = parent.join(format!(
        ".{}.tmp",
        target
            .file_name()
            .context("configuration filename")?
            .to_string_lossy()
    ));
    fs::write(&temporary, content)?;
    fs::rename(temporary, target)?;
    Ok(())
}

fn backup_file(target: &Path, backup_directory: &Path) -> Result<Option<PathBuf>> {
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

fn restore_backups(backups: &[(PathBuf, Option<PathBuf>)]) -> Result<()> {
    for (target, backup) in backups {
        match backup {
            Some(backup) => {
                fs::copy(backup, target)?;
            }
            None if target.exists() => fs::remove_file(target)?,
            None => {}
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::time::{SystemTime, UNIX_EPOCH};

    fn paths(label: &str) -> HelperPaths {
        let root = std::env::temp_dir().join(format!(
            "homekhelper-privileged-{label}-{}",
            SystemTime::now()
                .duration_since(UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ));
        HelperPaths {
            samba_include: root.join("samba.conf"),
            nfs_exports: root.join("exports"),
            webdav_config: root.join("webdav.json"),
            backup_directory: root.join("backups"),
        }
    }

    fn share(provider: ShareProvider) -> ShareDefinition {
        ShareDefinition {
            id: "family-media".into(),
            name: "Family Media".into(),
            path: PathBuf::from("/srv/homekhelper/family-media"),
            provider,
            read_only: false,
            allowed_clients: vec!["192.168.1.0/24".into()],
        }
    }

    #[test]
    fn rendering_uses_only_typed_share_values() {
        let plan = plan(
            &PrivilegedRequest::ApplyShares {
                shares: vec![share(ShareProvider::Smb), share(ShareProvider::Nfs)],
            },
            &paths("render"),
        )
        .unwrap();
        assert!(plan.files[0].content.contains("[Family Media]"));
        assert!(plan.files[1].content.contains("192.168.1.0/24(rw,sync)"));
    }

    #[test]
    fn helper_revalidates_injection_and_unsafe_nfs_inputs() {
        let mut invalid = share(ShareProvider::Smb);
        invalid.name = "bad]\ninclude = /etc/shadow".into();
        assert!(
            plan(
                &PrivilegedRequest::ApplyShares {
                    shares: vec![invalid]
                },
                &paths("injection")
            )
            .is_err()
        );
        let mut nfs = share(ShareProvider::Nfs);
        nfs.allowed_clients = vec!["0.0.0.0/0".into()];
        assert!(
            plan(
                &PrivilegedRequest::ApplyShares { shares: vec![nfs] },
                &paths("nfs")
            )
            .is_err()
        );
    }
}
