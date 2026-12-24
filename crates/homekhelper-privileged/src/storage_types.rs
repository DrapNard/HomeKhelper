//! Storage types.

use super::*;

/// Managed APFS mutations identify workload volumes by opaque UUID, never by a caller-selected
/// disk path. Containers must be enrolled in a root-owned registry before creation is allowed.
#[derive(Clone, Debug, Deserialize, Serialize, PartialEq, Eq)]
#[serde(tag = "action", rename_all = "snake_case", deny_unknown_fields)]
pub enum ApfsVolumeCommand {
    Create {
        id: Uuid,
        container: Uuid,
        quota_bytes: u64,
        reserve_bytes: u64,
    },
    Mount {
        id: Uuid,
    },
    Unmount {
        id: Uuid,
    },
    Delete {
        id: Uuid,
        confirmation: String,
    },
}

impl ApfsVolumeCommand {
    pub fn id(&self) -> Uuid {
        match self {
            Self::Create { id, .. }
            | Self::Mount { id }
            | Self::Unmount { id }
            | Self::Delete { id, .. } => *id,
        }
    }

    pub fn validate(&self) -> Result<()> {
        if self.id().is_nil() {
            bail!("APFS workload identifier cannot be nil")
        }
        match self {
            Self::Create {
                container,
                quota_bytes,
                reserve_bytes,
                ..
            } => {
                if container.is_nil() || *quota_bytes < 1024 * 1024 || reserve_bytes > quota_bytes {
                    bail!("APFS container, quota, or reserve is invalid")
                }
            }
            Self::Delete { id, confirmation } if confirmation != &format!("delete-apfs:{id}") => {
                bail!("APFS deletion confirmation does not match the workload")
            }
            _ => {}
        }
        Ok(())
    }
}

#[derive(Clone, Debug, Deserialize, Serialize, PartialEq, Eq)]
pub struct ManagedApfsVolume {
    pub id: Uuid,
    pub volume_uuid: Uuid,
    pub container_uuid: Uuid,
    pub mount_path: PathBuf,
    pub quota_bytes: u64,
    pub reserve_bytes: u64,
}

#[derive(Clone, Debug, Deserialize, Serialize, PartialEq, Eq)]
pub struct HostFilesystemEntry {
    pub name: String,
    pub path: PathBuf,
    pub kind: HostFilesystemEntryKind,
}

/// Build a ZIP archive from paths relative to one ACL-authorized host directory. Paths remain
/// relative across the helper boundary so the helper can pin the root directory descriptor and
/// reject traversal and symlinks while walking the tree.
#[derive(Clone, Debug, Deserialize, Serialize, PartialEq, Eq)]
pub struct HostFilesystemArchiveRequest {
    pub root: PathBuf,
    pub entries: Vec<PathBuf>,
    pub destination: PathBuf,
}

impl HostFilesystemArchiveRequest {
    pub fn validate(&self) -> Result<()> {
        validate_host_directory_path(&self.root)?;
        if self.entries.is_empty() || self.entries.len() > MAX_HOST_ARCHIVE_INPUTS {
            bail!("host archive requires between 1 and {MAX_HOST_ARCHIVE_INPUTS} input paths")
        }
        validate_host_archive_relative_path(&self.destination)?;
        let mut unique = BTreeSet::new();
        for entry in &self.entries {
            validate_host_archive_relative_path(entry)?;
            if !unique.insert(entry) {
                bail!("host archive input paths must be unique")
            }
        }
        Ok(())
    }
}

pub const MAX_HOST_ARCHIVE_INPUTS: usize = 32;
pub const MAX_HOST_ARCHIVE_ENTRIES: usize = 64;
pub const MAX_HOST_ARCHIVE_BYTES: u64 = 64 * 1024 * 1024;

pub(crate) fn validate_host_archive_relative_path(path: &Path) -> Result<()> {
    if path.as_os_str().is_empty() || path.is_absolute() {
        bail!("host archive paths must be non-empty relative paths")
    }
    let components = path.components().collect::<Vec<_>>();
    if components.is_empty()
        || components.len() > 64
        || components.iter().any(|component| {
            !matches!(component, Component::Normal(name) if name.to_str().is_some_and(|name| {
                !name.is_empty()
                    && !name.contains('\\')
                    && !name.contains(':')
                    && !name.ends_with('.')
                    && !name.ends_with(' ')
                    && !name.chars().any(char::is_control)
            }))
        })
        || path
            .to_str()
            .is_none_or(|value| value.len() > 1024 || value.contains('\0'))
    {
        bail!("host archive path is invalid")
    }
    Ok(())
}

#[derive(Clone, Debug, Deserialize, Serialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum HostFilesystemEntryKind {
    Directory,
    File,
    Symlink,
    Other,
}
