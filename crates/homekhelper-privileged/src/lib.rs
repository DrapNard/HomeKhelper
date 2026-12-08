use anyhow::{Context, Result, anyhow, bail};
use base64::{Engine as _, engine::general_purpose::STANDARD as BASE64};
use serde::{Deserialize, Serialize};
use std::{
    collections::{BTreeMap, BTreeSet},
    fmt, fs,
    io::{Read, Write},
    net::IpAddr,
    path::{Component, Path, PathBuf},
    time::Duration,
};
use uuid::Uuid;

pub mod apfs;
#[cfg(any(target_os = "linux", target_os = "macos"))]
pub mod hostfs;
pub mod podman_runtime;

/// One helper request is intentionally small: it contains typed share definitions, never file
/// contents or arbitrary commands.
pub const MAX_REQUEST_BYTES: u64 = 1024 * 1024;
const MAX_RESPONSE_MESSAGE_BYTES: usize = 4 * 1024;
/// Maximum plaintext accepted by the narrow TPM credential bridge. Base64 encoding keeps the
/// request and response comfortably within the existing 1 MiB socket framing limit.
pub const MAX_TPM_CREDENTIAL_BYTES: usize = 128 * 1024;
pub const MAX_TPM_CIPHERTEXT_BYTES: usize = 256 * 1024;
pub const MAX_CONTAINER_OUTPUT_BYTES: usize = 256 * 1024;
pub const MAX_CONTAINER_ENVIRONMENT_VARIABLES: usize = 32;
pub const MAX_CONTAINER_ENVIRONMENT_BYTES: usize = 256 * 1024;
pub const MAX_CONTAINER_COMMAND_ARGUMENTS: usize = 64;
pub const MAX_CONTAINER_COMMAND_ARGUMENT_BYTES: usize = 4096;
pub const MAX_CONTAINER_COMMAND_BYTES: usize = 16 * 1024;
/// Bounded runtime for explicit recursive Btrfs recompression of one managed app volume.
pub const MANAGED_VOLUME_RECOMPRESS_TIMEOUT_SECS: u64 = 6 * 60 * 60;
/// Host directory listings are deliberately bounded so a privileged request cannot turn into an
/// unbounded memory transfer through the daemon.
pub const MAX_HOST_DIRECTORY_ENTRIES: usize = 512;
pub const MAX_HOST_TEXT_WRITE_BYTES: usize = 512 * 1024;
/// Maximum UTF-8 file returned by the privileged host filesystem reader. The 128 KiB content
/// limit leaves room for worst-case JSON escaping inside the helper's 1 MiB response frame.
pub const MAX_HOST_TEXT_READ_BYTES: usize = 128 * 1024;
/// Maximum time the privileged helper waits for one reviewed OpenVSCode runtime command.
pub const OPENVSCODE_HELPER_ACTION_TIMEOUT: Duration = Duration::from_secs(120);
/// The daemon's typed socket deadline exceeds the helper command deadline so it can receive a
/// bounded failure response and perform workspace cleanup after a slow runtime operation.
pub const OPENVSCODE_HELPER_RPC_TIMEOUT: Duration = Duration::from_secs(10 * 60);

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

fn validate_host_archive_relative_path(path: &Path) -> Result<()> {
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

/// The only share transports understood by the privileged helper. It deliberately
/// does not offer arbitrary command execution or arbitrary file writes.
#[derive(Clone, Debug, Deserialize, Serialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum ShareProvider {
    Smb,
    Nfs,
    Webdav,
}

/// The only lifecycle actions a container runtime plugin may request.  This is deliberately not
/// an argv-shaped API: the privileged helper never accepts arbitrary Docker subcommands.
#[derive(Clone, Debug, Deserialize, Serialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum ContainerAction {
    List,
    /// List local OCI images without inspecting unrelated runtime metadata.
    ImageList,
    /// Remove one unused image by full immutable runtime ID after exact confirmation.
    ImageRemove,
    /// List runtime networks without returning their potentially large inspection metadata.
    NetworkList,
    /// Pull one immutable OCI image reference. Tags and arbitrary runtime arguments are refused.
    PullImage,
    /// Create from an image already present locally.
    Create,
    /// Read a bounded recent log tail for one container.
    Logs,
    /// Return only the bounded lifecycle, health, and exit fields used by Compose conditions.
    Inspect,
    /// Read one bounded, one-shot CPU and memory sample for a container.
    Stats,
    /// Create one isolated, named container network.
    NetworkCreate,
    /// Remove one isolated, named container network.
    NetworkRemove,
    /// Attach one existing container to one existing, named runtime network.
    NetworkConnect,
    /// Detach one container from one existing, named runtime network.
    NetworkDisconnect,
    Start,
    Stop,
    Restart,
    Remove,
    /// Rename one container between transaction IDs without recreating its writable layer.
    Rename,
    /// Permanently delete helper-managed data after the workload has been removed. This is
    /// deliberately separate from `remove`: deleting a runtime workload must not silently
    /// delete its data volumes.
    PurgeManagedVolumes,
    /// Change the per-subvolume Btrfs compression policy of one *retained* managed volume.
    /// This is separate from container creation so an administrator can tune data before a
    /// workload is recreated. The helper refuses it while the named workload still exists.
    SetManagedVolumeCompression,
    /// Change the Btrfs policy and recompress existing extents of one retained managed volume.
    /// This can break reflink sharing, so it requires its own exact administrator confirmation.
    RecompressManagedVolume,
}

/// Maximum time the privileged helper allows each typed container runtime command to run.
/// Keep client IPC deadlines derived from this policy so a helper cannot continue a pull or
/// lifecycle command after Docker/Podman has already reported a client-side timeout.
pub fn container_action_timeout(action: &ContainerAction) -> Duration {
    match action {
        ContainerAction::PullImage => Duration::from_secs(30 * 60),
        ContainerAction::RecompressManagedVolume => {
            Duration::from_secs(MANAGED_VOLUME_RECOMPRESS_TIMEOUT_SECS)
        }
        ContainerAction::Create => Duration::from_secs(5 * 60),
        ContainerAction::Start | ContainerAction::Stop | ContainerAction::Restart => {
            Duration::from_secs(150)
        }
        ContainerAction::Inspect => Duration::from_secs(30),
        ContainerAction::Stats => Duration::from_secs(30),
        ContainerAction::Remove
        | ContainerAction::Rename
        | ContainerAction::NetworkCreate
        | ContainerAction::NetworkRemove
        | ContainerAction::NetworkConnect
        | ContainerAction::NetworkDisconnect => Duration::from_secs(120),
        ContainerAction::ImageRemove => Duration::from_secs(120),
        ContainerAction::List
        | ContainerAction::ImageList
        | ContainerAction::NetworkList
        | ContainerAction::Logs => Duration::from_secs(30),
        ContainerAction::PurgeManagedVolumes | ContainerAction::SetManagedVolumeCompression => {
            Duration::from_secs(120)
        }
    }
}

/// Client socket deadline includes a fixed grace period for helper response serialization and
/// Unix socket scheduling after the runtime command has completed.
pub fn container_client_timeout(action: &ContainerAction) -> Duration {
    container_action_timeout(action) + Duration::from_secs(30)
}

/// Editor lifecycle operations are separate from generic workload creation so they can carry a
/// fixed, helper-enforced isolation profile instead of caller-selected container options.
#[derive(Clone, Debug, Deserialize, Serialize, PartialEq, Eq)]
#[serde(tag = "action", rename_all = "snake_case", deny_unknown_fields)]
pub enum OpenVsCodeAction {
    Create { id: Uuid, image: String },
    Stop { id: Uuid },
    Remove { id: Uuid },
}

/// The only upstream address the unprivileged daemon may use for one editor session. The helper
/// resolves this from the exact helper-owned container and its exact private bridge network.
#[derive(Clone, Debug, Deserialize, Serialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct OpenVsCodeEndpoint {
    pub container_id: String,
    pub address: std::net::SocketAddr,
}

/// Reject endpoints that could turn the editor gateway into a general network proxy. The
/// container is addressed only inside a private IPv4 bridge, on its fixed editor port.
pub fn validate_openvscode_endpoint(endpoint: &OpenVsCodeEndpoint, id: Uuid) -> Result<()> {
    let expected_container = format!("hk-openvscode-{id}");
    if endpoint.container_id != expected_container || endpoint.address.port() != 3000 {
        bail!("OpenVSCode endpoint does not match the requested session")
    }
    let std::net::IpAddr::V4(address) = endpoint.address.ip() else {
        bail!("OpenVSCode endpoint must use a private IPv4 address")
    };
    let octets = address.octets();
    let private = octets[0] == 10
        || (octets[0] == 172 && (16..=31).contains(&octets[1]))
        || (octets[0] == 192 && octets[1] == 168);
    if !private || address.is_unspecified() || address.is_loopback() || address.is_multicast() {
        bail!("OpenVSCode endpoint is outside the private container network")
    }
    Ok(())
}

impl OpenVsCodeAction {
    pub fn id(&self) -> Uuid {
        match self {
            Self::Create { id, .. } | Self::Stop { id } | Self::Remove { id } => *id,
        }
    }
}

/// Requests an integrity-checked Btrfs copy of one stopped workload volume. The source stays
/// intact; callers can switch the workload to `target_root` and verify it before separately
/// retiring the old copy.
#[derive(Clone, Debug, Deserialize, Serialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct ManagedVolumeCopy {
    pub runtime: ContainerRuntime,
    pub container: String,
    /// Compose stack identity for a volume in the shared-volume namespace.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub shared_scope: Option<String>,
    /// Optional stopped runtime name that currently holds the source bind mount. During an app
    /// replacement this is the renamed rollback container; it must remain stopped for the full
    /// copy operation and is serialized with starts through the privileged helper.
    #[serde(default)]
    pub stopped_container: Option<String>,
    pub volume: String,
    pub source_root: String,
    pub target_root: String,
    #[serde(default)]
    pub compression: Option<ContainerVolumeBtrfsCompression>,
    pub confirmation: String,
}

/// Path-free durable receipt for one successfully published managed-volume migration.
/// `source_present` is advisory availability only; destructive operations recheck both roots,
/// current mounts, and the target UUID in the helper.
#[derive(Clone, Debug, Deserialize, Serialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct ManagedVolumeCopyReceiptSummary {
    pub container: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub shared_scope: Option<String>,
    pub volume: String,
    pub source_root: String,
    pub target_root: String,
    pub target_subvolume_uuid: String,
    pub destination_verified: bool,
    pub source_present: bool,
}

/// Remove only the destination produced by one successful managed-volume copy. The Btrfs
/// subvolume UUID is the receipt, so a later/pre-existing destination cannot be mistaken for the
/// transaction's target.
#[derive(Clone, Debug, Deserialize, Serialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct ManagedVolumeCopyRollback {
    pub runtime: ContainerRuntime,
    pub container: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub shared_scope: Option<String>,
    pub volume: String,
    pub source_root: String,
    pub target_root: String,
    pub target_subvolume_uuid: String,
    pub confirmation: String,
}

/// Retire the original managed Btrfs volume after a copied destination has been selected and
/// verified against the UUID receipt returned by the copy operation. The helper requires both
/// roots and the exact volume identity; it never accepts a host path or deletes the destination.
#[derive(Clone, Debug, Deserialize, Serialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct ManagedVolumeRetirement {
    pub runtime: ContainerRuntime,
    pub container: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub shared_scope: Option<String>,
    pub volume: String,
    pub source_root: String,
    pub target_root: String,
    pub target_subvolume_uuid: String,
    pub confirmation: String,
}

/// One exact registered app volume whose data is read through a temporary Btrfs snapshot.
/// The request has no filesystem path; the helper derives it from the root registry.
#[derive(Clone, Debug, Deserialize, Serialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct ManagedBackupVolumeSource {
    pub storage_root_id: String,
    /// Stable Compose stack identity for a shared named volume. When present, `app_id` must
    /// equal this stack ID and the helper resolves the volume under its shared-volume namespace.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub shared_scope: Option<String>,
    pub app_id: String,
    pub volume_id: String,
    /// When present, gracefully stop this exact runtime workload during snapshot creation and
    /// restore its previous running state before returning. `None` keeps legacy crash-consistent
    /// snapshot behavior.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub quiesce_runtime: Option<ContainerRuntime>,
}

/// Fixed data/files tree selector for a Btrfs snapshot of `/var/lib/homekhelper`.
/// The protocol intentionally has no path field, so untrusted callers cannot select other
/// host directories or snapshot arbitrary subtrees.
#[derive(Clone, Copy, Debug, Deserialize, Serialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum ManagedTreeBackupRoot {
    Data,
    Files,
}

/// Exact target for a direct restore. The storage root and volume identities are resolved from
/// the helper's registry; no filesystem path crosses the protocol.
#[derive(Clone, Debug, Deserialize, Serialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct ManagedBackupVolumeRestore {
    pub runtime: ContainerRuntime,
    pub storage_root_id: String,
    pub container: String,
    pub volume: String,
    /// Set for a shared Compose volume; must equal `container` (the stable stack scope).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub shared_scope: Option<String>,
}

/// Safe, path-free consumer status exposed to the unprivileged daemon for ACL filtering.
#[derive(Clone, Debug, Deserialize, Serialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct ManagedBackupVolumeRestoreConsumer {
    pub runtime: ContainerRuntime,
    pub container_id: String,
    pub container_name: String,
    pub was_running: bool,
    pub state: String,
}

#[derive(Clone, Debug, Deserialize, Serialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct ManagedBackupVolumeRestoreSummary {
    pub restore_id: String,
    pub target: ManagedBackupVolumeRestore,
    pub state: String,
    pub consumers: Vec<ManagedBackupVolumeRestoreConsumer>,
}

/// Helper-issued writable staging lease. The path is helper-derived and exists only for the
/// lifetime of this transaction.
#[derive(Clone, Debug, Deserialize, Serialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct ManagedBackupVolumeRestoreLease {
    pub restore_id: String,
    pub staging_path: PathBuf,
}

/// Root-owned lease handle for one helper-created read-only app-volume snapshot.
#[derive(Clone, Debug, Deserialize, Serialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct ManagedBackupSnapshotLease {
    pub lease_id: String,
    pub snapshot_path: std::path::PathBuf,
}

/// Administrative, path-free view of a helper-owned backup snapshot lease.
#[derive(Clone, Debug, Deserialize, Serialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct ManagedBackupSnapshotLeaseSummary {
    pub lease_id: String,
    pub source: ManagedBackupVolumeSource,
    pub created_at_unix_seconds: u64,
}

/// Path-free inventory record for an immutable Btrfs backup snapshot whose lease journal entry
/// was not committed before a helper crash.
#[derive(Clone, Debug, Deserialize, Serialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct ManagedBackupSnapshotOrphanSummary {
    pub lease_id: String,
    pub storage_root_id: String,
    pub changed_at_unix_seconds: u64,
}

/// Explicit cleanup request for a stale snapshot lease. Normal backup completion uses the
/// idempotent release request; this separate request is reserved for operator recovery.
#[derive(Clone, Debug, Deserialize, Serialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct ManagedBackupSnapshotCleanup {
    pub lease_id: String,
    /// Required only to recover a read-only snapshot whose lease record was lost before commit.
    #[serde(default)]
    pub storage_root_id: Option<String>,
    pub confirmation: String,
}

/// Removes only UUID-named, helper-owned Btrfs receive/snapshot staging left by an interrupted
/// volume copy. Final app volumes and source data are never targets of this recovery request.
#[derive(Clone, Debug, Deserialize, Serialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct ManagedVolumeCopyRecovery {
    pub runtime: ContainerRuntime,
    pub container: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub shared_scope: Option<String>,
    pub source_root: String,
    pub target_root: String,
    pub confirmation: String,
}

/// Explicitly selects one reviewed container runtime. The default preserves compatibility with
/// version-one daemon requests that predate the field, while the helper still owns the command
/// path and exact argv for each runtime.
#[derive(Clone, Debug, Default, Deserialize, Serialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum ContainerRuntime {
    #[default]
    Docker,
    Podman,
}

/// Expected coarse runtime state captured during a Compose compare-and-swap plan.
#[derive(Clone, Copy, Debug, Deserialize, Serialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum ContainerRuntimeState {
    Running,
    Stopped,
}

/// One transient environment variable supplied from SecretStore for a single container create.
/// Debug output deliberately redacts the value because this type crosses a privileged boundary.
#[derive(Clone, Deserialize, Serialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct ContainerEnvironment {
    pub name: String,
    pub value: String,
}

/// One bounded text file created inside a HomeKhelper-managed volume while its container is
/// provisioned. This exists for services such as Headscale whose documented startup contract
/// requires a configuration file. Callers cannot choose a host path or directory traversal.
#[derive(Clone, Deserialize, Serialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct ContainerSeedFile {
    pub volume_name: String,
    pub filename: String,
    pub contents: String,
}

/// A bounded in-container scratch mount. Only a tiny fixed allowlist is accepted and the helper
/// always supplies `rw,noexec,nosuid,nodev` plus the size/mode itself.
#[derive(Clone, Debug, Deserialize, Serialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct ContainerTmpfs {
    pub mount_path: String,
    pub size_mib: u8,
}

impl fmt::Debug for ContainerSeedFile {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("ContainerSeedFile")
            .field("volume_name", &self.volume_name)
            .field("filename", &self.filename)
            .field("contents", &"[REDACTED]")
            .finish()
    }
}

pub const MAX_CONTAINER_SEED_FILES: usize = 8;
pub const MAX_CONTAINER_SEED_FILE_BYTES: usize = 64 * 1024;
pub const MAX_CONTAINER_SEED_BYTES: usize = 128 * 1024;

impl fmt::Debug for ContainerEnvironment {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("ContainerEnvironment")
            .field("name", &self.name)
            .field("value", &"[REDACTED]")
            .finish()
    }
}

impl Drop for ContainerEnvironment {
    fn drop(&mut self) {
        zeroize::Zeroize::zeroize(&mut self.value);
    }
}

/// The helper recognizes only these two host-power transitions. It intentionally has no generic
/// systemctl, command, sleep, or suspend escape hatch.
#[derive(Clone, Debug, Deserialize, Serialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum PowerAction {
    Poweroff,
    Reboot,
}

/// A reviewed capability-oriented package bundle. Callers cannot pass arbitrary package names
/// or command-line arguments across the privileged boundary.
#[derive(Clone, Copy, Debug, Deserialize, Serialize, PartialEq, Eq, PartialOrd, Ord)]
#[serde(rename_all = "snake_case")]
pub enum SystemPackageSet {
    Docker,
    Podman,
    Wireguard,
    Openvpn,
    Tailscale,
    Headscale,
    Dnsmasq,
    Unbound,
    Samba,
    NfsServer,
    Btrfs,
    Luks,
}

impl SystemPackageSet {
    pub fn id(self) -> &'static str {
        match self {
            Self::Docker => "docker",
            Self::Podman => "podman",
            Self::Wireguard => "wireguard",
            Self::Openvpn => "openvpn",
            Self::Tailscale => "tailscale",
            Self::Headscale => "headscale",
            Self::Dnsmasq => "dnsmasq",
            Self::Unbound => "unbound",
            Self::Samba => "samba",
            Self::NfsServer => "nfs_server",
            Self::Btrfs => "btrfs",
            Self::Luks => "luks",
        }
    }

    /// Debian archive package names. This mapping is compiled into the helper and is never
    /// supplied by the unprivileged daemon or a browser.
    pub fn debian_packages(self) -> &'static [&'static str] {
        match self {
            Self::Docker => &["docker.io", "docker-compose"],
            Self::Podman => &["podman", "uidmap", "slirp4netns", "fuse-overlayfs"],
            Self::Wireguard => &["wireguard-tools"],
            Self::Openvpn => &["openvpn"],
            Self::Tailscale => &["tailscale"],
            Self::Headscale => &["headscale"],
            Self::Dnsmasq => &["dnsmasq"],
            Self::Unbound => &["unbound"],
            Self::Samba => &["samba"],
            Self::NfsServer => &["nfs-kernel-server"],
            Self::Btrfs => &["btrfs-progs"],
            Self::Luks => &["cryptsetup"],
        }
    }
}

#[derive(Clone, Copy, Debug, Deserialize, Serialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum SystemPackageAction {
    Install,
    Remove,
}

#[derive(Clone, Debug, Deserialize, Serialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct SystemPackageSetStatus {
    pub id: SystemPackageSet,
    pub installed: Vec<String>,
    pub missing: Vec<String>,
}

#[derive(Clone, Debug, Deserialize, Serialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct SystemPackageInfo {
    pub name: String,
    pub version: Option<String>,
    pub description: String,
    pub installed: bool,
}

#[derive(Clone, Debug, Deserialize, Serialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct SystemPackageLog {
    pub output: String,
    pub finished: bool,
    pub succeeded: Option<bool>,
}

#[derive(Clone, Debug, Deserialize, Serialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct LibvirtFenceGrantClaims {
    pub version: u32,
    pub cluster_id: String,
    pub node_id: String,
    pub authority_epoch: u64,
    pub operation_id: String,
    pub issued_at_unix_seconds: u64,
    pub expires_at_unix_seconds: u64,
}

#[derive(Clone, Debug, Deserialize, Serialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct LibvirtFenceGrantSignature {
    pub key_id: String,
    /// Lowercase or uppercase hexadecimal Ed25519 signature. The public key is never supplied
    /// by the daemon and is resolved from the helper's root-owned trust configuration.
    pub signature_hex: String,
}

#[derive(Clone, Debug, Deserialize, Serialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct SignedLibvirtFenceGrant {
    pub claims: LibvirtFenceGrantClaims,
    pub signatures: Vec<LibvirtFenceGrantSignature>,
}

/// A request to fence a previously provisioned VM through the local libvirt system connection.
/// It contains node identities and a signed, expiring grant only: the daemon cannot select a
/// hypervisor URI, domain name, executable, domain UUID, key, or filesystem path. The privileged
/// helper resolves the exact domain and trusted keys from root-owned configuration.
#[derive(Clone, Debug, Deserialize, Serialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct LibvirtFenceCommand {
    pub cluster_id: String,
    pub node_id: String,
    pub authority_epoch: u64,
    pub operation_id: String,
    pub grant: SignedLibvirtFenceGrant,
}

/// Evidence returned only after libvirt reports the allowlisted domain shut off, reports
/// autostart disabled, and the helper has durably recorded that state.
#[derive(Clone, Debug, Deserialize, Serialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct LibvirtFenceReceipt {
    pub cluster_id: String,
    pub node_id: String,
    pub domain_uuid: String,
    pub authority_epoch: u64,
    pub operation_id: String,
}

/// Local-only check used by the Nodes policy guard. The helper resolves the VM from its
/// root-owned allowlist and denies authority if any durable fence record exists or the VM is not
/// actively running with autostart enabled. It never accepts a libvirt URI or domain identifier.
#[derive(Clone, Debug, Deserialize, Serialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct LibvirtAuthorityCheckCommand {
    pub cluster_id: String,
    pub node_id: String,
    pub authority_epoch: u64,
}

/// Base64 wire representation for transient credential bytes. Debug output is redacted and the
/// in-memory encoding is zeroized when dropped; callers cannot pass filenames or command args.
#[derive(Clone, Deserialize, Serialize, PartialEq, Eq)]
#[serde(transparent)]
pub struct TpmCredentialPayload(String);

impl TpmCredentialPayload {
    pub fn from_bytes(bytes: &[u8]) -> Self {
        Self(BASE64.encode(bytes))
    }

    pub fn decode(&self, max_bytes: usize) -> Result<Vec<u8>> {
        let mut decoded = zeroize::Zeroizing::new(
            BASE64
                .decode(&self.0)
                .context("decode TPM credential payload")?,
        );
        if decoded.len() > max_bytes {
            bail!("TPM credential payload exceeds its size limit")
        }
        Ok(std::mem::take(&mut *decoded))
    }
}

impl fmt::Debug for TpmCredentialPayload {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str("TpmCredentialPayload([REDACTED])")
    }
}

impl Drop for TpmCredentialPayload {
    fn drop(&mut self) {
        use zeroize::Zeroize;
        self.0.zeroize();
    }
}

/// A single device explicitly granted to one container. This is intentionally not a host bind
/// mount: the helper rejects `/dev` itself, traversal, and paths outside the device namespace.
#[derive(Clone, Debug, Deserialize, Serialize, PartialEq, Eq)]
pub struct ContainerDevice {
    pub host_path: PathBuf,
    #[serde(default)]
    pub read_only: bool,
}

/// A single explicit host port mapping. The helper assembles the runtime argument itself; callers
/// never provide raw `--publish` values.
#[derive(Clone, Debug, Deserialize, Serialize, PartialEq, Eq, PartialOrd, Ord)]
pub struct ContainerPort {
    pub host_port: u16,
    pub container_port: u16,
    pub protocol: ContainerPortProtocol,
    /// Defaults to all interfaces for existing app manifests. Optional sidecars can bind only
    /// loopback while waiting for an authenticated reverse-proxy boundary.
    #[serde(default)]
    pub bind_address: ContainerPortBindAddress,
}

impl ContainerPort {
    /// Build the exact runtime port argument from typed, non-argv fields.
    pub fn publish_argument(&self) -> String {
        let bind_address = match self.bind_address {
            ContainerPortBindAddress::AllInterfaces => "0.0.0.0",
            ContainerPortBindAddress::Loopback => "127.0.0.1",
        };
        let protocol = match &self.protocol {
            ContainerPortProtocol::Tcp => "",
            ContainerPortProtocol::Udp => "/udp",
        };
        format!(
            "{bind_address}:{}:{}{protocol}",
            self.host_port, self.container_port
        )
    }
}

#[derive(Clone, Copy, Debug, Default, Deserialize, Serialize, PartialEq, Eq, PartialOrd, Ord)]
#[serde(rename_all = "snake_case")]
pub enum ContainerPortBindAddress {
    #[default]
    AllInterfaces,
    Loopback,
}

/// A named data directory whose host path is derived exclusively by the privileged helper.
/// Callers cannot choose a host source path.
#[derive(Clone, Debug, Deserialize, Serialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct ContainerVolume {
    pub name: String,
    pub mount_path: String,
    /// Stable HomeKhelper stack identity for a Compose named volume shared by services. The
    /// helper maps it beneath its private managed shared-volume root, never as a host path.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub shared_scope: Option<String>,
    #[serde(default)]
    pub read_only: bool,
    /// A root-owned storage registry key, never a caller-provided host path. The privileged
    /// helper resolves this against its local registry immediately before mounting the volume.
    /// Missing means the built-in `default` root for backwards-compatible manifests.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub storage_root: Option<String>,
    /// Applied only to managed Btrfs subvolumes. A request on another filesystem is rejected.
    #[serde(default)]
    pub btrfs_compression: Option<ContainerVolumeBtrfsCompression>,
    /// Optional numeric ownership for a newly created managed volume. Host account names are
    /// never resolved from plugin or Compose input.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub owner_uid: Option<u32>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub owner_gid: Option<u32>,
}

/// Helper-created evidence for a destructive managed-volume retirement. The request identifier
/// is supplied by the daemon for retry correlation; `receipt_id` and every filesystem identity
/// are generated or observed by the privileged helper and persisted in its root-owned ledger.
#[derive(Clone, Debug, Deserialize, Serialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct ManagedVolumePurgeReceipt {
    pub request_id: Uuid,
    pub receipt_id: Uuid,
    pub runtime: ContainerRuntime,
    pub container: String,
    pub complete: bool,
    pub volumes: Vec<ManagedVolumePurgeReceiptEntry>,
}

#[derive(Clone, Debug, Deserialize, Serialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum ManagedVolumePurgeState {
    Pending,
    Removed,
    AlreadyAbsent,
}

#[derive(Clone, Debug, Deserialize, Serialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct ManagedVolumePurgeReceiptEntry {
    pub name: String,
    pub mount_path: String,
    pub shared_scope: Option<String>,
    pub storage_root: Option<String>,
    /// Btrfs subvolume UUID when the target is Btrfs; otherwise the helper-observed device and
    /// inode pair is used as a bounded identity in the receipt.
    pub subvolume_uuid: Option<String>,
    pub device: u64,
    pub inode: u64,
    pub state: ManagedVolumePurgeState,
}

/// A managed workload root registered by an administrator. `mount_path` identifies a live,
/// exact Btrfs mountpoint; `directory` is the fixed HomeKhelper directory derived by the helper.
#[derive(Clone, Debug, Deserialize, Serialize, PartialEq, Eq)]
pub struct ManagedVolumeRoot {
    pub id: String,
    pub mount_path: PathBuf,
    pub directory: PathBuf,
}

#[derive(Clone, Debug, Deserialize, Serialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum ContainerVolumeBtrfsCompression {
    Zstd,
    Lzo,
    Zlib,
}

#[derive(Clone, Debug, Deserialize, Serialize, PartialEq, Eq, PartialOrd, Ord)]
#[serde(rename_all = "snake_case")]
pub enum ContainerPortProtocol {
    Tcp,
    Udp,
}

/// Filesystems the reviewed Linux formatting provider can create. This deliberately is not an
/// arbitrary `mkfs` command selector: every supported format has a fixed executable and argv
/// shape in the privileged helper.
#[derive(Clone, Debug, Deserialize, Serialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum StorageFilesystemFormat {
    Btrfs,
    Ext4,
    Ntfs,
}

/// A destructive request for one direct block device. The confirmation is repeated and checked
/// in the privileged helper so a compromised daemon cannot turn a generic storage request into a
/// silent erase.
#[derive(Clone, Debug, Deserialize, Serialize, PartialEq, Eq)]
pub struct StorageFormatCommand {
    pub device: PathBuf,
    pub filesystem: StorageFilesystemFormat,
    #[serde(default)]
    pub label: Option<String>,
    pub confirmation: String,
}

/// RAID levels exposed by the Linux md provider. Layout, chunk size, metadata format, and
/// write-intent bitmap policy remain fixed by the helper.
#[derive(Clone, Copy, Debug, Deserialize, Serialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum MdRaidLevel {
    Raid0,
    Raid1,
    Raid5,
    Raid6,
    Raid10,
}

impl MdRaidLevel {
    pub const fn mdadm_name(self) -> &'static str {
        match self {
            Self::Raid0 => "0",
            Self::Raid1 => "1",
            Self::Raid5 => "5",
            Self::Raid6 => "6",
            Self::Raid10 => "10",
        }
    }

    pub const fn metadata_name(self) -> &'static str {
        match self {
            Self::Raid0 => "raid0",
            Self::Raid1 => "raid1",
            Self::Raid5 => "raid5",
            Self::Raid6 => "raid6",
            Self::Raid10 => "raid10",
        }
    }

    fn from_metadata_name(value: &str) -> Result<Self> {
        match value {
            "raid0" | "0" => Ok(Self::Raid0),
            "raid1" | "1" => Ok(Self::Raid1),
            "raid5" | "5" => Ok(Self::Raid5),
            "raid6" | "6" => Ok(Self::Raid6),
            "raid10" | "10" => Ok(Self::Raid10),
            _ => bail!("md RAID member metadata has an unsupported level"),
        }
    }

    const fn minimum_members(self) -> usize {
        match self {
            Self::Raid0 | Self::Raid1 => 2,
            Self::Raid5 => 3,
            Self::Raid6 | Self::Raid10 => 4,
        }
    }
}

/// Member identity supplied during explicit assembly and independently verified from md metadata.
#[derive(Clone, Debug, Deserialize, Serialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct MdRaidAssemblyMember {
    pub device: PathBuf,
    pub member_uuid: String,
}

/// Assemble one stopped, existing md array. No metadata is created or updated by this request.
#[derive(Clone, Debug, Deserialize, Serialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct MdRaidAssembleCommand {
    pub array_device: PathBuf,
    pub level: MdRaidLevel,
    pub array_uuid: String,
    pub members: Vec<MdRaidAssemblyMember>,
    pub confirmation: String,
}

impl MdRaidAssembleCommand {
    pub fn confirmation_phrase(&self) -> String {
        format!(
            "ASSEMBLE MD RAID{} {} UUID {} FROM {}",
            self.level.mdadm_name(),
            self.array_device.display(),
            self.array_uuid,
            self.members
                .iter()
                .map(|member| format!("{}={}", member.device.display(), member.member_uuid))
                .collect::<Vec<_>>()
                .join(",")
        )
    }

    pub fn validate(&self) -> Result<()> {
        validate_md_array_device(&self.array_device)?;
        validate_md_uuid(&self.array_uuid)?;
        if self.members.len() < self.level.minimum_members() || self.members.len() > 8 {
            bail!(
                "md RAID{} assembly requires between {} and 8 members",
                self.level.mdadm_name(),
                self.level.minimum_members()
            )
        }
        if self.level == MdRaidLevel::Raid10 && !self.members.len().is_multiple_of(2) {
            bail!("md RAID10 assembly requires an even number of members")
        }
        let mut previous: Option<&Path> = None;
        let mut member_uuids = BTreeSet::new();
        for member in &self.members {
            validate_md_member_device(&member.device)?;
            validate_md_uuid(&member.member_uuid)?;
            if member.device == self.array_device {
                bail!("md array target cannot also be a member device")
            }
            if previous.is_some_and(|previous| previous >= member.device.as_path()) {
                bail!("md RAID assembly members must be unique and sorted by device path")
            }
            if !member_uuids.insert(member.member_uuid.to_ascii_lowercase()) {
                bail!("md RAID assembly contains a duplicate member UUID")
            }
            previous = Some(&member.device);
        }
        if self.confirmation != self.confirmation_phrase() {
            bail!("md RAID assembly confirmation does not match the selected array and members")
        }
        Ok(())
    }
}

fn validate_md_uuid(value: &str) -> Result<()> {
    let groups = value.split(':').collect::<Vec<_>>();
    if !((groups.len() == 1 && groups[0].len() == 32)
        || (groups.len() == 4 && groups.iter().all(|group| group.len() == 8)))
        || groups
            .iter()
            .any(|group| !group.bytes().all(|byte| byte.is_ascii_hexdigit()))
    {
        bail!("md RAID UUID must contain only hexadecimal digits and colons")
    }
    Ok(())
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct MdRaidMemberIdentity {
    pub array_uuid: String,
    pub member_uuid: String,
    pub level: MdRaidLevel,
    pub device_count: usize,
    pub device_slot: usize,
}

/// Parse the bounded key/value output of `mdadm --examine --export`. Missing identities and
/// duplicate keys fail closed; unrelated future keys are ignored.
pub fn parse_md_raid_member_identity(output: &str) -> Result<MdRaidMemberIdentity> {
    let mut values = BTreeMap::new();
    for line in output.lines() {
        if let Some((key, value)) = line.split_once('=') {
            if !key.is_ascii()
                || !key
                    .bytes()
                    .all(|byte| byte.is_ascii_uppercase() || byte == b'_')
            {
                bail!("mdadm member export contains an invalid key")
            }
            if values.insert(key, value).is_some() {
                bail!("mdadm member export contains a duplicate key")
            }
        }
    }
    let array_uuid = values
        .get("MD_UUID")
        .copied()
        .ok_or_else(|| anyhow!("mdadm member export omitted array UUID"))?;
    let member_uuid = values
        .get("MD_DEV_UUID")
        .copied()
        .ok_or_else(|| anyhow!("mdadm member export omitted member UUID"))?;
    let level = MdRaidLevel::from_metadata_name(
        values
            .get("MD_LEVEL")
            .copied()
            .ok_or_else(|| anyhow!("mdadm member export omitted RAID level"))?,
    )?;
    validate_md_uuid(array_uuid)?;
    validate_md_uuid(member_uuid)?;
    let device_count = values
        .get("MD_DEVICES")
        .and_then(|value| value.parse::<usize>().ok())
        .filter(|count| (2..=8).contains(count))
        .ok_or_else(|| anyhow!("mdadm member export has an invalid device count"))?;
    let device_slot = values
        .get("MD_DEVICE")
        .and_then(|value| value.parse::<usize>().ok())
        .filter(|slot| *slot < device_count)
        .ok_or_else(|| anyhow!("mdadm member export has an invalid device slot"))?;
    Ok(MdRaidMemberIdentity {
        array_uuid: array_uuid.to_ascii_lowercase(),
        member_uuid: member_uuid.to_ascii_lowercase(),
        level,
        device_count,
        device_slot,
    })
}

/// Bind each live examine result to the member path and UUID confirmed by the caller, and require
/// the complete, unique slot set so `mdadm --run` can never be asked to assemble degraded data.
pub fn validate_md_raid_member_identities(
    command: &MdRaidAssembleCommand,
    identities: &[MdRaidMemberIdentity],
) -> Result<()> {
    command.validate()?;
    if identities.len() != command.members.len() {
        bail!("RAID assembly metadata count does not match the selected member list")
    }
    let mut slots = BTreeSet::new();
    for (member, identity) in command.members.iter().zip(identities) {
        if !identity
            .array_uuid
            .eq_ignore_ascii_case(&command.array_uuid)
            || !identity
                .member_uuid
                .eq_ignore_ascii_case(&member.member_uuid)
            || identity.level != command.level
            || identity.device_count != command.members.len()
            || !slots.insert(identity.device_slot)
        {
            bail!("RAID member metadata does not match the confirmed array identity")
        }
    }
    if slots.len() != command.members.len() || slots.iter().copied().ne(0..command.members.len()) {
        bail!("RAID assembly requires exactly one verified member for every array slot")
    }
    Ok(())
}

/// One intentionally destructive Linux md creation request. Members must be canonical direct
/// device paths in lexical order; the helper repeats the exact confirmation and live checks.
#[derive(Clone, Debug, Deserialize, Serialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct MdRaidCreateCommand {
    pub array_device: PathBuf,
    pub level: MdRaidLevel,
    pub members: Vec<PathBuf>,
    pub confirmation: String,
}

impl MdRaidCreateCommand {
    pub fn confirmation_phrase(&self) -> String {
        format!(
            "CREATE MD RAID{} {} FROM {}",
            self.level.mdadm_name(),
            self.array_device.display(),
            self.members
                .iter()
                .map(|member| member.display().to_string())
                .collect::<Vec<_>>()
                .join(",")
        )
    }

    pub fn validate(&self) -> Result<()> {
        validate_md_array_device(&self.array_device)?;
        if self.members.len() < self.level.minimum_members() || self.members.len() > 8 {
            bail!(
                "md RAID{} requires between {} and 8 members",
                self.level.mdadm_name(),
                self.level.minimum_members()
            )
        }
        if self.level == MdRaidLevel::Raid10 && !self.members.len().is_multiple_of(2) {
            bail!("md RAID10 requires an even number of member devices")
        }
        let mut previous: Option<&Path> = None;
        for member in &self.members {
            validate_md_member_device(member)?;
            if member == &self.array_device {
                bail!("md array target cannot also be a member device")
            }
            if previous.is_some_and(|previous| previous >= member.as_path()) {
                bail!("md RAID members must be unique and sorted by device path")
            }
            previous = Some(member);
        }
        if self.confirmation != self.confirmation_phrase() {
            bail!("md RAID creation confirmation does not match the selected level and devices")
        }
        Ok(())
    }
}

fn validate_md_array_device(device: &Path) -> Result<()> {
    let name = device.file_name().and_then(|part| part.to_str());
    if !device.is_absolute()
        || device.parent() != Some(Path::new("/dev"))
        || !name.is_some_and(|name| {
            name.strip_prefix("md").is_some_and(|number| {
                !number.is_empty() && number.bytes().all(|byte| byte.is_ascii_digit())
            })
        })
    {
        bail!("md RAID target must be a direct /dev/mdN path")
    }
    Ok(())
}

fn validate_md_member_device(device: &Path) -> Result<()> {
    let name = device.file_name().and_then(|part| part.to_str());
    if !device.is_absolute()
        || device.parent() != Some(Path::new("/dev"))
        || !name.is_some_and(|name| {
            !name.is_empty()
                && name.len() <= 64
                && name
                    .bytes()
                    .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'_' | b'-'))
        })
    {
        bail!("md RAID members must be direct portable /dev block-device paths")
    }
    Ok(())
}

/// Produce the fixed `mdadm` argument vector for tests and the Linux action backend. No raw argv,
/// layout, metadata, force, or shell field crosses the privileged protocol.
pub fn md_raid_create_arguments(command: &MdRaidCreateCommand) -> Result<Vec<String>> {
    command.validate()?;
    let mut arguments = vec![
        "--create".into(),
        "--run".into(),
        "--metadata=1.2".into(),
        format!("--level={}", command.level.mdadm_name()),
        format!("--raid-devices={}", command.members.len()),
    ];
    if command.level != MdRaidLevel::Raid0 {
        arguments.push("--bitmap=internal".into());
    }
    arguments.push(command.array_device.display().to_string());
    arguments.extend(
        command
            .members
            .iter()
            .map(|device| device.display().to_string()),
    );
    Ok(arguments)
}

/// Assemble an existing array only by its verified metadata UUID. Member paths and level are
/// checked separately against read-only `mdadm --examine --export` results before execution.
pub fn md_raid_assemble_arguments(command: &MdRaidAssembleCommand) -> Result<Vec<String>> {
    command.validate()?;
    let mut arguments = vec![
        "--assemble".into(),
        "--run".into(),
        format!("--uuid={}", command.array_uuid),
        command.array_device.display().to_string(),
    ];
    arguments.extend(
        command
            .members
            .iter()
            .map(|member| member.device.display().to_string()),
    );
    Ok(arguments)
}

/// Filesystem types that the optional Linux storage-mount provider can attach by stable UUID.
/// There is deliberately no arbitrary `mount` option or target path in this protocol.
#[derive(Clone, Debug, Deserialize, Serialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum ManagedStorageFilesystem {
    Btrfs,
    Ext4,
    Ntfs3,
}

/// Request to mount one filesystem below HomeKhelper's fixed mount root. Both the stable volume
/// identifier and filesystem UUID are independently checked by the privileged helper.
#[derive(Clone, Debug, Deserialize, Serialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct StorageMountCommand {
    pub id: String,
    pub filesystem_uuid: String,
    pub filesystem: ManagedStorageFilesystem,
}

/// Request to unmount one previously mounted HomeKhelper volume by its opaque registered id.
#[derive(Clone, Debug, Deserialize, Serialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct StorageUnmountCommand {
    pub id: String,
}

/// Explicitly re-establish one previously registered mount after a daemon/systemd restart.
/// The helper takes every other field from its root-owned record and accepts no source path,
/// filesystem, mountpoint, option, credential, or unlock request from the caller. If an encrypted
/// device is closed, its filesystem UUID is unavailable and recovery fails closed until an
/// administrator opens it through the separate LUKS operation.
#[derive(Clone, Debug, Deserialize, Serialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct StorageMountRecoveryCommand {
    pub id: String,
}

impl StorageMountCommand {
    pub fn validate(&self) -> Result<()> {
        validate_storage_mount_id(&self.id)?;
        let uuid = &self.filesystem_uuid;
        if !(8..=64).contains(&uuid.len())
            || !uuid
                .bytes()
                .all(|byte| byte.is_ascii_alphanumeric() || byte == b'-')
            || uuid.starts_with('-')
            || uuid.ends_with('-')
        {
            bail!("storage filesystem UUID is invalid")
        }
        Ok(())
    }
}

impl StorageUnmountCommand {
    pub fn validate(&self) -> Result<()> {
        validate_storage_mount_id(&self.id)
    }
}

impl StorageMountRecoveryCommand {
    pub fn validate(&self) -> Result<()> {
        validate_storage_mount_id(&self.id)
    }
}

pub fn validate_storage_mount_id(id: &str) -> Result<()> {
    if id.is_empty()
        || id.len() > 48
        || !id
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'-' | b'_'))
    {
        bail!("storage mount id is invalid")
    }
    Ok(())
}

impl ManagedStorageFilesystem {
    pub fn systemd_type(&self) -> &'static str {
        match self {
            Self::Btrfs => "btrfs",
            Self::Ext4 => "ext4",
            Self::Ntfs3 => "ntfs3",
        }
    }
}

/// One persisted HomeKhelper volume-mount intent, with its current host mount state verified by
/// the privileged helper rather than inferred from SQLite or plugin configuration.
#[derive(Clone, Debug, Deserialize, Serialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct ManagedStorageMount {
    pub id: String,
    pub filesystem_uuid: String,
    pub filesystem: ManagedStorageFilesystem,
    pub mount_path: PathBuf,
    pub mounted: bool,
}

/// Bounded, read-only evidence collected for a verified registered Btrfs mount. The output is
/// intentionally raw command text: it is diagnostic evidence, not a health verdict or repair plan.
#[derive(Clone, Debug, Deserialize, Serialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct BtrfsMountDiagnostics {
    pub id: String,
    pub filesystem_uuid: String,
    pub mount_path: PathBuf,
    pub filesystem_usage: String,
    pub device_stats: String,
    pub subvolumes: String,
}

/// Secret material supplied transiently by the daemon from SecretStore. The helper serializes
/// this only over its local typed request channel and passes it to cryptsetup via stdin.
#[derive(Clone, Deserialize, Serialize, PartialEq, Eq)]
pub struct LuksKeyMaterial(pub Vec<u8>);

impl std::fmt::Debug for LuksKeyMaterial {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter.write_str("LuksKeyMaterial([REDACTED])")
    }
}

impl Drop for LuksKeyMaterial {
    fn drop(&mut self) {
        use zeroize::Zeroize;
        self.0.zeroize();
    }
}

#[derive(Clone, Debug, Deserialize, Serialize, PartialEq, Eq)]
pub struct LuksFormatCommand {
    pub device: PathBuf,
    /// Expected Linux block major:minor captured from the live storage inventory.
    pub device_identity: String,
    pub key: LuksKeyMaterial,
    pub confirmation: String,
}

#[derive(Clone, Debug, Deserialize, Serialize, PartialEq, Eq)]
pub struct LuksOpenCommand {
    pub device: PathBuf,
    pub device_identity: String,
    pub mapper: String,
    pub key: LuksKeyMaterial,
}

/// Unlock one LUKS device and mount the filesystem inside its fixed HomeKhelper mapper. The
/// helper verifies that the requested UUID and filesystem type belong to this mapper before
/// mounting; callers cannot supply a device source, target path, or mount options.
#[derive(Clone, Debug, Deserialize, Serialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct LuksOpenAndMountCommand {
    pub device: PathBuf,
    pub device_identity: String,
    pub mapper: String,
    pub key: LuksKeyMaterial,
    pub mount: StorageMountCommand,
}

/// Provision one TPM-sealed systemd credential for a managed LUKS mount. The password is sent
/// only over the local privileged socket and is encrypted by the helper before it reaches disk.
/// `secret_key` is an opaque reference used to synchronize future SecretStore rotations.
#[derive(Clone, Deserialize, Serialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct LuksBootUnlockProvisionCommand {
    pub id: String,
    pub device: PathBuf,
    pub device_identity: String,
    pub mapper: String,
    pub secret_key: String,
    pub key: LuksKeyMaterial,
    pub mount: StorageMountCommand,
    pub confirmation: String,
}

impl std::fmt::Debug for LuksBootUnlockProvisionCommand {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter
            .debug_struct("LuksBootUnlockProvisionCommand")
            .field("id", &self.id)
            .field("device", &self.device)
            .field("device_identity", &self.device_identity)
            .field("mapper", &self.mapper)
            .field("secret_key", &self.secret_key)
            .field("key", &"[REDACTED]")
            .field("mount", &self.mount)
            .field("confirmation", &self.confirmation)
            .finish()
    }
}

impl Drop for LuksBootUnlockProvisionCommand {
    fn drop(&mut self) {
        use zeroize::Zeroize;
        self.secret_key.zeroize();
    }
}

impl LuksBootUnlockProvisionCommand {
    pub fn confirmation_phrase(&self) -> String {
        format!(
            "ENABLE LUKS BOOT UNLOCK {} ON {} MOUNT {}",
            self.id,
            self.device.display(),
            self.mount.id
        )
    }

    pub fn credential_name(&self) -> Result<String> {
        validate_luks_boot_unlock_id(&self.id)?;
        Ok(format!("homekhelper-luks-{}", self.id))
    }

    pub fn validate(&self) -> Result<()> {
        validate_luks_boot_unlock_id(&self.id)?;
        validate_luks_device(&self.device, &self.device_identity, &self.mapper)?;
        validate_luks_key(&self.key)?;
        self.mount.validate()?;
        if self.mapper != luks_mapper_for_device(&self.device)? {
            bail!("LUKS boot-unlock mapper does not match the selected device")
        }
        if !valid_secret_reference(&self.secret_key) {
            bail!("LUKS boot-unlock SecretStore reference is invalid")
        }
        if self.confirmation != self.confirmation_phrase() {
            bail!("LUKS boot-unlock confirmation does not match the selected volume")
        }
        Ok(())
    }
}

/// Revoke only the future-boot credential associated with an exact managed LUKS device.
/// An already mounted filesystem is left available until it is separately unmounted.
#[derive(Clone, Debug, Deserialize, Serialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct LuksBootUnlockRevokeCommand {
    pub id: String,
    pub mount_id: String,
    pub device: PathBuf,
    pub device_identity: String,
    pub confirmation: String,
}

impl LuksBootUnlockRevokeCommand {
    pub fn confirmation_phrase(&self) -> String {
        format!(
            "DISABLE LUKS BOOT UNLOCK {} ON {} MOUNT {}",
            self.id,
            self.device.display(),
            self.mount_id
        )
    }

    pub fn validate(&self) -> Result<()> {
        validate_luks_boot_unlock_id(&self.id)?;
        validate_storage_mount_id(&self.mount_id)?;
        validate_luks_device(
            &self.device,
            &self.device_identity,
            &luks_mapper_for_device(&self.device)?,
        )?;
        if self.confirmation != self.confirmation_phrase() {
            bail!("LUKS boot-unlock revocation confirmation does not match the selected volume")
        }
        Ok(())
    }
}

pub fn validate_luks_boot_unlock_id(id: &str) -> Result<()> {
    if id.is_empty()
        || id.len() > 32
        || !id
            .bytes()
            .all(|byte| byte.is_ascii_lowercase() || byte.is_ascii_digit() || byte == b'-')
        || !id.as_bytes()[0].is_ascii_lowercase()
    {
        bail!("LUKS boot-unlock id is invalid")
    }
    Ok(())
}

/// Validate the non-secret parts of a boot enrollment when reading its root-owned registry.
pub fn validate_luks_boot_record_fields(
    device: &Path,
    device_identity: &str,
    mapper: &str,
    mount: &StorageMountCommand,
) -> Result<()> {
    validate_luks_device(device, device_identity, mapper)?;
    if mapper != luks_mapper_for_device(device)? {
        bail!("LUKS boot-unlock mapper does not match the selected device")
    }
    mount.validate()
}

fn valid_secret_reference(reference: &str) -> bool {
    !reference.is_empty()
        && reference.len() <= 128
        && reference
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'.' | b'_' | b'-'))
}

pub fn luks_mapper_for_device(device: &Path) -> Result<String> {
    let name = device
        .file_name()
        .and_then(|name| name.to_str())
        .context("LUKS device must have a portable name")?;
    if name.is_empty()
        || name.len() > 64
        || !name
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'_' | b'-'))
    {
        bail!("LUKS device name is invalid")
    }
    Ok(format!("hkh-{}", name.to_ascii_lowercase()))
}

#[derive(Clone, Debug, Deserialize, Serialize, PartialEq, Eq)]
pub struct LuksCloseCommand {
    pub device: PathBuf,
    pub device_identity: String,
    pub mapper: String,
}

#[derive(Clone, Debug, Deserialize, Serialize, PartialEq, Eq)]
pub struct LuksStatusCommand {
    pub device: PathBuf,
    pub device_identity: String,
    pub mapper: String,
}

/// Replace one LUKS passphrase only after the replacement key has been added and verified.
/// Both secrets are transient SecretStore values; the helper never writes key material to disk.
#[derive(Clone, Debug, Deserialize, Serialize, PartialEq, Eq)]
pub struct LuksRotateKeyCommand {
    pub device: PathBuf,
    pub device_identity: String,
    /// Opaque SecretStore references let the privileged helper rotate any enrolled boot
    /// credential in the same transaction without retaining either plaintext key.
    pub old_secret_key: String,
    pub new_secret_key: String,
    pub old_key: LuksKeyMaterial,
    pub new_key: LuksKeyMaterial,
    pub confirmation: String,
}

/// Add a separately managed recovery credential without replacing the active passphrase.
/// The helper verifies both credentials and treats a lost-response retry as success.
#[derive(Clone, Debug, Deserialize, Serialize, PartialEq, Eq)]
pub struct LuksEnrollRecoveryKeyCommand {
    pub device: PathBuf,
    pub device_identity: String,
    pub current_key: LuksKeyMaterial,
    pub recovery_key: LuksKeyMaterial,
    pub confirmation: String,
}

/// Remove only keyslots accepted by the recovery credential, after confirming that a distinct
/// current credential still opens the same LUKS2 device.
#[derive(Clone, Debug, Deserialize, Serialize, PartialEq, Eq)]
pub struct LuksRemoveRecoveryKeyCommand {
    pub device: PathBuf,
    pub device_identity: String,
    pub current_key: LuksKeyMaterial,
    pub recovery_key: LuksKeyMaterial,
    pub confirmation: String,
}

/// Replace a recovery credential without risking the current or replacement credential. The
/// helper adds and verifies the replacement before removing any keyslot accepted by the old one.
#[derive(Clone, Debug, Deserialize, Serialize, PartialEq, Eq)]
pub struct LuksRotateRecoveryKeyCommand {
    pub device: PathBuf,
    pub device_identity: String,
    pub current_key: LuksKeyMaterial,
    pub old_recovery_key: LuksKeyMaterial,
    pub new_recovery_key: LuksKeyMaterial,
    pub confirmation: String,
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
    /// Existing Samba account names permitted by this share. This is meaningful only for SMB;
    /// credentials are supplied to Samba directly and never enter generated configuration.
    #[serde(default)]
    pub allowed_users: Vec<String>,
}

/// Transient password material for one existing local Samba identity. The password is resolved
/// from SecretStore by the daemon immediately before this request and is never persisted by the
/// helper or represented in a share definition.
#[derive(Clone, Deserialize, Serialize, PartialEq, Eq)]
pub struct SambaAccountApply {
    pub username: String,
    pub password: String,
    /// Previous credential for a rotation. It is transient and lets the helper compensate if
    /// setting the new credential or reloading Samba fails.
    #[serde(default)]
    pub previous_password: Option<String>,
    /// Desired passdb state, retained while a password is rotated.
    #[serde(default = "samba_account_enabled_by_default")]
    pub enabled: bool,
    /// Prior passdb state for rotation rollback.
    #[serde(default)]
    pub previous_enabled: Option<bool>,
}

fn samba_account_enabled_by_default() -> bool {
    true
}

impl Drop for SambaAccountApply {
    fn drop(&mut self) {
        use zeroize::Zeroize;

        self.password.zeroize();
        if let Some(previous_password) = &mut self.previous_password {
            previous_password.zeroize();
        }
    }
}

impl std::fmt::Debug for SambaAccountApply {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter
            .debug_struct("SambaAccountApply")
            .field("username", &self.username)
            .field("password", &"[REDACTED]")
            .field(
                "previous_password",
                &self.previous_password.as_ref().map(|_| "[REDACTED]"),
            )
            .field("enabled", &self.enabled)
            .finish()
    }
}

/// One fully validated reverse-proxy site. The helper renders this narrow representation itself;
/// callers never provide Caddyfile text, command arguments, certificate paths, or shell input.
#[derive(Clone, Debug, Deserialize, Serialize, PartialEq, Eq)]
pub struct CaddyPublication {
    pub id: String,
    pub hostname: String,
    pub bind_address: IpAddr,
    pub upstream_port: u16,
    pub external_tls: bool,
}

/// One narrowly scoped host-firewall exception for an externally published HTTPS proxy.
/// The helper accepts private LAN addresses or an exact global IPv6 destination already assigned
/// to this host, and TCP 443 only. It never accepts a wildcard, arbitrary port, or command
/// fragment. One exposure ID can name only one receiving address per complete rule set; dual-stack
/// publications use separate exposure IDs. IPv4 and IPv6 are applied through their respective
/// iptables frontends.
#[derive(Clone, Debug, Deserialize, Serialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct ExternalFirewallBinding {
    pub exposure_id: String,
    pub address: IpAddr,
    pub port: u16,
}

/// A single DNS answer rendered by the dnsmasq provider. This deliberately models records,
/// rather than accepting dnsmasq configuration fragments from the unprivileged daemon.
#[derive(Clone, Debug, Deserialize, Serialize, PartialEq, Eq, PartialOrd, Ord)]
#[serde(rename_all = "snake_case")]
pub enum DnsmasqRecordType {
    A,
    Aaaa,
    Cname,
    Txt,
}

#[derive(Clone, Debug, Deserialize, Serialize, PartialEq, Eq)]
pub struct DnsmasqRecord {
    pub name: String,
    pub record_type: DnsmasqRecordType,
    pub value: String,
}

/// `allow` is retained in the typed request so the helper, not a daemon-side renderer, decides
/// which rules result in an NXDOMAIN directive. Allow rules win over equivalent deny rules.
#[derive(Clone, Debug, Deserialize, Serialize, PartialEq, Eq)]
pub struct DnsmasqFilterRule {
    pub domain: String,
    pub allow: bool,
}

/// A deliberately narrow Unbound local answer. The helper renders the configuration itself,
/// preventing arbitrary Unbound directives or listener changes from crossing the privilege
/// boundary.
#[derive(Clone, Debug, Deserialize, Serialize, PartialEq, Eq, PartialOrd, Ord)]
#[serde(rename_all = "snake_case")]
pub enum UnboundRecordType {
    A,
    Aaaa,
    Cname,
    Txt,
}

#[derive(Clone, Debug, Deserialize, Serialize, PartialEq, Eq)]
pub struct UnboundRecord {
    pub name: String,
    pub record_type: UnboundRecordType,
    pub value: String,
}

#[derive(Clone, Debug, Deserialize, Serialize, PartialEq, Eq)]
pub struct UnboundFilterRule {
    pub domain: String,
    pub allow: bool,
}

/// Split-DNS forwarding that applies only to the provider-neutral `any` VPN DNS scope. A local
/// resolver cannot safely infer the client transport; WireGuard-scoped assignments are sent to
/// the selected tunnel's link resolver, while unsupported transports remain pending.
#[derive(Clone, Debug, Deserialize, Serialize, PartialEq, Eq)]
pub struct UnboundForwardZone {
    pub domain: String,
    pub resolvers: Vec<IpAddr>,
}

/// One transient, helper-only WireGuard interface configuration. Private key material is never
/// persisted by this protocol and its Debug implementation is deliberately redacted.
#[derive(Clone, Deserialize, Serialize, PartialEq, Eq)]
pub struct WireGuardInterfaceApply {
    pub name: String,
    pub addresses: Vec<String>,
    pub listen_port: u16,
    pub private_key: String,
    pub peers: Vec<WireGuardPeerApply>,
    #[serde(default)]
    pub dns_resolvers: Vec<IpAddr>,
    #[serde(default)]
    pub dns_domains: Vec<String>,
}

impl std::fmt::Debug for WireGuardInterfaceApply {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter
            .debug_struct("WireGuardInterfaceApply")
            .field("name", &self.name)
            .field("addresses", &self.addresses)
            .field("listen_port", &self.listen_port)
            .field("private_key", &"[REDACTED]")
            .field("peers", &self.peers)
            .field("dns_resolvers", &self.dns_resolvers)
            .field("dns_domains", &self.dns_domains)
            .finish()
    }
}

#[derive(Clone, Debug, Deserialize, Serialize, PartialEq, Eq)]
pub struct WireGuardPeerApply {
    pub public_key: String,
    pub allowed_ips: Vec<String>,
    pub endpoint: Option<String>,
}

/// A transient OpenVPN server configuration.  Certificate and key values come from the daemon's
/// SecretStore immediately before this request is sent; they are never part of a persisted plan
/// or logged through `Debug`.
#[derive(Clone, Deserialize, Serialize, PartialEq, Eq)]
pub struct OpenVpnServerApply {
    pub id: String,
    pub bind_address: IpAddr,
    pub port: u16,
    pub network: String,
    pub ca_certificate: String,
    pub certificate: String,
    pub private_key: String,
}

impl std::fmt::Debug for OpenVpnServerApply {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter
            .debug_struct("OpenVpnServerApply")
            .field("id", &self.id)
            .field("bind_address", &self.bind_address)
            .field("port", &self.port)
            .field("network", &self.network)
            .field("ca_certificate", &"[REDACTED]")
            .field("certificate", &"[REDACTED]")
            .field("private_key", &"[REDACTED]")
            .finish()
    }
}

/// Transient client endpoint material.  A client has the same credential boundary as a server:
/// opaque SecretStore references are resolved only by the trusted daemon immediately before the
/// typed helper request.
#[derive(Clone, Deserialize, Serialize, PartialEq, Eq)]
pub struct OpenVpnClientApply {
    pub id: String,
    pub remote_host: String,
    pub remote_port: u16,
    pub ca_certificate: String,
    pub certificate: String,
    pub private_key: String,
}

/// Split-DNS settings for one helper-managed OpenVPN client tunnel. The id is resolved to the
/// dedicated interface declared in that client's root-owned generated configuration.
#[derive(Clone, Debug, Deserialize, Serialize, PartialEq, Eq)]
pub struct OpenVpnClientDnsApply {
    pub id: String,
    pub resolvers: Vec<IpAddr>,
    pub domains: Vec<String>,
}

/// Split-DNS settings for the local Tailnet link. The interface is intentionally absent from
/// this protocol: the helper owns the fixed `tailscale0` target and verifies its live identity.
#[derive(Clone, Debug, Deserialize, Serialize, PartialEq, Eq)]
pub struct TailnetDnsApply {
    pub resolvers: Vec<IpAddr>,
    pub domains: Vec<String>,
}

impl std::fmt::Debug for OpenVpnClientApply {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter
            .debug_struct("OpenVpnClientApply")
            .field("id", &self.id)
            .field("remote_host", &self.remote_host)
            .field("remote_port", &self.remote_port)
            .field("ca_certificate", &"[REDACTED]")
            .field("certificate", &"[REDACTED]")
            .field("private_key", &"[REDACTED]")
            .finish()
    }
}

#[derive(Clone, Debug, Deserialize, Serialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
#[serde(rename_all = "snake_case")]
pub enum PrivilegedRequest {
    /// Enable or disable only the optional Podman adapter in the HomeKhelper systemd service.
    /// The helper owns the fixed drop-in and restarts only `homekhelperd.service`.
    SetPodmanRuntimeEnabled {
        enabled: bool,
    },
    /// Query only HomeKhelper's reviewed Debian package bundles.
    InspectSystemPackages {
        package_sets: Vec<SystemPackageSet>,
    },
    /// Return a bounded, live view of installed or searchable Debian packages.
    ListSystemPackages {
        query: String,
        offset: u32,
        limit: u16,
    },
    /// Install or remove reviewed Debian package bundles after exact plan confirmation.
    ApplySystemPackages {
        action: SystemPackageAction,
        package_sets: Vec<SystemPackageSet>,
        confirmation: String,
    },
    /// Install or remove individually reviewed Debian package names. Names are validated before
    /// they are passed as argv values; this is never a shell or command execution interface.
    ApplySystemPackageNames {
        action: SystemPackageAction,
        operation_id: uuid::Uuid,
        packages: Vec<String>,
        confirmation: String,
    },
    /// Encrypt transient secret bytes with the machine TPM using a fixed systemd-creds profile.
    EncryptTpmCredential {
        plaintext: TpmCredentialPayload,
    },
    /// Decrypt only a bounded TPM credential blob. No paths or arbitrary systemd-creds options
    /// cross the protocol boundary.
    DecryptTpmCredential {
        ciphertext: TpmCredentialPayload,
    },
    ApplyShares {
        shares: Vec<ShareDefinition>,
    },
    /// Set a Samba password for an existing local account. The helper accepts no account
    /// creation flags or arbitrary command line, and consumes the password only through stdin.
    ApplySambaAccounts {
        accounts: Vec<SambaAccountApply>,
    },
    /// Enable or disable a Samba login without changing the local Unix identity.
    SetSambaAccountEnabled {
        username: String,
        previous_enabled: bool,
        enabled: bool,
    },
    /// Remove Samba passdb entries only. This never deletes or disables the matching local Unix
    /// identities, and the helper accepts only validated names rather than arbitrary arguments.
    RemoveSambaAccounts {
        usernames: Vec<String>,
    },
    /// Atomically render, validate, and reload the helper-owned Caddy include. Caddy must be
    /// explicitly configured by its administrator to import that include.
    ApplyCaddy {
        publications: Vec<CaddyPublication>,
    },
    /// Replace only HomeKhelper-owned inbound HTTPS accept rules. The helper uses fixed
    /// iptables arguments and restores the prior managed set if an update fails.
    ApplyExternalFirewall {
        bindings: Vec<ExternalFirewallBinding>,
    },
    /// Check the configured firewall frontends and managed-rule shapes without applying rules.
    CheckExternalFirewall {
        bindings: Vec<ExternalFirewallBinding>,
    },
    /// Apply only the HomeKhelper-owned inbound HTTPS rules through Linux nftables.
    ApplyExternalNftables {
        bindings: Vec<ExternalFirewallBinding>,
    },
    /// Check nftables availability and the owned rule shapes without changing state.
    CheckExternalNftables {
        bindings: Vec<ExternalFirewallBinding>,
    },
    /// Atomically render, validate and reload an administrator-enabled Traefik dynamic file.
    /// The static Traefik configuration, entrypoints and certificate resolvers remain
    /// administrator-owned.
    ApplyTraefik {
        publications: Vec<CaddyPublication>,
    },
    /// Atomically render, validate, and reload the administrator-enabled dnsmasq include.
    /// This has no raw configuration, command, resolver, or listener parameters.
    ApplyDnsmasq {
        records: Vec<DnsmasqRecord>,
        filter_rules: Vec<DnsmasqFilterRule>,
    },
    /// Atomically render, validate, and reload the administrator-enabled Unbound include.
    /// The helper does not accept arbitrary options, interfaces, access controls, or upstreams.
    ApplyUnbound {
        records: Vec<UnboundRecord>,
        filter_rules: Vec<UnboundFilterRule>,
        forward_zones: Vec<UnboundForwardZone>,
    },
    /// Apply a complete, validated WireGuard runtime configuration. It is intentionally typed:
    /// callers cannot provide `wg`, `ip`, systemd, or shell arguments.
    ApplyWireGuard {
        interfaces: Vec<WireGuardInterfaceApply>,
    },
    /// Stop and delete only WireGuard interfaces previously recorded as helper-owned. This is
    /// deliberately separate from plan deletion: a caller cannot use this protocol to remove
    /// an administrator-managed interface.
    RemoveWireGuard {
        names: Vec<String>,
    },
    /// Render and activate a server using the administrator-installed
    /// `homekhelper-openvpn@.service` unit.  No argv, config fragments, or credential paths are
    /// supplied by the daemon.
    ApplyOpenVpn {
        servers: Vec<OpenVpnServerApply>,
    },
    /// Stop only a server with helper-owned runtime material.
    RemoveOpenVpn {
        ids: Vec<String>,
    },
    ApplyOpenVpnClients {
        clients: Vec<OpenVpnClientApply>,
    },
    RemoveOpenVpnClients {
        ids: Vec<String>,
    },
    /// Apply split DNS only to a client link derived from an active, helper-owned OpenVPN plan.
    ApplyOpenVpnClientDns {
        id: String,
        resolvers: Vec<IpAddr>,
        domains: Vec<String>,
    },
    /// Revert only the DNS settings assigned to a helper-managed OpenVPN client link.
    ClearOpenVpnClientDns {
        id: String,
    },
    /// Apply split DNS only to the verified local Tailscale interface. This never updates the
    /// Tailnet control plane or the host-wide resolver configuration.
    ApplyTailnetDns {
        settings: TailnetDnsApply,
    },
    /// Restore the exact resolver/domain state captured before HomeKhelper's Tailnet apply.
    ClearTailnetDns,
    /// Container management is opt-in and restricted to a portable container identifier.
    Container {
        #[serde(default)]
        runtime: ContainerRuntime,
        action: ContainerAction,
        /// Stable HomeKhelper workload identity. This remains the key for managed storage,
        /// locks, and supervision even when Docker/Podman use a different runtime name.
        #[serde(default)]
        id: Option<String>,
        /// Runtime-facing name. Older callers omit this and retain the historical `id` name.
        #[serde(default)]
        runtime_name: Option<String>,
        /// New identifier required only for the typed `rename` action.
        #[serde(default)]
        new_id: Option<String>,
        /// Required for `pull_image` and `create`; it must be an immutable `@sha256:` image
        /// reference.
        #[serde(default)]
        image: Option<String>,
        /// Explicit per-device grants for `create`. They are approved by the API before this
        /// request reaches the helper and are verified again by the helper.
        #[serde(default)]
        devices: Vec<ContainerDevice>,
        /// Explicit host port mappings for `create`. A mapping has no raw address or runtime
        /// argument field, which keeps this protocol free of argv injection.
        #[serde(default)]
        ports: Vec<ContainerPort>,
        #[serde(default)]
        volumes: Vec<ContainerVolume>,
        /// Short-lived values resolved by the daemon from SecretStore for this create request.
        /// The helper validates their bounds and passes them through the child environment, never
        /// through runtime command-line arguments or persistent configuration.
        #[serde(default)]
        environment: Vec<ContainerEnvironment>,
        /// Files initialized only inside the named managed volumes during create. The helper
        /// rejects traversal, symlinks, oversized content, and replacement of different data.
        #[serde(default)]
        seed_files: Vec<ContainerSeedFile>,
        /// Explicit bounded scratch mounts for fixed runtime paths; never host bind paths.
        #[serde(default)]
        tmpfs_mounts: Vec<ContainerTmpfs>,
        /// Optional typed argv passed to the image entrypoint after the immutable image name.
        /// It is never interpreted by a shell and is accepted only for `create`.
        #[serde(default)]
        command: Vec<String>,
        /// An existing isolated runtime network, used only for workload creation.
        #[serde(default)]
        network: Option<String>,
        /// Repeated destructive confirmation required only for `purge_managed_volumes`.
        /// It is verified by the privileged helper rather than trusted from the daemon.
        #[serde(default)]
        confirmation: Option<String>,
        /// Optional full runtime ID captured by a Compose inventory. Accepted only for stop,
        /// remove, and rename; the helper rechecks and targets this exact ID before mutation.
        #[serde(default)]
        expected_runtime_id: Option<String>,
        /// Optional running/stopped state captured in the same Compose plan. When provided it
        /// must match at the privileged mutation boundary; only stop/remove/rename accept it.
        #[serde(default)]
        expected_runtime_state: Option<ContainerRuntimeState>,
    },
    /// Destructive managed-volume deletion with helper-owned durable retry receipts.
    PurgeManagedVolumes {
        runtime: ContainerRuntime,
        request_id: Uuid,
        container: String,
        volumes: Vec<ContainerVolume>,
        confirmation: String,
    },
    AcknowledgeManagedVolumePurge {
        request_id: Uuid,
        receipt_id: Uuid,
    },
    /// OpenVSCode uses a dedicated allowlisted profile and fixed workspace root. This protocol
    /// cannot express devices, arbitrary mounts, env, networking, capabilities or extra flags.
    OpenVsCode {
        #[serde(default)]
        runtime: ContainerRuntime,
        command: OpenVsCodeAction,
    },
    /// Discover root-owned managed workload roots. This is metadata only and does not infer
    /// whether a disk is attached from daemon state.
    ListManagedVolumeRoots,
    /// List helper-verified, published migration receipts for one workload without returning
    /// host paths. The daemon applies per-volume and per-root ACL filtering before returning them.
    ListManagedVolumeCopies {
        container: String,
    },
    /// Register the fixed `.homekhelper/containers` directory on one exact live Btrfs mount.
    /// The caller can select a mountpoint but cannot choose the host directory or device.
    RegisterManagedVolumeRoot {
        id: String,
        mount_path: PathBuf,
    },
    /// Remove one registration only when its managed directory is empty. The helper never
    /// recursively deletes workload data as part of unregistering a storage root.
    UnregisterManagedVolumeRoot {
        id: String,
    },
    /// Read-only migration preflight. It verifies the managed roots and source/destination
    /// layout but does not require the current workload to be stopped or alter any files.
    PreflightManagedVolumeCopy {
        copy: ManagedVolumeCopy,
    },
    /// Return persisted managed mount intents with live state checked against PID 1 mountinfo.
    ListStorageMounts,
    /// Collect bounded read-only diagnostics for one registered and currently verified Btrfs mount.
    InspectBtrfsMount {
        id: String,
    },
    /// Copy a stopped workload's Btrfs subvolume to another registered Btrfs root. The source is
    /// retained, and the helper independently validates the exact confirmation phrase.
    CopyManagedVolume {
        copy: ManagedVolumeCopy,
    },
    /// Clean up only temporary Btrfs snapshots/receive subvolumes from an interrupted copy.
    RecoverManagedVolumeCopies {
        recovery: ManagedVolumeCopyRecovery,
    },
    /// Roll back one copied destination only when its Btrfs subvolume UUID matches the receipt.
    RollbackManagedVolumeCopy {
        rollback: ManagedVolumeCopyRollback,
    },
    /// Delete one old source only after an identical named volume exists at a different Btrfs
    /// root. If the workload still exists, the helper verifies it no longer mounts the old
    /// source; a separate exact confirmation is required.
    RetireManagedVolume {
        retirement: ManagedVolumeRetirement,
    },
    /// Create a temporary, read-only Btrfs snapshot for backup. The helper resolves the exact
    /// app volume beneath a registered storage root and records an opaque release lease.
    CreateManagedBackupSnapshot {
        lease_id: String,
        source: ManagedBackupVolumeSource,
    },
    /// Snapshot the fixed daemon state subvolume for a tree-consistent data/files backup.
    CreateManagedStateBackupSnapshot {
        lease_id: String,
        root: ManagedTreeBackupRoot,
    },
    /// Idempotently release a state-tree snapshot lease.
    ReleaseManagedStateBackupSnapshot {
        lease_id: String,
    },
    /// Release only the helper-owned snapshot selected by its opaque lease identifier.
    ReleaseManagedBackupSnapshot {
        lease_id: String,
    },
    /// List helper-owned snapshot leases without exposing host paths.
    ListManagedBackupSnapshots,
    /// List aged, read-only UUID snapshots that have no matching lease journal entry.
    ListUntrackedManagedBackupSnapshots,
    /// Explicitly remove a stale backup snapshot lease after operator confirmation.
    CleanupManagedBackupSnapshot {
        cleanup: ManagedBackupSnapshotCleanup,
    },
    /// Create a writable staging subvolume for one exact managed-volume restore.
    PrepareManagedBackupVolumeRestore {
        restore_id: String,
        target: ManagedBackupVolumeRestore,
    },
    /// Atomically publish a previously prepared, helper-owned staging subvolume.
    CommitManagedBackupVolumeRestore {
        restore_id: String,
        job_id: String,
        version: String,
        confirmation: String,
        target: ManagedBackupVolumeRestore,
    },
    /// Remove the retained original only after the daemon received the durable publish reply.
    FinalizeManagedBackupVolumeRestore {
        restore_id: String,
        target: ManagedBackupVolumeRestore,
    },
    /// Remove an unpublished helper-owned staging subvolume after explicit recovery.
    AbortManagedBackupVolumeRestore {
        restore_id: String,
        target: ManagedBackupVolumeRestore,
    },
    /// Resume a previously confirmed shared-volume restore without repeating its confirmation.
    ResumeManagedBackupVolumeRestore {
        restore_id: String,
        target: ManagedBackupVolumeRestore,
    },
    /// List recoverable restore transactions without exposing staging or host filesystem paths.
    ListManagedBackupVolumeRestores,
    /// Read-only directory discovery for the explicit host-files provider. This is intentionally
    /// not an arbitrary filesystem API: mutations and file contents use separate reviewed
    /// request variants when their symlink-safe implementations are ready.
    HostFilesystemList {
        path: PathBuf,
    },
    /// Read one bounded UTF-8 regular file without following its final symlink.
    HostFilesystemReadText {
        path: PathBuf,
    },
    /// Write a bounded UTF-8 text file after the helper has rejected unsafe host paths.
    HostFilesystemWriteText {
        path: PathBuf,
        content: String,
    },
    /// Create a bounded ZIP under a pinned host directory. The helper refuses links, special
    /// files, existing destinations and entries that exceed the fixed size/count limits.
    HostFilesystemCreateArchive {
        request: HostFilesystemArchiveRequest,
    },
    /// Format exactly one unmounted direct block device after the helper has repeated all
    /// preflight checks. It is intentionally separate from inventory and mount management.
    FormatStorage {
        command: StorageFormatCommand,
    },
    /// Create one md array from explicitly selected whole block devices. The helper accepts only
    /// fixed layouts and independently validates the exact destructive confirmation.
    CreateMdRaid {
        command: MdRaidCreateCommand,
    },
    /// Assemble a stopped md array only when every selected member's live on-disk identity matches.
    AssembleMdRaid {
        command: MdRaidAssembleCommand,
    },
    /// Mount/unmount requests are routed through systemd's host manager by the isolated storage
    /// provider. They cannot contain a source path, mountpoint, executable, or mount options.
    MountStorage {
        command: StorageMountCommand,
    },
    UnmountStorage {
        command: StorageUnmountCommand,
    },
    RecoverStorageMount {
        command: StorageMountRecoveryCommand,
    },
    LuksFormat {
        command: LuksFormatCommand,
    },
    LuksOpen {
        command: LuksOpenCommand,
    },
    LuksOpenAndMount {
        command: LuksOpenAndMountCommand,
    },
    /// Stage a TPM-sealed systemd credential and enable the fixed per-volume boot unit.
    EnableLuksBootUnlock {
        command: LuksBootUnlockProvisionCommand,
    },
    /// Disable and remove one previously registered boot credential by exact device identity.
    DisableLuksBootUnlock {
        command: LuksBootUnlockRevokeCommand,
    },
    LuksClose {
        command: LuksCloseCommand,
    },
    LuksStatus {
        command: LuksStatusCommand,
    },
    LuksRotateKey {
        command: LuksRotateKeyCommand,
    },
    LuksEnrollRecoveryKey {
        command: LuksEnrollRecoveryKeyCommand,
    },
    LuksRemoveRecoveryKey {
        command: LuksRemoveRecoveryKeyCommand,
    },
    LuksRotateRecoveryKey {
        command: LuksRotateRecoveryKeyCommand,
    },
    ManageApfsVolume {
        command: ApfsVolumeCommand,
    },
    /// Request one confirmed host power transition. Authorization is enforced by the daemon;
    /// this exact confirmation is independently checked here before the fixed platform action.
    Power {
        action: PowerAction,
        confirmation: String,
    },
    /// Persistently fence one VM whose node-to-domain mapping is configured by the hypervisor
    /// administrator. This action is unavailable on platforms without a reviewed libvirt
    /// backend and never accepts arbitrary virsh arguments.
    FenceLibvirtNode {
        command: LibvirtFenceCommand,
    },
    /// Re-check the allowlisted domain and helper-owned durable fence record. A reboot-safe
    /// receipt is not inferred from daemon state.
    VerifyLibvirtFence {
        command: LibvirtFenceCommand,
    },
    /// Verify that an allowlisted local VM is eligible to hold authority and has no durable
    /// fencing record. Unknown/remote nodes fail closed.
    CheckLibvirtAuthority {
        command: LibvirtAuthorityCheckCommand,
    },
    /// Start the fixed systemd generation worker for an opaque job identifier. The worker owns
    /// all artifact paths and invokes only fixed corec subcommands.
    RunGenerationJob {
        job_id: Uuid,
    },
    /// Fetch the fixed HomeKhelper GitHub release manifest through a dedicated systemd
    /// one-shot. The helper accepts only a release tag; repository, target, URL, and output
    /// paths are selected by the installed service.
    RefreshCoreRelease {
        tag: String,
    },
    /// Fetch and prepare one root-pinned core release into the opaque build job's private inbox.
    /// The caller can choose when to invoke the existing offline generation worker afterward.
    PrepareCoreRelease {
        job_id: Uuid,
        tag: String,
    },
}

/// The only response accepted by the daemon-side transport. Errors are descriptive but do not
/// expose rendered provider configuration or secrets.
#[derive(Clone, Debug, Deserialize, Serialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum PrivilegedResponse {
    Applied,
    SystemPackages {
        package_sets: Vec<SystemPackageSetStatus>,
    },
    SystemPackageInventory {
        packages: Vec<SystemPackageInfo>,
    },
    TpmCredential {
        payload: TpmCredentialPayload,
    },
    Containers {
        output: String,
    },
    ManagedVolumesPurged {
        receipt: ManagedVolumePurgeReceipt,
    },
    ManagedVolumePurgeAcknowledged {
        request_id: Uuid,
    },
    ManagedVolumeRoots {
        roots: Vec<ManagedVolumeRoot>,
    },
    ManagedVolumeCopies {
        copies: Vec<ManagedVolumeCopyReceiptSummary>,
    },
    ManagedVolumeCopied {
        container: String,
        volume: String,
        source_root: String,
        target_root: String,
        target_subvolume_uuid: String,
    },
    ManagedVolumeCopyPreflight {
        container: String,
        volume: String,
        source_root: String,
        target_root: String,
    },
    ManagedVolumeCopiesRecovered {
        container: String,
        source_root: String,
        target_root: String,
        removed_subvolumes: usize,
    },
    ManagedVolumeCopyRolledBack {
        container: String,
        volume: String,
        source_root: String,
        target_root: String,
        already_rolled_back: bool,
    },
    ManagedVolumeRetired {
        container: String,
        volume: String,
        source_root: String,
        target_root: String,
    },
    ManagedBackupSnapshotCreated {
        lease: ManagedBackupSnapshotLease,
    },
    ManagedStateBackupSnapshotCreated {
        lease: ManagedBackupSnapshotLease,
    },
    ManagedStateBackupSnapshotReleased {
        lease_id: String,
        already_released: bool,
    },
    ManagedBackupSnapshotReleased {
        lease_id: String,
        already_released: bool,
    },
    ManagedBackupSnapshots {
        leases: Vec<ManagedBackupSnapshotLeaseSummary>,
    },
    ManagedBackupSnapshotOrphans {
        snapshots: Vec<ManagedBackupSnapshotOrphanSummary>,
    },
    ManagedBackupSnapshotCleaned {
        lease_id: String,
        already_released: bool,
    },
    ManagedBackupVolumeRestorePrepared {
        lease: ManagedBackupVolumeRestoreLease,
    },
    ManagedBackupVolumeRestoreCommitted {
        restore_id: String,
    },
    ManagedBackupVolumeRestoreFinalized {
        restore_id: String,
    },
    ManagedBackupVolumeRestoreAborted {
        restore_id: String,
        already_aborted: bool,
    },
    ManagedBackupVolumeRestoreResumed {
        restore_id: String,
    },
    ManagedBackupVolumeRestores {
        restores: Vec<ManagedBackupVolumeRestoreSummary>,
    },
    HostFilesystemEntries {
        entries: Vec<HostFilesystemEntry>,
    },
    HostFilesystemText {
        content: String,
        bytes: usize,
    },
    HostFilesystemWritten {
        bytes: usize,
    },
    HostFilesystemArchiveCreated {
        entries: usize,
        bytes: u64,
    },
    StorageFormatted {
        device: PathBuf,
        filesystem: StorageFilesystemFormat,
    },
    MdRaidCreated {
        array_device: PathBuf,
        level: MdRaidLevel,
        members: Vec<PathBuf>,
    },
    MdRaidAssembled {
        array_device: PathBuf,
        level: MdRaidLevel,
        array_uuid: String,
        members: Vec<MdRaidAssemblyMember>,
    },
    StorageMounted {
        id: String,
        mount_path: PathBuf,
        filesystem: ManagedStorageFilesystem,
    },
    StorageUnmounted {
        id: String,
        already_unmounted: bool,
    },
    StorageMountRecovered {
        id: String,
        mount_path: PathBuf,
        already_mounted: bool,
    },
    StorageMounts {
        mounts: Vec<ManagedStorageMount>,
    },
    BtrfsMountDiagnostics {
        diagnostics: BtrfsMountDiagnostics,
    },
    LuksFormatted {
        device: PathBuf,
        mapper: String,
    },
    LuksOpened {
        device: PathBuf,
        mapper: String,
        already_open: bool,
    },
    LuksMounted {
        device: PathBuf,
        mapper: String,
        mount_id: String,
        mount_path: PathBuf,
        already_open: bool,
        already_mounted: bool,
    },
    LuksBootUnlockEnabled {
        id: String,
        credential_name: String,
    },
    LuksBootUnlockDisabled {
        id: String,
    },
    LuksClosed {
        device: PathBuf,
        mapper: String,
        already_closed: bool,
    },
    LuksStatus {
        device: PathBuf,
        mapper: String,
        open: bool,
    },
    LuksKeyRotated {
        device: PathBuf,
    },
    LuksRecoveryKeyEnrolled {
        device: PathBuf,
    },
    LuksRecoveryKeyRemoved {
        device: PathBuf,
    },
    LuksRecoveryKeyRotated {
        device: PathBuf,
    },
    ApfsVolumeManaged {
        volume: ManagedApfsVolume,
    },
    PowerScheduled {
        action: PowerAction,
    },
    LibvirtNodeFenced {
        receipt: LibvirtFenceReceipt,
    },
    LibvirtFenceVerified {
        receipt: LibvirtFenceReceipt,
    },
    LibvirtAuthorityValid {
        cluster_id: String,
        node_id: String,
        authority_epoch: u64,
    },
    GenerationJobStarted {
        job_id: Uuid,
    },
    CoreReleaseRefreshed {
        tag: String,
        target: String,
    },
    CoreReleaseCandidatePrepared {
        job_id: Uuid,
        generation_id: Uuid,
    },
    Rejected {
        message: String,
    },
}

/// Typed client for the two machine-TPM credential operations. This client has no command,
/// filename, key-selection, or path parameter; the helper fixes all systemd-creds arguments.
#[derive(Clone)]
pub struct TpmCredentialClient {
    socket: PathBuf,
}

impl TpmCredentialClient {
    pub fn new(socket: impl Into<PathBuf>) -> Self {
        Self {
            socket: socket.into(),
        }
    }

    pub fn encrypt(&self, plaintext: &[u8]) -> Result<Vec<u8>> {
        if plaintext.len() > MAX_TPM_CREDENTIAL_BYTES {
            bail!("TPM plaintext exceeds its size limit")
        }
        self.request(
            PrivilegedRequest::EncryptTpmCredential {
                plaintext: TpmCredentialPayload::from_bytes(plaintext),
            },
            MAX_TPM_CIPHERTEXT_BYTES,
        )
    }

    pub fn decrypt(&self, ciphertext: &[u8]) -> Result<Vec<u8>> {
        if ciphertext.len() > MAX_TPM_CIPHERTEXT_BYTES {
            bail!("TPM ciphertext exceeds its size limit")
        }
        self.request(
            PrivilegedRequest::DecryptTpmCredential {
                ciphertext: TpmCredentialPayload::from_bytes(ciphertext),
            },
            MAX_TPM_CREDENTIAL_BYTES,
        )
    }

    #[cfg(unix)]
    fn request(&self, request: PrivilegedRequest, maximum_payload: usize) -> Result<Vec<u8>> {
        use std::{
            io::{Read, Write},
            os::unix::net::UnixStream,
            time::Duration,
        };

        let mut request_bytes = serde_json::to_vec(&request)?;
        if request_bytes.len() as u64 > MAX_REQUEST_BYTES {
            use zeroize::Zeroize;
            request_bytes.zeroize();
            bail!("TPM request exceeds the helper transport limit")
        }
        let result = (|| -> Result<Vec<u8>> {
            let mut stream = UnixStream::connect(&self.socket)
                .context("connect to the privileged TPM credential helper")?;
            stream.set_read_timeout(Some(Duration::from_secs(10)))?;
            stream.set_write_timeout(Some(Duration::from_secs(10)))?;
            stream.write_all(&request_bytes)?;
            stream.shutdown(std::net::Shutdown::Write)?;
            let mut response_bytes = Vec::new();
            stream
                .take(MAX_REQUEST_BYTES + 1)
                .read_to_end(&mut response_bytes)?;
            if response_bytes.len() as u64 > MAX_REQUEST_BYTES {
                use zeroize::Zeroize;
                response_bytes.zeroize();
                bail!("TPM response exceeds the helper transport limit")
            }
            let response: PrivilegedResponse = serde_json::from_slice(&response_bytes)
                .context("decode privileged TPM credential response")?;
            use zeroize::Zeroize;
            response_bytes.zeroize();
            match response {
                PrivilegedResponse::TpmCredential { payload } => payload.decode(maximum_payload),
                PrivilegedResponse::Rejected { message } => {
                    bail!("privileged TPM credential operation rejected: {message}")
                }
                _ => bail!("privileged helper returned an unexpected TPM response"),
            }
        })();
        use zeroize::Zeroize;
        request_bytes.zeroize();
        result
    }

    #[cfg(not(unix))]
    fn request(&self, _: PrivilegedRequest, _: usize) -> Result<Vec<u8>> {
        bail!("TPM credential helper is available only on Unix")
    }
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
    /// The only directory tree from which the helper may publish shares.
    pub managed_share_root: PathBuf,
    pub samba_include: PathBuf,
    /// The administrator-owned Samba configuration that must explicitly include
    /// `samba_include`. The helper never rewrites this file.
    pub samba_main: PathBuf,
    pub nfs_exports: PathBuf,
    pub webdav_config: PathBuf,
    pub caddy_include: PathBuf,
    /// Administrator-owned main configuration. It is only inspected for an `import` directive.
    pub caddy_main: PathBuf,
    /// Administrator-owned static Traefik configuration. It must explicitly reference the
    /// generated dynamic file; the helper never alters static entrypoints, certificates or ACME.
    pub traefik_dynamic: PathBuf,
    pub traefik_main: PathBuf,
    pub dnsmasq_include: PathBuf,
    /// Administrator-owned base configuration. It must explicitly include the generated file
    /// directly or through its `conf-dir`; the helper never rewrites it.
    pub dnsmasq_main: PathBuf,
    /// Helper-owned generated include. The administrator-owned main configuration must include
    /// this exact file before HomeKhelper can apply any state.
    pub unbound_include: PathBuf,
    pub unbound_main: PathBuf,
    /// Root-only volatile OpenVPN configuration and credentials.  `/run` prevents OpenVPN
    /// private keys from becoming durable plaintext state; the unit must be explicitly enabled
    /// by the administrator before it can consume this tree.
    pub openvpn_runtime_directory: PathBuf,
    pub backup_directory: PathBuf,
    /// Dedicated managed directory for ACL-approved, per-session OpenVSCode workspace copies.
    pub openvscode_workspace_root: PathBuf,
    /// Numeric identity of the unprivileged daemon. The helper fills these from the configured
    /// daemon account before dispatching OpenVSCode requests; the request cannot choose them.
    pub openvscode_uid: u32,
    pub openvscode_gid: u32,
}

impl Default for HelperPaths {
    fn default() -> Self {
        Self {
            managed_share_root: PathBuf::from("/srv/homekhelper/shares"),
            samba_include: PathBuf::from("/etc/samba/homekhelper.d/shares.conf"),
            samba_main: PathBuf::from("/etc/samba/smb.conf"),
            nfs_exports: PathBuf::from("/etc/exports.d/homekhelper.exports"),
            webdav_config: PathBuf::from("/etc/homekhelper/webdav.json"),
            caddy_include: PathBuf::from("/etc/caddy/Caddyfile.d/homekhelper.caddy"),
            caddy_main: PathBuf::from("/etc/caddy/Caddyfile"),
            traefik_dynamic: PathBuf::from("/etc/traefik/dynamic/homekhelper.yml"),
            traefik_main: PathBuf::from("/etc/traefik/traefik.yml"),
            dnsmasq_include: PathBuf::from("/etc/dnsmasq.d/homekhelper.conf"),
            dnsmasq_main: PathBuf::from("/etc/dnsmasq.conf"),
            unbound_include: PathBuf::from("/etc/unbound/unbound.conf.d/homekhelper.conf"),
            unbound_main: PathBuf::from("/etc/unbound/unbound.conf"),
            openvpn_runtime_directory: PathBuf::from("/run/homekhelper/openvpn"),
            backup_directory: PathBuf::from("/var/lib/homekhelper-privileged/provider-backups"),
            openvscode_workspace_root: PathBuf::from("/var/lib/homekhelper/files/openvscode"),
            openvscode_uid: 1000,
            openvscode_gid: 1000,
        }
    }
}

/// Borrowed, fully validated container lifecycle values passed across the final helper boundary.
/// Grouping the values makes the narrow interface less error-prone than a long positional list.
pub struct ContainerCommand<'a> {
    pub runtime: &'a ContainerRuntime,
    pub action: &'a ContainerAction,
    /// Stable HomeKhelper workload identity used for storage and internal coordination.
    pub workload_id: Option<&'a str>,
    /// Name used to address the runtime instance. Defaults to `workload_id` for old requests.
    pub runtime_name: Option<&'a str>,
    pub new_id: Option<&'a str>,
    pub image: Option<&'a str>,
    pub devices: &'a [ContainerDevice],
    pub ports: &'a [ContainerPort],
    pub volumes: &'a [ContainerVolume],
    pub environment: &'a [ContainerEnvironment],
    pub seed_files: &'a [ContainerSeedFile],
    pub tmpfs_mounts: &'a [ContainerTmpfs],
    pub command: &'a [String],
    pub network: Option<&'a str>,
    pub confirmation: Option<&'a str>,
    /// Immutable runtime instance identity captured by a Compose plan. If present, destructive
    /// lifecycle actions must target this exact ID rather than resolving the reusable name.
    pub expected_runtime_id: Option<&'a str>,
    pub expected_runtime_state: Option<&'a ContainerRuntimeState>,
}

pub struct OpenVsCodeCommand<'a> {
    pub runtime: &'a ContainerRuntime,
    pub action: &'a OpenVsCodeAction,
    pub workspace_root: &'a Path,
    pub uid: u32,
    pub gid: u32,
}

pub fn validate_openvscode_action(action: &OpenVsCodeAction) -> Result<()> {
    match action {
        OpenVsCodeAction::Create { id, image } => {
            if id.is_nil() {
                bail!("OpenVSCode session id is invalid")
            }
            validate_container_image(image)?;
        }
        OpenVsCodeAction::Stop { id } | OpenVsCodeAction::Remove { id } if id.is_nil() => {
            bail!("OpenVSCode session id is invalid")
        }
        _ => {}
    }
    Ok(())
}

/// The helper's narrow system boundary. Production implementations may only perform
/// these named actions after a typed share configuration has been rendered and written.
pub trait SystemActions {
    /// Persist the fixed Podman runtime switch and restart HomeKhelper transactionally.
    fn set_podman_runtime_enabled(&self, _: bool) -> Result<()> {
        bail!("Podman runtime configuration is unavailable")
    }
    /// Complete a prepared Podman runtime change after the helper has sent its IPC reply.
    fn restart_homekhelper_after_podman_runtime_change(&self) -> Result<()> {
        bail!("Podman runtime restart is unavailable")
    }
    fn inspect_system_packages(
        &self,
        _: &[SystemPackageSet],
    ) -> Result<Vec<SystemPackageSetStatus>> {
        bail!("system package inspection is unavailable")
    }
    fn list_system_packages(&self, _: &str, _: u32, _: u16) -> Result<Vec<SystemPackageInfo>> {
        bail!("system package inventory is unavailable")
    }
    fn apply_system_packages(&self, _: SystemPackageAction, _: &[SystemPackageSet]) -> Result<()> {
        bail!("system package management is unavailable")
    }
    fn apply_system_package_names(
        &self,
        _: SystemPackageAction,
        _: uuid::Uuid,
        _: &[String],
    ) -> Result<()> {
        bail!("system package installation by package name is unavailable")
    }
    fn encrypt_tpm_credential(&self, _: &[u8]) -> Result<Vec<u8>> {
        bail!("TPM credential encryption is unavailable")
    }
    fn decrypt_tpm_credential(&self, _: &[u8]) -> Result<Vec<u8>> {
        bail!("TPM credential decryption is unavailable")
    }
    fn validate_samba(&self, configuration: &Path) -> Result<()>;
    fn reload_samba(&self) -> Result<()>;
    /// Provision a Samba password for an existing local identity. Implementations must not put
    /// the password in argv, a generated configuration file, or a log.
    fn apply_samba_accounts(&self, _: &[SambaAccountApply]) -> Result<()> {
        bail!("Samba account provisioning is unavailable")
    }
    /// Remove Samba passdb entries without changing local Unix accounts or share data.
    fn remove_samba_accounts(&self, _: &[String]) -> Result<()> {
        bail!("Samba account removal is unavailable")
    }
    /// Set the passdb enabled flag and reload Samba, compensating on service failure.
    fn set_samba_account_enabled(&self, _: &str, _: bool, _: bool) -> Result<()> {
        bail!("Samba account state changes are unavailable")
    }
    /// Check that an SMB identity exists in Samba's passdb. A default error is safer than
    /// silently accepting an account restriction when a platform cannot verify it.
    fn samba_account_exists(&self, _: &str) -> Result<bool> {
        bail!("Samba account verification is unavailable")
    }
    fn reload_nfs(&self) -> Result<()>;
    fn manage_webdav(&self, configuration: &Path) -> Result<()>;
    fn validate_caddy(&self, configuration: &Path) -> Result<()>;
    fn reload_caddy(&self) -> Result<()>;
    fn apply_external_firewall(&self, _: &[ExternalFirewallBinding]) -> Result<()> {
        bail!("Linux external firewall provider is unavailable")
    }
    fn check_external_firewall(&self, _: &[ExternalFirewallBinding]) -> Result<()> {
        bail!("Linux external firewall provider readiness check is unavailable")
    }
    fn apply_external_nftables(&self, _: &[ExternalFirewallBinding]) -> Result<()> {
        bail!("Linux nftables external firewall provider is unavailable")
    }
    fn check_external_nftables(&self, _: &[ExternalFirewallBinding]) -> Result<()> {
        bail!("Linux nftables external firewall readiness check is unavailable")
    }
    fn validate_traefik(&self, _: &Path) -> Result<()> {
        bail!("Traefik support is unavailable")
    }
    fn reload_traefik(&self) -> Result<()> {
        bail!("Traefik support is unavailable")
    }
    fn validate_dnsmasq(&self, configuration: &Path) -> Result<()>;
    fn reload_dnsmasq(&self) -> Result<()>;
    fn validate_unbound(&self, configuration: &Path) -> Result<()>;
    fn reload_unbound(&self) -> Result<()>;
    fn apply_wireguard(&self, interfaces: &[WireGuardInterfaceApply]) -> Result<()>;
    fn remove_wireguard(&self, names: &[String]) -> Result<()>;
    fn apply_openvpn(&self, servers: &[OpenVpnServerApply], runtime_directory: &Path)
    -> Result<()>;
    fn remove_openvpn(&self, ids: &[String], runtime_directory: &Path) -> Result<()>;
    fn apply_openvpn_clients(
        &self,
        clients: &[OpenVpnClientApply],
        runtime_directory: &Path,
    ) -> Result<()>;
    fn remove_openvpn_clients(&self, ids: &[String], runtime_directory: &Path) -> Result<()>;
    fn apply_openvpn_client_dns(
        &self,
        request: &OpenVpnClientDnsApply,
        runtime_directory: &Path,
    ) -> Result<()>;
    fn clear_openvpn_client_dns(&self, id: &str, runtime_directory: &Path) -> Result<()>;
    fn apply_tailnet_dns(&self, _: &TailnetDnsApply) -> Result<()> {
        bail!("local Tailnet split DNS is unavailable")
    }
    fn clear_tailnet_dns(&self) -> Result<()> {
        bail!("local Tailnet split DNS is unavailable")
    }
    fn manage_container(&self, command: ContainerCommand<'_>) -> Result<String>;
    fn purge_managed_volumes(
        &self,
        runtime: &ContainerRuntime,
        request_id: Uuid,
        container: &str,
        volumes: &[ContainerVolume],
        confirmation: &str,
    ) -> Result<ManagedVolumePurgeReceipt> {
        let _ = (runtime, request_id, container, volumes, confirmation);
        bail!("managed-volume purge receipts are unavailable")
    }
    fn acknowledge_managed_volume_purge(&self, request_id: Uuid, receipt_id: Uuid) -> Result<()> {
        let _ = (request_id, receipt_id);
        bail!("managed-volume purge receipt acknowledgement is unavailable")
    }
    fn manage_openvscode(&self, _: OpenVsCodeCommand<'_>) -> Result<String> {
        bail!("OpenVSCode runtime is unavailable")
    }
    fn list_managed_volume_roots(&self) -> Result<Vec<ManagedVolumeRoot>> {
        bail!("managed workload storage roots are unavailable")
    }
    fn list_managed_volume_copies(&self, _: &str) -> Result<Vec<ManagedVolumeCopyReceiptSummary>> {
        bail!("managed workload volume receipts are unavailable")
    }
    fn register_managed_volume_root(&self, _: &str, _: &Path) -> Result<ManagedVolumeRoot> {
        bail!("managed workload storage roots are unavailable")
    }
    fn unregister_managed_volume_root(&self, _: &str) -> Result<()> {
        bail!("managed workload storage roots are unavailable")
    }
    fn preflight_managed_volume_copy(&self, _: &ManagedVolumeCopy) -> Result<()> {
        bail!("managed workload volume preflight is unavailable")
    }
    fn copy_managed_volume(&self, _: &ManagedVolumeCopy) -> Result<String> {
        bail!("managed workload volume migration is unavailable")
    }
    fn recover_managed_volume_copies(&self, _: &ManagedVolumeCopyRecovery) -> Result<usize> {
        bail!("managed workload volume recovery is unavailable")
    }
    fn rollback_managed_volume_copy(&self, _: &ManagedVolumeCopyRollback) -> Result<bool> {
        bail!("managed workload volume rollback is unavailable")
    }
    fn retire_managed_volume(&self, _: &ManagedVolumeRetirement) -> Result<()> {
        bail!("managed workload volume retirement is unavailable")
    }
    fn create_managed_backup_snapshot(
        &self,
        _: &ManagedBackupVolumeSource,
        _: &str,
    ) -> Result<ManagedBackupSnapshotLease> {
        bail!("managed app-volume backup snapshots are unavailable")
    }
    fn create_managed_state_backup_snapshot(
        &self,
        _: ManagedTreeBackupRoot,
        _: &str,
    ) -> Result<ManagedBackupSnapshotLease> {
        bail!("managed state-tree backup snapshots are unavailable")
    }
    fn release_managed_state_backup_snapshot(&self, _: &str) -> Result<bool> {
        bail!("managed state-tree backup snapshot release is unavailable")
    }
    fn release_managed_backup_snapshot(&self, _: &str) -> Result<bool> {
        bail!("managed app-volume backup snapshot release is unavailable")
    }
    fn list_managed_backup_snapshots(&self) -> Result<Vec<ManagedBackupSnapshotLeaseSummary>> {
        bail!("managed app-volume backup snapshot inventory is unavailable")
    }
    fn list_untracked_managed_backup_snapshots(
        &self,
    ) -> Result<Vec<ManagedBackupSnapshotOrphanSummary>> {
        bail!("untracked managed app-volume backup snapshot inventory is unavailable")
    }
    fn cleanup_managed_backup_snapshot(&self, _: &ManagedBackupSnapshotCleanup) -> Result<bool> {
        bail!("managed app-volume backup snapshot recovery is unavailable")
    }
    fn prepare_managed_backup_volume_restore(
        &self,
        _: &ManagedBackupVolumeRestore,
        _: &str,
    ) -> Result<ManagedBackupVolumeRestoreLease> {
        bail!("managed app-volume restore staging is unavailable")
    }
    fn commit_managed_backup_volume_restore(
        &self,
        _: &ManagedBackupVolumeRestore,
        _: &str,
        _: &str,
        _: &str,
        _: &str,
    ) -> Result<()> {
        bail!("managed app-volume restore publication is unavailable")
    }
    fn finalize_managed_backup_volume_restore(
        &self,
        _: &ManagedBackupVolumeRestore,
        _: &str,
    ) -> Result<()> {
        bail!("managed app-volume restore finalization is unavailable")
    }
    fn abort_managed_backup_volume_restore(
        &self,
        _: &ManagedBackupVolumeRestore,
        _: &str,
    ) -> Result<bool> {
        bail!("managed app-volume restore recovery is unavailable")
    }
    fn resume_managed_backup_volume_restore(
        &self,
        _: &ManagedBackupVolumeRestore,
        _: &str,
    ) -> Result<()> {
        bail!("managed app-volume restore resume is unavailable")
    }
    fn list_managed_backup_volume_restores(
        &self,
    ) -> Result<Vec<ManagedBackupVolumeRestoreSummary>> {
        bail!("managed app-volume restore inventory is unavailable")
    }
    fn list_host_directory(&self, path: &Path) -> Result<Vec<HostFilesystemEntry>>;
    fn read_host_text_file(&self, _: &Path) -> Result<String> {
        bail!("host text file reading is unavailable")
    }
    fn write_host_text_file(&self, path: &Path, content: &str) -> Result<usize>;
    fn create_host_archive(&self, _: &HostFilesystemArchiveRequest) -> Result<(usize, u64)> {
        bail!("host archive creation is unavailable")
    }
    fn format_storage(&self, command: &StorageFormatCommand) -> Result<()>;
    fn create_md_raid(&self, _: &MdRaidCreateCommand) -> Result<()> {
        bail!("Linux md RAID creation is unavailable")
    }
    fn assemble_md_raid(&self, _: &MdRaidAssembleCommand) -> Result<()> {
        bail!("Linux md RAID assembly is unavailable")
    }
    fn mount_storage(&self, _: &StorageMountCommand) -> Result<PathBuf> {
        bail!("storage mounting is unavailable")
    }
    fn unmount_storage(&self, _: &StorageUnmountCommand) -> Result<bool> {
        bail!("storage unmounting is unavailable")
    }
    fn recover_storage_mount(&self, _: &StorageMountRecoveryCommand) -> Result<(PathBuf, bool)> {
        bail!("storage mount recovery is unavailable")
    }
    fn list_storage_mounts(&self) -> Result<Vec<ManagedStorageMount>> {
        bail!("managed storage mount inventory is unavailable")
    }
    fn inspect_btrfs_mount(&self, _: &str) -> Result<BtrfsMountDiagnostics> {
        bail!("Btrfs diagnostics are unavailable")
    }
    fn format_luks(&self, _: &LuksFormatCommand) -> Result<()> {
        bail!("LUKS storage is unavailable")
    }
    fn open_luks(&self, _: &LuksOpenCommand) -> Result<bool> {
        bail!("LUKS storage is unavailable")
    }
    fn open_luks_and_mount(&self, _: &LuksOpenAndMountCommand) -> Result<(PathBuf, bool, bool)> {
        bail!("LUKS encrypted mounting is unavailable")
    }
    fn enable_luks_boot_unlock(&self, _: &LuksBootUnlockProvisionCommand) -> Result<()> {
        bail!("LUKS boot unlock is unavailable")
    }
    fn disable_luks_boot_unlock(&self, _: &LuksBootUnlockRevokeCommand) -> Result<()> {
        bail!("LUKS boot unlock is unavailable")
    }
    fn close_luks(&self, _: &LuksCloseCommand) -> Result<bool> {
        bail!("LUKS storage is unavailable")
    }
    fn luks_status(&self, _: &LuksStatusCommand) -> Result<bool> {
        bail!("LUKS storage is unavailable")
    }
    fn rotate_luks_key(&self, _: &LuksRotateKeyCommand) -> Result<()> {
        bail!("LUKS key rotation is unavailable")
    }
    fn enroll_luks_recovery_key(&self, _: &LuksEnrollRecoveryKeyCommand) -> Result<()> {
        bail!("LUKS recovery key enrollment is unavailable")
    }
    fn remove_luks_recovery_key(&self, _: &LuksRemoveRecoveryKeyCommand) -> Result<()> {
        bail!("LUKS recovery key removal is unavailable")
    }
    fn rotate_luks_recovery_key(&self, _: &LuksRotateRecoveryKeyCommand) -> Result<()> {
        bail!("LUKS recovery key rotation is unavailable")
    }
    fn manage_apfs_volume(&self, _: &ApfsVolumeCommand) -> Result<ManagedApfsVolume> {
        bail!("managed APFS volumes are unavailable on this platform")
    }
    fn power(&self, _: &PowerAction) -> Result<()> {
        bail!("host power management is unavailable")
    }
    /// Require a fixed local libvirt connection, exact root-owned node/domain allowlisting,
    /// persistent autostart disablement, and durable receipt storage.
    fn fence_libvirt_node(&self, _: &LibvirtFenceCommand) -> Result<LibvirtFenceReceipt> {
        bail!("libvirt VM fencing is unavailable")
    }
    fn verify_libvirt_fence(&self, _: &LibvirtFenceCommand) -> Result<LibvirtFenceReceipt> {
        bail!("libvirt VM fencing verification is unavailable")
    }
    fn check_libvirt_authority(&self, _: &LibvirtAuthorityCheckCommand) -> Result<()> {
        bail!("libvirt authority validation is unavailable")
    }
    fn run_generation_job(&self, _: Uuid) -> Result<()> {
        bail!("generation deployment is unavailable")
    }
    fn refresh_core_release(&self, _: &str, _: &str) -> Result<()> {
        bail!("HomeKhelper core release refresh is unavailable")
    }
    fn prepare_core_release(&self, _: Uuid, _: &str, _: &str) -> Result<Uuid> {
        bail!("HomeKhelper core release preparation is unavailable")
    }
}

/// Accept only semantic version release tags without build metadata. This is intentionally
/// narrower than GitHub's general tag grammar because tags are interpolated as a systemd
/// template instance.
pub fn validate_core_release_tag(tag: &str) -> Result<()> {
    let version = tag
        .strip_prefix('v')
        .context("HomeKhelper release tag must start with v")?;
    if tag.len() > 128 || version.contains('+') || semver::Version::parse(version).is_err() {
        bail!("HomeKhelper release tag must contain a valid semantic version")
    }
    Ok(())
}

pub fn system_package_confirmation(
    action: SystemPackageAction,
    package_sets: &[SystemPackageSet],
) -> String {
    let mut ids = package_sets.iter().map(|set| set.id()).collect::<Vec<_>>();
    ids.sort_unstable();
    let verb = match action {
        SystemPackageAction::Install => "INSTALL",
        SystemPackageAction::Remove => "REMOVE",
    };
    format!("{verb} HOMEKHELPER DEBIAN PACKAGES {}", ids.join(","))
}

pub fn system_package_names_confirmation(
    action: SystemPackageAction,
    packages: &[String],
) -> String {
    let mut names = packages.iter().map(String::as_str).collect::<Vec<_>>();
    names.sort_unstable();
    let verb = match action {
        SystemPackageAction::Install => "INSTALL",
        SystemPackageAction::Remove => "REMOVE",
    };
    format!("{verb} HOMEKHELPER DEBIAN PACKAGES {}", names.join(","))
}

pub fn validate_system_package_names(packages: &[String]) -> Result<()> {
    if packages.is_empty() || packages.len() > 25 {
        bail!("select between one and twenty-five Debian packages")
    }
    let mut unique = BTreeSet::new();
    for package in packages {
        let (name, architecture) = package
            .split_once(':')
            .map_or((package.as_str(), None), |(name, architecture)| {
                (name, Some(architecture))
            });
        if name.is_empty()
            || name.len() > 128
            || !name.as_bytes()[0].is_ascii_lowercase() && !name.as_bytes()[0].is_ascii_digit()
            || !name.bytes().all(|byte| {
                byte.is_ascii_lowercase() || byte.is_ascii_digit() || b"+.-".contains(&byte)
            })
            || architecture.is_some_and(|architecture| {
                architecture.is_empty()
                    || architecture.len() > 32
                    || !architecture.bytes().all(|byte| {
                        byte.is_ascii_lowercase() || byte.is_ascii_digit() || byte == b'-'
                    })
            })
            || !unique.insert(package)
        {
            bail!("package names must be unique valid Debian package identifiers")
        }
    }
    Ok(())
}

pub fn validate_system_package_query(query: &str, offset: u32, limit: u16) -> Result<()> {
    if query.len() > 96
        || query.starts_with('-')
        || query
            .bytes()
            .any(|byte| !(byte.is_ascii_alphanumeric() || b" +._-".contains(&byte)))
        || offset > 100_000
        || !(1..=100).contains(&limit)
    {
        bail!("package search query or result limit is invalid")
    }
    Ok(())
}

fn validate_system_package_sets(package_sets: &[SystemPackageSet]) -> Result<()> {
    if package_sets.is_empty() || package_sets.len() > 12 {
        bail!("select between one and twelve reviewed package sets")
    }
    let unique = package_sets.iter().copied().collect::<BTreeSet<_>>();
    if unique.len() != package_sets.len() {
        bail!("system package sets must be unique")
    }
    Ok(())
}

/// Decode exactly one bounded JSON request. Both stdin mode and the Unix-socket service use this
/// function so their input limits cannot drift apart.
pub fn request_from_reader(reader: &mut impl Read) -> Result<PrivilegedRequest> {
    use zeroize::Zeroize;

    let mut input = Vec::new();
    reader.take(MAX_REQUEST_BYTES + 1).read_to_end(&mut input)?;
    if input.len() as u64 > MAX_REQUEST_BYTES {
        input.zeroize();
        bail!("privileged helper request exceeds 1 MiB")
    }
    let request = serde_json::from_slice(&input);
    input.zeroize();
    request.context("invalid privileged helper request")
}

/// Apply a request and produce the deliberately small transport response.
pub fn handle_request(
    request: &PrivilegedRequest,
    paths: &HelperPaths,
    actions: &dyn SystemActions,
) -> PrivilegedResponse {
    match request {
        PrivilegedRequest::SetPodmanRuntimeEnabled { enabled } => {
            match actions.set_podman_runtime_enabled(*enabled) {
                Ok(()) => PrivilegedResponse::Applied,
                Err(error) => PrivilegedResponse::Rejected {
                    message: bounded_response_message(error.to_string()),
                },
            }
        }
        PrivilegedRequest::InspectSystemPackages { package_sets } => {
            match validate_system_package_sets(package_sets)
                .and_then(|()| actions.inspect_system_packages(package_sets))
            {
                Ok(package_sets) => PrivilegedResponse::SystemPackages { package_sets },
                Err(error) => PrivilegedResponse::Rejected {
                    message: bounded_response_message(error.to_string()),
                },
            }
        }
        PrivilegedRequest::ListSystemPackages {
            query,
            offset,
            limit,
        } => {
            match validate_system_package_query(query, *offset, *limit)
                .and_then(|()| actions.list_system_packages(query, *offset, *limit))
            {
                Ok(packages) => PrivilegedResponse::SystemPackageInventory { packages },
                Err(error) => PrivilegedResponse::Rejected {
                    message: bounded_response_message(error.to_string()),
                },
            }
        }
        PrivilegedRequest::ApplySystemPackages {
            action,
            package_sets,
            confirmation,
        } => {
            let result = validate_system_package_sets(package_sets).and_then(|()| {
                let expected = system_package_confirmation(*action, package_sets);
                if confirmation != &expected {
                    bail!("system package plan confirmation does not match the selected packages")
                }
                actions.apply_system_packages(*action, package_sets)
            });
            match result {
                Ok(()) => PrivilegedResponse::Applied,
                Err(error) => PrivilegedResponse::Rejected {
                    message: bounded_response_message(error.to_string()),
                },
            }
        }
        PrivilegedRequest::ApplySystemPackageNames {
            action,
            operation_id,
            packages,
            confirmation,
        } => {
            let result = validate_system_package_names(packages).and_then(|()| {
                if operation_id.is_nil() {
                    bail!("system package operation id is invalid")
                }
                let expected = system_package_names_confirmation(*action, packages);
                if confirmation != &expected {
                    bail!("system package plan confirmation does not match the selected packages")
                }
                actions.apply_system_package_names(*action, *operation_id, packages)
            });
            match result {
                Ok(()) => PrivilegedResponse::Applied,
                Err(error) => PrivilegedResponse::Rejected {
                    message: bounded_response_message(error.to_string()),
                },
            }
        }
        PrivilegedRequest::EncryptTpmCredential { plaintext } => {
            let mut plaintext = match plaintext.decode(MAX_TPM_CREDENTIAL_BYTES) {
                Ok(value) => value,
                Err(error) => {
                    return PrivilegedResponse::Rejected {
                        message: bounded_response_message(error.to_string()),
                    };
                }
            };
            let result = actions.encrypt_tpm_credential(&plaintext);
            use zeroize::Zeroize;
            plaintext.zeroize();
            match result {
                Ok(mut ciphertext) if ciphertext.len() <= MAX_TPM_CIPHERTEXT_BYTES => {
                    let payload = TpmCredentialPayload::from_bytes(&ciphertext);
                    ciphertext.zeroize();
                    PrivilegedResponse::TpmCredential { payload }
                }
                Ok(mut ciphertext) => {
                    ciphertext.zeroize();
                    PrivilegedResponse::Rejected {
                        message: "TPM ciphertext exceeds its size limit".into(),
                    }
                }
                Err(error) => PrivilegedResponse::Rejected {
                    message: bounded_response_message(error.to_string()),
                },
            }
        }
        PrivilegedRequest::DecryptTpmCredential { ciphertext } => {
            let mut ciphertext = match ciphertext.decode(MAX_TPM_CIPHERTEXT_BYTES) {
                Ok(value) => value,
                Err(error) => {
                    return PrivilegedResponse::Rejected {
                        message: bounded_response_message(error.to_string()),
                    };
                }
            };
            let result = actions.decrypt_tpm_credential(&ciphertext);
            use zeroize::Zeroize;
            ciphertext.zeroize();
            match result {
                Ok(mut plaintext) if plaintext.len() <= MAX_TPM_CREDENTIAL_BYTES => {
                    let payload = TpmCredentialPayload::from_bytes(&plaintext);
                    plaintext.zeroize();
                    PrivilegedResponse::TpmCredential { payload }
                }
                Ok(mut plaintext) => {
                    plaintext.zeroize();
                    PrivilegedResponse::Rejected {
                        message: "TPM plaintext exceeds its size limit".into(),
                    }
                }
                Err(error) => PrivilegedResponse::Rejected {
                    message: bounded_response_message(error.to_string()),
                },
            }
        }
        PrivilegedRequest::ApplyShares { .. } => match apply(request, paths, actions) {
            Ok(()) => PrivilegedResponse::Applied,
            Err(error) => PrivilegedResponse::Rejected {
                message: bounded_response_message(error.to_string()),
            },
        },
        PrivilegedRequest::ApplySambaAccounts { accounts } => {
            match validate_samba_accounts(accounts) {
                Ok(()) => match actions.apply_samba_accounts(accounts) {
                    Ok(()) => PrivilegedResponse::Applied,
                    Err(error) => PrivilegedResponse::Rejected {
                        message: bounded_response_message(error.to_string()),
                    },
                },
                Err(error) => PrivilegedResponse::Rejected {
                    message: bounded_response_message(error.to_string()),
                },
            }
        }
        PrivilegedRequest::SetSambaAccountEnabled {
            username,
            previous_enabled,
            enabled,
        } => {
            if !samba_username(username) {
                return PrivilegedResponse::Rejected {
                    message: "Samba account username is invalid".into(),
                };
            }
            if previous_enabled == enabled {
                return PrivilegedResponse::Rejected {
                    message: "Samba account state transition must change state".into(),
                };
            }
            match actions.set_samba_account_enabled(username, *previous_enabled, *enabled) {
                Ok(()) => PrivilegedResponse::Applied,
                Err(error) => PrivilegedResponse::Rejected {
                    message: bounded_response_message(error.to_string()),
                },
            }
        }
        PrivilegedRequest::RemoveSambaAccounts { usernames } => {
            match validate_samba_account_removals(usernames) {
                Ok(()) => match actions.remove_samba_accounts(usernames) {
                    Ok(()) => PrivilegedResponse::Applied,
                    Err(error) => PrivilegedResponse::Rejected {
                        message: bounded_response_message(error.to_string()),
                    },
                },
                Err(error) => PrivilegedResponse::Rejected {
                    message: bounded_response_message(error.to_string()),
                },
            }
        }
        PrivilegedRequest::ApplyCaddy { publications } => {
            match apply_caddy(publications, paths, actions) {
                Ok(()) => PrivilegedResponse::Applied,
                Err(error) => PrivilegedResponse::Rejected {
                    message: bounded_response_message(error.to_string()),
                },
            }
        }
        PrivilegedRequest::ApplyExternalFirewall { bindings } => {
            match apply_external_firewall(bindings, actions) {
                Ok(()) => PrivilegedResponse::Applied,
                Err(error) => PrivilegedResponse::Rejected {
                    message: bounded_response_message(error.to_string()),
                },
            }
        }
        PrivilegedRequest::CheckExternalFirewall { bindings } => {
            match check_external_firewall(bindings, actions) {
                Ok(()) => PrivilegedResponse::Applied,
                Err(error) => PrivilegedResponse::Rejected {
                    message: bounded_response_message(error.to_string()),
                },
            }
        }
        PrivilegedRequest::ApplyExternalNftables { bindings } => {
            match apply_external_nftables(bindings, actions) {
                Ok(()) => PrivilegedResponse::Applied,
                Err(error) => PrivilegedResponse::Rejected {
                    message: bounded_response_message(error.to_string()),
                },
            }
        }
        PrivilegedRequest::CheckExternalNftables { bindings } => {
            match check_external_nftables(bindings, actions) {
                Ok(()) => PrivilegedResponse::Applied,
                Err(error) => PrivilegedResponse::Rejected {
                    message: bounded_response_message(error.to_string()),
                },
            }
        }
        PrivilegedRequest::ApplyTraefik { publications } => {
            match apply_traefik(publications, paths, actions) {
                Ok(()) => PrivilegedResponse::Applied,
                Err(error) => PrivilegedResponse::Rejected {
                    message: bounded_response_message(error.to_string()),
                },
            }
        }
        PrivilegedRequest::ApplyDnsmasq {
            records,
            filter_rules,
        } => match apply_dnsmasq(records, filter_rules, paths, actions) {
            Ok(()) => PrivilegedResponse::Applied,
            Err(error) => PrivilegedResponse::Rejected {
                message: bounded_response_message(error.to_string()),
            },
        },
        PrivilegedRequest::ApplyUnbound {
            records,
            filter_rules,
            forward_zones,
        } => match apply_unbound(records, filter_rules, forward_zones, paths, actions) {
            Ok(()) => PrivilegedResponse::Applied,
            Err(error) => PrivilegedResponse::Rejected {
                message: bounded_response_message(error.to_string()),
            },
        },
        PrivilegedRequest::ApplyWireGuard { interfaces } => {
            match validate_wireguard_apply(interfaces) {
                Ok(()) => match actions.apply_wireguard(interfaces) {
                    Ok(()) => PrivilegedResponse::Applied,
                    Err(error) => PrivilegedResponse::Rejected {
                        message: bounded_response_message(error.to_string()),
                    },
                },
                Err(error) => PrivilegedResponse::Rejected {
                    message: bounded_response_message(error.to_string()),
                },
            }
        }
        PrivilegedRequest::RemoveWireGuard { names } => match validate_wireguard_remove(names) {
            Ok(()) => match actions.remove_wireguard(names) {
                Ok(()) => PrivilegedResponse::Applied,
                Err(error) => PrivilegedResponse::Rejected {
                    message: bounded_response_message(error.to_string()),
                },
            },
            Err(error) => PrivilegedResponse::Rejected {
                message: bounded_response_message(error.to_string()),
            },
        },
        PrivilegedRequest::ApplyOpenVpn { servers } => match validate_openvpn_apply(servers) {
            Ok(()) => match actions.apply_openvpn(servers, &paths.openvpn_runtime_directory) {
                Ok(()) => PrivilegedResponse::Applied,
                Err(error) => PrivilegedResponse::Rejected {
                    message: bounded_response_message(error.to_string()),
                },
            },
            Err(error) => PrivilegedResponse::Rejected {
                message: bounded_response_message(error.to_string()),
            },
        },
        PrivilegedRequest::RemoveOpenVpn { ids } => match validate_openvpn_remove(ids) {
            Ok(()) => match actions.remove_openvpn(ids, &paths.openvpn_runtime_directory) {
                Ok(()) => PrivilegedResponse::Applied,
                Err(error) => PrivilegedResponse::Rejected {
                    message: bounded_response_message(error.to_string()),
                },
            },
            Err(error) => PrivilegedResponse::Rejected {
                message: bounded_response_message(error.to_string()),
            },
        },
        PrivilegedRequest::ApplyOpenVpnClients { clients } => {
            match validate_openvpn_clients(clients) {
                Ok(()) => {
                    match actions.apply_openvpn_clients(clients, &paths.openvpn_runtime_directory) {
                        Ok(()) => PrivilegedResponse::Applied,
                        Err(error) => PrivilegedResponse::Rejected {
                            message: bounded_response_message(error.to_string()),
                        },
                    }
                }
                Err(error) => PrivilegedResponse::Rejected {
                    message: bounded_response_message(error.to_string()),
                },
            }
        }
        PrivilegedRequest::RemoveOpenVpnClients { ids } => match validate_openvpn_remove(ids) {
            Ok(()) => match actions.remove_openvpn_clients(ids, &paths.openvpn_runtime_directory) {
                Ok(()) => PrivilegedResponse::Applied,
                Err(error) => PrivilegedResponse::Rejected {
                    message: bounded_response_message(error.to_string()),
                },
            },
            Err(error) => PrivilegedResponse::Rejected {
                message: bounded_response_message(error.to_string()),
            },
        },
        PrivilegedRequest::ApplyOpenVpnClientDns {
            id,
            resolvers,
            domains,
        } => {
            let request = OpenVpnClientDnsApply {
                id: id.clone(),
                resolvers: resolvers.clone(),
                domains: domains.clone(),
            };
            match validate_openvpn_client_dns(&request) {
                Ok(()) => match actions
                    .apply_openvpn_client_dns(&request, &paths.openvpn_runtime_directory)
                {
                    Ok(()) => PrivilegedResponse::Applied,
                    Err(error) => PrivilegedResponse::Rejected {
                        message: bounded_response_message(error.to_string()),
                    },
                },
                Err(error) => PrivilegedResponse::Rejected {
                    message: bounded_response_message(error.to_string()),
                },
            }
        }
        PrivilegedRequest::ClearOpenVpnClientDns { id } => {
            match validate_openvpn_remove(std::slice::from_ref(id)) {
                Ok(()) => {
                    match actions.clear_openvpn_client_dns(id, &paths.openvpn_runtime_directory) {
                        Ok(()) => PrivilegedResponse::Applied,
                        Err(error) => PrivilegedResponse::Rejected {
                            message: bounded_response_message(error.to_string()),
                        },
                    }
                }
                Err(error) => PrivilegedResponse::Rejected {
                    message: bounded_response_message(error.to_string()),
                },
            }
        }
        PrivilegedRequest::ApplyTailnetDns { settings } => match validate_tailnet_dns(settings) {
            Ok(()) => match actions.apply_tailnet_dns(settings) {
                Ok(()) => PrivilegedResponse::Applied,
                Err(error) => PrivilegedResponse::Rejected {
                    message: bounded_response_message(error.to_string()),
                },
            },
            Err(error) => PrivilegedResponse::Rejected {
                message: bounded_response_message(error.to_string()),
            },
        },
        PrivilegedRequest::ClearTailnetDns => match actions.clear_tailnet_dns() {
            Ok(()) => PrivilegedResponse::Applied,
            Err(error) => PrivilegedResponse::Rejected {
                message: bounded_response_message(error.to_string()),
            },
        },
        PrivilegedRequest::Container {
            runtime,
            action,
            id,
            runtime_name,
            new_id,
            image,
            devices,
            ports,
            volumes,
            environment,
            seed_files,
            tmpfs_mounts,
            command,
            network,
            confirmation,
            expected_runtime_id,
            expected_runtime_state,
        } => {
            let runtime_name =
                resolve_container_runtime_name(action, id.as_deref(), runtime_name.as_deref());
            match validate_container_environment(environment).and_then(|()| {
                if matches!(
                    action,
                    ContainerAction::NetworkCreate | ContainerAction::NetworkRemove
                ) && runtime_name.is_some()
                {
                    bail!("runtime container name is invalid for network operations")
                }
                if !matches!(action, ContainerAction::Create)
                    && (!environment.is_empty() || !seed_files.is_empty() || !tmpfs_mounts.is_empty())
                {
                    bail!("container environment, seed files, and tmpfs mounts are only valid during create")
                }
                validate_container_command(command, matches!(action, ContainerAction::Create))?;
                validate_container_seed_files(seed_files, volumes, matches!(action, ContainerAction::Create))?;
                validate_container_tmpfs_mounts(tmpfs_mounts, matches!(action, ContainerAction::Create))?;
                if let Some(expected_runtime_id) = expected_runtime_id.as_deref() {
                    if !matches!(
                        action,
                        ContainerAction::Start
                            | ContainerAction::Stop
                            | ContainerAction::Remove
                            | ContainerAction::Rename
                            | ContainerAction::NetworkConnect
                            | ContainerAction::NetworkDisconnect
                    ) {
                        bail!("expected runtime ID is only valid for start, stop, remove, rename, or network connect/disconnect")
                    }
                    validate_expected_container_runtime_id(expected_runtime_id)?;
                }
                validate_container_runtime_state_precondition(
                    action,
                    expected_runtime_id.as_deref(),
                    expected_runtime_state.as_ref(),
                )?;
                if let Some(name) = runtime_name.as_deref()
                    && !valid_container_identifier(name)
                {
                    bail!("invalid runtime container name")
                }
                validate_container_request_with_new_id_and_confirmation(
                    action,
                    id.as_deref(),
                    new_id.as_deref(),
                    image.as_deref(),
                    devices,
                    ports,
                    volumes,
                    command,
                    network.as_deref(),
                    confirmation.as_deref(),
                )
            }) {
                Ok(()) => {
                    match actions.manage_container(ContainerCommand {
                        runtime,
                        action,
                        workload_id: id.as_deref(),
                        runtime_name: runtime_name.as_deref(),
                        new_id: new_id.as_deref(),
                        image: image.as_deref(),
                        devices,
                        ports,
                        volumes,
                        environment,
                        seed_files,
                        tmpfs_mounts,
                        command,
                        network: network.as_deref(),
                        confirmation: confirmation.as_deref(),
                        expected_runtime_id: expected_runtime_id.as_deref(),
                        expected_runtime_state: expected_runtime_state.as_ref(),
                    }) {
                        Ok(output) if output.len() <= MAX_CONTAINER_OUTPUT_BYTES => {
                            PrivilegedResponse::Containers { output }
                        }
                        Ok(_) => PrivilegedResponse::Rejected {
                            message: "container runtime response exceeds its limit".into(),
                        },
                        Err(error) => PrivilegedResponse::Rejected {
                            message: bounded_response_message(error.to_string()),
                        },
                    }
                }
                Err(error) => PrivilegedResponse::Rejected {
                    message: bounded_response_message(error.to_string()),
                },
            }
        }
        PrivilegedRequest::PurgeManagedVolumes {
            runtime,
            request_id,
            container,
            volumes,
            confirmation,
        } => match validate_managed_volume_purge_request(
            *request_id,
            container,
            volumes,
            confirmation,
        ) {
            Ok(()) => match actions.purge_managed_volumes(
                runtime,
                *request_id,
                container,
                volumes,
                confirmation,
            ) {
                Ok(receipt)
                    if receipt.request_id == *request_id
                        && receipt.runtime == *runtime
                        && receipt.container == *container
                        && receipt.complete
                        && !receipt.receipt_id.is_nil()
                        && receipt.volumes.len() == volumes.len()
                        && receipt.volumes.iter().zip(volumes.iter()).all(
                            |(evidence, requested)| {
                                evidence.name == requested.name
                                    && evidence.mount_path == requested.mount_path
                                    && evidence.shared_scope == requested.shared_scope
                                    && evidence.storage_root == requested.storage_root
                                    && matches!(
                                        evidence.state,
                                        ManagedVolumePurgeState::Removed
                                            | ManagedVolumePurgeState::AlreadyAbsent
                                    )
                                    && (evidence.state != ManagedVolumePurgeState::Removed
                                        || (evidence.device > 0
                                            && evidence.inode > 0
                                            && evidence.subvolume_uuid.as_ref().is_none_or(
                                                |subvolume_uuid| {
                                                    uuid::Uuid::parse_str(subvolume_uuid).is_ok_and(
                                                        |parsed| {
                                                            parsed.to_string() == *subvolume_uuid
                                                        },
                                                    )
                                                },
                                            )))
                            },
                        ) =>
                {
                    PrivilegedResponse::ManagedVolumesPurged { receipt }
                }
                Ok(_) => PrivilegedResponse::Rejected {
                    message: "helper returned incomplete or mismatched volume purge evidence"
                        .into(),
                },
                Err(error) => PrivilegedResponse::Rejected {
                    message: bounded_response_message(error.to_string()),
                },
            },
            Err(error) => PrivilegedResponse::Rejected {
                message: bounded_response_message(error.to_string()),
            },
        },
        PrivilegedRequest::AcknowledgeManagedVolumePurge {
            request_id,
            receipt_id,
        } => {
            if request_id.is_nil() || receipt_id.is_nil() {
                PrivilegedResponse::Rejected {
                    message: "managed-volume purge receipt identity is invalid".into(),
                }
            } else {
                match actions.acknowledge_managed_volume_purge(*request_id, *receipt_id) {
                    Ok(()) => PrivilegedResponse::ManagedVolumePurgeAcknowledged {
                        request_id: *request_id,
                    },
                    Err(error) => PrivilegedResponse::Rejected {
                        message: bounded_response_message(error.to_string()),
                    },
                }
            }
        }
        PrivilegedRequest::OpenVsCode { runtime, command } => {
            match validate_openvscode_action(command) {
                Ok(()) => match actions.manage_openvscode(OpenVsCodeCommand {
                    runtime,
                    action: command,
                    workspace_root: &paths.openvscode_workspace_root,
                    uid: paths.openvscode_uid,
                    gid: paths.openvscode_gid,
                }) {
                    Ok(output) if output.len() <= MAX_CONTAINER_OUTPUT_BYTES => {
                        PrivilegedResponse::Containers { output }
                    }
                    Ok(_) => PrivilegedResponse::Rejected {
                        message: "OpenVSCode runtime response exceeds its limit".into(),
                    },
                    Err(error) => PrivilegedResponse::Rejected {
                        // Preserve the bounded cause chain so runtime diagnostics survive the
                        // privileged protocol boundary without returning unbounded output.
                        message: bounded_response_message(format!("{error:#}")),
                    },
                },
                Err(error) => PrivilegedResponse::Rejected {
                    message: bounded_response_message(error.to_string()),
                },
            }
        }
        PrivilegedRequest::ListManagedVolumeRoots => match actions.list_managed_volume_roots() {
            Ok(roots) if roots.len() <= 64 => PrivilegedResponse::ManagedVolumeRoots { roots },
            Ok(_) => PrivilegedResponse::Rejected {
                message: "managed workload storage root list exceeds its limit".into(),
            },
            Err(error) => PrivilegedResponse::Rejected {
                message: bounded_response_message(error.to_string()),
            },
        },
        PrivilegedRequest::ListManagedVolumeCopies { container } => {
            match validate_managed_volume_copy_list_container(container)
                .and_then(|()| actions.list_managed_volume_copies(container))
            {
                Ok(copies) if copies.len() <= 256 => {
                    PrivilegedResponse::ManagedVolumeCopies { copies }
                }
                Ok(_) => PrivilegedResponse::Rejected {
                    message: "managed workload volume receipt list exceeds its limit".into(),
                },
                Err(error) => PrivilegedResponse::Rejected {
                    message: bounded_response_message(error.to_string()),
                },
            }
        }
        PrivilegedRequest::RegisterManagedVolumeRoot { id, mount_path } => {
            match validate_managed_volume_root_id(id)
                .and_then(|()| validate_managed_volume_mount_path(mount_path))
            {
                Ok(()) => match actions.register_managed_volume_root(id, mount_path) {
                    Ok(root) => PrivilegedResponse::ManagedVolumeRoots { roots: vec![root] },
                    Err(error) => PrivilegedResponse::Rejected {
                        message: bounded_response_message(error.to_string()),
                    },
                },
                Err(error) => PrivilegedResponse::Rejected {
                    message: bounded_response_message(error.to_string()),
                },
            }
        }
        PrivilegedRequest::UnregisterManagedVolumeRoot { id } => {
            match validate_managed_volume_root_id(id) {
                Ok(()) => match actions.unregister_managed_volume_root(id) {
                    Ok(()) => PrivilegedResponse::Applied,
                    Err(error) => PrivilegedResponse::Rejected {
                        message: bounded_response_message(error.to_string()),
                    },
                },
                Err(error) => PrivilegedResponse::Rejected {
                    message: bounded_response_message(error.to_string()),
                },
            }
        }
        PrivilegedRequest::CopyManagedVolume { copy } => match validate_managed_volume_copy(copy) {
            Ok(()) => match actions.copy_managed_volume(copy) {
                Ok(target_subvolume_uuid)
                    if uuid::Uuid::parse_str(&target_subvolume_uuid).is_ok_and(|uuid| {
                        !uuid.is_nil() && uuid.to_string() == target_subvolume_uuid
                    }) =>
                {
                    PrivilegedResponse::ManagedVolumeCopied {
                        container: copy.container.clone(),
                        volume: copy.volume.clone(),
                        source_root: copy.source_root.clone(),
                        target_root: copy.target_root.clone(),
                        target_subvolume_uuid,
                    }
                }
                Ok(_) => PrivilegedResponse::Rejected {
                    message: "helper returned an invalid managed volume copy receipt".into(),
                },
                Err(error) => PrivilegedResponse::Rejected {
                    message: bounded_response_message(error.to_string()),
                },
            },
            Err(error) => PrivilegedResponse::Rejected {
                message: bounded_response_message(error.to_string()),
            },
        },
        PrivilegedRequest::PreflightManagedVolumeCopy { copy } => {
            match validate_managed_volume_copy(copy) {
                Ok(()) => match actions.preflight_managed_volume_copy(copy) {
                    Ok(()) => PrivilegedResponse::ManagedVolumeCopyPreflight {
                        container: copy.container.clone(),
                        volume: copy.volume.clone(),
                        source_root: copy.source_root.clone(),
                        target_root: copy.target_root.clone(),
                    },
                    Err(error) => PrivilegedResponse::Rejected {
                        message: bounded_response_message(error.to_string()),
                    },
                },
                Err(error) => PrivilegedResponse::Rejected {
                    message: bounded_response_message(error.to_string()),
                },
            }
        }
        PrivilegedRequest::RecoverManagedVolumeCopies { recovery } => {
            match validate_managed_volume_copy_recovery(recovery) {
                Ok(()) => match actions.recover_managed_volume_copies(recovery) {
                    Ok(removed_subvolumes) => PrivilegedResponse::ManagedVolumeCopiesRecovered {
                        container: recovery.container.clone(),
                        source_root: recovery.source_root.clone(),
                        target_root: recovery.target_root.clone(),
                        removed_subvolumes,
                    },
                    Err(error) => PrivilegedResponse::Rejected {
                        message: bounded_response_message(error.to_string()),
                    },
                },
                Err(error) => PrivilegedResponse::Rejected {
                    message: bounded_response_message(error.to_string()),
                },
            }
        }
        PrivilegedRequest::RollbackManagedVolumeCopy { rollback } => {
            match validate_managed_volume_copy_rollback(rollback) {
                Ok(()) => match actions.rollback_managed_volume_copy(rollback) {
                    Ok(already_rolled_back) => PrivilegedResponse::ManagedVolumeCopyRolledBack {
                        container: rollback.container.clone(),
                        volume: rollback.volume.clone(),
                        source_root: rollback.source_root.clone(),
                        target_root: rollback.target_root.clone(),
                        already_rolled_back,
                    },
                    Err(error) => PrivilegedResponse::Rejected {
                        message: bounded_response_message(error.to_string()),
                    },
                },
                Err(error) => PrivilegedResponse::Rejected {
                    message: bounded_response_message(error.to_string()),
                },
            }
        }
        PrivilegedRequest::RetireManagedVolume { retirement } => {
            match validate_managed_volume_retirement(retirement) {
                Ok(()) => match actions.retire_managed_volume(retirement) {
                    Ok(()) => PrivilegedResponse::ManagedVolumeRetired {
                        container: retirement.container.clone(),
                        volume: retirement.volume.clone(),
                        source_root: retirement.source_root.clone(),
                        target_root: retirement.target_root.clone(),
                    },
                    Err(error) => PrivilegedResponse::Rejected {
                        message: bounded_response_message(error.to_string()),
                    },
                },
                Err(error) => PrivilegedResponse::Rejected {
                    message: bounded_response_message(error.to_string()),
                },
            }
        }
        PrivilegedRequest::CreateManagedBackupSnapshot { lease_id, source } => {
            match validate_managed_backup_snapshot_lease_id(lease_id)
                .and_then(|()| validate_managed_backup_volume_source(source))
            {
                Ok(()) => match actions.create_managed_backup_snapshot(source, lease_id) {
                    Ok(lease)
                        if lease.lease_id.len() <= 64
                            && lease.snapshot_path.is_absolute()
                            && lease.snapshot_path.to_str().is_some() =>
                    {
                        PrivilegedResponse::ManagedBackupSnapshotCreated { lease }
                    }
                    Ok(_) => PrivilegedResponse::Rejected {
                        message: "helper returned an invalid managed backup snapshot lease".into(),
                    },
                    Err(error) => PrivilegedResponse::Rejected {
                        message: bounded_response_message(error.to_string()),
                    },
                },
                Err(error) => PrivilegedResponse::Rejected {
                    message: bounded_response_message(error.to_string()),
                },
            }
        }
        PrivilegedRequest::CreateManagedStateBackupSnapshot { lease_id, root } => {
            match validate_managed_backup_snapshot_lease_id(lease_id) {
                Ok(()) => match actions.create_managed_state_backup_snapshot(*root, lease_id) {
                    Ok(lease)
                        if lease.lease_id == *lease_id
                            && lease.snapshot_path.is_absolute()
                            && lease.snapshot_path.to_str().is_some() =>
                    {
                        PrivilegedResponse::ManagedStateBackupSnapshotCreated { lease }
                    }
                    Ok(_) => PrivilegedResponse::Rejected {
                        message: "helper returned an invalid managed state snapshot lease".into(),
                    },
                    Err(error) => PrivilegedResponse::Rejected {
                        message: bounded_response_message(error.to_string()),
                    },
                },
                Err(error) => PrivilegedResponse::Rejected {
                    message: bounded_response_message(error.to_string()),
                },
            }
        }
        PrivilegedRequest::ReleaseManagedStateBackupSnapshot { lease_id } => {
            match validate_managed_backup_snapshot_lease_id(lease_id) {
                Ok(()) => match actions.release_managed_state_backup_snapshot(lease_id) {
                    Ok(already_released) => {
                        PrivilegedResponse::ManagedStateBackupSnapshotReleased {
                            lease_id: lease_id.clone(),
                            already_released,
                        }
                    }
                    Err(error) => PrivilegedResponse::Rejected {
                        message: bounded_response_message(error.to_string()),
                    },
                },
                Err(error) => PrivilegedResponse::Rejected {
                    message: bounded_response_message(error.to_string()),
                },
            }
        }
        PrivilegedRequest::ReleaseManagedBackupSnapshot { lease_id } => {
            match validate_managed_backup_snapshot_lease_id(lease_id) {
                Ok(()) => match actions.release_managed_backup_snapshot(lease_id) {
                    Ok(already_released) => PrivilegedResponse::ManagedBackupSnapshotReleased {
                        lease_id: lease_id.clone(),
                        already_released,
                    },
                    Err(error) => PrivilegedResponse::Rejected {
                        message: bounded_response_message(error.to_string()),
                    },
                },
                Err(error) => PrivilegedResponse::Rejected {
                    message: bounded_response_message(error.to_string()),
                },
            }
        }
        PrivilegedRequest::ListManagedBackupSnapshots => {
            match actions.list_managed_backup_snapshots() {
                Ok(leases) if leases.len() <= 4096 => {
                    PrivilegedResponse::ManagedBackupSnapshots { leases }
                }
                Ok(_) => PrivilegedResponse::Rejected {
                    message: "managed backup snapshot inventory exceeds its limit".into(),
                },
                Err(error) => PrivilegedResponse::Rejected {
                    message: bounded_response_message(error.to_string()),
                },
            }
        }
        PrivilegedRequest::ListUntrackedManagedBackupSnapshots => {
            match actions.list_untracked_managed_backup_snapshots() {
                Ok(snapshots) if snapshots.len() <= 4096 => {
                    PrivilegedResponse::ManagedBackupSnapshotOrphans { snapshots }
                }
                Ok(_) => PrivilegedResponse::Rejected {
                    message: "untracked managed backup snapshot inventory exceeds its limit".into(),
                },
                Err(error) => PrivilegedResponse::Rejected {
                    message: bounded_response_message(error.to_string()),
                },
            }
        }
        PrivilegedRequest::CleanupManagedBackupSnapshot { cleanup } => {
            match validate_managed_backup_snapshot_cleanup(cleanup) {
                Ok(()) => match actions.cleanup_managed_backup_snapshot(cleanup) {
                    Ok(already_released) => PrivilegedResponse::ManagedBackupSnapshotCleaned {
                        lease_id: cleanup.lease_id.clone(),
                        already_released,
                    },
                    Err(error) => PrivilegedResponse::Rejected {
                        message: bounded_response_message(error.to_string()),
                    },
                },
                Err(error) => PrivilegedResponse::Rejected {
                    message: bounded_response_message(error.to_string()),
                },
            }
        }
        PrivilegedRequest::PrepareManagedBackupVolumeRestore { restore_id, target } => {
            match validate_managed_backup_snapshot_lease_id(restore_id)
                .and_then(|()| validate_managed_backup_volume_restore_target(target))
            {
                Ok(()) => match actions.prepare_managed_backup_volume_restore(target, restore_id) {
                    Ok(lease)
                        if lease.restore_id == *restore_id
                            && lease.staging_path.is_absolute()
                            && lease.staging_path.to_str().is_some() =>
                    {
                        PrivilegedResponse::ManagedBackupVolumeRestorePrepared { lease }
                    }
                    Ok(_) => PrivilegedResponse::Rejected {
                        message: "helper returned an invalid app-volume restore lease".into(),
                    },
                    Err(error) => PrivilegedResponse::Rejected {
                        message: bounded_response_message(error.to_string()),
                    },
                },
                Err(error) => PrivilegedResponse::Rejected {
                    message: bounded_response_message(error.to_string()),
                },
            }
        }
        PrivilegedRequest::CommitManagedBackupVolumeRestore {
            restore_id,
            job_id,
            version,
            confirmation,
            target,
        } => {
            match validate_managed_backup_snapshot_lease_id(restore_id)
                .and_then(|()| validate_managed_backup_volume_restore_target(target))
                .and_then(|()| {
                    validate_managed_backup_volume_restore_confirmation(
                        target,
                        job_id,
                        version,
                        confirmation,
                    )
                }) {
                Ok(()) => match actions.commit_managed_backup_volume_restore(
                    target,
                    restore_id,
                    job_id,
                    version,
                    confirmation,
                ) {
                    Ok(()) => PrivilegedResponse::ManagedBackupVolumeRestoreCommitted {
                        restore_id: restore_id.clone(),
                    },
                    Err(error) => PrivilegedResponse::Rejected {
                        message: bounded_response_message(error.to_string()),
                    },
                },
                Err(error) => PrivilegedResponse::Rejected {
                    message: bounded_response_message(error.to_string()),
                },
            }
        }
        PrivilegedRequest::FinalizeManagedBackupVolumeRestore { restore_id, target } => {
            match validate_managed_backup_snapshot_lease_id(restore_id)
                .and_then(|()| validate_managed_backup_volume_restore_target(target))
            {
                Ok(()) => {
                    match actions.finalize_managed_backup_volume_restore(target, restore_id) {
                        Ok(()) => PrivilegedResponse::ManagedBackupVolumeRestoreFinalized {
                            restore_id: restore_id.clone(),
                        },
                        Err(error) => PrivilegedResponse::Rejected {
                            message: bounded_response_message(error.to_string()),
                        },
                    }
                }
                Err(error) => PrivilegedResponse::Rejected {
                    message: bounded_response_message(error.to_string()),
                },
            }
        }
        PrivilegedRequest::AbortManagedBackupVolumeRestore { restore_id, target } => {
            match validate_managed_backup_snapshot_lease_id(restore_id)
                .and_then(|()| validate_managed_backup_volume_restore_target(target))
            {
                Ok(()) => match actions.abort_managed_backup_volume_restore(target, restore_id) {
                    Ok(already_aborted) => PrivilegedResponse::ManagedBackupVolumeRestoreAborted {
                        restore_id: restore_id.clone(),
                        already_aborted,
                    },
                    Err(error) => PrivilegedResponse::Rejected {
                        message: bounded_response_message(error.to_string()),
                    },
                },
                Err(error) => PrivilegedResponse::Rejected {
                    message: bounded_response_message(error.to_string()),
                },
            }
        }
        PrivilegedRequest::ResumeManagedBackupVolumeRestore { restore_id, target } => {
            match validate_managed_backup_snapshot_lease_id(restore_id)
                .and_then(|()| validate_managed_backup_volume_restore_target(target))
            {
                Ok(()) => match actions.resume_managed_backup_volume_restore(target, restore_id) {
                    Ok(()) => PrivilegedResponse::ManagedBackupVolumeRestoreResumed {
                        restore_id: restore_id.clone(),
                    },
                    Err(error) => PrivilegedResponse::Rejected {
                        message: bounded_response_message(error.to_string()),
                    },
                },
                Err(error) => PrivilegedResponse::Rejected {
                    message: bounded_response_message(error.to_string()),
                },
            }
        }
        PrivilegedRequest::ListManagedBackupVolumeRestores => {
            match actions.list_managed_backup_volume_restores() {
                Ok(restores) => PrivilegedResponse::ManagedBackupVolumeRestores { restores },
                Err(error) => PrivilegedResponse::Rejected {
                    message: bounded_response_message(error.to_string()),
                },
            }
        }
        PrivilegedRequest::HostFilesystemList { path } => {
            match validate_host_directory_path(path) {
                Ok(path) => match actions.list_host_directory(&path) {
                    Ok(entries) if entries.len() <= MAX_HOST_DIRECTORY_ENTRIES => {
                        // Do not advertise a child that a later request must reject. Kernel
                        // pseudo-filesystems are intentionally outside the browser surface.
                        let entries = entries
                            .into_iter()
                            .filter(|entry| validate_host_directory_path(&entry.path).is_ok())
                            .collect();
                        PrivilegedResponse::HostFilesystemEntries { entries }
                    }
                    Ok(_) => PrivilegedResponse::Rejected {
                        message: "host directory listing exceeds its limit".into(),
                    },
                    Err(error) => PrivilegedResponse::Rejected {
                        message: bounded_response_message(error.to_string()),
                    },
                },
                Err(error) => PrivilegedResponse::Rejected {
                    message: bounded_response_message(error.to_string()),
                },
            }
        }
        PrivilegedRequest::HostFilesystemReadText { path } => match validate_host_file_path(path) {
            Ok(path) => match actions.read_host_text_file(&path) {
                Ok(content) if content.len() <= MAX_HOST_TEXT_READ_BYTES => {
                    let bytes = content.len();
                    PrivilegedResponse::HostFilesystemText { content, bytes }
                }
                Ok(_) => PrivilegedResponse::Rejected {
                    message: "host text file exceeds its read limit".into(),
                },
                Err(error) => PrivilegedResponse::Rejected {
                    message: bounded_response_message(error.to_string()),
                },
            },
            Err(error) => PrivilegedResponse::Rejected {
                message: bounded_response_message(error.to_string()),
            },
        },
        PrivilegedRequest::HostFilesystemWriteText { path, content } => {
            if content.len() > MAX_HOST_TEXT_WRITE_BYTES {
                return PrivilegedResponse::Rejected {
                    message: "host text content exceeds its limit".into(),
                };
            }
            match validate_host_file_path(path) {
                Ok(path) => match actions.write_host_text_file(&path, content) {
                    Ok(bytes) if bytes <= MAX_HOST_TEXT_WRITE_BYTES => {
                        PrivilegedResponse::HostFilesystemWritten { bytes }
                    }
                    Ok(_) => PrivilegedResponse::Rejected {
                        message: "host text write exceeds its limit".into(),
                    },
                    Err(error) => PrivilegedResponse::Rejected {
                        message: bounded_response_message(error.to_string()),
                    },
                },
                Err(error) => PrivilegedResponse::Rejected {
                    message: bounded_response_message(error.to_string()),
                },
            }
        }
        PrivilegedRequest::HostFilesystemCreateArchive { request } => match request.validate() {
            Ok(()) => match actions.create_host_archive(request) {
                Ok((entries, bytes))
                    if entries <= MAX_HOST_ARCHIVE_ENTRIES && bytes <= MAX_HOST_ARCHIVE_BYTES =>
                {
                    PrivilegedResponse::HostFilesystemArchiveCreated { entries, bytes }
                }
                Ok(_) => PrivilegedResponse::Rejected {
                    message: "host archive exceeds its entry or byte limit".into(),
                },
                Err(error) => PrivilegedResponse::Rejected {
                    message: bounded_response_message(error.to_string()),
                },
            },
            Err(error) => PrivilegedResponse::Rejected {
                message: bounded_response_message(error.to_string()),
            },
        },
        PrivilegedRequest::ManageApfsVolume { command } => match command
            .validate()
            .and_then(|()| actions.manage_apfs_volume(command))
        {
            Ok(volume) => PrivilegedResponse::ApfsVolumeManaged { volume },
            Err(error) => PrivilegedResponse::Rejected {
                message: bounded_response_message(error.to_string()),
            },
        },
        PrivilegedRequest::FormatStorage { command } => match validate_storage_format(command) {
            Ok(()) => match actions.format_storage(command) {
                Ok(()) => PrivilegedResponse::StorageFormatted {
                    device: command.device.clone(),
                    filesystem: command.filesystem.clone(),
                },
                Err(error) => PrivilegedResponse::Rejected {
                    message: bounded_response_message(error.to_string()),
                },
            },
            Err(error) => PrivilegedResponse::Rejected {
                message: bounded_response_message(error.to_string()),
            },
        },
        PrivilegedRequest::CreateMdRaid { command } => match command
            .validate()
            .and_then(|()| actions.create_md_raid(command))
        {
            Ok(()) => PrivilegedResponse::MdRaidCreated {
                array_device: command.array_device.clone(),
                level: command.level,
                members: command.members.clone(),
            },
            Err(error) => PrivilegedResponse::Rejected {
                message: bounded_response_message(error.to_string()),
            },
        },
        PrivilegedRequest::AssembleMdRaid { command } => match command
            .validate()
            .and_then(|()| actions.assemble_md_raid(command))
        {
            Ok(()) => PrivilegedResponse::MdRaidAssembled {
                array_device: command.array_device.clone(),
                level: command.level,
                array_uuid: command.array_uuid.clone(),
                members: command.members.clone(),
            },
            Err(error) => PrivilegedResponse::Rejected {
                message: bounded_response_message(error.to_string()),
            },
        },
        PrivilegedRequest::MountStorage { command } => match command
            .validate()
            .and_then(|()| actions.mount_storage(command))
        {
            Ok(mount_path) => PrivilegedResponse::StorageMounted {
                id: command.id.clone(),
                mount_path,
                filesystem: command.filesystem.clone(),
            },
            Err(error) => PrivilegedResponse::Rejected {
                message: bounded_response_message(error.to_string()),
            },
        },
        PrivilegedRequest::UnmountStorage { command } => match command
            .validate()
            .and_then(|()| actions.unmount_storage(command))
        {
            Ok(already_unmounted) => PrivilegedResponse::StorageUnmounted {
                id: command.id.clone(),
                already_unmounted,
            },
            Err(error) => PrivilegedResponse::Rejected {
                message: bounded_response_message(error.to_string()),
            },
        },
        PrivilegedRequest::RecoverStorageMount { command } => match command
            .validate()
            .and_then(|()| actions.recover_storage_mount(command))
        {
            Ok((mount_path, already_mounted)) => PrivilegedResponse::StorageMountRecovered {
                id: command.id.clone(),
                mount_path,
                already_mounted,
            },
            Err(error) => PrivilegedResponse::Rejected {
                message: bounded_response_message(error.to_string()),
            },
        },
        PrivilegedRequest::ListStorageMounts => match actions.list_storage_mounts() {
            Ok(mounts) => PrivilegedResponse::StorageMounts { mounts },
            Err(error) => PrivilegedResponse::Rejected {
                message: bounded_response_message(error.to_string()),
            },
        },
        PrivilegedRequest::InspectBtrfsMount { id } => {
            match validate_storage_mount_id(id).and_then(|()| actions.inspect_btrfs_mount(id)) {
                Ok(diagnostics) => PrivilegedResponse::BtrfsMountDiagnostics { diagnostics },
                Err(error) => PrivilegedResponse::Rejected {
                    message: bounded_response_message(error.to_string()),
                },
            }
        }
        PrivilegedRequest::LuksFormat { command } => match validate_luks_format(command) {
            Ok(()) => match actions.format_luks(command) {
                Ok(()) => PrivilegedResponse::LuksFormatted {
                    device: command.device.clone(),
                    mapper: command.mapper_name(),
                },
                Err(error) => PrivilegedResponse::Rejected {
                    message: bounded_response_message(error.to_string()),
                },
            },
            Err(error) => PrivilegedResponse::Rejected {
                message: bounded_response_message(error.to_string()),
            },
        },
        PrivilegedRequest::LuksOpen { command } => match validate_luks_open(command) {
            Ok(()) => match actions.open_luks(command) {
                Ok(already_open) => PrivilegedResponse::LuksOpened {
                    device: command.device.clone(),
                    mapper: command.mapper.clone(),
                    already_open,
                },
                Err(error) => PrivilegedResponse::Rejected {
                    message: bounded_response_message(error.to_string()),
                },
            },
            Err(error) => PrivilegedResponse::Rejected {
                message: bounded_response_message(error.to_string()),
            },
        },
        PrivilegedRequest::LuksOpenAndMount { command } => {
            match validate_luks_open_and_mount(command) {
                Ok(()) => match actions.open_luks_and_mount(command) {
                    Ok((mount_path, already_open, already_mounted)) => {
                        PrivilegedResponse::LuksMounted {
                            device: command.device.clone(),
                            mapper: command.mapper.clone(),
                            mount_id: command.mount.id.clone(),
                            mount_path,
                            already_open,
                            already_mounted,
                        }
                    }
                    Err(error) => PrivilegedResponse::Rejected {
                        message: bounded_response_message(error.to_string()),
                    },
                },
                Err(error) => PrivilegedResponse::Rejected {
                    message: bounded_response_message(error.to_string()),
                },
            }
        }
        PrivilegedRequest::EnableLuksBootUnlock { command } => match command
            .validate()
            .and_then(|()| actions.enable_luks_boot_unlock(command))
        {
            Ok(()) => match command.credential_name() {
                Ok(credential_name) => PrivilegedResponse::LuksBootUnlockEnabled {
                    id: command.id.clone(),
                    credential_name,
                },
                Err(error) => PrivilegedResponse::Rejected {
                    message: bounded_response_message(error.to_string()),
                },
            },
            Err(error) => PrivilegedResponse::Rejected {
                message: bounded_response_message(error.to_string()),
            },
        },
        PrivilegedRequest::DisableLuksBootUnlock { command } => match command
            .validate()
            .and_then(|()| actions.disable_luks_boot_unlock(command))
        {
            Ok(()) => PrivilegedResponse::LuksBootUnlockDisabled {
                id: command.id.clone(),
            },
            Err(error) => PrivilegedResponse::Rejected {
                message: bounded_response_message(error.to_string()),
            },
        },
        PrivilegedRequest::LuksClose { command } => match validate_luks_close(command) {
            Ok(()) => match actions.close_luks(command) {
                Ok(already_closed) => PrivilegedResponse::LuksClosed {
                    device: command.device.clone(),
                    mapper: command.mapper.clone(),
                    already_closed,
                },
                Err(error) => PrivilegedResponse::Rejected {
                    message: bounded_response_message(error.to_string()),
                },
            },
            Err(error) => PrivilegedResponse::Rejected {
                message: bounded_response_message(error.to_string()),
            },
        },
        PrivilegedRequest::LuksStatus { command } => match validate_luks_status(command) {
            Ok(()) => match actions.luks_status(command) {
                Ok(open) => PrivilegedResponse::LuksStatus {
                    device: command.device.clone(),
                    mapper: command.mapper.clone(),
                    open,
                },
                Err(error) => PrivilegedResponse::Rejected {
                    message: bounded_response_message(error.to_string()),
                },
            },
            Err(error) => PrivilegedResponse::Rejected {
                message: bounded_response_message(error.to_string()),
            },
        },
        PrivilegedRequest::LuksRotateKey { command } => match validate_luks_rotate_key(command) {
            Ok(()) => match actions.rotate_luks_key(command) {
                Ok(()) => PrivilegedResponse::LuksKeyRotated {
                    device: command.device.clone(),
                },
                Err(error) => PrivilegedResponse::Rejected {
                    message: bounded_response_message(error.to_string()),
                },
            },
            Err(error) => PrivilegedResponse::Rejected {
                message: bounded_response_message(error.to_string()),
            },
        },
        PrivilegedRequest::LuksEnrollRecoveryKey { command } => {
            match validate_luks_recovery_enrollment(command) {
                Ok(()) => match actions.enroll_luks_recovery_key(command) {
                    Ok(()) => PrivilegedResponse::LuksRecoveryKeyEnrolled {
                        device: command.device.clone(),
                    },
                    Err(error) => PrivilegedResponse::Rejected {
                        message: bounded_response_message(error.to_string()),
                    },
                },
                Err(error) => PrivilegedResponse::Rejected {
                    message: bounded_response_message(error.to_string()),
                },
            }
        }
        PrivilegedRequest::LuksRemoveRecoveryKey { command } => {
            match validate_luks_recovery_removal(command) {
                Ok(()) => match actions.remove_luks_recovery_key(command) {
                    Ok(()) => PrivilegedResponse::LuksRecoveryKeyRemoved {
                        device: command.device.clone(),
                    },
                    Err(error) => PrivilegedResponse::Rejected {
                        message: bounded_response_message(error.to_string()),
                    },
                },
                Err(error) => PrivilegedResponse::Rejected {
                    message: bounded_response_message(error.to_string()),
                },
            }
        }
        PrivilegedRequest::LuksRotateRecoveryKey { command } => {
            match validate_luks_recovery_rotation(command) {
                Ok(()) => match actions.rotate_luks_recovery_key(command) {
                    Ok(()) => PrivilegedResponse::LuksRecoveryKeyRotated {
                        device: command.device.clone(),
                    },
                    Err(error) => PrivilegedResponse::Rejected {
                        message: bounded_response_message(error.to_string()),
                    },
                },
                Err(error) => PrivilegedResponse::Rejected {
                    message: bounded_response_message(error.to_string()),
                },
            }
        }
        PrivilegedRequest::Power {
            action,
            confirmation,
        } => match validate_power_confirmation(action, confirmation) {
            Ok(()) => match actions.power(action) {
                Ok(()) => PrivilegedResponse::PowerScheduled {
                    action: action.clone(),
                },
                Err(error) => PrivilegedResponse::Rejected {
                    message: bounded_response_message(error.to_string()),
                },
            },
            Err(error) => PrivilegedResponse::Rejected {
                message: bounded_response_message(error.to_string()),
            },
        },
        PrivilegedRequest::FenceLibvirtNode { command } => {
            match validate_libvirt_fence_command(command) {
                Ok(()) => match actions.fence_libvirt_node(command) {
                    Ok(receipt) => PrivilegedResponse::LibvirtNodeFenced { receipt },
                    Err(error) => PrivilegedResponse::Rejected {
                        message: bounded_response_message(error.to_string()),
                    },
                },
                Err(error) => PrivilegedResponse::Rejected {
                    message: bounded_response_message(error.to_string()),
                },
            }
        }
        PrivilegedRequest::VerifyLibvirtFence { command } => {
            match validate_libvirt_fence_command(command) {
                Ok(()) => match actions.verify_libvirt_fence(command) {
                    Ok(receipt) => PrivilegedResponse::LibvirtFenceVerified { receipt },
                    Err(error) => PrivilegedResponse::Rejected {
                        message: bounded_response_message(error.to_string()),
                    },
                },
                Err(error) => PrivilegedResponse::Rejected {
                    message: bounded_response_message(error.to_string()),
                },
            }
        }
        PrivilegedRequest::CheckLibvirtAuthority { command } => {
            match validate_libvirt_authority_check(command) {
                Ok(()) => match actions.check_libvirt_authority(command) {
                    Ok(()) => PrivilegedResponse::LibvirtAuthorityValid {
                        cluster_id: command.cluster_id.clone(),
                        node_id: command.node_id.clone(),
                        authority_epoch: command.authority_epoch,
                    },
                    Err(error) => PrivilegedResponse::Rejected {
                        message: bounded_response_message(error.to_string()),
                    },
                },
                Err(error) => PrivilegedResponse::Rejected {
                    message: bounded_response_message(error.to_string()),
                },
            }
        }
        PrivilegedRequest::RunGenerationJob { job_id } => match actions.run_generation_job(*job_id)
        {
            Ok(()) => PrivilegedResponse::GenerationJobStarted { job_id: *job_id },
            Err(error) => PrivilegedResponse::Rejected {
                message: bounded_response_message(error.to_string()),
            },
        },
        PrivilegedRequest::RefreshCoreRelease { tag } => match validate_core_release_tag(tag) {
            Ok(()) => match linux_core_release_target() {
                Some(target) => match actions.refresh_core_release(tag, target) {
                    Ok(()) => PrivilegedResponse::CoreReleaseRefreshed {
                        tag: tag.clone(),
                        target: target.to_owned(),
                    },
                    Err(error) => PrivilegedResponse::Rejected {
                        message: bounded_response_message(error.to_string()),
                    },
                },
                None => PrivilegedResponse::Rejected {
                    message: "core release refresh is unsupported on this platform".into(),
                },
            },
            Err(error) => PrivilegedResponse::Rejected {
                message: bounded_response_message(error.to_string()),
            },
        },
        PrivilegedRequest::PrepareCoreRelease { job_id, tag } => {
            match validate_core_release_tag(tag) {
                Ok(()) => match linux_core_release_target() {
                    Some(target) => match actions.prepare_core_release(*job_id, tag, target) {
                        Ok(generation_id) => PrivilegedResponse::CoreReleaseCandidatePrepared {
                            job_id: *job_id,
                            generation_id,
                        },
                        Err(error) => PrivilegedResponse::Rejected {
                            message: bounded_response_message(error.to_string()),
                        },
                    },
                    None => PrivilegedResponse::Rejected {
                        message: "core release preparation is unsupported on this platform".into(),
                    },
                },
                Err(error) => PrivilegedResponse::Rejected {
                    message: bounded_response_message(error.to_string()),
                },
            }
        }
    }
}

fn linux_core_release_target() -> Option<&'static str> {
    #[cfg(target_os = "linux")]
    {
        match std::env::consts::ARCH {
            "x86_64" => Some("linux-x86_64"),
            "aarch64" => Some("linux-aarch64"),
            _ => None,
        }
    }
    #[cfg(not(target_os = "linux"))]
    {
        None
    }
}

fn resolve_container_runtime_name(
    action: &ContainerAction,
    workload_id: Option<&str>,
    runtime_name: Option<&str>,
) -> Option<String> {
    if matches!(
        action,
        ContainerAction::NetworkCreate | ContainerAction::NetworkRemove
    ) {
        return runtime_name.map(str::to_owned);
    }
    runtime_name.or(workload_id).map(str::to_owned)
}

fn validate_storage_format(command: &StorageFormatCommand) -> Result<()> {
    let name = command.device.file_name().and_then(|part| part.to_str());
    if !command.device.is_absolute()
        || command.device.parent() != Some(Path::new("/dev"))
        || !name.is_some_and(|name| {
            !name.is_empty()
                && name.len() <= 64
                && name
                    .bytes()
                    .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'_' | b'-'))
        })
    {
        bail!("storage format target must be one direct portable /dev device path")
    }
    if command.confirmation != format!("ERASE {}", command.device.display()) {
        bail!("storage format confirmation does not match the selected device")
    }
    if let Some(label) = &command.label
        && (label.is_empty()
            || label.len() > 63
            || !label.bytes().all(|byte| {
                byte.is_ascii_alphanumeric() || matches!(byte, b' ' | b'_' | b'-' | b'.')
            }))
    {
        bail!("storage format label is invalid")
    }
    Ok(())
}

pub fn validate_libvirt_fence_command(command: &LibvirtFenceCommand) -> Result<()> {
    let valid_id = |value: &str| {
        !value.is_empty()
            && value.len() <= 128
            && value
                .bytes()
                .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'.' | b'_' | b'-'))
    };
    if !valid_id(&command.cluster_id) || !valid_id(&command.node_id) {
        bail!("libvirt fencing cluster and node IDs must be portable identifiers")
    }
    if command.authority_epoch == 0 {
        bail!("libvirt fencing authority epoch must be nonzero")
    }
    if !valid_id(&command.operation_id) {
        bail!("libvirt fencing operation ID must be a portable identifier")
    }
    let claims = &command.grant.claims;
    if claims.version != 1
        || claims.cluster_id != command.cluster_id
        || claims.node_id != command.node_id
        || claims.authority_epoch != command.authority_epoch
        || claims.operation_id != command.operation_id
        || claims.issued_at_unix_seconds == 0
        || claims.expires_at_unix_seconds <= claims.issued_at_unix_seconds
        || command.grant.signatures.is_empty()
        || command.grant.signatures.len() > 16
    {
        bail!("libvirt fencing grant does not bind the exact request")
    }
    for signature in &command.grant.signatures {
        if !valid_id(&signature.key_id)
            || signature.signature_hex.len() != 128
            || !signature
                .signature_hex
                .bytes()
                .all(|byte| byte.is_ascii_hexdigit())
        {
            bail!("libvirt fencing grant signature is malformed")
        }
    }
    Ok(())
}

pub fn validate_libvirt_authority_check(command: &LibvirtAuthorityCheckCommand) -> Result<()> {
    let valid_id = |value: &str| {
        !value.is_empty()
            && value.len() <= 128
            && value
                .bytes()
                .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'.' | b'_' | b'-'))
    };
    if !valid_id(&command.cluster_id) || !valid_id(&command.node_id) || command.authority_epoch == 0
    {
        bail!("libvirt authority check identity or epoch is invalid")
    }
    Ok(())
}

impl LuksFormatCommand {
    pub fn mapper_name(&self) -> String {
        format!(
            "hkh-{}",
            self.device
                .file_name()
                .unwrap_or_default()
                .to_string_lossy()
                .to_ascii_lowercase()
        )
    }
}

fn validate_luks_device(device: &Path, identity: &str, mapper: &str) -> Result<()> {
    let name = device.file_name().and_then(|part| part.to_str());
    if !device.is_absolute()
        || device.parent() != Some(Path::new("/dev"))
        || !name.is_some_and(|name| {
            !name.is_empty()
                && name.len() <= 64
                && name
                    .bytes()
                    .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'_' | b'-'))
        })
    {
        bail!("LUKS target must be one direct portable /dev device path")
    }
    let mut identity_parts = identity.split(':');
    let valid_identity = identity_parts
        .next()
        .is_some_and(|part| !part.is_empty() && part.parse::<u32>().is_ok())
        && identity_parts
            .next()
            .is_some_and(|part| !part.is_empty() && part.parse::<u32>().is_ok())
        && identity_parts.next().is_none();
    if !valid_identity {
        bail!("LUKS device identity must be a major:minor pair")
    }
    if !mapper.starts_with("hkh-")
        || mapper.len() > 52
        || !mapper
            .as_bytes()
            .get(4)
            .is_some_and(u8::is_ascii_alphanumeric)
        || !mapper[4..].bytes().all(|byte| {
            byte.is_ascii_lowercase() || byte.is_ascii_digit() || matches!(byte, b'_' | b'-')
        })
        || mapper.len() == 4
    {
        bail!("LUKS mapper name is outside the HomeKhelper namespace")
    }
    Ok(())
}

pub fn validate_luks_key(key: &LuksKeyMaterial) -> Result<()> {
    if !(8..=4096).contains(&key.0.len()) || key.0.contains(&0) {
        bail!("LUKS key material must contain 8 to 4096 non-NUL bytes")
    }
    Ok(())
}

fn validate_luks_format(command: &LuksFormatCommand) -> Result<()> {
    validate_luks_device(
        &command.device,
        &command.device_identity,
        &command.mapper_name(),
    )?;
    validate_luks_key(&command.key)?;
    if command.confirmation != format!("FORMAT LUKS {}", command.device.display()) {
        bail!("LUKS format confirmation does not match the selected device")
    }
    Ok(())
}

fn validate_luks_open(command: &LuksOpenCommand) -> Result<()> {
    validate_luks_device(&command.device, &command.device_identity, &command.mapper)?;
    validate_luks_key(&command.key)
}

fn validate_luks_open_and_mount(command: &LuksOpenAndMountCommand) -> Result<()> {
    validate_luks_device(&command.device, &command.device_identity, &command.mapper)?;
    validate_luks_key(&command.key)?;
    command.mount.validate()?;
    let expected_mapper = format!(
        "hkh-{}",
        command
            .device
            .file_name()
            .unwrap_or_default()
            .to_string_lossy()
            .to_ascii_lowercase()
    );
    if command.mapper != expected_mapper {
        bail!("LUKS mapper does not match the selected device")
    }
    Ok(())
}

fn validate_luks_close(command: &LuksCloseCommand) -> Result<()> {
    validate_luks_device(&command.device, &command.device_identity, &command.mapper)
}

fn validate_luks_status(command: &LuksStatusCommand) -> Result<()> {
    validate_luks_device(&command.device, &command.device_identity, &command.mapper)
}

fn validate_luks_rotate_key(command: &LuksRotateKeyCommand) -> Result<()> {
    validate_luks_device(
        &command.device,
        &command.device_identity,
        &format!(
            "hkh-{}",
            command
                .device
                .file_name()
                .unwrap_or_default()
                .to_string_lossy()
                .to_ascii_lowercase()
        ),
    )?;
    validate_luks_key(&command.old_key)?;
    validate_luks_key(&command.new_key)?;
    if !valid_secret_reference(&command.old_secret_key)
        || !valid_secret_reference(&command.new_secret_key)
        || command.old_secret_key == command.new_secret_key
    {
        bail!("LUKS rotation SecretStore references are invalid")
    }
    if command.old_key.0 == command.new_key.0 {
        bail!("replacement LUKS key must differ from the current key")
    }
    if command.confirmation != format!("ROTATE LUKS KEY {}", command.device.display()) {
        bail!("LUKS key rotation confirmation does not match the selected device")
    }
    Ok(())
}

fn validate_luks_recovery_enrollment(command: &LuksEnrollRecoveryKeyCommand) -> Result<()> {
    validate_luks_device(
        &command.device,
        &command.device_identity,
        &format!(
            "hkh-{}",
            command
                .device
                .file_name()
                .unwrap_or_default()
                .to_string_lossy()
                .to_ascii_lowercase()
        ),
    )?;
    validate_luks_key(&command.current_key)?;
    validate_luks_key(&command.recovery_key)?;
    if command.current_key.0 == command.recovery_key.0 {
        bail!("recovery LUKS key must differ from the current key")
    }
    if command.confirmation != format!("ENROLL LUKS RECOVERY KEY {}", command.device.display()) {
        bail!("LUKS recovery enrollment confirmation does not match the selected device")
    }
    Ok(())
}

fn validate_luks_recovery_removal(command: &LuksRemoveRecoveryKeyCommand) -> Result<()> {
    validate_luks_device(
        &command.device,
        &command.device_identity,
        &format!(
            "hkh-{}",
            command
                .device
                .file_name()
                .unwrap_or_default()
                .to_string_lossy()
                .to_ascii_lowercase()
        ),
    )?;
    validate_luks_key(&command.current_key)?;
    validate_luks_key(&command.recovery_key)?;
    if command.current_key.0 == command.recovery_key.0 {
        bail!("recovery LUKS key must differ from the current key")
    }
    if command.confirmation != format!("REMOVE LUKS RECOVERY KEY {}", command.device.display()) {
        bail!("LUKS recovery removal confirmation does not match the selected device")
    }
    Ok(())
}

fn validate_luks_recovery_rotation(command: &LuksRotateRecoveryKeyCommand) -> Result<()> {
    validate_luks_device(
        &command.device,
        &command.device_identity,
        &format!(
            "hkh-{}",
            command
                .device
                .file_name()
                .unwrap_or_default()
                .to_string_lossy()
                .to_ascii_lowercase()
        ),
    )?;
    validate_luks_key(&command.current_key)?;
    validate_luks_key(&command.old_recovery_key)?;
    validate_luks_key(&command.new_recovery_key)?;
    if command.current_key.0 == command.old_recovery_key.0
        || command.current_key.0 == command.new_recovery_key.0
        || command.old_recovery_key.0 == command.new_recovery_key.0
    {
        bail!("current and old/new recovery LUKS keys must all differ")
    }
    if command.confirmation != format!("ROTATE LUKS RECOVERY KEY {}", command.device.display()) {
        bail!("LUKS recovery rotation confirmation does not match the selected device")
    }
    Ok(())
}

fn validate_power_confirmation(action: &PowerAction, confirmation: &str) -> Result<()> {
    let expected = match action {
        PowerAction::Poweroff => "POWER OFF THIS HOST",
        PowerAction::Reboot => "REBOOT THIS HOST",
    };
    if confirmation != expected {
        bail!("host power confirmation does not match the requested action")
    }
    Ok(())
}

pub fn validate_managed_volume_root_id(id: &str) -> Result<()> {
    if id == "default" || !valid_container_identifier(id) {
        bail!("managed workload storage root identifier is invalid or reserved")
    }
    Ok(())
}

pub fn validate_managed_volume_copy_list_container(container: &str) -> Result<()> {
    if !valid_container_identifier(container) {
        bail!("managed workload volume receipt container identifier is invalid")
    }
    Ok(())
}

pub fn validate_managed_volume_copy(copy: &ManagedVolumeCopy) -> Result<()> {
    if !valid_container_identifier(&copy.container)
        || !valid_managed_volume_identifier(&copy.volume)
        || copy.stopped_container.as_ref().is_some_and(|stopped| {
            !valid_container_identifier(stopped) || stopped == &copy.container
        })
        || !(copy.source_root == "default"
            || validate_managed_volume_root_id(&copy.source_root).is_ok())
        || !(copy.target_root == "default"
            || validate_managed_volume_root_id(&copy.target_root).is_ok())
        || copy.source_root == copy.target_root
    {
        bail!("managed workload volume copy identity is invalid")
    }
    validate_managed_volume_copy_scope(&copy.container, copy.shared_scope.as_deref())?;
    let mut expected = format!(
        "COPY MANAGED VOLUME {}/{} FROM {} TO {}",
        copy.container, copy.volume, copy.source_root, copy.target_root
    );
    if let Some(stopped_container) = &copy.stopped_container {
        expected.push_str(&format!(" WITH STOPPED CONTAINER {stopped_container}"));
    }
    if let Some(scope) = &copy.shared_scope {
        expected.push_str(&format!(" SHARED SCOPE {scope}"));
    }
    if copy.confirmation != expected {
        bail!("managed workload volume copy confirmation does not match the request")
    }
    Ok(())
}

pub fn validate_managed_volume_copy_rollback(rollback: &ManagedVolumeCopyRollback) -> Result<()> {
    if !valid_container_identifier(&rollback.container)
        || !valid_managed_volume_identifier(&rollback.volume)
        || !(rollback.source_root == "default"
            || validate_managed_volume_root_id(&rollback.source_root).is_ok())
        || !(rollback.target_root == "default"
            || validate_managed_volume_root_id(&rollback.target_root).is_ok())
        || rollback.source_root == rollback.target_root
    {
        bail!("managed workload volume rollback identity is invalid")
    }
    validate_managed_volume_copy_scope(&rollback.container, rollback.shared_scope.as_deref())?;
    let target_uuid = uuid::Uuid::parse_str(&rollback.target_subvolume_uuid)
        .context("managed volume rollback receipt is not a Btrfs subvolume UUID")?;
    if target_uuid.is_nil() || target_uuid.to_string() != rollback.target_subvolume_uuid {
        bail!("managed volume rollback receipt is not a canonical Btrfs subvolume UUID")
    }
    let mut expected = format!(
        "ROLL BACK MANAGED VOLUME COPY {}/{} FROM {} TO {} UUID {}",
        rollback.container,
        rollback.volume,
        rollback.source_root,
        rollback.target_root,
        rollback.target_subvolume_uuid
    );
    if let Some(scope) = &rollback.shared_scope {
        expected.push_str(&format!(" SHARED SCOPE {scope}"));
    }
    if rollback.confirmation != expected {
        bail!("managed volume rollback confirmation does not match the copy receipt")
    }
    Ok(())
}

pub fn validate_managed_volume_retirement(retirement: &ManagedVolumeRetirement) -> Result<()> {
    if !valid_container_identifier(&retirement.container)
        || !valid_managed_volume_identifier(&retirement.volume)
        || !(retirement.source_root == "default"
            || validate_managed_volume_root_id(&retirement.source_root).is_ok())
        || !(retirement.target_root == "default"
            || validate_managed_volume_root_id(&retirement.target_root).is_ok())
        || retirement.source_root == retirement.target_root
    {
        bail!("managed workload volume retirement identity is invalid")
    }
    validate_managed_volume_copy_scope(&retirement.container, retirement.shared_scope.as_deref())?;
    let target_uuid = uuid::Uuid::parse_str(&retirement.target_subvolume_uuid)
        .context("managed volume retirement receipt is not a Btrfs subvolume UUID")?;
    if target_uuid.is_nil() || target_uuid.to_string() != retirement.target_subvolume_uuid {
        bail!("managed volume retirement receipt is not a canonical Btrfs subvolume UUID")
    }
    let mut expected = format!(
        "RETIRE OLD MANAGED VOLUME {}/{} FROM {} AFTER COPY TO {} UUID {}",
        retirement.container,
        retirement.volume,
        retirement.source_root,
        retirement.target_root,
        retirement.target_subvolume_uuid
    );
    if let Some(scope) = &retirement.shared_scope {
        expected.push_str(&format!(" SHARED SCOPE {scope}"));
    }
    if retirement.confirmation != expected {
        bail!("managed workload volume retirement confirmation does not match the request")
    }
    Ok(())
}

pub fn validate_managed_backup_volume_source(source: &ManagedBackupVolumeSource) -> Result<()> {
    if !(source.storage_root_id == "default"
        || (source.storage_root_id != "."
            && source.storage_root_id != ".."
            && validate_managed_volume_root_id(&source.storage_root_id).is_ok()))
        || source.app_id == "."
        || source.app_id == ".."
        || !valid_container_identifier(&source.app_id)
        || source.shared_scope.as_deref().is_some_and(|scope| {
            !valid_container_identifier(scope)
                || scope != source.app_id.as_str()
                || source.quiesce_runtime.is_some()
        })
        || !valid_managed_volume_identifier(&source.volume_id)
    {
        bail!("managed app-volume backup source identity is invalid")
    }
    Ok(())
}

pub fn validate_managed_backup_volume_restore_target(
    target: &ManagedBackupVolumeRestore,
) -> Result<()> {
    if !(target.storage_root_id == "default"
        || validate_managed_volume_root_id(&target.storage_root_id).is_ok())
        || !valid_container_identifier(&target.container)
        || !valid_managed_volume_identifier(&target.volume)
        || target.shared_scope.as_deref().is_some_and(|scope| {
            !valid_container_identifier(scope) || scope != target.container.as_str()
        })
    {
        bail!("managed app-volume restore target identity is invalid")
    }
    Ok(())
}

pub fn validate_managed_backup_volume_restore_confirmation(
    target: &ManagedBackupVolumeRestore,
    job_id: &str,
    version: &str,
    confirmation: &str,
) -> Result<()> {
    if !valid_container_identifier(job_id)
        || version.len() != 20
        || !version.bytes().all(|byte| byte.is_ascii_digit())
    {
        bail!("backup restore confirmation identity is invalid")
    }
    let destination_kind = if target.shared_scope.is_some() {
        "VOLUME-SHARED"
    } else {
        "VOLUME"
    };
    let expected = format!(
        "RESTORE BACKUP {job_id} VERSION {version} TO {destination_kind}:{}/{}/{}",
        target.storage_root_id, target.container, target.volume
    );
    if confirmation != expected {
        bail!("backup volume restore confirmation does not match the target")
    }
    Ok(())
}

pub fn validate_managed_backup_snapshot_lease_id(lease_id: &str) -> Result<()> {
    let parsed = uuid::Uuid::parse_str(lease_id)
        .context("managed backup snapshot lease id is not a UUID")?;
    if parsed.to_string() != lease_id {
        bail!("managed backup snapshot lease id is not canonical")
    }
    Ok(())
}

pub fn validate_managed_backup_snapshot_cleanup(
    cleanup: &ManagedBackupSnapshotCleanup,
) -> Result<()> {
    validate_managed_backup_snapshot_lease_id(&cleanup.lease_id)?;
    if let Some(root_id) = cleanup.storage_root_id.as_deref()
        && root_id != "default"
    {
        validate_managed_volume_root_id(root_id)
            .context("managed backup snapshot storage root id is invalid")?;
    }
    let expected = match cleanup.storage_root_id.as_deref() {
        Some(root_id) => format!(
            "CLEAN UP STALE BACKUP SNAPSHOT {} ON ROOT {root_id}",
            cleanup.lease_id
        ),
        None => format!("CLEAN UP STALE BACKUP SNAPSHOT {}", cleanup.lease_id),
    };
    if cleanup.confirmation != expected {
        bail!("managed backup snapshot cleanup confirmation does not match the lease")
    }
    Ok(())
}

pub fn validate_managed_volume_copy_recovery(recovery: &ManagedVolumeCopyRecovery) -> Result<()> {
    if !valid_container_identifier(&recovery.container)
        || !(recovery.source_root == "default"
            || validate_managed_volume_root_id(&recovery.source_root).is_ok())
        || !(recovery.target_root == "default"
            || validate_managed_volume_root_id(&recovery.target_root).is_ok())
        || recovery.source_root == recovery.target_root
    {
        bail!("managed workload volume recovery identity is invalid")
    }
    validate_managed_volume_copy_scope(&recovery.container, recovery.shared_scope.as_deref())?;
    let mut expected = format!(
        "RECOVER MANAGED VOLUME COPIES {} FROM {} TO {}",
        recovery.container, recovery.source_root, recovery.target_root
    );
    if let Some(scope) = &recovery.shared_scope {
        expected.push_str(&format!(" SHARED SCOPE {scope}"));
    }
    if recovery.confirmation != expected {
        bail!("managed workload volume recovery confirmation does not match the request")
    }
    Ok(())
}

pub fn validate_managed_volume_mount_path(path: &Path) -> Result<()> {
    let raw_path = path
        .to_str()
        .context("managed workload storage mountpoint must be UTF-8")?;
    if !path.is_absolute()
        || path == Path::new("/")
        || path.as_os_str().is_empty()
        || path.as_os_str().as_encoded_bytes().contains(&0)
        || raw_path.ends_with('/')
        || raw_path.contains("//")
        || raw_path.contains(',')
        || raw_path
            .split('/')
            .any(|component| matches!(component, "." | ".."))
        || path.components().any(|component| {
            matches!(
                component,
                Component::ParentDir | Component::CurDir | Component::Prefix(_)
            )
        })
    {
        bail!("managed workload storage mount must be a normalized, non-root absolute path")
    }
    Ok(())
}

fn validate_host_directory_path(path: &Path) -> Result<PathBuf> {
    if !path.is_absolute()
        || path.as_os_str().is_empty()
        || path
            .components()
            .any(|component| matches!(component, Component::ParentDir))
    {
        bail!("host filesystem path is invalid")
    }
    #[cfg(target_os = "macos")]
    if path.starts_with("/System/Volumes/Data") {
        bail!("use the canonical host namespace instead of the APFS Data-volume alias")
    }
    // Kernel virtual filesystems are not a file-browser surface. In particular, browsing them
    // can expose volatile process data or block on device-backed pseudo-files.
    for prohibited in [
        "/dev",
        "/proc",
        "/sys",
        "/run",
        "/var/run",
        "/private/var/run",
        "/System/Volumes/Data/private/var/run",
        "/System/Volumes/Data/dev",
    ] {
        if path == Path::new(prohibited) || path.starts_with(prohibited) {
            bail!("host filesystem path is not browseable")
        }
    }
    Ok(path.to_path_buf())
}

fn validate_host_file_path(path: &Path) -> Result<PathBuf> {
    if !path.is_absolute()
        || path.as_os_str().is_empty()
        || path.file_name().is_none()
        || path
            .components()
            .any(|component| matches!(component, Component::ParentDir))
    {
        bail!("host filesystem path is invalid")
    }
    #[cfg(target_os = "macos")]
    if path.starts_with("/System/Volumes/Data") {
        bail!("use the canonical host namespace instead of the APFS Data-volume alias")
    }
    for prohibited in [
        "/dev",
        "/proc",
        "/sys",
        "/run",
        "/var/run",
        "/private/var/run",
        "/System/Volumes/Data/private/var/run",
        "/System/Volumes/Data/dev",
    ] {
        if path == Path::new(prohibited) || path.starts_with(prohibited) {
            bail!("host filesystem path is not writeable")
        }
    }
    Ok(path.to_path_buf())
}

#[cfg(test)]
fn validate_container_request(
    action: &ContainerAction,
    id: Option<&str>,
    image: Option<&str>,
    devices: &[ContainerDevice],
    ports: &[ContainerPort],
    volumes: &[ContainerVolume],
    network: Option<&str>,
) -> Result<()> {
    validate_container_request_with_confirmation(
        action, id, image, devices, ports, volumes, network, None,
    )
}

fn validate_container_environment(environment: &[ContainerEnvironment]) -> Result<()> {
    if environment.len() > MAX_CONTAINER_ENVIRONMENT_VARIABLES {
        bail!("too many container environment variables")
    }
    let mut names = BTreeSet::new();
    let mut total_bytes = 0usize;
    for variable in environment {
        let mut bytes = variable.name.bytes();
        let valid_name = bytes
            .next()
            .is_some_and(|byte| byte.is_ascii_alphabetic() || byte == b'_')
            && bytes.all(|byte| byte.is_ascii_alphanumeric() || byte == b'_');
        if !valid_name || variable.name.len() > 128 || !names.insert(&variable.name) {
            bail!("container environment variable name is invalid or duplicated")
        }
        if variable.value.as_bytes().contains(&0) {
            bail!("container environment value contains a null byte")
        }
        total_bytes = total_bytes
            .checked_add(variable.name.len())
            .and_then(|size| size.checked_add(variable.value.len()))
            .context("container environment size overflows")?;
        if total_bytes > MAX_CONTAINER_ENVIRONMENT_BYTES {
            bail!("container environment exceeds its size limit")
        }
    }
    Ok(())
}

/// Bound an image command as individual UTF-8 argv entries. These values are appended after the
/// immutable image reference and never pass through a shell, command string, or environment
/// expansion. Keep this separate from the host helper's fixed runtime command.
pub fn validate_container_command(command: &[String], allowed: bool) -> Result<()> {
    if !allowed && !command.is_empty() {
        bail!("container command is only valid during create")
    }
    if command.len() > MAX_CONTAINER_COMMAND_ARGUMENTS {
        bail!("container command has too many arguments")
    }
    let mut total_bytes = 0usize;
    for argument in command {
        if argument.is_empty()
            || argument.len() > MAX_CONTAINER_COMMAND_ARGUMENT_BYTES
            || argument.contains('\0')
        {
            bail!("container command argument is invalid")
        }
        total_bytes = total_bytes
            .checked_add(argument.len())
            .context("container command size overflows")?;
        if total_bytes > MAX_CONTAINER_COMMAND_BYTES {
            bail!("container command exceeds its size limit")
        }
    }
    Ok(())
}

/// Validate files that may be initialized in freshly prepared managed volumes. Only one
/// filename component is accepted; no path, device, host mount, or overwrite interface crosses
/// the privileged boundary.
pub fn validate_container_seed_files(
    seed_files: &[ContainerSeedFile],
    volumes: &[ContainerVolume],
    allowed: bool,
) -> Result<()> {
    if !allowed && !seed_files.is_empty() {
        bail!("container seed files are only valid during create")
    }
    if seed_files.len() > MAX_CONTAINER_SEED_FILES {
        bail!("too many container seed files")
    }
    let mut total = 0usize;
    let mut destinations = BTreeSet::new();
    for seed in seed_files {
        if !volumes.iter().any(|volume| volume.name == seed.volume_name)
            || seed.volume_name.is_empty()
            || seed.volume_name.len() > 64
            || !seed
                .volume_name
                .bytes()
                .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'.' | b'_' | b'-'))
            || seed.filename.is_empty()
            || seed.filename.len() > 128
            || seed.filename == "."
            || seed.filename == ".."
            || !seed
                .filename
                .bytes()
                .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'.' | b'_' | b'-'))
            || seed.contents.contains('\0')
            || seed.contents.len() > MAX_CONTAINER_SEED_FILE_BYTES
            || !destinations.insert((seed.volume_name.as_str(), seed.filename.as_str()))
        {
            bail!("container seed file is invalid")
        }
        total = total
            .checked_add(seed.contents.len())
            .context("container seed file size overflows")?;
        if total > MAX_CONTAINER_SEED_BYTES {
            bail!("container seed files exceed their size limit")
        }
    }
    Ok(())
}

pub fn validate_container_tmpfs_mounts(mounts: &[ContainerTmpfs], allowed: bool) -> Result<()> {
    if !allowed && !mounts.is_empty() {
        bail!("container tmpfs mounts are only valid during create")
    }
    if mounts.len() > 2 {
        bail!("too many container tmpfs mounts")
    }
    let mut paths = BTreeSet::new();
    for mount in mounts {
        if !matches!(mount.mount_path.as_str(), "/tmp" | "/var/run/headscale")
            || !(1..=64).contains(&mount.size_mib)
            || !paths.insert(mount.mount_path.as_str())
        {
            bail!("container tmpfs mount is invalid")
        }
    }
    Ok(())
}

#[allow(clippy::too_many_arguments)]
#[cfg(test)]
fn validate_container_request_with_confirmation(
    action: &ContainerAction,
    id: Option<&str>,
    image: Option<&str>,
    devices: &[ContainerDevice],
    ports: &[ContainerPort],
    volumes: &[ContainerVolume],
    network: Option<&str>,
    confirmation: Option<&str>,
) -> Result<()> {
    validate_container_request_with_new_id_and_confirmation(
        action,
        id,
        None,
        image,
        devices,
        ports,
        volumes,
        &[],
        network,
        confirmation,
    )
}

#[allow(clippy::too_many_arguments)]
fn validate_container_request_with_new_id_and_confirmation(
    action: &ContainerAction,
    id: Option<&str>,
    new_id: Option<&str>,
    image: Option<&str>,
    devices: &[ContainerDevice],
    ports: &[ContainerPort],
    volumes: &[ContainerVolume],
    command: &[String],
    network: Option<&str>,
    confirmation: Option<&str>,
) -> Result<()> {
    if matches!(
        action,
        ContainerAction::List | ContainerAction::ImageList | ContainerAction::NetworkList
    ) && id.is_none()
        && new_id.is_none()
        && image.is_none()
        && devices.is_empty()
        && ports.is_empty()
        && volumes.is_empty()
        && command.is_empty()
        && network.is_none()
        && confirmation.is_none()
    {
        return Ok(());
    }
    if matches!(action, ContainerAction::PullImage)
        && id.is_none()
        && new_id.is_none()
        && image.is_some_and(|image| validate_container_image(image).is_ok())
        && devices.is_empty()
        && ports.is_empty()
        && volumes.is_empty()
        && command.is_empty()
        && network.is_none()
        && confirmation.is_none()
    {
        return Ok(());
    }
    let Some(id) = id else {
        bail!("container id is required")
    };
    if matches!(
        action,
        ContainerAction::List | ContainerAction::ImageList | ContainerAction::NetworkList
    ) || !valid_container_identifier(id)
    {
        bail!("invalid typed container request")
    }
    match action {
        ContainerAction::Create => {
            validate_container_image(image.context("container image is required")?)?;
            validate_container_devices(devices)?;
            validate_container_ports(ports)?;
            validate_container_volumes(volumes)?;
            validate_container_command(command, true)?;
            if new_id.is_some()
                || confirmation.is_some()
                || network.is_some_and(|network| !valid_container_identifier(network))
            {
                bail!("container network is invalid")
            }
            Ok(())
        }
        ContainerAction::NetworkCreate | ContainerAction::NetworkRemove
            if image.is_none()
                && devices.is_empty()
                && ports.is_empty()
                && volumes.is_empty()
                && command.is_empty()
                && network.is_none()
                && new_id.is_none()
                && confirmation.is_none() =>
        {
            Ok(())
        }
        ContainerAction::NetworkConnect | ContainerAction::NetworkDisconnect
            if image.is_none()
                && devices.is_empty()
                && ports.is_empty()
                && volumes.is_empty()
                && command.is_empty()
                && new_id.is_none()
                && network.is_some_and(valid_container_identifier)
                && confirmation.is_none() =>
        {
            Ok(())
        }
        ContainerAction::Rename
            if image.is_none()
                && new_id.is_some_and(valid_container_identifier)
                && new_id != Some(id)
                && devices.is_empty()
                && ports.is_empty()
                && volumes.is_empty()
                && network.is_none()
                && confirmation.is_none() =>
        {
            Ok(())
        }
        ContainerAction::Start
        | ContainerAction::Stop
        | ContainerAction::Restart
        | ContainerAction::Remove
        | ContainerAction::Logs
        | ContainerAction::Inspect
        | ContainerAction::Stats
            if image.is_none()
                && devices.is_empty()
                && ports.is_empty()
                && volumes.is_empty()
                && network.is_none()
                && new_id.is_none()
                && confirmation.is_none() =>
        {
            Ok(())
        }
        ContainerAction::ImageRemove
            if image.is_none()
                && id.len() == 64
                && id.bytes().all(|byte| byte.is_ascii_hexdigit())
                && devices.is_empty()
                && ports.is_empty()
                && volumes.is_empty()
                && command.is_empty()
                && network.is_none()
                && new_id.is_none()
                && confirmation
                    .is_some_and(|value| value == format!("REMOVE IMAGE sha256:{id}")) =>
        {
            Ok(())
        }
        ContainerAction::PurgeManagedVolumes => {
            bail!("managed-volume purge requires the receipt-based request protocol")
        }
        ContainerAction::SetManagedVolumeCompression
            if image.is_none()
                && devices.is_empty()
                && ports.is_empty()
                && network.is_none()
                && new_id.is_none()
                && volumes.len() == 1
                && validate_container_volumes(volumes).is_ok()
                && confirmation.is_some_and(|value| {
                    value
                        == format!(
                            "SET MANAGED VOLUME COMPRESSION {id}/{} {}",
                            volumes[0].name,
                            compression_confirmation_name(volumes[0].btrfs_compression.as_ref())
                        )
                }) =>
        {
            Ok(())
        }
        ContainerAction::RecompressManagedVolume
            if image.is_none()
                && devices.is_empty()
                && ports.is_empty()
                && network.is_none()
                && new_id.is_none()
                && volumes.len() == 1
                && validate_container_volumes(volumes).is_ok()
                && volumes[0].btrfs_compression.is_some()
                && confirmation.is_some_and(|value| {
                    value
                        == format!(
                            "RECOMPRESS MANAGED VOLUME {id}/{} {}",
                            volumes[0].name,
                            compression_name(
                                volumes[0].btrfs_compression.as_ref().expect("checked")
                            )
                        )
                }) =>
        {
            Ok(())
        }
        _ => bail!("invalid typed container request"),
    }
}

pub fn validate_managed_volume_purge_request(
    request_id: Uuid,
    container: &str,
    volumes: &[ContainerVolume],
    confirmation: &str,
) -> Result<()> {
    if request_id.is_nil() || !valid_container_identifier(container) {
        bail!("managed-volume purge request identity is invalid")
    }
    if volumes.is_empty() || volumes.len() > 32 {
        bail!("managed-volume purge requires between 1 and 32 volumes")
    }
    validate_container_volumes(volumes)?;
    let mut unique = BTreeSet::new();
    for volume in volumes {
        let key = (volume.shared_scope.as_deref(), volume.name.as_str());
        if !unique.insert(key) {
            bail!("managed-volume purge contains duplicate volume identity")
        }
    }
    if confirmation != format!("PURGE MANAGED VOLUMES {container}") {
        bail!("managed-volume purge confirmation does not match")
    }
    Ok(())
}

fn compression_name(compression: &ContainerVolumeBtrfsCompression) -> &'static str {
    match compression {
        ContainerVolumeBtrfsCompression::Zstd => "zstd",
        ContainerVolumeBtrfsCompression::Lzo => "lzo",
        ContainerVolumeBtrfsCompression::Zlib => "zlib",
    }
}

fn compression_confirmation_name(
    compression: Option<&ContainerVolumeBtrfsCompression>,
) -> &'static str {
    compression.map(compression_name).unwrap_or("default")
}

fn valid_container_identifier(value: &str) -> bool {
    !value.is_empty()
        && !matches!(value, "." | "..")
        && value.len() <= 128
        && value
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'.' | b'_' | b'-'))
}

/// Docker and Podman expose immutable full IDs as 64 hexadecimal characters. A short or
/// name-shaped value is not accepted here because it can resolve ambiguously after replacement.
pub fn validate_expected_container_runtime_id(value: &str) -> Result<()> {
    if value.len() != 64 || !value.bytes().all(|byte| byte.is_ascii_hexdigit()) {
        bail!("expected container runtime ID must be a full 64-character hexadecimal ID")
    }
    Ok(())
}

pub fn validate_container_runtime_state_precondition(
    action: &ContainerAction,
    expected_runtime_id: Option<&str>,
    expected_runtime_state: Option<&ContainerRuntimeState>,
) -> Result<()> {
    if expected_runtime_state.is_none() {
        return Ok(());
    }
    if !matches!(
        action,
        ContainerAction::Start
            | ContainerAction::Stop
            | ContainerAction::Remove
            | ContainerAction::Rename
    ) {
        bail!("expected runtime state is only valid for start, stop, remove, or rename")
    }
    let runtime_id =
        expected_runtime_id.context("expected runtime state requires an expected runtime ID")?;
    validate_expected_container_runtime_id(runtime_id)
}

fn valid_managed_volume_identifier(value: &str) -> bool {
    valid_container_identifier(value)
        && !matches!(value, "." | "..")
        && !value.starts_with("homekhelper-copy-")
}

fn validate_managed_volume_copy_scope(container: &str, scope: Option<&str>) -> Result<()> {
    if let Some(scope) = scope
        && (!valid_container_identifier(scope) || scope != container)
    {
        bail!("shared managed-volume scope must match its stack identity")
    }
    Ok(())
}

fn validate_container_devices(devices: &[ContainerDevice]) -> Result<()> {
    if devices.len() > 16 {
        bail!("too many container device grants")
    }
    let mut seen = std::collections::BTreeSet::new();
    for device in devices {
        let path = &device.host_path;
        if !path.starts_with("/dev/")
            || path == Path::new("/dev")
            || !(3..=4).contains(&path.components().count())
            || path
                .components()
                .any(|component| matches!(component, Component::ParentDir | Component::CurDir))
            || !seen.insert(path)
            || !path.file_name().is_some_and(|name| {
                name.as_encoded_bytes()
                    .iter()
                    .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'.' | b'_' | b'-'))
            })
        {
            bail!("container device grant is invalid")
        }
    }
    Ok(())
}

fn validate_container_ports(ports: &[ContainerPort]) -> Result<()> {
    if ports.len() > 32 {
        bail!("too many published container ports")
    }
    let mut seen = std::collections::BTreeSet::new();
    for port in ports {
        if port.host_port == 0
            || port.container_port == 0
            || !seen.insert((port.host_port, &port.protocol))
        {
            bail!("container port mapping is invalid")
        }
    }
    Ok(())
}

fn validate_container_volumes(volumes: &[ContainerVolume]) -> Result<()> {
    if volumes.len() > 32 {
        bail!("too many managed container volumes")
    }
    let mut names = std::collections::BTreeSet::new();
    let mut mount_paths = std::collections::BTreeSet::new();
    for volume in volumes {
        if !valid_managed_volume_identifier(&volume.name)
            || !names.insert(&volume.name)
            || volume
                .shared_scope
                .as_deref()
                .is_some_and(|scope| !valid_container_identifier(scope))
            || volume
                .storage_root
                .as_deref()
                .is_some_and(|root| !valid_container_identifier(root))
            || !volume.mount_path.starts_with('/')
            || volume.mount_path == "/"
            || volume.mount_path.len() > 512
            || volume.mount_path.contains("//")
            // `manage_container` passes bind mounts through the runtime's comma-separated
            // `--mount` grammar. Until that grammar can safely encode commas in both host and
            // container paths, reject them here instead of silently mounting a truncated path.
            || volume.mount_path.contains(',')
            || volume.mount_path.ends_with('/')
            || volume
                .mount_path
                .split('/')
                .any(|part| matches!(part, "." | ".."))
            || !mount_paths.insert(&volume.mount_path)
            || volume.owner_uid.is_some() != volume.owner_gid.is_some()
        {
            bail!("managed container volume is invalid")
        }
    }
    Ok(())
}

fn validate_container_image(image: &str) -> Result<()> {
    let Some((repository, digest)) = image.split_once("@sha256:") else {
        bail!("container image must be pinned to a SHA-256 digest")
    };
    if repository.is_empty()
        || repository.len() > 512
        || repository.contains("..")
        || repository.starts_with('/')
        || repository.ends_with('/')
        || !repository.bytes().all(|byte| {
            byte.is_ascii_alphanumeric() || matches!(byte, b'.' | b'_' | b'-' | b'/' | b':')
        })
        || digest.len() != 64
        || !digest.bytes().all(|byte| byte.is_ascii_hexdigit())
    {
        bail!("container image reference is invalid")
    }
    Ok(())
}

fn bounded_response_message(value: String) -> String {
    if value.len() <= MAX_RESPONSE_MESSAGE_BYTES {
        return value;
    }
    let mut end = MAX_RESPONSE_MESSAGE_BYTES.saturating_sub('…'.len_utf8());
    while !value.is_char_boundary(end) {
        end -= 1;
    }
    format!("{}…", &value[..end])
}

/// Redact common credential fields and cap an OpenVSCode diagnostic before it is written to a
/// service journal. Runtime stderr can contain user-controlled text, so diagnostics are never
/// copied unbounded or with obvious credentials intact.
pub fn redact_openvscode_diagnostic(input: &str) -> String {
    const REDACTED: &str = "<redacted>";
    const MAX_LOG_CHARS: usize = 1024;
    let mut output = String::with_capacity(input.len().min(MAX_LOG_CHARS));
    let mut redact_next = false;

    for (index, word) in input.split_whitespace().enumerate() {
        if index > 0 {
            output.push(' ');
        }
        let normalized = word.trim_matches(|character: char| {
            matches!(
                character,
                '"' | '\'' | '(' | ')' | '[' | ']' | '{' | '}' | ','
            )
        });
        let lower = normalized.to_ascii_lowercase();
        let key = lower
            .split_once('=')
            .or_else(|| lower.split_once(':'))
            .map(|(key, _)| key)
            .unwrap_or(lower.as_str())
            .trim_matches(['"', '\'']);
        // Runtime diagnostics may print credentials as JSON (`"private_key":"…"`),
        // environment-style assignments (`SSH_KEY=…`), or ordinary `name: value` text.
        // Redact key material by suffix as well as the common password/token fields so a new
        // credential provider name cannot accidentally bypass this journal boundary.
        let sensitive = matches!(
            key,
            "password" | "passwd" | "token" | "secret" | "authorization" | "credential"
        ) || key.ends_with("password")
            || key.ends_with("passwd")
            || key.ends_with("token")
            || key.ends_with("secret")
            || key.ends_with("credential")
            || key.ends_with("key");
        if redact_next {
            if lower == "bearer" {
                output.push_str("Bearer");
            } else {
                output.push_str(REDACTED);
                redact_next = false;
            }
        } else if lower == "bearer" {
            output.push_str("Bearer");
            redact_next = true;
        } else if sensitive {
            if let Some(separator) = word
                .find('=')
                .filter(|separator| *separator + 1 < word.len())
                .or_else(|| {
                    word.find(':')
                        .filter(|separator| *separator + 1 < word.len())
                })
            {
                output.push_str(&word[..=separator]);
                output.push_str(REDACTED);
            } else {
                output.push_str(word);
                redact_next = true;
            }
        } else {
            output.push_str(word);
        }
        if output.chars().count() > MAX_LOG_CHARS {
            let mut safe_prefix: String = output.chars().take(MAX_LOG_CHARS - 1).collect();
            safe_prefix.push('…');
            return safe_prefix;
        }
    }
    output
}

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

fn validate_samba_accounts(accounts: &[SambaAccountApply]) -> Result<()> {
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

fn validate_samba_account_removals(usernames: &[String]) -> Result<()> {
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
fn samba_include_is_active(paths: &HelperPaths) -> Result<bool> {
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

/// Apply the generated Caddy include with the same atomic replacement and rollback discipline as
/// shares. It is deliberately separate from `ApplyShares`: enabling a reverse proxy must never
/// make Samba, NFS, or WebDAV configuration mutable as a side effect.
pub fn validate_external_firewall_bindings(bindings: &[ExternalFirewallBinding]) -> Result<()> {
    if bindings.len() > 128 {
        bail!("external firewall binding limit exceeded")
    }
    let mut exposure_ids = BTreeSet::new();
    for binding in bindings {
        if !portable_identifier(&binding.exposure_id) || binding.port != 443 {
            bail!("external firewall binding identity or port is invalid")
        }
        let allowed_address = match binding.address {
            IpAddr::V4(address) => address.is_private(),
            IpAddr::V6(address) => address.is_unique_local() || is_global_unicast_ipv6(address),
        };
        if !allowed_address || binding.address.is_loopback() || binding.address.is_unspecified() {
            bail!(
                "external firewall binding address must be a private LAN address or exact global IPv6 unicast address"
            )
        }
        if !exposure_ids.insert(binding.exposure_id.as_str()) {
            bail!("external firewall exposure IDs must be unique")
        }
    }
    Ok(())
}

fn is_global_unicast_ipv6(address: std::net::Ipv6Addr) -> bool {
    let segments = address.segments();
    let non_global_special_purpose = (segments[0] == 0x2001
        && (segments[1] <= 0x01ff || segments[1] == 0x0db8)) // IETF assignments and documentation.
            || segments[0] == 0x2002 // Deprecated 6to4.
            || (segments[0] == 0x3fff && segments[1] <= 0x0fff) // Documentation.
            || segments[0] == 0x5f00 // SRv6 SIDs are not globally reachable.
            || (segments[0] == 0x0064 && segments[1] == 0xff9b && segments[2] == 0x0001)
            || (segments[0] == 0x0100
                && segments[1] == 0
                && segments[2] == 0
                && (segments[3] == 0 || segments[3] == 1));
    (address.segments()[0] & 0xe000) == 0x2000
        && !non_global_special_purpose
        && !address.is_loopback()
        && !address.is_unspecified()
        && !address.is_multicast()
        && !address.is_unicast_link_local()
        && !address.is_unique_local()
}

pub fn apply_external_firewall(
    bindings: &[ExternalFirewallBinding],
    actions: &dyn SystemActions,
) -> Result<()> {
    validate_external_firewall_bindings(bindings)?;
    actions.apply_external_firewall(bindings)
}

pub fn check_external_firewall(
    bindings: &[ExternalFirewallBinding],
    actions: &dyn SystemActions,
) -> Result<()> {
    validate_external_firewall_bindings(bindings)?;
    actions.check_external_firewall(bindings)
}

pub fn apply_external_nftables(
    bindings: &[ExternalFirewallBinding],
    actions: &dyn SystemActions,
) -> Result<()> {
    validate_external_firewall_bindings(bindings)?;
    actions.apply_external_nftables(bindings)
}

pub fn check_external_nftables(
    bindings: &[ExternalFirewallBinding],
    actions: &dyn SystemActions,
) -> Result<()> {
    validate_external_firewall_bindings(bindings)?;
    actions.check_external_nftables(bindings)
}

pub fn apply_caddy(
    publications: &[CaddyPublication],
    paths: &HelperPaths,
    actions: &dyn SystemActions,
) -> Result<()> {
    for publication in publications {
        validate_caddy_publication(publication)?;
    }
    let mut ordered = publications.to_vec();
    ordered.sort_by(|left, right| left.id.cmp(&right.id));
    if ordered.windows(2).any(|pair| pair[0].id == pair[1].id) {
        bail!("Caddy publication identifiers must be unique")
    }
    verify_caddy_include(paths)?;
    let content = render_caddy(&ordered);
    if !file_needs_update(&RenderedFile {
        target: paths.caddy_include.clone(),
        content: content.clone(),
    })? {
        // The helper may previously have written this exact include under a restrictive
        // service umask. Keeping the content avoids an unnecessary reload, but Caddy still
        // needs to be able to read the generated file.
        return set_caddy_include_readable(&paths.caddy_include);
    }
    let temporary = temporary_path(&paths.caddy_include)?;
    write_file_atomic(&temporary, content.as_bytes())?;
    let validation = actions.validate_caddy(&temporary);
    let _ = fs::remove_file(&temporary);
    validation?;
    let backup = backup_file(&paths.caddy_include, &paths.backup_directory)?;
    if let Err(error) = write_caddy_include(&paths.caddy_include, content.as_bytes()) {
        let _ = restore_backups(&[(paths.caddy_include.clone(), backup)]);
        return Err(error);
    }
    if let Err(error) = actions.reload_caddy() {
        restore_backups(&[(paths.caddy_include.clone(), backup)])
            .context("restore Caddy include after failed reload")?;
        set_caddy_include_readable(&paths.caddy_include)?;
        actions
            .reload_caddy()
            .context("reload Caddy after restored configuration")?;
        return Err(error);
    }
    Ok(())
}

/// Apply a Traefik *dynamic* configuration.  Traefik's listeners are deliberately static
/// configuration: this provider cannot create a public listener.  Before writing, the helper
/// verifies that the administrator's static file references the exact dynamic file and contains
/// every requested bind address.  This prevents a dynamic route from silently widening a
/// VPN-only publication onto a catch-all entrypoint.
pub fn apply_traefik(
    publications: &[CaddyPublication],
    paths: &HelperPaths,
    actions: &dyn SystemActions,
) -> Result<()> {
    for publication in publications {
        validate_caddy_publication(publication)?;
    }
    let mut ordered = publications.to_vec();
    ordered.sort_by(|left, right| left.id.cmp(&right.id));
    if ordered.windows(2).any(|pair| pair[0].id == pair[1].id) {
        bail!("Traefik publication identifiers must be unique")
    }
    verify_traefik_static(&ordered, paths)?;
    let content = render_traefik(&ordered);
    let file = RenderedFile {
        target: paths.traefik_dynamic.clone(),
        content: content.clone(),
    };
    if !file_needs_update(&file)? {
        return Ok(());
    }
    // Traefik's CLI check-config validates its static install configuration; it does not
    // validate a dynamic routers/services document passed as --configFile. Dynamic YAML here is
    // generated exclusively from the typed, validated publication fields above. Validate the
    // administrator-owned static config before publishing the new dynamic document. The real
    // file-provider load is exercised by the runtime acceptance gate.
    actions.validate_traefik(&paths.traefik_main)?;
    let backup = backup_file(&paths.traefik_dynamic, &paths.backup_directory)?;
    if let Err(error) = write_file_atomic(&paths.traefik_dynamic, content.as_bytes()) {
        let _ = restore_backups(&[(paths.traefik_dynamic.clone(), backup)]);
        return Err(error);
    }
    if let Err(error) = actions.reload_traefik() {
        restore_backups(&[(paths.traefik_dynamic.clone(), backup)])
            .context("restore Traefik configuration after failed reload")?;
        actions
            .reload_traefik()
            .context("reload Traefik after restored configuration")?;
        return Err(error);
    }
    Ok(())
}

/// Apply only the generated dnsmasq include. The base resolver configuration stays
/// administrator-owned, so enabling this provider cannot silently take over port 53 or alter
/// upstream DNS. A failed reload restores both the include and the previously live service.
pub fn apply_dnsmasq(
    records: &[DnsmasqRecord],
    filter_rules: &[DnsmasqFilterRule],
    paths: &HelperPaths,
    actions: &dyn SystemActions,
) -> Result<()> {
    validate_dnsmasq_state(records, filter_rules)?;
    verify_dnsmasq_include(paths)?;
    let content = render_dnsmasq(records, filter_rules)?;
    let file = RenderedFile {
        target: paths.dnsmasq_include.clone(),
        content: content.clone(),
    };
    if !file_needs_update(&file)? {
        return Ok(());
    }

    let temporary = temporary_path(&paths.dnsmasq_include)?;
    write_file_atomic(&temporary, content.as_bytes())?;
    let validation = actions.validate_dnsmasq(&temporary);
    let _ = fs::remove_file(&temporary);
    validation?;

    let backup = backup_file(&paths.dnsmasq_include, &paths.backup_directory)?;
    if let Err(error) = write_file_atomic(&paths.dnsmasq_include, content.as_bytes()) {
        let _ = restore_backups(&[(paths.dnsmasq_include.clone(), backup)]);
        return Err(error);
    }
    if let Err(error) = actions.reload_dnsmasq() {
        restore_backups(&[(paths.dnsmasq_include.clone(), backup)])
            .context("restore dnsmasq include after failed reload")?;
        actions
            .reload_dnsmasq()
            .context("reload dnsmasq after restored configuration")?;
        return Err(error);
    }
    Ok(())
}

/// Apply only the generated Unbound include. The base configuration, listener addresses, access
/// controls, root hints and DNSSEC policy remain administrator-owned. As with dnsmasq, an apply
/// is rejected until the administrator explicitly includes this file, and a failed reload puts
/// the prior include back before retrying the service.
pub fn apply_unbound(
    records: &[UnboundRecord],
    filter_rules: &[UnboundFilterRule],
    forward_zones: &[UnboundForwardZone],
    paths: &HelperPaths,
    actions: &dyn SystemActions,
) -> Result<()> {
    validate_unbound_state(records, filter_rules, forward_zones)?;
    verify_unbound_include(paths)?;
    let content = render_unbound(records, filter_rules, forward_zones)?;
    let file = RenderedFile {
        target: paths.unbound_include.clone(),
        content: content.clone(),
    };
    if !file_needs_update(&file)? {
        return Ok(());
    }
    let temporary = temporary_path(&paths.unbound_include)?;
    write_file_atomic(&temporary, content.as_bytes())?;
    let validation = actions.validate_unbound(&temporary);
    let _ = fs::remove_file(&temporary);
    validation?;

    let backup = backup_file(&paths.unbound_include, &paths.backup_directory)?;
    if let Err(error) = write_file_atomic(&paths.unbound_include, content.as_bytes()) {
        let _ = restore_backups(&[(paths.unbound_include.clone(), backup)]);
        return Err(error);
    }
    if let Err(error) = actions.reload_unbound() {
        restore_backups(&[(paths.unbound_include.clone(), backup)])
            .context("restore Unbound include after failed reload")?;
        actions
            .reload_unbound()
            .context("reload Unbound after restored configuration")?;
        return Err(error);
    }
    Ok(())
}

fn valid_unbound_domain(value: &str) -> bool {
    valid_dnsmasq_domain(value)
}

fn validate_unbound_state(
    records: &[UnboundRecord],
    rules: &[UnboundFilterRule],
    forward_zones: &[UnboundForwardZone],
) -> Result<()> {
    if records.len() > 4096 || rules.len() > 65_536 || forward_zones.len() > 256 {
        bail!("Unbound state exceeds provider limits")
    }
    let mut names = BTreeSet::new();
    for record in records {
        if !valid_unbound_domain(&record.name) || record.value.len() > 1024 {
            bail!("Unbound record is invalid")
        }
        match record.record_type {
            UnboundRecordType::A => {
                if !matches!(record.value.parse::<IpAddr>(), Ok(IpAddr::V4(_))) {
                    bail!("Unbound A record must contain an IPv4 address")
                }
            }
            UnboundRecordType::Aaaa => {
                if !matches!(record.value.parse::<IpAddr>(), Ok(IpAddr::V6(_))) {
                    bail!("Unbound AAAA record must contain an IPv6 address")
                }
            }
            UnboundRecordType::Cname => {
                if !valid_unbound_domain(&record.value) {
                    bail!("Unbound CNAME target is invalid")
                }
            }
            UnboundRecordType::Txt => {
                if record.value.is_empty()
                    || record.value.contains('\0')
                    || record.value.contains('\n')
                    || record.value.contains('\r')
                {
                    bail!("Unbound TXT record is invalid")
                }
            }
        }
        if !names.insert((record.name.as_str(), &record.record_type)) {
            bail!("Unbound record name and type must be unique")
        }
    }
    let mut domains = BTreeSet::new();
    for rule in rules {
        if !valid_unbound_domain(&rule.domain) || !domains.insert(rule.domain.as_str()) {
            bail!("Unbound filter rule is invalid or duplicated")
        }
    }
    for zone in forward_zones {
        if !valid_unbound_domain(&zone.domain)
            || zone.resolvers.is_empty()
            || zone.resolvers.len() > 8
            || zone.resolvers.iter().any(IpAddr::is_unspecified)
            || !domains.insert(zone.domain.as_str())
        {
            bail!("Unbound forward zone is invalid or conflicts with another zone")
        }
        let unique: BTreeSet<_> = zone.resolvers.iter().collect();
        if unique.len() != zone.resolvers.len() {
            bail!("Unbound forward zone resolvers must be unique")
        }
    }
    Ok(())
}

fn render_unbound(
    records: &[UnboundRecord],
    rules: &[UnboundFilterRule],
    forward_zones: &[UnboundForwardZone],
) -> Result<String> {
    validate_unbound_state(records, rules, forward_zones)?;
    let mut records = records.to_vec();
    records.sort_by(|left, right| {
        (&left.name, &left.record_type, &left.value).cmp(&(
            &right.name,
            &right.record_type,
            &right.value,
        ))
    });
    let mut rules = rules.to_vec();
    rules.sort_by(|left, right| left.domain.cmp(&right.domain));
    let mut zones = forward_zones.to_vec();
    zones.sort_by(|left, right| left.domain.cmp(&right.domain));

    let mut output = String::from("# Managed by HomeKhelper. Do not edit.\nserver:\n");
    for record in records {
        // The owner name is an FQDN, but record data is type-specific. Appending a dot to the
        // complete presentation would turn an IPv4 address into `192.0.2.56.`, which Unbound
        // correctly rejects. CNAME targets are DNS names and therefore need their own FQDN dot.
        let value = match record.record_type {
            UnboundRecordType::A => format!("{}. IN A {}", record.name, record.value),
            UnboundRecordType::Aaaa => format!("{}. IN AAAA {}", record.name, record.value),
            UnboundRecordType::Cname => {
                format!("{}. IN CNAME {}.", record.name, record.value)
            }
            UnboundRecordType::Txt => format!(
                "{}. IN TXT \"{}\"",
                record.name,
                record.value.replace('\\', "\\\\").replace('\"', "\\\"")
            ),
        };
        output.push_str(&format!("  local-data: \"{value}\"\n"));
    }
    for rule in rules.into_iter().filter(|rule| !rule.allow) {
        output.push_str(&format!(
            "  local-zone: \"{}.\" always_nxdomain\n",
            rule.domain
        ));
    }
    for zone in zones {
        output.push_str("forward-zone:\n");
        output.push_str(&format!(
            "  name: \"{}.\"\n  forward-first: no\n",
            zone.domain
        ));
        for resolver in zone.resolvers {
            output.push_str(&format!("  forward-addr: {}\n", resolver));
        }
    }
    Ok(output)
}

fn verify_unbound_include(paths: &HelperPaths) -> Result<()> {
    let main = fs::read_to_string(&paths.unbound_main).with_context(|| {
        format!(
            "read administrator-owned Unbound configuration {}",
            paths.unbound_main.display()
        )
    })?;
    let include = paths.unbound_include.to_string_lossy();
    let configured = main.lines().map(str::trim).any(|line| {
        if line.starts_with('#') {
            return false;
        }
        line.strip_prefix("include:")
            .is_some_and(|value| value.trim().trim_matches('\"').trim_matches('\'') == include)
    });
    if !configured {
        bail!(
            "administrator-owned Unbound configuration does not explicitly include the HomeKhelper file"
        )
    }
    Ok(())
}

fn valid_dnsmasq_domain(value: &str) -> bool {
    value.len() <= 253
        && value.contains('.')
        && !value.starts_with('.')
        && !value.ends_with('.')
        && !value.contains("..")
        && value
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'.' | b'-'))
        && value.split('.').all(|label| {
            !label.is_empty()
                && label.len() <= 63
                && !label.starts_with('-')
                && !label.ends_with('-')
        })
}

fn validate_dnsmasq_state(records: &[DnsmasqRecord], rules: &[DnsmasqFilterRule]) -> Result<()> {
    if records.len() > 4096 || rules.len() > 65_536 {
        bail!("dnsmasq state exceeds provider limits")
    }
    let mut names = BTreeSet::new();
    for record in records {
        if !valid_dnsmasq_domain(&record.name) || record.value.len() > 1024 {
            bail!("dnsmasq record is invalid")
        }
        match record.record_type {
            DnsmasqRecordType::A => {
                if !matches!(record.value.parse::<IpAddr>(), Ok(IpAddr::V4(_))) {
                    bail!("dnsmasq A record must contain an IPv4 address")
                }
            }
            DnsmasqRecordType::Aaaa => {
                if !matches!(record.value.parse::<IpAddr>(), Ok(IpAddr::V6(_))) {
                    bail!("dnsmasq AAAA record must contain an IPv6 address")
                }
            }
            DnsmasqRecordType::Cname => {
                if !valid_dnsmasq_domain(&record.value) {
                    bail!("dnsmasq CNAME target is invalid")
                }
            }
            DnsmasqRecordType::Txt => {
                if record.value.is_empty()
                    || record.value.contains('\0')
                    || record.value.contains('\n')
                    || record.value.contains('\r')
                {
                    bail!("dnsmasq TXT record is invalid")
                }
            }
        }
        if !names.insert((record.name.as_str(), &record.record_type)) {
            bail!("dnsmasq record name and type must be unique")
        }
    }
    let mut domains = BTreeSet::new();
    for rule in rules {
        if !valid_dnsmasq_domain(&rule.domain) || !domains.insert(rule.domain.as_str()) {
            bail!("dnsmasq filter rule is invalid or duplicated")
        }
    }
    Ok(())
}

fn render_dnsmasq(records: &[DnsmasqRecord], rules: &[DnsmasqFilterRule]) -> Result<String> {
    validate_dnsmasq_state(records, rules)?;
    let mut records = records.to_vec();
    records.sort_by(|left, right| {
        (&left.name, &left.record_type, &left.value).cmp(&(
            &right.name,
            &right.record_type,
            &right.value,
        ))
    });
    let mut rules = rules.to_vec();
    rules.sort_by(|left, right| left.domain.cmp(&right.domain));
    let mut output = String::from("# Managed by HomeKhelper. Do not edit.\n");
    for record in records {
        match record.record_type {
            DnsmasqRecordType::A | DnsmasqRecordType::Aaaa => {
                output.push_str(&format!("address=/{}/{}\n", record.name, record.value));
            }
            DnsmasqRecordType::Cname => {
                output.push_str(&format!("cname={},{}\n", record.name, record.value));
            }
            DnsmasqRecordType::Txt => {
                let value = record.value.replace('\\', "\\\\").replace('"', "\\\"");
                output.push_str(&format!("txt-record={},\"{}\"\n", record.name, value));
            }
        }
    }
    for rule in rules.into_iter().filter(|rule| !rule.allow) {
        // A bare address directive makes dnsmasq answer NXDOMAIN for this exact suffix.
        output.push_str(&format!("address=/{}/\n", rule.domain));
    }
    Ok(output)
}

fn verify_dnsmasq_include(paths: &HelperPaths) -> Result<()> {
    let main = fs::read_to_string(&paths.dnsmasq_main).with_context(|| {
        format!(
            "read administrator-owned dnsmasq configuration {}",
            paths.dnsmasq_main.display()
        )
    })?;
    let include = paths.dnsmasq_include.to_string_lossy();
    let include_parent = paths
        .dnsmasq_include
        .parent()
        .context("dnsmasq include has no parent")?
        .to_string_lossy();
    let configured = main.lines().map(str::trim).any(|line| {
        if line.starts_with('#') {
            return false;
        }
        line.strip_prefix("conf-file=")
            .is_some_and(|value| value.trim() == include)
            || line.strip_prefix("conf-dir=").is_some_and(|value| {
                value
                    .split(',')
                    .next()
                    .is_some_and(|directory| directory.trim() == include_parent)
            })
    });
    if !configured {
        bail!(
            "administrator-owned dnsmasq configuration does not include the HomeKhelper directory"
        )
    }
    Ok(())
}

/// Caddy runs as its own unprivileged service account, so its generated include is explicitly
/// world-readable. It contains only the already validated public hostname, bind address, and
/// loopback port — never credentials, private keys, upstream headers, or arbitrary snippets.
fn write_caddy_include(target: &Path, content: &[u8]) -> Result<()> {
    write_file_atomic(target, content)?;
    set_caddy_include_readable(target)
}

#[cfg(unix)]
fn set_caddy_include_readable(target: &Path) -> Result<()> {
    use std::os::unix::fs::PermissionsExt;
    reject_symlink(target)?;
    fs::set_permissions(target, fs::Permissions::from_mode(0o644))?;
    Ok(())
}

#[cfg(not(unix))]
fn set_caddy_include_readable(_: &Path) -> Result<()> {
    bail!("Caddy include permissions are unsupported on this platform")
}

fn verify_caddy_include(paths: &HelperPaths) -> Result<()> {
    let main = fs::read_to_string(&paths.caddy_main).with_context(|| {
        format!(
            "read administrator-owned Caddy configuration {}",
            paths.caddy_main.display()
        )
    })?;
    let expected = paths.caddy_include.to_string_lossy();
    let included = main.lines().any(|line| {
        let fields: Vec<_> = line.split_whitespace().collect();
        fields.len() == 2 && fields[0] == "import" && fields[1] == expected
    });
    if !included {
        bail!(
            "Caddy configuration {} must explicitly import {} before HomeKhelper can apply publications",
            paths.caddy_main.display(),
            paths.caddy_include.display()
        )
    }
    Ok(())
}

fn valid_proxy_hostname(value: &str) -> bool {
    value.len() <= 253
        && value.contains('.')
        && value.parse::<IpAddr>().is_err()
        && !value.starts_with('.')
        && !value.ends_with('.')
        && !value.contains("..")
        && value
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'.' | b'-'))
}

fn validate_caddy_publication(publication: &CaddyPublication) -> Result<()> {
    if !portable_identifier(&publication.id) || !valid_proxy_hostname(&publication.hostname) {
        bail!("Caddy publication identity or hostname is invalid")
    }
    if publication.upstream_port == 0 {
        bail!("Caddy upstream port is invalid")
    }
    if !publication.external_tls {
        let private_or_loopback = match publication.bind_address {
            IpAddr::V4(address) => {
                address.is_private()
                    || address.is_loopback()
                    || (address.octets()[0] == 100 && (64..=127).contains(&address.octets()[1]))
            }
            IpAddr::V6(address) => address.is_unique_local() || address.is_loopback(),
        };
        if !private_or_loopback {
            bail!("VPN-only Caddy publication bind address must be private")
        }
    } else if publication.bind_address.is_loopback() {
        bail!("external Caddy publication cannot bind loopback")
    }
    Ok(())
}

fn validate_wireguard_apply(interfaces: &[WireGuardInterfaceApply]) -> Result<()> {
    if interfaces.is_empty() || interfaces.len() > 32 {
        bail!("WireGuard interface count is invalid")
    }
    let mut names = std::collections::BTreeSet::new();
    for interface in interfaces {
        if !valid_wireguard_name(&interface.name)
            || interface.listen_port == 0
            || !valid_wireguard_key(&interface.private_key)
            || interface.addresses.is_empty()
            || interface.addresses.len() > 16
            || interface
                .addresses
                .iter()
                .any(|address| !ip_or_cidr(address))
            || interface.peers.len() > 512
            || !names.insert(&interface.name)
        {
            bail!("WireGuard interface configuration is invalid")
        }
        let unique_addresses: std::collections::BTreeSet<_> = interface.addresses.iter().collect();
        if unique_addresses.len() != interface.addresses.len() {
            bail!("WireGuard interface addresses must be unique")
        }
        if interface.dns_resolvers.len() > 8
            || interface.dns_domains.len() > 32
            || interface.dns_resolvers.is_empty() != interface.dns_domains.is_empty()
            || interface.dns_resolvers.iter().any(|resolver| {
                resolver.is_unspecified() || resolver.is_loopback() || resolver.is_multicast()
            })
            || interface
                .dns_domains
                .iter()
                .any(|domain| !valid_dnsmasq_domain(domain))
        {
            bail!("WireGuard per-link DNS configuration is invalid")
        }
        if interface
            .dns_resolvers
            .iter()
            .collect::<std::collections::BTreeSet<_>>()
            .len()
            != interface.dns_resolvers.len()
            || interface
                .dns_domains
                .iter()
                .collect::<std::collections::BTreeSet<_>>()
                .len()
                != interface.dns_domains.len()
        {
            bail!("WireGuard per-link DNS entries must be unique")
        }
        let mut peer_keys = std::collections::BTreeSet::new();
        for peer in &interface.peers {
            if !valid_wireguard_key(&peer.public_key)
                || peer.allowed_ips.is_empty()
                || peer.allowed_ips.len() > 64
                || peer.allowed_ips.iter().any(|cidr| !ip_or_cidr(cidr))
                || !peer_keys.insert(&peer.public_key)
                || peer
                    .endpoint
                    .as_deref()
                    .is_some_and(|endpoint| !valid_wireguard_endpoint(endpoint))
            {
                bail!("WireGuard peer configuration is invalid")
            }
            let unique_allowed_ips: std::collections::BTreeSet<_> =
                peer.allowed_ips.iter().collect();
            if unique_allowed_ips.len() != peer.allowed_ips.len() {
                bail!("WireGuard peer allowed IPs must be unique")
            }
            if peer
                .allowed_ips
                .iter()
                .any(|cidr| matches!(cidr.as_str(), "0.0.0.0/0" | "::/0"))
            {
                bail!("WireGuard default routes require a dedicated future gateway provider")
            }
        }
    }
    Ok(())
}

fn validate_wireguard_remove(names: &[String]) -> Result<()> {
    if names.is_empty() || names.len() > 16 {
        bail!("WireGuard removal requires between one and sixteen interface names")
    }
    let mut unique = std::collections::BTreeSet::new();
    for name in names {
        if !valid_wireguard_name(name) || !unique.insert(name) {
            bail!("invalid or duplicate WireGuard interface name")
        }
    }
    Ok(())
}

fn validate_openvpn_apply(servers: &[OpenVpnServerApply]) -> Result<()> {
    if servers.is_empty() || servers.len() > 16 {
        bail!("OpenVPN apply requires between one and sixteen servers")
    }
    let mut ids = BTreeSet::new();
    let mut bindings = BTreeSet::new();
    for server in servers {
        if !portable_identifier(&server.id)
            || server.port == 0
            || server.network.parse::<ipnet::Ipv4Net>().is_err()
            || server.ca_certificate.is_empty()
            || server.certificate.is_empty()
            || server.private_key.is_empty()
            || server.ca_certificate.len() > 128 * 1024
            || server.certificate.len() > 128 * 1024
            || server.private_key.len() > 128 * 1024
        {
            bail!("OpenVPN server configuration is invalid")
        }
        let network = server.network.parse::<ipnet::Ipv4Net>()?;
        if network.prefix_len() > 30 {
            bail!("OpenVPN server network is too small")
        }
        if !ids.insert(&server.id) || !bindings.insert((server.bind_address, server.port)) {
            bail!("OpenVPN server identifiers and bind addresses must be unique")
        }
    }
    Ok(())
}

fn validate_openvpn_remove(ids: &[String]) -> Result<()> {
    if ids.is_empty() || ids.len() > 16 {
        bail!("OpenVPN removal requires between one and sixteen server identifiers")
    }
    let mut unique = BTreeSet::new();
    for id in ids {
        if !portable_identifier(id) || !unique.insert(id) {
            bail!("OpenVPN server identifier is invalid")
        }
    }
    Ok(())
}

fn validate_openvpn_clients(clients: &[OpenVpnClientApply]) -> Result<()> {
    if clients.is_empty() || clients.len() > 16 {
        bail!("OpenVPN apply requires between one and sixteen clients")
    }
    let mut ids = BTreeSet::new();
    for client in clients {
        let hostname = client.remote_host.as_bytes();
        if !portable_identifier(&client.id)
            || client.remote_port == 0
            || client.remote_host.is_empty()
            || client.remote_host.len() > 253
            || !hostname
                .iter()
                .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'.' | b'-' | b':'))
            || client.ca_certificate.is_empty()
            || client.certificate.is_empty()
            || client.private_key.is_empty()
            || client.ca_certificate.len() > 128 * 1024
            || client.certificate.len() > 128 * 1024
            || client.private_key.len() > 128 * 1024
            || !ids.insert(&client.id)
        {
            bail!("OpenVPN client configuration is invalid")
        }
    }
    Ok(())
}

fn validate_openvpn_client_dns(request: &OpenVpnClientDnsApply) -> Result<()> {
    if !portable_identifier(&request.id)
        || request.resolvers.is_empty()
        || request.resolvers.len() > 32
        || request.domains.is_empty()
        || request.domains.len() > 128
    {
        bail!("OpenVPN split-DNS request is invalid")
    }
    let mut resolvers = BTreeSet::new();
    if request.resolvers.iter().any(|resolver| {
        resolver.is_unspecified() || resolver.is_multicast() || !resolvers.insert(*resolver)
    }) {
        bail!("OpenVPN split-DNS resolver list is invalid")
    }
    let mut domains = BTreeSet::new();
    for domain in &request.domains {
        let domain = domain.strip_prefix('~').unwrap_or(domain);
        if !valid_unbound_domain(domain) || !domains.insert(domain) {
            bail!("OpenVPN split-DNS domains are invalid")
        }
    }
    Ok(())
}

fn validate_tailnet_dns(request: &TailnetDnsApply) -> Result<()> {
    validate_dns_link_settings(&request.resolvers, &request.domains)
}

fn validate_dns_link_settings(resolvers: &[IpAddr], domains: &[String]) -> Result<()> {
    if resolvers.is_empty() || resolvers.len() > 32 || domains.is_empty() || domains.len() > 128 {
        bail!("split-DNS request is invalid")
    }
    let mut unique_resolvers = BTreeSet::new();
    if resolvers.iter().any(|resolver| {
        resolver.is_unspecified() || resolver.is_multicast() || !unique_resolvers.insert(*resolver)
    }) {
        bail!("split-DNS resolver list is invalid")
    }
    let mut unique_domains = BTreeSet::new();
    for domain in domains {
        let domain = domain.strip_prefix('~').unwrap_or(domain);
        if !valid_unbound_domain(domain) || !unique_domains.insert(domain) {
            bail!("split-DNS domains are invalid")
        }
    }
    Ok(())
}

fn valid_wireguard_name(value: &str) -> bool {
    !value.is_empty()
        && value.len() <= 15
        && value
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'.' | b'_' | b'-'))
}

fn valid_wireguard_key(value: &str) -> bool {
    value.len() == 44
        && value
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'+' | b'/' | b'='))
}

fn valid_wireguard_endpoint(value: &str) -> bool {
    let Some((host, port)) = value.rsplit_once(':') else {
        return false;
    };
    !host.is_empty()
        && host.len() <= 253
        && host.bytes().all(|byte| {
            byte.is_ascii_alphanumeric() || matches!(byte, b'.' | b'-' | b':' | b'[' | b']')
        })
        && port.parse::<u16>().is_ok_and(|port| port != 0)
}

fn render_caddy(publications: &[CaddyPublication]) -> String {
    let mut output = String::from("# Managed by HomeKhelper. Do not edit.\n");
    for publication in publications {
        output.push_str(&format!(
            "\n# publication: {}\nhttps://{} {{\n",
            publication.id, publication.hostname
        ));
        output.push_str(&format!("\tbind {}\n", publication.bind_address));
        if !publication.external_tls {
            // VPN routes use Caddy's local CA. They never request a public certificate merely
            // because a Tailnet hostname appears in the desired state.
            output.push_str("\ttls internal\n");
        }
        output.push_str(&format!(
            "\treverse_proxy 127.0.0.1:{}\n}}\n",
            publication.upstream_port
        ));
    }
    output
}

fn verify_traefik_static(publications: &[CaddyPublication], paths: &HelperPaths) -> Result<()> {
    let static_config = fs::read_to_string(&paths.traefik_main).with_context(|| {
        format!(
            "read administrator-owned Traefik configuration {}",
            paths.traefik_main.display()
        )
    })?;
    let dynamic = paths
        .traefik_dynamic
        .to_str()
        .context("Traefik dynamic configuration path")?;
    if !static_config.contains(dynamic) {
        bail!(
            "Traefik configuration {} must explicitly reference {} before HomeKhelper can apply routes",
            paths.traefik_main.display(),
            paths.traefik_dynamic.display()
        )
    }
    for publication in publications {
        let address = publication.bind_address.to_string();
        if !static_config.contains(&address) {
            bail!(
                "Traefik static configuration must explicitly bind {} before HomeKhelper can publish {}",
                address,
                publication.id
            )
        }
    }
    Ok(())
}

fn render_traefik(publications: &[CaddyPublication]) -> String {
    let mut output = String::from("# Managed by HomeKhelper. Do not edit.\nhttp:\n  routers:\n");
    for publication in publications {
        output.push_str(&format!(
            "    hkh-{}:\n      rule: \"Host(`{}`)\"\n      entryPoints: [\"websecure\"]\n      service: \"hkh-{}\"\n      tls: {{}}\n",
            publication.id, publication.hostname, publication.id
        ));
    }
    output.push_str("  services:\n");
    for publication in publications {
        output.push_str(&format!(
            "    hkh-{}:\n      loadBalancer:\n        servers:\n          - url: \"http://127.0.0.1:{}\"\n",
            publication.id, publication.upstream_port
        ));
    }
    output
}

fn verify_samba_include(paths: &HelperPaths) -> Result<()> {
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

fn restore_live_provider_state(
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

fn normalize_share(share: &ShareDefinition, paths: &HelperPaths) -> Result<ShareDefinition> {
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

fn portable_identifier(value: &str) -> bool {
    !value.is_empty()
        && value.len() <= 96
        && value
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'.' | b'_' | b'-'))
}

fn samba_username(value: &str) -> bool {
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

fn validate_client(provider: &ShareProvider, value: &str) -> Result<()> {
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

fn nfs_client(value: &str) -> bool {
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

fn ip_or_cidr(value: &str) -> bool {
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

fn render_samba(shares: &[&ShareDefinition]) -> String {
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
        ".{}.{}.validate",
        target
            .file_name()
            .context("configuration filename")?
            .to_string_lossy(),
        Uuid::new_v4(),
    )))
}

fn write_file_atomic(target: &Path, content: &[u8]) -> Result<()> {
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

fn file_needs_update(file: &RenderedFile) -> Result<bool> {
    reject_symlink(&file.target)?;
    match fs::read(&file.target) {
        Ok(current) => Ok(current != file.content.as_bytes()),
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => Ok(true),
        Err(error) => Err(error.into()),
    }
}

fn reject_symlink(path: &Path) -> Result<()> {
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

fn sync_directory(path: &Path) -> Result<()> {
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

fn backup_file(target: &Path, backup_directory: &Path) -> Result<Option<PathBuf>> {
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

fn restore_backups(backups: &[(PathBuf, Option<PathBuf>)]) -> Result<()> {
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

#[cfg(test)]
mod tests {
    use super::*;
    use std::{
        cell::Cell,
        time::{SystemTime, UNIX_EPOCH},
    };

    #[test]
    fn system_package_inventory_pagination_is_bounded() {
        assert!(validate_system_package_query("samba", 0, 25).is_ok());
        assert!(validate_system_package_query("", 100_000, 100).is_ok());
        assert!(validate_system_package_query("samba", 100_001, 25).is_err());
        assert!(validate_system_package_query("samba", 0, 0).is_err());
        assert!(validate_system_package_query("samba", 0, 101).is_err());
        assert!(validate_system_package_query("--force", 0, 25).is_err());
    }

    #[test]
    fn container_client_deadline_covers_helper_pull_and_create_budgets() {
        let legacy_timeout = Duration::from_secs(20);
        for action in [ContainerAction::PullImage, ContainerAction::Create] {
            assert!(container_action_timeout(&action) > legacy_timeout);
            assert!(container_client_timeout(&action) > container_action_timeout(&action));
        }
        assert_eq!(
            container_action_timeout(&ContainerAction::PullImage),
            Duration::from_secs(30 * 60)
        );
        assert_eq!(
            container_action_timeout(&ContainerAction::Create),
            Duration::from_secs(5 * 60)
        );
        assert_eq!(
            container_client_timeout(&ContainerAction::PullImage),
            Duration::from_secs(30 * 60 + 30)
        );
        assert_eq!(
            container_client_timeout(&ContainerAction::Create),
            Duration::from_secs(5 * 60 + 30)
        );
    }

    #[test]
    fn podman_runtime_request_is_typed_and_rejects_extra_command_fields() {
        let request = PrivilegedRequest::SetPodmanRuntimeEnabled { enabled: true };
        let encoded = serde_json::to_value(&request).unwrap();
        assert_eq!(
            encoded,
            serde_json::json!({"set_podman_runtime_enabled":{"enabled":true}})
        );
        assert_eq!(
            serde_json::from_value::<PrivilegedRequest>(encoded).unwrap(),
            request
        );
        assert!(
            serde_json::from_value::<PrivilegedRequest>(serde_json::json!({
                "set_podman_runtime_enabled": {
                    "enabled": true,
                    "command": "systemctl restart anything"
                }
            }))
            .is_err()
        );
    }

    #[test]
    fn storage_mount_protocol_accepts_only_typed_identifiers() {
        let command = StorageMountCommand {
            id: "media-disk_1".into(),
            filesystem_uuid: "12345678-abcd-90ef-1234-567890abcdef".into(),
            filesystem: ManagedStorageFilesystem::Btrfs,
        };
        assert!(command.validate().is_ok());
        assert_eq!(command.filesystem.systemd_type(), "btrfs");

        for id in [
            "",
            "../disk",
            "disk/name",
            "disk name",
            "x".repeat(49).as_str(),
        ] {
            let invalid = StorageMountCommand {
                id: id.into(),
                ..command.clone()
            };
            assert!(invalid.validate().is_err(), "accepted id {id:?}");
        }
        for uuid in ["", "../../etc", "1234", "abcd-", "bad uuid"] {
            let invalid = StorageMountCommand {
                filesystem_uuid: uuid.into(),
                ..command.clone()
            };
            assert!(invalid.validate().is_err(), "accepted UUID {uuid:?}");
        }
        assert!(
            StorageUnmountCommand {
                id: "../disk".into()
            }
            .validate()
            .is_err()
        );
        assert!(
            StorageUnmountCommand {
                id: "media-disk_1".into()
            }
            .validate()
            .is_ok()
        );
    }

    #[test]
    fn md_raid_command_validates_level_devices_and_exact_confirmation() {
        let command = MdRaidCreateCommand {
            array_device: "/dev/md0".into(),
            level: MdRaidLevel::Raid1,
            members: vec!["/dev/sdb".into(), "/dev/sdc".into()],
            confirmation: "CREATE MD RAID1 /dev/md0 FROM /dev/sdb,/dev/sdc".into(),
        };
        command.validate().unwrap();
        assert_eq!(
            md_raid_create_arguments(&command).unwrap(),
            [
                "--create",
                "--run",
                "--metadata=1.2",
                "--level=1",
                "--raid-devices=2",
                "--bitmap=internal",
                "/dev/md0",
                "/dev/sdb",
                "/dev/sdc",
            ]
        );
        assert!(
            md_raid_create_arguments(&command)
                .unwrap()
                .iter()
                .all(|argument| !argument.contains(';') && !argument.contains(' '))
        );

        let mut invalid = command.clone();
        invalid.array_device = "/dev/md/0".into();
        assert!(invalid.validate().is_err());
        invalid = command.clone();
        invalid.members[1] = "/dev/sdb".into();
        invalid.members.sort();
        invalid.confirmation = "CREATE MD RAID1 /dev/md0 FROM /dev/sdb,/dev/sdb".into();
        assert!(invalid.validate().is_err());
        invalid = command.clone();
        invalid.members.reverse();
        assert!(invalid.validate().is_err());
        invalid = command.clone();
        invalid.confirmation.push('!');
        assert!(invalid.validate().is_err());
    }

    #[test]
    fn md_raid_levels_enforce_member_counts_and_raid10_pairing() {
        let cases = [
            (MdRaidLevel::Raid0, 2, true),
            (MdRaidLevel::Raid1, 2, true),
            (MdRaidLevel::Raid5, 3, true),
            (MdRaidLevel::Raid6, 4, true),
            (MdRaidLevel::Raid10, 4, true),
            (MdRaidLevel::Raid10, 3, false),
        ];
        for (level, count, valid) in cases {
            let members = (0..count)
                .map(|index| format!("/dev/sd{}", char::from(b'a' + index as u8)))
                .map(PathBuf::from)
                .collect::<Vec<_>>();
            let mut command = MdRaidCreateCommand {
                array_device: "/dev/md2".into(),
                level,
                members,
                confirmation: String::new(),
            };
            command.confirmation = command.confirmation_phrase();
            assert_eq!(
                command.validate().is_ok(),
                valid,
                "{level:?} with {count} members"
            );
        }
        let mut too_many = MdRaidCreateCommand {
            array_device: "/dev/md2".into(),
            level: MdRaidLevel::Raid0,
            members: (0..9)
                .map(|index| format!("/dev/sd{}", char::from(b'a' + index as u8)))
                .map(PathBuf::from)
                .collect(),
            confirmation: String::new(),
        };
        too_many.confirmation = too_many.confirmation_phrase();
        assert!(too_many.validate().is_err());
    }

    #[test]
    fn md_raid_assembly_requires_exact_uuid_member_identity_and_fixed_argv() {
        let mut command = MdRaidAssembleCommand {
            array_device: "/dev/md3".into(),
            level: MdRaidLevel::Raid1,
            array_uuid: "01234567:89abcdef:01234567:89abcdef".into(),
            members: vec![
                MdRaidAssemblyMember {
                    device: "/dev/sdb".into(),
                    member_uuid: "00000000:00000000:00000000:00000001".into(),
                },
                MdRaidAssemblyMember {
                    device: "/dev/sdc".into(),
                    member_uuid: "00000000:00000000:00000000:00000002".into(),
                },
            ],
            confirmation: String::new(),
        };
        command.confirmation = command.confirmation_phrase();
        command.validate().unwrap();
        assert_eq!(
            md_raid_assemble_arguments(&command).unwrap(),
            [
                "--assemble",
                "--run",
                "--uuid=01234567:89abcdef:01234567:89abcdef",
                "/dev/md3",
                "/dev/sdb",
                "/dev/sdc",
            ]
        );
        let mut invalid = command.clone();
        invalid.array_uuid = "bad-uuid".into();
        assert!(invalid.validate().is_err());
        invalid = command.clone();
        invalid.members[1].member_uuid = invalid.members[0].member_uuid.clone();
        invalid.confirmation = invalid.confirmation_phrase();
        assert!(invalid.validate().is_err());
        invalid = command.clone();
        invalid.members.reverse();
        assert!(invalid.validate().is_err());
        invalid = command.clone();
        invalid.confirmation.push('!');
        assert!(invalid.validate().is_err());
    }

    #[test]
    fn md_raid_examine_parser_requires_stable_bounded_identity_fields() {
        let output = concat!(
            "MD_LEVEL=raid1\n",
            "MD_DEVICES=2\n",
            "MD_UUID=01234567:89abcdef:01234567:89abcdef\n",
            "MD_DEV_UUID=00000000:00000000:00000000:00000001\n",
            "MD_DEVICE=0\n",
        );
        let identity = parse_md_raid_member_identity(output).unwrap();
        assert_eq!(identity.level, MdRaidLevel::Raid1);
        assert_eq!(identity.device_count, 2);
        assert_eq!(identity.device_slot, 0);
        assert!(
            parse_md_raid_member_identity(&output.replace("MD_DEVICE=0", "MD_DEVICE=2")).is_err()
        );
        assert!(
            parse_md_raid_member_identity(
                &output.replace("MD_UUID=01234567:89abcdef:01234567:89abcdef", "MD_UUID=bad")
            )
            .is_err()
        );
        assert!(
            parse_md_raid_member_identity(
                &(output.to_owned() + "MD_UUID=01234567:89abcdef:01234567:89abcdef\n")
            )
            .is_err()
        );
    }

    #[test]
    fn md_raid_assembly_rejects_wrong_uuid_level_or_incomplete_slots() {
        let command = MdRaidAssembleCommand {
            array_device: "/dev/md3".into(),
            level: MdRaidLevel::Raid1,
            array_uuid: "01234567:89abcdef:01234567:89abcdef".into(),
            members: vec![
                MdRaidAssemblyMember {
                    device: "/dev/sdb".into(),
                    member_uuid: "00000000:00000000:00000000:00000001".into(),
                },
                MdRaidAssemblyMember {
                    device: "/dev/sdc".into(),
                    member_uuid: "00000000:00000000:00000000:00000002".into(),
                },
            ],
            confirmation: "ASSEMBLE MD RAID1 /dev/md3 UUID 01234567:89abcdef:01234567:89abcdef FROM /dev/sdb=00000000:00000000:00000000:00000001,/dev/sdc=00000000:00000000:00000000:00000002".into(),
        };
        let identity = |member_uuid: &str, device_slot| MdRaidMemberIdentity {
            array_uuid: command.array_uuid.clone(),
            member_uuid: member_uuid.into(),
            level: MdRaidLevel::Raid1,
            device_count: 2,
            device_slot,
        };
        let identities = vec![
            identity("00000000:00000000:00000000:00000001", 0),
            identity("00000000:00000000:00000000:00000002", 1),
        ];
        validate_md_raid_member_identities(&command, &identities).unwrap();
        assert!(validate_md_raid_member_identities(&command, &identities[..1]).is_err());
        let mut wrong_member = identities.clone();
        wrong_member[1].member_uuid = "00000000:00000000:00000000:00000003".into();
        assert!(validate_md_raid_member_identities(&command, &wrong_member).is_err());
        let mut duplicate_slot = identities.clone();
        duplicate_slot[1].device_slot = 0;
        assert!(validate_md_raid_member_identities(&command, &duplicate_slot).is_err());
        let mut wrong_level = identities.clone();
        wrong_level[1].level = MdRaidLevel::Raid0;
        assert!(validate_md_raid_member_identities(&command, &wrong_level).is_err());
        let mut wrong_array = identities;
        wrong_array[1].array_uuid = "fedcba98:76543210:fedcba98:76543210".into();
        assert!(validate_md_raid_member_identities(&command, &wrong_array).is_err());
    }

    fn paths(label: &str) -> HelperPaths {
        let root = std::env::temp_dir().join(format!(
            "homekhelper-privileged-{label}-{}",
            SystemTime::now()
                .duration_since(UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ));
        fs::create_dir_all(&root).unwrap();
        let samba_include = root.join("samba.conf");
        let samba_main = root.join("smb.conf");
        let caddy_include = root.join("homekhelper.caddy");
        let caddy_main = root.join("Caddyfile");
        let traefik_dynamic = root.join("homekhelper.yml");
        let traefik_main = root.join("traefik.yml");
        let dnsmasq_include = root.join("dnsmasq.d/homekhelper.conf");
        let dnsmasq_main = root.join("dnsmasq.conf");
        let unbound_include = root.join("unbound/homekhelper.conf");
        let unbound_main = root.join("unbound.conf");
        fs::write(
            &samba_main,
            format!("[global]\ninclude = {}\n", samba_include.display()),
        )
        .unwrap();
        fs::write(&caddy_main, format!("import {}\n", caddy_include.display())).unwrap();
        fs::write(&traefik_main, format!("providers:\n  file:\n    filename: {}\nentryPoints:\n  websecure:\n    address: 100.64.0.2:443\n", traefik_dynamic.display())).unwrap();
        fs::write(
            &dnsmasq_main,
            format!(
                "conf-dir={},*.conf\n",
                dnsmasq_include.parent().unwrap().display()
            ),
        )
        .unwrap();
        fs::write(
            &unbound_main,
            format!("include: \"{}\"\n", unbound_include.display()),
        )
        .unwrap();
        HelperPaths {
            // The fixtures only render/apply temporary configuration files; `/tmp` is an
            // existing managed-root stand-in and no share service is started by these tests.
            managed_share_root: PathBuf::from("/tmp"),
            samba_include,
            samba_main,
            nfs_exports: root.join("exports"),
            webdav_config: root.join("webdav.json"),
            caddy_include,
            caddy_main,
            traefik_dynamic,
            traefik_main,
            dnsmasq_include,
            dnsmasq_main,
            unbound_include,
            unbound_main,
            openvpn_runtime_directory: root.join("openvpn"),
            backup_directory: root.join("backups"),
            openvscode_workspace_root: root.join("openvscode"),
            openvscode_uid: 1000,
            openvscode_gid: 1000,
        }
    }

    #[cfg(unix)]
    #[test]
    fn restore_backups_attempts_every_target_after_a_failure() {
        use std::os::unix::fs::symlink;

        let paths = paths("restore-all-config-backups");
        let blocked_target = paths.samba_include.clone();
        let outside_target = paths.samba_main.clone();
        symlink(&outside_target, &blocked_target).unwrap();
        let blocked_backup = paths.backup_directory.join("blocked.bak");
        let later_backup = paths.backup_directory.join("later.bak");
        fs::create_dir_all(&paths.backup_directory).unwrap();
        fs::write(&blocked_backup, "must not follow symlink").unwrap();
        fs::write(&later_backup, "previous NFS config").unwrap();
        fs::write(&paths.nfs_exports, "new NFS config").unwrap();

        let error = restore_backups(&[
            (blocked_target.clone(), Some(blocked_backup)),
            (paths.nfs_exports.clone(), Some(later_backup)),
        ])
        .unwrap_err();

        let message = format!("{error:#}");
        assert!(message.contains("could not restore all configuration backups"));
        assert!(message.contains(&blocked_target.display().to_string()));
        assert!(
            fs::symlink_metadata(&blocked_target)
                .unwrap()
                .file_type()
                .is_symlink()
        );
        assert_eq!(
            fs::read_to_string(&outside_target).unwrap(),
            format!("[global]\ninclude = {}\n", blocked_target.display())
        );
        assert_eq!(
            fs::read_to_string(&paths.nfs_exports).unwrap(),
            "previous NFS config"
        );
        fs::remove_dir_all(blocked_target.parent().unwrap()).unwrap();
    }

    #[test]
    fn managed_volume_root_requests_reject_reserved_ids_and_mount_aliases() {
        assert!(validate_managed_volume_root_id("ssd").is_ok());
        assert!(validate_managed_volume_root_id("default").is_err());
        assert!(validate_managed_volume_root_id(".").is_err());
        assert!(validate_managed_volume_root_id("..").is_err());
        assert!(validate_managed_volume_root_id("../ssd").is_err());
        assert!(validate_managed_volume_root_id("ssd;erase").is_err());

        assert!(validate_managed_volume_mount_path(Path::new("/mnt/data")).is_ok());
        for path in [
            "/",
            "relative",
            "/mnt/../etc",
            "/mnt//data",
            "/mnt/data,archive",
            "/mnt/./data",
            "/mnt/data/",
        ] {
            assert!(
                validate_managed_volume_mount_path(Path::new(path)).is_err(),
                "accepted unsafe mount path {path}"
            );
        }
    }

    #[test]
    fn managed_volume_copy_requires_distinct_roots_and_exact_confirmation() {
        let mut copy = ManagedVolumeCopy {
            runtime: ContainerRuntime::Docker,
            container: "media-server".into(),
            shared_scope: None,
            stopped_container: None,
            volume: "config".into(),
            source_root: "default".into(),
            target_root: "fast-storage".into(),
            compression: Some(ContainerVolumeBtrfsCompression::Zstd),
            confirmation: "COPY MANAGED VOLUME media-server/config FROM default TO fast-storage"
                .into(),
        };
        assert!(validate_managed_volume_copy(&copy).is_ok());

        copy.confirmation.push('!');
        assert!(validate_managed_volume_copy(&copy).is_err());
        copy.confirmation =
            "COPY MANAGED VOLUME media-server/config FROM default TO fast-storage".into();
        copy.target_root = "default".into();
        assert!(validate_managed_volume_copy(&copy).is_err());
        copy.target_root = "fast-storage".into();
        copy.container = "../etc".into();
        assert!(validate_managed_volume_copy(&copy).is_err());

        copy.container = "media-server".into();
        for invalid_container in [".", ".."] {
            copy.container = invalid_container.into();
            assert!(
                validate_managed_volume_copy(&copy).is_err(),
                "accepted unsafe container path component {invalid_container}"
            );
        }
        copy.container = "media-server".into();
        for invalid_volume in [
            ".",
            "..",
            "homekhelper-copy-123e4567-e89b-42d3-a456-426614174000",
        ] {
            copy.volume = invalid_volume.into();
            assert!(
                validate_managed_volume_copy(&copy).is_err(),
                "accepted unsafe managed-volume identity {invalid_volume}"
            );
        }
        copy.volume = "config".into();
        copy.stopped_container = Some("rollback-container".into());
        copy.confirmation
            .push_str(" WITH STOPPED CONTAINER rollback-container");
        assert!(validate_managed_volume_copy(&copy).is_ok());
        copy.confirmation.push('!');
        assert!(validate_managed_volume_copy(&copy).is_err());
        copy.confirmation.pop();
        copy.stopped_container = Some("media-server".into());
        assert!(validate_managed_volume_copy(&copy).is_err());
        for invalid_container in [".", ".."] {
            copy.stopped_container = Some(invalid_container.into());
            assert!(
                validate_managed_volume_copy(&copy).is_err(),
                "accepted unsafe stopped container path component {invalid_container}"
            );
        }
        copy.stopped_container = Some("../outside".into());
        assert!(validate_managed_volume_copy(&copy).is_err());

        let mut shared = ManagedVolumeCopy {
            runtime: ContainerRuntime::Docker,
            container: "media-stack".into(),
            shared_scope: Some("media-stack".into()),
            stopped_container: None,
            volume: "database".into(),
            source_root: "default".into(),
            target_root: "fast-storage".into(),
            compression: None,
            confirmation: "COPY MANAGED VOLUME media-stack/database FROM default TO fast-storage SHARED SCOPE media-stack".into(),
        };
        assert!(validate_managed_volume_copy(&shared).is_ok());
        shared.shared_scope = Some("another-stack".into());
        assert!(validate_managed_volume_copy(&shared).is_err());
    }

    #[test]
    fn managed_volume_copy_rollback_requires_exact_btrfs_receipt_and_confirmation() {
        let receipt = "123e4567-e89b-42d3-a456-426614174000";
        let mut rollback = ManagedVolumeCopyRollback {
            runtime: ContainerRuntime::Docker,
            container: "media-server".into(),
            shared_scope: None,
            volume: "config".into(),
            source_root: "default".into(),
            target_root: "fast-storage".into(),
            target_subvolume_uuid: receipt.into(),
            confirmation: format!(
                "ROLL BACK MANAGED VOLUME COPY media-server/config FROM default TO fast-storage UUID {receipt}"
            ),
        };
        assert!(validate_managed_volume_copy_rollback(&rollback).is_ok());
        for invalid_receipt in [
            uuid::Uuid::nil().to_string(),
            receipt.to_ascii_uppercase(),
            "not-a-subvolume-uuid".to_owned(),
        ] {
            rollback.target_subvolume_uuid = invalid_receipt.clone();
            assert!(
                validate_managed_volume_copy_rollback(&rollback).is_err(),
                "rollback accepted a non-canonical or nil destination receipt: {invalid_receipt}"
            );
        }
        rollback.target_subvolume_uuid = receipt.into();
        for invalid_container in [".", ".."] {
            rollback.container = invalid_container.into();
            assert!(validate_managed_volume_copy_rollback(&rollback).is_err());
        }
        rollback.container = "media-server".into();
        rollback.volume = "..".into();
        assert!(validate_managed_volume_copy_rollback(&rollback).is_err());
        rollback.volume = "config".into();
        rollback.target_subvolume_uuid = "../outside".into();
        assert!(validate_managed_volume_copy_rollback(&rollback).is_err());
        rollback.target_subvolume_uuid = receipt.into();
        rollback.confirmation = "ROLL BACK MANAGED VOLUME COPY".into();
        assert!(validate_managed_volume_copy_rollback(&rollback).is_err());
    }

    #[test]
    fn managed_volume_retirement_requires_distinct_roots_and_exact_confirmation() {
        let mut retirement = ManagedVolumeRetirement {
            runtime: ContainerRuntime::Docker,
            container: "media-server".into(),
            shared_scope: None,
            volume: "config".into(),
            source_root: "default".into(),
            target_root: "fast-storage".into(),
            target_subvolume_uuid: "123e4567-e89b-42d3-a456-426614174000".into(),
            confirmation: "RETIRE OLD MANAGED VOLUME media-server/config FROM default AFTER COPY TO fast-storage UUID 123e4567-e89b-42d3-a456-426614174000".into(),
        };
        assert!(validate_managed_volume_retirement(&retirement).is_ok());
        for invalid_receipt in [
            uuid::Uuid::nil().to_string(),
            "123E4567-E89B-42D3-A456-426614174000".to_owned(),
            "not-a-subvolume-uuid".to_owned(),
        ] {
            retirement.target_subvolume_uuid = invalid_receipt.clone();
            assert!(
                validate_managed_volume_retirement(&retirement).is_err(),
                "retirement accepted a non-canonical or nil destination receipt: {invalid_receipt}"
            );
        }
        retirement.target_subvolume_uuid = "123e4567-e89b-42d3-a456-426614174000".into();

        for invalid_container in [".", ".."] {
            retirement.container = invalid_container.into();
            assert!(validate_managed_volume_retirement(&retirement).is_err());
        }
        retirement.container = "media-server".into();
        retirement.volume = "..".into();
        assert!(validate_managed_volume_retirement(&retirement).is_err());
        retirement.volume = "config".into();
        retirement.target_subvolume_uuid = "../outside".into();
        assert!(validate_managed_volume_retirement(&retirement).is_err());
        retirement.target_subvolume_uuid = "123e4567-e89b-42d3-a456-426614174000".into();
        retirement.target_subvolume_uuid = "123e4567-e89b-42d3-a456-426614174001".into();
        assert!(validate_managed_volume_retirement(&retirement).is_err());
        retirement.target_subvolume_uuid = "123e4567-e89b-42d3-a456-426614174000".into();
        retirement.target_root = "default".into();
        assert!(validate_managed_volume_retirement(&retirement).is_err());
        retirement.target_root = "fast-storage".into();
        retirement.confirmation = "RETIRE MANAGED VOLUME".into();
        assert!(validate_managed_volume_retirement(&retirement).is_err());
        retirement.confirmation =
            "RETIRE OLD MANAGED VOLUME ../escape/config FROM default AFTER COPY TO fast-storage UUID 123e4567-e89b-42d3-a456-426614174000"
                .into();
        retirement.container = "../escape".into();
        assert!(validate_managed_volume_retirement(&retirement).is_err());
    }

    #[test]
    fn managed_backup_snapshot_requires_an_exact_registered_volume_and_opaque_lease() {
        let source = ManagedBackupVolumeSource {
            storage_root_id: "fast-btrfs".into(),
            shared_scope: None,
            app_id: "media-server".into(),
            volume_id: "config".into(),
            quiesce_runtime: None,
        };
        assert!(validate_managed_backup_volume_source(&source).is_ok());
        let legacy_source: ManagedBackupVolumeSource = serde_json::from_value(serde_json::json!({
            "storage_root_id":"fast-btrfs",
            "app_id":"media-server",
            "volume_id":"config"
        }))
        .unwrap();
        assert_eq!(legacy_source.quiesce_runtime, None);
        assert_eq!(legacy_source.shared_scope, None);
        let shared_source = ManagedBackupVolumeSource {
            storage_root_id: "fast-btrfs".into(),
            shared_scope: Some("media-stack".into()),
            app_id: "media-stack".into(),
            volume_id: "config".into(),
            quiesce_runtime: None,
        };
        assert!(validate_managed_backup_volume_source(&shared_source).is_ok());
        assert!(
            validate_managed_backup_volume_source(&ManagedBackupVolumeSource {
                app_id: "other-stack".into(),
                ..shared_source.clone()
            })
            .is_err()
        );
        assert!(
            validate_managed_backup_volume_source(&ManagedBackupVolumeSource {
                quiesce_runtime: Some(ContainerRuntime::Podman),
                ..shared_source
            })
            .is_err()
        );
        for invalid in [
            ManagedBackupVolumeSource {
                storage_root_id: "../outside".into(),
                ..source.clone()
            },
            ManagedBackupVolumeSource {
                app_id: "../outside".into(),
                ..source.clone()
            },
            ManagedBackupVolumeSource {
                volume_id: "..".into(),
                ..source.clone()
            },
            ManagedBackupVolumeSource {
                volume_id: "homekhelper-copy-123e4567-e89b-42d3-a456-426614174000".into(),
                ..source.clone()
            },
        ] {
            assert!(validate_managed_backup_volume_source(&invalid).is_err());
        }

        let restore = ManagedBackupVolumeRestore {
            runtime: ContainerRuntime::Podman,
            storage_root_id: "fast-btrfs".into(),
            container: "media-server".into(),
            volume: "config".into(),
            shared_scope: None,
        };
        assert!(validate_managed_backup_volume_restore_target(&restore).is_ok());
        let confirmation = "RESTORE BACKUP documents VERSION 00000000000000000001 TO VOLUME:fast-btrfs/media-server/config";
        assert!(
            validate_managed_backup_volume_restore_confirmation(
                &restore,
                "documents",
                "00000000000000000001",
                confirmation,
            )
            .is_ok()
        );
        assert!(validate_managed_backup_volume_restore_confirmation(
            &restore,
            "documents",
            "00000000000000000001",
            "RESTORE BACKUP documents VERSION 00000000000000000001 TO VOLUME:fast-btrfs/other/config",
        )
        .is_err());
        let shared = ManagedBackupVolumeRestore {
            runtime: ContainerRuntime::Podman,
            storage_root_id: "fast-btrfs".into(),
            container: "media-stack".into(),
            volume: "database".into(),
            shared_scope: Some("media-stack".into()),
        };
        assert!(validate_managed_backup_volume_restore_target(&shared).is_ok());
        assert!(validate_managed_backup_volume_restore_confirmation(
            &shared,
            "documents",
            "00000000000000000001",
            "RESTORE BACKUP documents VERSION 00000000000000000001 TO VOLUME-SHARED:fast-btrfs/media-stack/database",
        ).is_ok());
        assert!(
            validate_managed_backup_volume_restore_target(&ManagedBackupVolumeRestore {
                shared_scope: Some("another-stack".into()),
                ..shared
            })
            .is_err()
        );
        assert!(
            validate_managed_backup_volume_restore_target(&ManagedBackupVolumeRestore {
                container: "../outside".into(),
                ..restore
            })
            .is_err()
        );

        assert!(
            validate_managed_backup_snapshot_lease_id("123e4567-e89b-42d3-a456-426614174000")
                .is_ok()
        );
        for invalid in [
            "../etc/passwd",
            "123e4567-e89b-42d3-a456-426614174000/child",
            "123E4567-E89B-42D3-A456-426614174000",
            "123e4567-e89b-42d3-a456-42661417400g",
        ] {
            assert!(validate_managed_backup_snapshot_lease_id(invalid).is_err());
        }
    }

    #[test]
    fn managed_backup_snapshot_cleanup_requires_the_exact_stale_lease_confirmation() {
        let mut cleanup = ManagedBackupSnapshotCleanup {
            lease_id: "123e4567-e89b-42d3-a456-426614174000".into(),
            storage_root_id: None,
            confirmation: "CLEAN UP STALE BACKUP SNAPSHOT 123e4567-e89b-42d3-a456-426614174000"
                .into(),
        };
        assert!(validate_managed_backup_snapshot_cleanup(&cleanup).is_ok());
        cleanup.storage_root_id = Some("archive".into());
        cleanup.confirmation = format!(
            "CLEAN UP STALE BACKUP SNAPSHOT {} ON ROOT archive",
            cleanup.lease_id
        );
        assert!(validate_managed_backup_snapshot_cleanup(&cleanup).is_ok());
        cleanup.confirmation = format!("CLEAN UP STALE BACKUP SNAPSHOT {}", cleanup.lease_id);
        assert!(validate_managed_backup_snapshot_cleanup(&cleanup).is_err());
        cleanup.storage_root_id = Some("../outside".into());
        assert!(validate_managed_backup_snapshot_cleanup(&cleanup).is_err());
        cleanup.storage_root_id = None;
        cleanup.confirmation.push('!');
        assert!(validate_managed_backup_snapshot_cleanup(&cleanup).is_err());
        cleanup.lease_id = "../outside".into();
        cleanup.confirmation = "CLEAN UP STALE BACKUP SNAPSHOT ../outside".into();
        assert!(validate_managed_backup_snapshot_cleanup(&cleanup).is_err());
    }

    #[test]
    fn managed_volume_recovery_requires_exact_confirmation_and_distinct_roots() {
        let mut recovery = ManagedVolumeCopyRecovery {
            runtime: ContainerRuntime::Podman,
            container: "media-server".into(),
            shared_scope: None,
            source_root: "fast-storage".into(),
            target_root: "archive-storage".into(),
            confirmation:
                "RECOVER MANAGED VOLUME COPIES media-server FROM fast-storage TO archive-storage"
                    .into(),
        };
        assert!(validate_managed_volume_copy_recovery(&recovery).is_ok());
        recovery.confirmation.push('!');
        assert!(validate_managed_volume_copy_recovery(&recovery).is_err());
        recovery.confirmation =
            "RECOVER MANAGED VOLUME COPIES media-server FROM fast-storage TO archive-storage"
                .into();
        recovery.target_root = recovery.source_root.clone();
        assert!(validate_managed_volume_copy_recovery(&recovery).is_err());
        recovery.target_root = "archive-storage".into();
        for invalid_container in [".", ".."] {
            recovery.container = invalid_container.into();
            assert!(validate_managed_volume_copy_recovery(&recovery).is_err());
        }
    }

    fn share(provider: ShareProvider) -> ShareDefinition {
        ShareDefinition {
            id: "family-media".into(),
            name: "Family Media".into(),
            path: PathBuf::from("/tmp"),
            provider,
            read_only: false,
            allowed_clients: vec!["192.168.1.0/24".into()],
            allowed_users: vec![],
        }
    }

    #[test]
    fn samba_renderer_limits_access_to_validated_existing_accounts() {
        let mut smb = share(ShareProvider::Smb);
        smb.allowed_users = vec!["family".into()];
        let rendered = render_samba(&[&smb]);
        assert!(rendered.contains("valid users = family"));

        smb.allowed_users = vec!["family\ninclude = /etc/shadow".into()];
        let paths = paths("unsafe-samba-account");
        fs::create_dir_all(&paths.managed_share_root).unwrap();
        assert!(normalize_share(&smb, &paths).is_err());
        fs::remove_dir_all(paths.samba_include.parent().unwrap()).unwrap();
    }

    fn caddy_publication(external_tls: bool) -> CaddyPublication {
        CaddyPublication {
            id: "jellyfin".into(),
            hostname: "jellyfin.example.test".into(),
            bind_address: if external_tls {
                "192.168.1.10".parse().unwrap()
            } else {
                "100.64.0.2".parse().unwrap()
            },
            upstream_port: 8096,
            external_tls,
        }
    }

    fn dnsmasq_records() -> Vec<DnsmasqRecord> {
        vec![
            DnsmasqRecord {
                name: "home.example.test".into(),
                record_type: DnsmasqRecordType::A,
                value: "192.168.1.10".into(),
            },
            DnsmasqRecord {
                name: "note.example.test".into(),
                record_type: DnsmasqRecordType::Txt,
                value: "a \"quoted\" value".into(),
            },
        ]
    }

    #[test]
    fn dnsmasq_rendering_is_typed_and_deterministic() {
        let rendered = render_dnsmasq(
            &dnsmasq_records(),
            &[DnsmasqFilterRule {
                domain: "ads.example.test".into(),
                allow: false,
            }],
        )
        .unwrap();
        assert!(rendered.contains("address=/home.example.test/192.168.1.10"));
        assert!(rendered.contains("txt-record=note.example.test,\"a \\\"quoted\\\" value\""));
        assert!(rendered.contains("address=/ads.example.test/"));
        assert!(
            render_dnsmasq(
                &dnsmasq_records(),
                &[DnsmasqFilterRule {
                    domain: "ads.example.test".into(),
                    allow: true
                }]
            )
            .unwrap()
            .lines()
            .all(|line| line != "address=/ads.example.test/")
        );
    }

    #[test]
    fn unbound_rendering_uses_fqdn_owner_without_corrupting_ip_data() {
        let rendered = render_unbound(
            &[
                UnboundRecord {
                    name: "home.example.test".into(),
                    record_type: UnboundRecordType::A,
                    value: "192.0.2.56".into(),
                },
                UnboundRecord {
                    name: "alias.example.test".into(),
                    record_type: UnboundRecordType::Cname,
                    value: "home.example.test".into(),
                },
            ],
            &[],
            &[],
        )
        .unwrap();

        assert!(rendered.contains("local-data: \"home.example.test. IN A 192.0.2.56\""));
        assert!(
            rendered.contains("local-data: \"alias.example.test. IN CNAME home.example.test.\"")
        );
        assert!(!rendered.contains("192.0.2.56."));
    }

    #[test]
    fn dnsmasq_apply_rolls_back_after_reload_failure() {
        let paths = paths("dnsmasq-rollback");
        fs::create_dir_all(paths.dnsmasq_include.parent().unwrap()).unwrap();
        fs::write(
            &paths.dnsmasq_include,
            "address=/old.example.test/127.0.0.1\n",
        )
        .unwrap();
        struct FailingDnsmasq(TestActions);
        impl SystemActions for FailingDnsmasq {
            fn validate_samba(&self, path: &Path) -> Result<()> {
                self.0.validate_samba(path)
            }
            fn reload_samba(&self) -> Result<()> {
                self.0.reload_samba()
            }
            fn reload_nfs(&self) -> Result<()> {
                self.0.reload_nfs()
            }
            fn manage_webdav(&self, path: &Path) -> Result<()> {
                self.0.manage_webdav(path)
            }
            fn validate_caddy(&self, path: &Path) -> Result<()> {
                self.0.validate_caddy(path)
            }
            fn reload_caddy(&self) -> Result<()> {
                self.0.reload_caddy()
            }
            fn validate_dnsmasq(&self, path: &Path) -> Result<()> {
                self.0.validate_dnsmasq(path)
            }
            fn reload_dnsmasq(&self) -> Result<()> {
                self.0.dnsmasq_reloads.set(self.0.dnsmasq_reloads.get() + 1);
                if self.0.dnsmasq_reloads.get() == 1 {
                    bail!("intentional dnsmasq reload failure")
                }
                Ok(())
            }
            fn validate_unbound(&self, path: &Path) -> Result<()> {
                self.0.validate_unbound(path)
            }
            fn reload_unbound(&self) -> Result<()> {
                self.0.reload_unbound()
            }
            fn apply_wireguard(&self, v: &[WireGuardInterfaceApply]) -> Result<()> {
                self.0.apply_wireguard(v)
            }
            fn remove_wireguard(&self, v: &[String]) -> Result<()> {
                self.0.remove_wireguard(v)
            }
            fn apply_openvpn(&self, v: &[OpenVpnServerApply], p: &Path) -> Result<()> {
                self.0.apply_openvpn(v, p)
            }
            fn remove_openvpn(&self, v: &[String], p: &Path) -> Result<()> {
                self.0.remove_openvpn(v, p)
            }
            fn apply_openvpn_clients(&self, v: &[OpenVpnClientApply], p: &Path) -> Result<()> {
                self.0.apply_openvpn_clients(v, p)
            }
            fn remove_openvpn_clients(&self, v: &[String], p: &Path) -> Result<()> {
                self.0.remove_openvpn_clients(v, p)
            }
            fn apply_openvpn_client_dns(
                &self,
                request: &OpenVpnClientDnsApply,
                runtime: &Path,
            ) -> Result<()> {
                self.0.apply_openvpn_client_dns(request, runtime)
            }
            fn clear_openvpn_client_dns(&self, id: &str, runtime: &Path) -> Result<()> {
                self.0.clear_openvpn_client_dns(id, runtime)
            }
            fn manage_container(&self, v: ContainerCommand<'_>) -> Result<String> {
                self.0.manage_container(v)
            }
            fn list_host_directory(&self, p: &Path) -> Result<Vec<HostFilesystemEntry>> {
                self.0.list_host_directory(p)
            }
            fn write_host_text_file(&self, p: &Path, c: &str) -> Result<usize> {
                self.0.write_host_text_file(p, c)
            }
            fn format_storage(&self, c: &StorageFormatCommand) -> Result<()> {
                self.0.format_storage(c)
            }
        }
        let actions = FailingDnsmasq(TestActions::stable());
        assert!(apply_dnsmasq(&dnsmasq_records(), &[], &paths, &actions).is_err());
        assert_eq!(
            fs::read_to_string(&paths.dnsmasq_include).unwrap(),
            "address=/old.example.test/127.0.0.1\n"
        );
        assert_eq!(actions.0.dnsmasq_reloads.get(), 2);
        fs::remove_dir_all(paths.dnsmasq_main.parent().unwrap()).unwrap();
    }

    #[test]
    fn unbound_apply_rolls_back_after_reload_failure() {
        let paths = paths("unbound-rollback");
        fs::create_dir_all(paths.unbound_include.parent().unwrap()).unwrap();
        fs::write(
            &paths.unbound_include,
            "local-data: \"old.example.test. IN A 127.0.0.1\"\n",
        )
        .unwrap();
        let actions = TestActions {
            fail_first_unbound_reload: Cell::new(true),
            ..TestActions::stable()
        };
        let records = [UnboundRecord {
            name: "home.example.test".into(),
            record_type: UnboundRecordType::A,
            value: "192.0.2.56".into(),
        }];

        assert!(apply_unbound(&records, &[], &[], &paths, &actions).is_err());
        assert_eq!(
            fs::read_to_string(&paths.unbound_include).unwrap(),
            "local-data: \"old.example.test. IN A 127.0.0.1\"\n"
        );
        assert_eq!(actions.unbound_reloads.get(), 2);
        fs::remove_dir_all(paths.unbound_include.parent().unwrap()).unwrap();
    }

    fn wireguard_interface() -> WireGuardInterfaceApply {
        WireGuardInterfaceApply {
            name: "wg-home".into(),
            addresses: vec!["10.7.0.1/24".into()],
            listen_port: 51820,
            private_key: "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=".into(),
            peers: vec![WireGuardPeerApply {
                public_key: "BBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBB=".into(),
                allowed_ips: vec!["10.7.0.2/32".into()],
                endpoint: Some("peer.example.test:51820".into()),
            }],
            dns_resolvers: vec![],
            dns_domains: vec![],
        }
    }

    struct TestActions {
        samba_reloads: Cell<u8>,
        samba_account_checks: Cell<u8>,
        samba_account_present: Cell<bool>,
        fail_samba_account_lookup: Cell<bool>,
        samba_removals: Cell<u8>,
        samba_account_state_changes: Cell<u8>,
        nfs_reloads: Cell<u8>,
        webdav_updates: Cell<u8>,
        caddy_reloads: Cell<u8>,
        external_firewall_applies: Cell<u8>,
        external_firewall_checks: Cell<u8>,
        external_nftables_applies: Cell<u8>,
        external_nftables_checks: Cell<u8>,
        fail_first_external_firewall_apply: Cell<bool>,
        dnsmasq_reloads: Cell<u8>,
        unbound_reloads: Cell<u8>,
        fail_first_unbound_reload: Cell<bool>,
        samba_validation_failures: Cell<u8>,
        samba_validations: Cell<u8>,
        samba_reload_failures: Cell<u8>,
        fail_first_nfs_reload: Cell<bool>,
        fail_first_caddy_reload: Cell<bool>,
        power_requests: Cell<u8>,
        generation_jobs: Cell<u8>,
        core_release_refreshes: Cell<u8>,
        core_release_preparations: Cell<u8>,
    }

    impl TestActions {
        fn stable() -> Self {
            Self {
                samba_reloads: Cell::new(0),
                samba_account_checks: Cell::new(0),
                samba_account_present: Cell::new(false),
                fail_samba_account_lookup: Cell::new(false),
                samba_removals: Cell::new(0),
                samba_account_state_changes: Cell::new(0),
                nfs_reloads: Cell::new(0),
                webdav_updates: Cell::new(0),
                caddy_reloads: Cell::new(0),
                external_firewall_applies: Cell::new(0),
                external_firewall_checks: Cell::new(0),
                external_nftables_applies: Cell::new(0),
                external_nftables_checks: Cell::new(0),
                fail_first_external_firewall_apply: Cell::new(false),
                dnsmasq_reloads: Cell::new(0),
                unbound_reloads: Cell::new(0),
                fail_first_unbound_reload: Cell::new(false),
                samba_validation_failures: Cell::new(0),
                samba_validations: Cell::new(0),
                samba_reload_failures: Cell::new(0),
                fail_first_nfs_reload: Cell::new(false),
                fail_first_caddy_reload: Cell::new(false),
                power_requests: Cell::new(0),
                generation_jobs: Cell::new(0),
                core_release_refreshes: Cell::new(0),
                core_release_preparations: Cell::new(0),
            }
        }
    }

    impl SystemActions for TestActions {
        fn encrypt_tpm_credential(&self, plaintext: &[u8]) -> Result<Vec<u8>> {
            let mut encrypted = b"sealed:".to_vec();
            encrypted.extend_from_slice(plaintext);
            Ok(encrypted)
        }

        fn decrypt_tpm_credential(&self, ciphertext: &[u8]) -> Result<Vec<u8>> {
            ciphertext
                .strip_prefix(b"sealed:")
                .map(<[u8]>::to_vec)
                .context("test TPM payload is invalid")
        }

        fn validate_samba(&self, _: &Path) -> Result<()> {
            self.samba_validations.set(self.samba_validations.get() + 1);
            if self.samba_validation_failures.get() > 0 {
                self.samba_validation_failures
                    .set(self.samba_validation_failures.get() - 1);
                bail!("intentional Samba configuration validation failure")
            }
            Ok(())
        }

        fn reload_samba(&self) -> Result<()> {
            self.samba_reloads.set(self.samba_reloads.get() + 1);
            if self.samba_reload_failures.get() > 0 {
                self.samba_reload_failures
                    .set(self.samba_reload_failures.get() - 1);
                bail!("intentional Samba reload failure")
            }
            Ok(())
        }

        fn check_external_firewall(&self, _: &[ExternalFirewallBinding]) -> Result<()> {
            self.external_firewall_checks
                .set(self.external_firewall_checks.get() + 1);
            Ok(())
        }

        fn apply_external_nftables(&self, _: &[ExternalFirewallBinding]) -> Result<()> {
            self.external_nftables_applies
                .set(self.external_nftables_applies.get() + 1);
            Ok(())
        }

        fn check_external_nftables(&self, _: &[ExternalFirewallBinding]) -> Result<()> {
            self.external_nftables_checks
                .set(self.external_nftables_checks.get() + 1);
            Ok(())
        }

        fn samba_account_exists(&self, _: &str) -> Result<bool> {
            self.samba_account_checks
                .set(self.samba_account_checks.get() + 1);
            if self.fail_samba_account_lookup.get() {
                bail!("injected Samba passdb lookup failure")
            }
            Ok(self.samba_account_present.get())
        }

        fn remove_samba_accounts(&self, _: &[String]) -> Result<()> {
            self.samba_removals.set(self.samba_removals.get() + 1);
            Ok(())
        }

        fn set_samba_account_enabled(&self, _: &str, _: bool, _: bool) -> Result<()> {
            self.samba_account_state_changes
                .set(self.samba_account_state_changes.get() + 1);
            Ok(())
        }

        fn reload_nfs(&self) -> Result<()> {
            self.nfs_reloads.set(self.nfs_reloads.get() + 1);
            if self.fail_first_nfs_reload.replace(false) {
                bail!("intentional NFS reload failure")
            }
            Ok(())
        }

        fn manage_webdav(&self, _: &Path) -> Result<()> {
            self.webdav_updates.set(self.webdav_updates.get() + 1);
            Ok(())
        }

        fn validate_caddy(&self, _: &Path) -> Result<()> {
            Ok(())
        }

        fn reload_caddy(&self) -> Result<()> {
            self.caddy_reloads.set(self.caddy_reloads.get() + 1);
            if self.fail_first_caddy_reload.replace(false) {
                bail!("intentional Caddy reload failure")
            }
            Ok(())
        }

        fn apply_external_firewall(&self, _: &[ExternalFirewallBinding]) -> Result<()> {
            self.external_firewall_applies
                .set(self.external_firewall_applies.get() + 1);
            if self.fail_first_external_firewall_apply.replace(false) {
                bail!("intentional external firewall apply failure")
            }
            Ok(())
        }

        fn validate_traefik(&self, _: &Path) -> Result<()> {
            Ok(())
        }

        fn reload_traefik(&self) -> Result<()> {
            Ok(())
        }

        fn validate_dnsmasq(&self, _: &Path) -> Result<()> {
            Ok(())
        }

        fn reload_dnsmasq(&self) -> Result<()> {
            self.dnsmasq_reloads.set(self.dnsmasq_reloads.get() + 1);
            Ok(())
        }

        fn validate_unbound(&self, _: &Path) -> Result<()> {
            Ok(())
        }

        fn reload_unbound(&self) -> Result<()> {
            self.unbound_reloads.set(self.unbound_reloads.get() + 1);
            if self.fail_first_unbound_reload.replace(false) {
                bail!("intentional Unbound reload failure")
            }
            Ok(())
        }

        fn apply_wireguard(&self, _: &[WireGuardInterfaceApply]) -> Result<()> {
            Ok(())
        }

        fn remove_wireguard(&self, _: &[String]) -> Result<()> {
            Ok(())
        }

        fn apply_openvpn(&self, _: &[OpenVpnServerApply], _: &Path) -> Result<()> {
            Ok(())
        }

        fn remove_openvpn(&self, _: &[String], _: &Path) -> Result<()> {
            Ok(())
        }

        fn apply_openvpn_clients(&self, _: &[OpenVpnClientApply], _: &Path) -> Result<()> {
            Ok(())
        }

        fn remove_openvpn_clients(&self, _: &[String], _: &Path) -> Result<()> {
            Ok(())
        }

        fn apply_openvpn_client_dns(&self, _: &OpenVpnClientDnsApply, _: &Path) -> Result<()> {
            Ok(())
        }

        fn clear_openvpn_client_dns(&self, _: &str, _: &Path) -> Result<()> {
            Ok(())
        }

        fn manage_container(&self, _: ContainerCommand<'_>) -> Result<String> {
            bail!("container runtime is unavailable")
        }
        fn manage_openvscode(&self, _: OpenVsCodeCommand<'_>) -> Result<String> {
            bail!("OpenVSCode runtime is unavailable")
        }

        fn list_host_directory(&self, _: &Path) -> Result<Vec<HostFilesystemEntry>> {
            Ok(Vec::new())
        }

        fn read_host_text_file(&self, _: &Path) -> Result<String> {
            Ok("hello".into())
        }

        fn write_host_text_file(&self, _: &Path, content: &str) -> Result<usize> {
            Ok(content.len())
        }

        fn format_storage(&self, _: &StorageFormatCommand) -> Result<()> {
            Ok(())
        }

        fn power(&self, _: &PowerAction) -> Result<()> {
            self.power_requests.set(self.power_requests.get() + 1);
            Ok(())
        }

        fn run_generation_job(&self, _: Uuid) -> Result<()> {
            self.generation_jobs.set(self.generation_jobs.get() + 1);
            Ok(())
        }

        fn refresh_core_release(&self, _: &str, _: &str) -> Result<()> {
            self.core_release_refreshes
                .set(self.core_release_refreshes.get() + 1);
            Ok(())
        }

        fn prepare_core_release(&self, _: Uuid, _: &str, _: &str) -> Result<Uuid> {
            self.core_release_preparations
                .set(self.core_release_preparations.get() + 1);
            Ok(Uuid::new_v4())
        }
    }

    #[test]
    fn wireguard_apply_protocol_validates_and_redacts_private_keys() {
        let mut interface = wireguard_interface();
        validate_wireguard_apply(std::slice::from_ref(&interface)).unwrap();
        let debug = format!("{interface:?}");
        assert!(debug.contains("[REDACTED]"));
        assert!(!debug.contains("AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA="));

        interface.dns_resolvers = vec!["100.64.0.53".parse().unwrap()];
        interface.dns_domains = vec!["home.example.test".into()];
        validate_wireguard_apply(std::slice::from_ref(&interface)).unwrap();
        interface.dns_domains.clear();
        assert!(validate_wireguard_apply(std::slice::from_ref(&interface)).is_err());
        interface.dns_domains = vec![".".into()];
        assert!(validate_wireguard_apply(std::slice::from_ref(&interface)).is_err());
        interface.dns_resolvers = vec!["127.0.0.1".parse().unwrap()];
        interface.dns_domains = vec!["home.example.test".into()];
        assert!(validate_wireguard_apply(std::slice::from_ref(&interface)).is_err());

        let mut invalid = wireguard_interface();
        invalid.addresses = vec!["10.7.0.1/99".into()];
        assert!(validate_wireguard_apply(&[invalid]).is_err());
        let mut invalid = wireguard_interface();
        invalid.peers[0].allowed_ips = vec!["0.0.0.0/0".into()];
        assert!(validate_wireguard_apply(&[invalid]).is_err());
    }

    #[test]
    fn power_request_requires_exact_confirmation_before_system_action() {
        let actions = TestActions::stable();
        let rejected = handle_request(
            &PrivilegedRequest::Power {
                action: PowerAction::Poweroff,
                confirmation: "power off this host".into(),
            },
            &HelperPaths::default(),
            &actions,
        );
        assert!(matches!(rejected, PrivilegedResponse::Rejected { .. }));
        assert_eq!(actions.power_requests.get(), 0);

        let accepted = handle_request(
            &PrivilegedRequest::Power {
                action: PowerAction::Poweroff,
                confirmation: "POWER OFF THIS HOST".into(),
            },
            &HelperPaths::default(),
            &actions,
        );
        assert_eq!(
            accepted,
            PrivilegedResponse::PowerScheduled {
                action: PowerAction::Poweroff
            }
        );
        assert_eq!(actions.power_requests.get(), 1);
    }

    #[test]
    fn btrfs_inspection_protocol_accepts_only_an_opaque_registered_id() {
        let actions = TestActions::stable();
        let rejected = handle_request(
            &PrivilegedRequest::InspectBtrfsMount {
                id: "../root".into(),
            },
            &HelperPaths::default(),
            &actions,
        );
        assert!(matches!(rejected, PrivilegedResponse::Rejected { .. }));

        let malformed = serde_json::from_value::<PrivilegedRequest>(serde_json::json!({
            "inspect_btrfs_mount": {"id":"volume-one", "path":"/"}
        }));
        assert!(malformed.is_err());
    }

    #[test]
    fn generation_job_request_carries_only_an_opaque_identifier() {
        let actions = TestActions::stable();
        let job_id = Uuid::new_v4();
        let response = handle_request(
            &PrivilegedRequest::RunGenerationJob { job_id },
            &HelperPaths::default(),
            &actions,
        );
        assert_eq!(
            response,
            PrivilegedResponse::GenerationJobStarted { job_id }
        );
        assert_eq!(actions.generation_jobs.get(), 1);
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn core_release_refresh_accepts_only_semver_and_has_no_url_fields() {
        let actions = TestActions::stable();
        let request = PrivilegedRequest::RefreshCoreRelease {
            tag: "v1.2.3-rc.1".into(),
        };
        let response = handle_request(&request, &HelperPaths::default(), &actions);
        let target = linux_core_release_target().expect("Linux architecture is supported");
        assert_eq!(
            response,
            PrivilegedResponse::CoreReleaseRefreshed {
                tag: "v1.2.3-rc.1".into(),
                target: target.into(),
            }
        );
        assert_eq!(actions.core_release_refreshes.get(), 1);

        let malformed = serde_json::from_value::<PrivilegedRequest>(serde_json::json!({
            "refresh_core_release": {
                "tag": "v1.2.3",
                "repository": "attacker/example",
                "url": "https://attacker.invalid"
            }
        }));
        assert!(malformed.is_err());

        let invalid = handle_request(
            &PrivilegedRequest::RefreshCoreRelease {
                tag: "v1.2.3/../../etc".into(),
            },
            &HelperPaths::default(),
            &actions,
        );
        assert!(matches!(invalid, PrivilegedResponse::Rejected { .. }));
        assert_eq!(actions.core_release_refreshes.get(), 1);
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn core_release_prepare_is_typed_to_existing_opaque_generation_job() {
        let actions = TestActions::stable();
        let job_id = Uuid::new_v4();
        let response = handle_request(
            &PrivilegedRequest::PrepareCoreRelease {
                job_id,
                tag: "v1.2.3".into(),
            },
            &HelperPaths::default(),
            &actions,
        );
        assert!(matches!(
            response,
            PrivilegedResponse::CoreReleaseCandidatePrepared {
                job_id: actual,
                ..
            } if actual == job_id
        ));
        assert_eq!(actions.core_release_preparations.get(), 1);

        let malformed = serde_json::from_value::<PrivilegedRequest>(serde_json::json!({
            "prepare_core_release": {
                "job_id": Uuid::new_v4(),
                "tag": "v1.2.3",
                "output": "/etc/passwd",
                "url": "https://attacker.invalid"
            }
        }));
        assert!(malformed.is_err());
    }

    #[test]
    fn samba_account_protocol_redacts_and_rejects_unsafe_password_transport() {
        let account = SambaAccountApply {
            username: "family".into(),
            password: "correct horse battery staple".into(),
            previous_password: None,
            enabled: true,
            previous_enabled: None,
        };
        validate_samba_accounts(std::slice::from_ref(&account)).unwrap();
        let debug = format!("{account:?}");
        assert!(debug.contains("[REDACTED]"));
        assert!(!debug.contains("correct horse battery staple"));

        let mut invalid = account;
        invalid.username = "family\ninclude".into();
        assert!(validate_samba_accounts(&[invalid]).is_err());
        let invalid = SambaAccountApply {
            username: "family".into(),
            password: "line\nbreak".into(),
            previous_password: None,
            enabled: true,
            previous_enabled: None,
        };
        let response = handle_request(
            &PrivilegedRequest::ApplySambaAccounts {
                accounts: vec![invalid],
            },
            &HelperPaths::default(),
            &TestActions::stable(),
        );
        let PrivilegedResponse::Rejected { message } = response else {
            panic!("unsafe Samba password should be rejected")
        };
        assert!(!message.contains("line"));
        assert!(!message.contains("break"));
    }

    #[test]
    fn samba_account_removal_is_typed_bounded_and_validated_before_system_action() {
        let actions = TestActions::stable();
        let valid = PrivilegedRequest::RemoveSambaAccounts {
            usernames: vec!["family-user".into()],
        };
        let response = handle_request(&valid, &HelperPaths::default(), &actions);
        assert_eq!(response, PrivilegedResponse::Applied);
        assert_eq!(actions.samba_removals.get(), 1);

        for usernames in [
            vec![],
            vec!["family".into(), "family".into()],
            vec!["-x".into()],
            vec!["family\ninclude=/etc/shadow".into()],
        ] {
            let response = handle_request(
                &PrivilegedRequest::RemoveSambaAccounts { usernames },
                &HelperPaths::default(),
                &actions,
            );
            assert!(matches!(response, PrivilegedResponse::Rejected { .. }));
        }
        assert_eq!(actions.samba_removals.get(), 1);
    }

    #[test]
    fn wireguard_removal_protocol_rejects_empty_duplicate_and_invalid_names() {
        validate_wireguard_remove(&["wg-home".into()]).unwrap();
        assert!(validate_wireguard_remove(&[]).is_err());
        assert!(validate_wireguard_remove(&["wg-home".into(), "wg-home".into()]).is_err());
        assert!(validate_wireguard_remove(&["../../eth0".into()]).is_err());
    }

    fn openvpn_server() -> OpenVpnServerApply {
        OpenVpnServerApply {
            id: "home".into(),
            bind_address: "127.0.0.1".parse().unwrap(),
            port: 1194,
            network: "10.8.0.0/24".into(),
            ca_certificate: "CA PRIVATE TEST MATERIAL".into(),
            certificate: "CERTIFICATE PRIVATE TEST MATERIAL".into(),
            private_key: "PRIVATE KEY TEST MATERIAL".into(),
        }
    }

    #[test]
    fn openvpn_protocol_validates_and_redacts_credentials() {
        let server = openvpn_server();
        validate_openvpn_apply(std::slice::from_ref(&server)).unwrap();
        let debug = format!("{server:?}");
        assert!(debug.contains("[REDACTED]"));
        assert!(!debug.contains("PRIVATE KEY TEST MATERIAL"));
        let mut invalid = server;
        invalid.network = "10.8.0.0/31".into();
        assert!(validate_openvpn_apply(&[invalid]).is_err());
        assert!(validate_openvpn_remove(&["home".into()]).is_ok());
        assert!(validate_openvpn_remove(&["home".into(), "home".into()]).is_err());
    }

    #[test]
    fn openvpn_client_protocol_rejects_unsafe_remote_and_redacts_credentials() {
        let client = OpenVpnClientApply {
            id: "laptop".into(),
            remote_host: "vpn.example.test".into(),
            remote_port: 1194,
            ca_certificate: "CA".into(),
            certificate: "CERT".into(),
            private_key: "PRIVATE".into(),
        };
        validate_openvpn_clients(std::slice::from_ref(&client)).unwrap();
        assert!(!format!("{client:?}").contains("PRIVATE"));
        let mut invalid = client;
        invalid.remote_host = "host;inject".into();
        assert!(validate_openvpn_clients(&[invalid]).is_err());
    }

    #[test]
    fn openvpn_client_split_dns_requires_bounded_concrete_scoped_inputs() {
        let request = OpenVpnClientDnsApply {
            id: "laptop".into(),
            resolvers: vec!["10.8.0.53".parse().unwrap()],
            domains: vec!["~family.example.test".into()],
        };
        validate_openvpn_client_dns(&request).unwrap();

        let mut invalid = request.clone();
        invalid.resolvers = vec!["0.0.0.0".parse().unwrap()];
        assert!(validate_openvpn_client_dns(&invalid).is_err());

        let mut invalid = request.clone();
        invalid.domains = vec!["~bad..example.test".into()];
        assert!(validate_openvpn_client_dns(&invalid).is_err());

        let mut invalid = request.clone();
        invalid.domains.push("family.example.test".into());
        assert!(validate_openvpn_client_dns(&invalid).is_err());

        let mut invalid = request;
        invalid.id = "../../eth0".into();
        assert!(validate_openvpn_client_dns(&invalid).is_err());
    }

    #[test]
    fn caddy_apply_requires_explicit_import_and_renders_internal_vpn_tls() {
        let paths = paths("caddy-apply");
        let actions = TestActions::stable();
        apply_caddy(&[caddy_publication(false)], &paths, &actions).unwrap();
        let rendered = fs::read_to_string(&paths.caddy_include).unwrap();
        assert!(rendered.contains("https://jellyfin.example.test"));
        assert!(rendered.contains("bind 100.64.0.2"));
        assert!(rendered.contains("tls internal"));
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            assert_eq!(
                fs::metadata(&paths.caddy_include)
                    .unwrap()
                    .permissions()
                    .mode()
                    & 0o777,
                0o644
            );
        }
        fs::write(&paths.caddy_main, "# no import\n").unwrap();
        assert!(apply_caddy(&[caddy_publication(true)], &paths, &actions).is_err());
        fs::remove_dir_all(paths.samba_include.parent().unwrap()).unwrap();
    }

    #[test]
    fn external_firewall_accepts_private_or_exact_global_ipv6_https_bindings() {
        let binding = ExternalFirewallBinding {
            exposure_id: "photos-public".into(),
            address: "192.168.1.10".parse().unwrap(),
            port: 443,
        };
        assert!(validate_external_firewall_bindings(std::slice::from_ref(&binding)).is_ok());
        let duplicate_exposure_destination = ExternalFirewallBinding {
            address: "192.168.1.11".parse().unwrap(),
            ..binding.clone()
        };
        assert!(
            validate_external_firewall_bindings(
                &[binding.clone(), duplicate_exposure_destination,]
            )
            .is_err()
        );
        let global_ipv6 = ExternalFirewallBinding {
            exposure_id: "photos-v6".into(),
            address: "2606:4700::20".parse().unwrap(),
            port: 443,
        };
        assert!(validate_external_firewall_bindings(std::slice::from_ref(&global_ipv6)).is_ok());
        let private_ipv6 = ExternalFirewallBinding {
            address: "fd00::1".parse().unwrap(),
            ..global_ipv6.clone()
        };
        assert!(validate_external_firewall_bindings(&[private_ipv6]).is_ok());
        for address in [
            "::",
            "::1",
            "fe80::1",
            "ff02::1",
            "2001:db8::20",
            "3fff::1",
            "2002::1",
            "5f00::1",
        ] {
            let unsafe_address = ExternalFirewallBinding {
                address: address.parse().unwrap(),
                ..global_ipv6.clone()
            };
            assert!(
                validate_external_firewall_bindings(&[unsafe_address]).is_err(),
                "accepted non-global IPv6 address {address}"
            );
        }
        let actions = TestActions::stable();
        assert!(check_external_firewall(std::slice::from_ref(&binding), &actions).is_ok());
        assert_eq!(actions.external_firewall_checks.get(), 1);
        assert_eq!(actions.external_firewall_applies.get(), 0);
        assert!(apply_external_firewall(std::slice::from_ref(&binding), &actions).is_ok());
        assert_eq!(actions.external_firewall_applies.get(), 1);

        let request = PrivilegedRequest::ApplyExternalFirewall {
            bindings: vec![binding.clone()],
        };
        assert_eq!(
            handle_request(&request, &HelperPaths::default(), &actions),
            PrivilegedResponse::Applied
        );
        assert_eq!(actions.external_firewall_applies.get(), 2);

        let mut unsafe_binding = binding.clone();
        unsafe_binding.address = "8.8.8.8".parse().unwrap();
        assert!(validate_external_firewall_bindings(&[unsafe_binding.clone()]).is_err());
        assert!(matches!(
            handle_request(
                &PrivilegedRequest::ApplyExternalFirewall {
                    bindings: vec![unsafe_binding],
                },
                &HelperPaths::default(),
                &actions,
            ),
            PrivilegedResponse::Rejected { .. }
        ));
        let mut unsafe_binding = binding;
        unsafe_binding.port = 22;
        assert!(validate_external_firewall_bindings(&[unsafe_binding.clone()]).is_err());
        assert!(matches!(
            handle_request(
                &PrivilegedRequest::ApplyExternalFirewall {
                    bindings: vec![unsafe_binding],
                },
                &HelperPaths::default(),
                &actions,
            ),
            PrivilegedResponse::Rejected { .. }
        ));
        assert_eq!(actions.external_firewall_applies.get(), 2);
        assert!(matches!(
            handle_request(
                &PrivilegedRequest::CheckExternalFirewall {
                    bindings: vec![ExternalFirewallBinding {
                        exposure_id: "photos-public".into(),
                        address: "192.168.1.10".parse().unwrap(),
                        port: 443,
                    }],
                },
                &HelperPaths::default(),
                &actions,
            ),
            PrivilegedResponse::Applied
        ));
        assert_eq!(actions.external_firewall_checks.get(), 2);
        assert!(matches!(
            handle_request(
                &PrivilegedRequest::CheckExternalFirewall {
                    bindings: vec![ExternalFirewallBinding {
                        exposure_id: "photos-public".into(),
                        address: "8.8.8.8".parse().unwrap(),
                        port: 443,
                    }],
                },
                &HelperPaths::default(),
                &actions,
            ),
            PrivilegedResponse::Rejected { .. }
        ));
        assert_eq!(actions.external_firewall_checks.get(), 2);

        let forged = serde_json::json!({
            "apply_external_firewall": {
                "bindings": [{
                    "exposure_id": "photos-public",
                    "address": "192.168.1.10",
                    "port": 443,
                    "command": "/bin/sh"
                }]
            }
        });
        assert!(serde_json::from_value::<PrivilegedRequest>(forged).is_err());
        assert_eq!(actions.external_firewall_applies.get(), 2);

        // An empty complete desired set is the typed rollback operation.
        assert!(apply_external_firewall(&[], &actions).is_ok());
        assert_eq!(actions.external_firewall_applies.get(), 3);
    }

    #[test]
    fn typed_nftables_requests_are_validated_and_dispatched_without_host_access() {
        let binding = ExternalFirewallBinding {
            exposure_id: "photos".into(),
            address: "192.168.1.10".parse().unwrap(),
            port: 443,
        };
        let actions = TestActions::stable();
        assert!(check_external_nftables(std::slice::from_ref(&binding), &actions).is_ok());
        assert_eq!(actions.external_nftables_checks.get(), 1);
        assert_eq!(actions.external_nftables_applies.get(), 0);
        assert!(matches!(
            handle_request(
                &PrivilegedRequest::ApplyExternalNftables {
                    bindings: vec![binding.clone()],
                },
                &HelperPaths::default(),
                &actions,
            ),
            PrivilegedResponse::Applied
        ));
        assert_eq!(actions.external_nftables_applies.get(), 1);
        assert!(matches!(
            handle_request(
                &PrivilegedRequest::CheckExternalNftables {
                    bindings: vec![ExternalFirewallBinding {
                        address: "8.8.8.8".parse().unwrap(),
                        ..binding
                    }],
                },
                &HelperPaths::default(),
                &actions,
            ),
            PrivilegedResponse::Rejected { .. }
        ));
        assert_eq!(actions.external_nftables_checks.get(), 1);
    }

    #[test]
    fn traefik_apply_requires_explicit_static_dynamic_file_and_bind() {
        let paths = paths("traefik-apply");
        let publication = caddy_publication(false);
        apply_traefik(
            std::slice::from_ref(&publication),
            &paths,
            &TestActions::stable(),
        )
        .unwrap();
        let rendered = fs::read_to_string(&paths.traefik_dynamic).unwrap();
        assert!(rendered.contains("Host(`jellyfin.example.test`)"));
        assert!(rendered.contains("http://127.0.0.1:8096"));
        fs::write(&paths.traefik_main, "providers: {}\n").unwrap();
        assert!(apply_traefik(&[publication], &paths, &TestActions::stable()).is_err());
        fs::remove_dir_all(paths.traefik_main.parent().unwrap()).unwrap();
    }

    #[test]
    fn caddy_reload_failure_restores_the_previous_include_and_live_state() {
        let paths = paths("caddy-rollback");
        fs::write(&paths.caddy_include, "# prior include\n").unwrap();
        let actions = TestActions::stable();
        actions.fail_first_caddy_reload.set(true);
        assert!(apply_caddy(&[caddy_publication(false)], &paths, &actions).is_err());
        assert_eq!(
            fs::read_to_string(&paths.caddy_include).unwrap(),
            "# prior include\n"
        );
        assert_eq!(actions.caddy_reloads.get(), 2);
        fs::remove_dir_all(paths.samba_include.parent().unwrap()).unwrap();
    }

    #[cfg(unix)]
    #[test]
    fn caddy_apply_repairs_permissions_when_the_include_is_already_current() {
        use std::os::unix::fs::PermissionsExt;

        let paths = paths("caddy-permissions");
        let actions = TestActions::stable();
        apply_caddy(&[caddy_publication(false)], &paths, &actions).unwrap();
        fs::set_permissions(&paths.caddy_include, fs::Permissions::from_mode(0o600)).unwrap();

        apply_caddy(&[caddy_publication(false)], &paths, &actions).unwrap();

        assert_eq!(
            fs::metadata(&paths.caddy_include)
                .unwrap()
                .permissions()
                .mode()
                & 0o777,
            0o644
        );
        assert_eq!(actions.caddy_reloads.get(), 1);
        fs::remove_dir_all(paths.samba_include.parent().unwrap()).unwrap();
    }

    #[test]
    fn container_runtime_is_explicit_and_legacy_requests_default_to_docker() {
        let legacy: PrivilegedRequest =
            serde_json::from_str(r#"{"container":{"action":"list"}}"#).unwrap();
        assert!(matches!(
            legacy,
            PrivilegedRequest::Container {
                runtime: ContainerRuntime::Docker,
                action: ContainerAction::List,
                id: None,
                runtime_name: None,
                new_id: None,
                image: None,
                devices: _,
                ports: _,
                volumes: _,
                environment: _,
                seed_files: _,
                tmpfs_mounts: _,
                command: _,
                network: _,
                confirmation: _,
                expected_runtime_id: _,
                expected_runtime_state: _,
            }
        ));
        let podman = PrivilegedRequest::Container {
            runtime: ContainerRuntime::Podman,
            action: ContainerAction::List,
            id: None,
            runtime_name: None,
            new_id: None,
            image: None,
            devices: Vec::new(),
            ports: Vec::new(),
            volumes: Vec::new(),
            environment: Vec::new(),
            seed_files: Vec::new(),
            tmpfs_mounts: Vec::new(),
            command: Vec::new(),
            network: None,
            confirmation: None,
            expected_runtime_id: None,
            expected_runtime_state: None,
        };
        assert!(
            serde_json::to_string(&podman)
                .unwrap()
                .contains(r#""runtime":"podman""#)
        );
    }

    #[test]
    fn workload_runtime_identity_keeps_legacy_default_and_allows_distinct_name() {
        assert_eq!(
            resolve_container_runtime_name(&ContainerAction::Create, Some("media-stack-web"), None,),
            Some("media-stack-web".into())
        );
        assert_eq!(
            resolve_container_runtime_name(
                &ContainerAction::Create,
                Some("media-stack-web"),
                Some("public-web"),
            ),
            Some("public-web".into())
        );
        assert_eq!(
            resolve_container_runtime_name(
                &ContainerAction::NetworkCreate,
                Some("media-private"),
                None,
            ),
            None
        );
        assert!(valid_container_identifier("public-web"));
        assert!(!valid_container_identifier("../public-web"));
    }

    #[test]
    fn expected_container_runtime_identity_requires_a_full_hex_id() {
        assert!(validate_expected_container_runtime_id(&"a".repeat(64)).is_ok());
        assert!(validate_expected_container_runtime_id(&"A".repeat(64)).is_ok());
        assert!(validate_expected_container_runtime_id(&"a".repeat(63)).is_err());
        assert!(validate_expected_container_runtime_id(&format!("{}z", "a".repeat(63))).is_err());
    }

    #[test]
    fn expected_container_state_is_limited_to_cas_lifecycle_actions() {
        let runtime_id = "a".repeat(64);
        let running = ContainerRuntimeState::Running;
        assert!(
            validate_container_runtime_state_precondition(
                &ContainerAction::Stop,
                Some(&runtime_id),
                Some(&running),
            )
            .is_ok()
        );
        assert!(
            validate_container_runtime_state_precondition(
                &ContainerAction::Remove,
                Some(&runtime_id),
                Some(&ContainerRuntimeState::Stopped),
            )
            .is_ok()
        );
        assert!(
            validate_container_runtime_state_precondition(
                &ContainerAction::Start,
                Some(&runtime_id),
                Some(&ContainerRuntimeState::Stopped),
            )
            .is_ok()
        );
        assert!(
            validate_container_runtime_state_precondition(
                &ContainerAction::Rename,
                None,
                Some(&running),
            )
            .is_err()
        );
    }

    #[test]
    fn formatting_requires_a_direct_device_and_matching_erase_confirmation() {
        let command = StorageFormatCommand {
            device: PathBuf::from("/dev/vdb"),
            filesystem: StorageFilesystemFormat::Btrfs,
            label: Some("HomeKhelper data".into()),
            confirmation: "ERASE /dev/vdb".into(),
        };
        assert!(validate_storage_format(&command).is_ok());
        let mut unsafe_path = command.clone();
        unsafe_path.device = PathBuf::from("/dev/disk/by-id/unsafe");
        assert!(validate_storage_format(&unsafe_path).is_err());
        let mut bad_confirmation = command.clone();
        bad_confirmation.confirmation = "ERASE /dev/vda".into();
        assert!(validate_storage_format(&bad_confirmation).is_err());
        let mut unsafe_label = command;
        unsafe_label.label = Some("label\nargument".into());
        assert!(validate_storage_format(&unsafe_label).is_err());
    }

    #[test]
    fn luks_requests_require_live_identity_reserved_mapper_and_exact_confirmation() {
        let command = LuksFormatCommand {
            device: PathBuf::from("/dev/vdb"),
            device_identity: "252:16".into(),
            key: LuksKeyMaterial(b"correct horse".to_vec()),
            confirmation: "FORMAT LUKS /dev/vdb".into(),
        };
        assert!(validate_luks_format(&command).is_ok());
        let request_debug = format!(
            "{:?}",
            PrivilegedRequest::LuksFormat {
                command: command.clone()
            }
        );
        assert!(request_debug.contains("[REDACTED]"));
        assert!(!request_debug.contains("correct horse"));
        let serialized = serde_json::to_string(&PrivilegedRequest::LuksFormat {
            command: command.clone(),
        })
        .unwrap();
        let decoded: PrivilegedRequest = serde_json::from_str(&serialized).unwrap();
        assert_eq!(
            decoded,
            PrivilegedRequest::LuksFormat {
                command: command.clone()
            }
        );

        let mut invalid = command.clone();
        invalid.device = PathBuf::from("/dev/disk/by-id/disk");
        assert!(validate_luks_format(&invalid).is_err());
        let mut invalid = command.clone();
        invalid.device_identity = "252:16:2".into();
        assert!(validate_luks_format(&invalid).is_err());
        let mut invalid = command.clone();
        invalid.confirmation = "FORMAT LUKS /dev/vda".into();
        assert!(validate_luks_format(&invalid).is_err());
        let mut invalid = command.clone();
        invalid.key = LuksKeyMaterial(b"short".to_vec());
        assert!(validate_luks_format(&invalid).is_err());
        let mut invalid = command.clone();
        invalid.key = LuksKeyMaterial(b"nul\0bytepassphrase".to_vec());
        assert!(validate_luks_format(&invalid).is_err());

        let open = LuksOpenCommand {
            device: command.device.clone(),
            device_identity: command.device_identity.clone(),
            mapper: "hkh-vdb".into(),
            key: command.key.clone(),
        };
        assert!(validate_luks_open(&open).is_ok());
        let mut invalid = open;
        invalid.mapper = "root".into();
        assert!(validate_luks_open(&invalid).is_err());
    }

    #[test]
    fn luks_open_and_mount_is_typed_to_one_mapper_and_managed_volume() {
        let command = LuksOpenAndMountCommand {
            device: PathBuf::from("/dev/vdb"),
            device_identity: "252:16".into(),
            mapper: "hkh-vdb".into(),
            key: LuksKeyMaterial(b"correct horse".to_vec()),
            mount: StorageMountCommand {
                id: "encrypted-media".into(),
                filesystem_uuid: "12345678-abcd-90ef-1234-567890abcdef".into(),
                filesystem: ManagedStorageFilesystem::Btrfs,
            },
        };
        assert!(validate_luks_open_and_mount(&command).is_ok());
        let request = PrivilegedRequest::LuksOpenAndMount {
            command: command.clone(),
        };
        let debug = format!("{request:?}");
        assert!(debug.contains("[REDACTED]"));
        assert!(!debug.contains("correct horse"));
        assert_eq!(
            serde_json::from_str::<PrivilegedRequest>(&serde_json::to_string(&request).unwrap())
                .unwrap(),
            request
        );

        let mut invalid = command.clone();
        invalid.mapper = "hkh-vda".into();
        assert!(validate_luks_open_and_mount(&invalid).is_err());
        let mut invalid = command.clone();
        invalid.mount.id = "../outside".into();
        assert!(validate_luks_open_and_mount(&invalid).is_err());
        let mut invalid = command;
        invalid.mount.filesystem_uuid = "../../etc/passwd".into();
        assert!(validate_luks_open_and_mount(&invalid).is_err());
    }

    #[test]
    fn luks_boot_enrollment_is_bound_to_a_fixed_credential_and_explicit_confirmation() {
        let command = LuksBootUnlockProvisionCommand {
            id: "archive".into(),
            device: PathBuf::from("/dev/vdb"),
            device_identity: "252:16".into(),
            mapper: "hkh-vdb".into(),
            secret_key: "archive-key".into(),
            key: LuksKeyMaterial(b"correct horse".to_vec()),
            mount: StorageMountCommand {
                id: "archive".into(),
                filesystem_uuid: "12345678-abcd-90ef-1234-567890abcdef".into(),
                filesystem: ManagedStorageFilesystem::Btrfs,
            },
            confirmation: "ENABLE LUKS BOOT UNLOCK archive ON /dev/vdb MOUNT archive".into(),
        };
        assert_eq!(
            command.credential_name().unwrap(),
            "homekhelper-luks-archive"
        );
        assert!(command.validate().is_ok());
        let request = PrivilegedRequest::EnableLuksBootUnlock {
            command: command.clone(),
        };
        assert!(!format!("{request:?}").contains("correct horse"));
        assert_eq!(
            serde_json::from_str::<PrivilegedRequest>(&serde_json::to_string(&request).unwrap())
                .unwrap(),
            request
        );

        let mut invalid = command.clone();
        invalid.id = "../outside".into();
        assert!(invalid.validate().is_err());
        let mut invalid = command.clone();
        invalid.secret_key = "key;--name=attacker".into();
        assert!(invalid.validate().is_err());
        let mut invalid = command;
        invalid.confirmation = "ENABLE LUKS BOOT UNLOCK archive ON /dev/vdb MOUNT other".into();
        assert!(invalid.validate().is_err());

        let revoke = LuksBootUnlockRevokeCommand {
            id: "archive".into(),
            mount_id: "archive".into(),
            device: PathBuf::from("/dev/vdb"),
            device_identity: "252:16".into(),
            confirmation: "DISABLE LUKS BOOT UNLOCK archive ON /dev/vdb MOUNT archive".into(),
        };
        assert!(revoke.validate().is_ok());
        let mut invalid = revoke;
        invalid.confirmation = "DISABLE LUKS BOOT UNLOCK archive ON /dev/vda MOUNT archive".into();
        assert!(invalid.validate().is_err());
    }

    #[test]
    fn luks_key_rotation_requires_distinct_secrets_and_exact_confirmation() {
        let command = LuksRotateKeyCommand {
            device: PathBuf::from("/dev/vdb"),
            device_identity: "252:16".into(),
            old_secret_key: "luks-old".into(),
            new_secret_key: "luks-new".into(),
            old_key: LuksKeyMaterial(b"old passphrase".to_vec()),
            new_key: LuksKeyMaterial(b"new passphrase".to_vec()),
            confirmation: "ROTATE LUKS KEY /dev/vdb".into(),
        };
        assert!(validate_luks_rotate_key(&command).is_ok());
        let request = PrivilegedRequest::LuksRotateKey {
            command: command.clone(),
        };
        let debug = format!("{request:?}");
        assert!(!debug.contains("old passphrase"));
        assert!(!debug.contains("new passphrase"));
        assert_eq!(
            serde_json::from_str::<PrivilegedRequest>(&serde_json::to_string(&request).unwrap())
                .unwrap(),
            request
        );

        let mut invalid = command.clone();
        invalid.new_key = invalid.old_key.clone();
        assert!(validate_luks_rotate_key(&invalid).is_err());
        let mut invalid = command.clone();
        invalid.confirmation = "ROTATE LUKS KEY /dev/vda".into();
        assert!(validate_luks_rotate_key(&invalid).is_err());
        let mut invalid = command;
        invalid.device_identity = "252:16:9".into();
        assert!(validate_luks_rotate_key(&invalid).is_err());
    }

    #[test]
    fn luks_recovery_enrollment_requires_distinct_secrets_and_exact_confirmation() {
        let command = LuksEnrollRecoveryKeyCommand {
            device: PathBuf::from("/dev/vdb"),
            device_identity: "252:16".into(),
            current_key: LuksKeyMaterial(b"current passphrase".to_vec()),
            recovery_key: LuksKeyMaterial(b"recovery passphrase".to_vec()),
            confirmation: "ENROLL LUKS RECOVERY KEY /dev/vdb".into(),
        };
        assert!(validate_luks_recovery_enrollment(&command).is_ok());
        let request = PrivilegedRequest::LuksEnrollRecoveryKey {
            command: command.clone(),
        };
        let debug = format!("{request:?}");
        assert!(!debug.contains("current passphrase"));
        assert!(!debug.contains("recovery passphrase"));
        assert_eq!(
            serde_json::from_str::<PrivilegedRequest>(&serde_json::to_string(&request).unwrap())
                .unwrap(),
            request
        );

        let mut invalid = command.clone();
        invalid.recovery_key = invalid.current_key.clone();
        assert!(validate_luks_recovery_enrollment(&invalid).is_err());
        let mut invalid = command.clone();
        invalid.confirmation = "ENROLL LUKS RECOVERY KEY /dev/vda".into();
        assert!(validate_luks_recovery_enrollment(&invalid).is_err());
        let mut invalid = command;
        invalid.device_identity = "252:16:9".into();
        assert!(validate_luks_recovery_enrollment(&invalid).is_err());
    }

    #[test]
    fn luks_recovery_removal_requires_distinct_secrets_and_exact_confirmation() {
        let command = LuksRemoveRecoveryKeyCommand {
            device: PathBuf::from("/dev/vdb"),
            device_identity: "252:16".into(),
            current_key: LuksKeyMaterial(b"current passphrase".to_vec()),
            recovery_key: LuksKeyMaterial(b"recovery passphrase".to_vec()),
            confirmation: "REMOVE LUKS RECOVERY KEY /dev/vdb".into(),
        };
        assert!(validate_luks_recovery_removal(&command).is_ok());
        let request = PrivilegedRequest::LuksRemoveRecoveryKey {
            command: command.clone(),
        };
        let debug = format!("{request:?}");
        assert!(!debug.contains("current passphrase"));
        assert!(!debug.contains("recovery passphrase"));
        assert_eq!(
            serde_json::from_str::<PrivilegedRequest>(&serde_json::to_string(&request).unwrap())
                .unwrap(),
            request
        );

        let mut invalid = command.clone();
        invalid.recovery_key = invalid.current_key.clone();
        assert!(validate_luks_recovery_removal(&invalid).is_err());
        let mut invalid = command.clone();
        invalid.confirmation = "REMOVE LUKS RECOVERY KEY /dev/vda".into();
        assert!(validate_luks_recovery_removal(&invalid).is_err());
        let mut invalid = command;
        invalid.device_identity = "252:16:9".into();
        assert!(validate_luks_recovery_removal(&invalid).is_err());
    }

    #[test]
    fn luks_recovery_rotation_requires_three_distinct_keys_and_exact_confirmation() {
        let command = LuksRotateRecoveryKeyCommand {
            device: PathBuf::from("/dev/vdb"),
            device_identity: "252:16".into(),
            current_key: LuksKeyMaterial(b"current passphrase".to_vec()),
            old_recovery_key: LuksKeyMaterial(b"old recovery phrase".to_vec()),
            new_recovery_key: LuksKeyMaterial(b"new recovery phrase".to_vec()),
            confirmation: "ROTATE LUKS RECOVERY KEY /dev/vdb".into(),
        };
        assert!(validate_luks_recovery_rotation(&command).is_ok());
        let request = PrivilegedRequest::LuksRotateRecoveryKey {
            command: command.clone(),
        };
        let debug = format!("{request:?}");
        assert!(!debug.contains("current passphrase"));
        assert!(!debug.contains("old recovery phrase"));
        assert!(!debug.contains("new recovery phrase"));
        assert_eq!(
            serde_json::from_str::<PrivilegedRequest>(&serde_json::to_string(&request).unwrap())
                .unwrap(),
            request
        );

        let mut invalid = command.clone();
        invalid.old_recovery_key = invalid.current_key.clone();
        assert!(validate_luks_recovery_rotation(&invalid).is_err());
        let mut invalid = command.clone();
        invalid.new_recovery_key = invalid.old_recovery_key.clone();
        assert!(validate_luks_recovery_rotation(&invalid).is_err());
        let mut invalid = command.clone();
        invalid.new_recovery_key = invalid.current_key.clone();
        assert!(validate_luks_recovery_rotation(&invalid).is_err());
        let mut invalid = command.clone();
        invalid.confirmation = "ROTATE LUKS RECOVERY KEY /dev/vda".into();
        assert!(validate_luks_recovery_rotation(&invalid).is_err());
        let mut invalid = command;
        invalid.device_identity = "252:16:9".into();
        assert!(validate_luks_recovery_rotation(&invalid).is_err());
    }

    #[test]
    fn formatting_request_is_dispatched_only_after_validation() {
        let command = StorageFormatCommand {
            device: PathBuf::from("/dev/vdb"),
            filesystem: StorageFilesystemFormat::Ext4,
            label: None,
            confirmation: "ERASE /dev/vdb".into(),
        };
        assert_eq!(
            handle_request(
                &PrivilegedRequest::FormatStorage { command },
                &paths("format-storage"),
                &TestActions::stable(),
            ),
            PrivilegedResponse::StorageFormatted {
                device: PathBuf::from("/dev/vdb"),
                filesystem: StorageFilesystemFormat::Ext4,
            }
        );
    }

    #[test]
    fn host_filesystem_request_rejects_traversal_and_kernel_virtual_paths() {
        let actions = TestActions::stable();
        let paths = paths("host-filesystem-validation");
        for path in [
            PathBuf::from("relative"),
            PathBuf::from("/srv/../etc"),
            PathBuf::from("/proc"),
        ] {
            assert!(matches!(
                handle_request(
                    &PrivilegedRequest::HostFilesystemList { path: path.clone() },
                    &paths,
                    &actions,
                ),
                PrivilegedResponse::Rejected { .. }
            ));
            assert!(matches!(
                handle_request(
                    &PrivilegedRequest::HostFilesystemWriteText {
                        path: path.clone(),
                        content: "test".into(),
                    },
                    &paths,
                    &actions,
                ),
                PrivilegedResponse::Rejected { .. }
            ));
            assert!(matches!(
                handle_request(
                    &PrivilegedRequest::HostFilesystemReadText { path },
                    &paths,
                    &actions,
                ),
                PrivilegedResponse::Rejected { .. }
            ));
        }
    }

    #[test]
    fn host_filesystem_text_read_dispatches_and_enforces_response_limit() {
        let actions = TestActions::stable();
        let paths = paths("host-filesystem-read");
        assert_eq!(
            handle_request(
                &PrivilegedRequest::HostFilesystemReadText {
                    path: PathBuf::from("/tmp/example.txt"),
                },
                &paths,
                &actions,
            ),
            PrivilegedResponse::HostFilesystemText {
                content: "hello".into(),
                bytes: 5,
            }
        );
        let worst_case = PrivilegedResponse::HostFilesystemText {
            content: "\0".repeat(MAX_HOST_TEXT_READ_BYTES),
            bytes: MAX_HOST_TEXT_READ_BYTES,
        };
        assert!(serde_json::to_vec(&worst_case).unwrap().len() as u64 <= MAX_REQUEST_BYTES);
    }

    #[test]
    fn host_filesystem_text_write_is_bounded_and_returns_written_bytes() {
        let actions = TestActions::stable();
        let paths = paths("host-filesystem-write");
        assert_eq!(
            handle_request(
                &PrivilegedRequest::HostFilesystemWriteText {
                    path: PathBuf::from("/tmp/example.txt"),
                    content: "hello".into(),
                },
                &paths,
                &actions,
            ),
            PrivilegedResponse::HostFilesystemWritten { bytes: 5 }
        );
        assert!(matches!(
            handle_request(
                &PrivilegedRequest::HostFilesystemWriteText {
                    path: PathBuf::from("/tmp/example.txt"),
                    content: "a".repeat(MAX_HOST_TEXT_WRITE_BYTES + 1),
                },
                &paths,
                &actions,
            ),
            PrivilegedResponse::Rejected { .. }
        ));
    }

    #[test]
    fn container_creation_requires_an_immutable_existing_image_reference() {
        let image = format!("registry.example/app@sha256:{}", "a".repeat(64));
        assert!(
            validate_container_request(
                &ContainerAction::Create,
                Some("app"),
                Some(&image),
                &[],
                &[],
                &[],
                None
            )
            .is_ok()
        );
        assert!(
            validate_container_request(
                &ContainerAction::Create,
                Some("app"),
                Some("registry.example/app:latest"),
                &[],
                &[],
                &[],
                None,
            )
            .is_err()
        );
        assert!(
            validate_container_request(
                &ContainerAction::Create,
                Some("app"),
                None,
                &[],
                &[],
                &[],
                None,
            )
            .is_err()
        );
        assert!(
            validate_container_request(
                &ContainerAction::Start,
                Some("app"),
                Some(&image),
                &[],
                &[],
                &[],
                None
            )
            .is_err()
        );
        for invalid_container in [".", ".."] {
            assert!(
                validate_container_request(
                    &ContainerAction::Create,
                    Some(invalid_container),
                    Some(&image),
                    &[],
                    &[],
                    &[],
                    None,
                )
                .is_err(),
                "accepted unsafe container path component {invalid_container}"
            );
        }
    }

    #[test]
    fn container_command_is_bounded_typed_argv_and_create_only() {
        assert!(validate_container_command(&["sleep".into(), "600".into()], true).is_ok());
        assert!(validate_container_command(&["sleep".into()], false).is_err());
        assert!(validate_container_command(&["".into()], true).is_err());
        assert!(validate_container_command(&["sleep\0now".into()], true).is_err());
        assert!(
            validate_container_command(
                &["x".repeat(MAX_CONTAINER_COMMAND_ARGUMENT_BYTES + 1)],
                true
            )
            .is_err()
        );
        assert!(
            validate_container_command(
                &vec!["x".into(); MAX_CONTAINER_COMMAND_ARGUMENTS + 1],
                true
            )
            .is_err()
        );
    }

    #[test]
    fn container_inspection_is_a_read_only_typed_id_only_operation() {
        assert!(
            validate_container_request(
                &ContainerAction::Inspect,
                Some("media-db"),
                None,
                &[],
                &[],
                &[],
                None,
            )
            .is_ok()
        );
        for invalid_id in ["../etc", "media;shutdown"] {
            assert!(
                validate_container_request(
                    &ContainerAction::Inspect,
                    Some(invalid_id),
                    None,
                    &[],
                    &[],
                    &[],
                    None,
                )
                .is_err()
            );
        }
    }

    #[test]
    fn container_rename_requires_two_distinct_safe_identifiers() {
        let empty = (&[][..], &[][..], &[][..]);
        assert!(
            validate_container_request_with_new_id_and_confirmation(
                &ContainerAction::Rename,
                Some("app"),
                Some("hk-rollback-123"),
                None,
                empty.0,
                empty.1,
                empty.2,
                &[],
                None,
                None,
            )
            .is_ok()
        );
        assert!(
            validate_container_request_with_new_id_and_confirmation(
                &ContainerAction::Rename,
                Some("app"),
                Some("app"),
                None,
                empty.0,
                empty.1,
                empty.2,
                &[],
                None,
                None,
            )
            .is_err()
        );
        assert!(
            validate_container_request_with_new_id_and_confirmation(
                &ContainerAction::Rename,
                Some("app"),
                Some("../backup"),
                None,
                empty.0,
                empty.1,
                empty.2,
                &[],
                None,
                None,
            )
            .is_err()
        );
    }

    #[test]
    fn managed_volume_purge_requires_declared_targets_and_exact_confirmation() {
        let volume = ContainerVolume {
            name: "config".into(),
            mount_path: "/config".into(),
            read_only: false,
            storage_root: None,
            shared_scope: None,
            btrfs_compression: None,
            owner_uid: None,
            owner_gid: None,
        };
        assert!(
            validate_container_request_with_confirmation(
                &ContainerAction::PurgeManagedVolumes,
                Some("jellyfin"),
                None,
                &[],
                &[],
                std::slice::from_ref(&volume),
                None,
                Some("PURGE MANAGED VOLUMES jellyfin"),
            )
            .is_err(),
            "legacy container-action purges must use the durable receipt protocol"
        );
        assert!(
            validate_container_request_with_confirmation(
                &ContainerAction::PurgeManagedVolumes,
                Some("jellyfin"),
                None,
                &[],
                &[],
                &[],
                None,
                Some("PURGE MANAGED VOLUMES jellyfin"),
            )
            .is_err(),
            "legacy container-action purges are rejected even with an exact confirmation"
        );
        for confirmation in [None, Some("PURGE MANAGED VOLUMES other"), Some("purge")] {
            assert!(
                validate_container_request_with_confirmation(
                    &ContainerAction::PurgeManagedVolumes,
                    Some("jellyfin"),
                    None,
                    &[],
                    &[],
                    &[],
                    None,
                    confirmation,
                )
                .is_err()
            );
        }
        assert!(
            validate_container_request_with_confirmation(
                &ContainerAction::PurgeManagedVolumes,
                Some("jellyfin"),
                None,
                &[],
                &[],
                &[],
                Some("not-allowed"),
                Some("PURGE MANAGED VOLUMES jellyfin"),
            )
            .is_err()
        );
    }

    #[test]
    fn managed_volume_compression_requires_one_btrfs_policy_and_exact_confirmation() {
        let volume = ContainerVolume {
            name: "config".into(),
            mount_path: "/config".into(),
            read_only: false,
            storage_root: Some("fast-btrfs".into()),
            shared_scope: None,
            btrfs_compression: Some(ContainerVolumeBtrfsCompression::Zstd),
            owner_uid: None,
            owner_gid: None,
        };
        assert!(
            validate_container_request_with_confirmation(
                &ContainerAction::SetManagedVolumeCompression,
                Some("jellyfin"),
                None,
                &[],
                &[],
                std::slice::from_ref(&volume),
                None,
                Some("SET MANAGED VOLUME COMPRESSION jellyfin/config zstd"),
            )
            .is_ok()
        );
        for confirmation in [
            None,
            Some("SET MANAGED VOLUME COMPRESSION jellyfin/config lzo"),
            Some("SET MANAGED VOLUME COMPRESSION other/config zstd"),
        ] {
            assert!(
                validate_container_request_with_confirmation(
                    &ContainerAction::SetManagedVolumeCompression,
                    Some("jellyfin"),
                    None,
                    &[],
                    &[],
                    std::slice::from_ref(&volume),
                    None,
                    confirmation,
                )
                .is_err()
            );
        }
        let no_policy = ContainerVolume {
            btrfs_compression: None,
            owner_uid: None,
            owner_gid: None,
            ..volume
        };
        assert!(
            validate_container_request_with_confirmation(
                &ContainerAction::SetManagedVolumeCompression,
                Some("jellyfin"),
                None,
                &[],
                &[],
                std::slice::from_ref(&no_policy),
                None,
                Some("SET MANAGED VOLUME COMPRESSION jellyfin/config default"),
            )
            .is_ok()
        );
        assert!(
            validate_container_request_with_confirmation(
                &ContainerAction::SetManagedVolumeCompression,
                Some("jellyfin"),
                None,
                &[],
                &[],
                std::slice::from_ref(&no_policy),
                None,
                Some("SET MANAGED VOLUME COMPRESSION jellyfin/config zstd"),
            )
            .is_err()
        );
    }

    #[test]
    fn image_pull_accepts_only_a_digest_without_any_runtime_arguments() {
        let image = format!("registry.example/app@sha256:{}", "b".repeat(64));
        assert!(
            validate_container_request(
                &ContainerAction::PullImage,
                None,
                Some(&image),
                &[],
                &[],
                &[],
                None,
            )
            .is_ok()
        );
        assert!(
            validate_container_request(
                &ContainerAction::PullImage,
                None,
                Some("registry.example/app:latest"),
                &[],
                &[],
                &[],
                None,
            )
            .is_err()
        );
        assert!(
            validate_container_request(
                &ContainerAction::PullImage,
                Some("not-allowed"),
                Some(&image),
                &[],
                &[],
                &[],
                None,
            )
            .is_err()
        );
    }

    #[test]
    fn network_listing_has_no_identifier_or_runtime_argument_surface() {
        assert!(
            validate_container_request(
                &ContainerAction::NetworkList,
                None,
                None,
                &[],
                &[],
                &[],
                None,
            )
            .is_ok()
        );
        assert!(
            validate_container_request(
                &ContainerAction::NetworkList,
                Some("not-allowed"),
                None,
                &[],
                &[],
                &[],
                None,
            )
            .is_err()
        );
    }

    #[test]
    fn container_devices_are_explicit_and_never_grant_all_of_dev() {
        let allowed_shape = [ContainerDevice {
            host_path: PathBuf::from("/dev/dri/renderD128"),
            read_only: false,
        }];
        assert!(validate_container_devices(&allowed_shape).is_ok());
        for path in [
            "/dev",
            "/dev/../etc/passwd",
            "/etc/shadow",
            "/dev/dri/renderD128/extra",
        ] {
            assert!(
                validate_container_devices(&[ContainerDevice {
                    host_path: PathBuf::from(path),
                    read_only: false,
                }])
                .is_err()
            );
        }
    }

    #[test]
    fn managed_volume_recompression_requires_distinct_exact_confirmation() {
        let volume = ContainerVolume {
            name: "library".into(),
            mount_path: "/library".into(),
            read_only: false,
            storage_root: Some("archive-ssd".into()),
            shared_scope: None,
            btrfs_compression: Some(ContainerVolumeBtrfsCompression::Zstd),
            owner_uid: None,
            owner_gid: None,
        };
        assert!(
            validate_container_request_with_confirmation(
                &ContainerAction::RecompressManagedVolume,
                Some("jellyfin"),
                None,
                &[],
                &[],
                std::slice::from_ref(&volume),
                None,
                Some("RECOMPRESS MANAGED VOLUME jellyfin/library zstd"),
            )
            .is_ok()
        );
        for confirmation in [
            Some("SET MANAGED VOLUME COMPRESSION jellyfin/library zstd"),
            Some("RECOMPRESS MANAGED VOLUME jellyfin/library lzo"),
            Some("RECOMPRESS MANAGED VOLUME another/library zstd"),
            None,
        ] {
            assert!(
                validate_container_request_with_confirmation(
                    &ContainerAction::RecompressManagedVolume,
                    Some("jellyfin"),
                    None,
                    &[],
                    &[],
                    std::slice::from_ref(&volume),
                    None,
                    confirmation,
                )
                .is_err()
            );
        }
    }

    #[test]
    fn published_ports_are_bounded_and_unique_per_protocol() {
        let tcp = ContainerPort {
            host_port: 8080,
            container_port: 80,
            protocol: ContainerPortProtocol::Tcp,
            bind_address: ContainerPortBindAddress::AllInterfaces,
        };
        assert!(validate_container_ports(std::slice::from_ref(&tcp)).is_ok());
        assert_eq!(tcp.publish_argument(), "0.0.0.0:8080:80");
        let loopback = ContainerPort {
            bind_address: ContainerPortBindAddress::Loopback,
            ..tcp.clone()
        };
        assert_eq!(loopback.publish_argument(), "127.0.0.1:8080:80");
        let loopback_udp = ContainerPort {
            protocol: ContainerPortProtocol::Udp,
            ..loopback
        };
        assert_eq!(loopback_udp.publish_argument(), "127.0.0.1:8080:80/udp");
        assert!(validate_container_ports(&[tcp.clone(), tcp]).is_err());
        assert!(
            validate_container_ports(&[ContainerPort {
                host_port: 0,
                container_port: 80,
                protocol: ContainerPortProtocol::Tcp,
                bind_address: ContainerPortBindAddress::AllInterfaces,
            }])
            .is_err()
        );
    }

    #[test]
    fn container_secret_environment_is_bounded_and_redacted() {
        let secret = ContainerEnvironment {
            name: "DATABASE_PASSWORD".into(),
            value: "do-not-log-this".into(),
        };
        assert!(validate_container_environment(std::slice::from_ref(&secret)).is_ok());
        assert!(!format!("{secret:?}").contains("do-not-log-this"));
        assert!(validate_container_environment(&[secret.clone(), secret]).is_err());
        assert!(
            validate_container_environment(&[ContainerEnvironment {
                name: "BAD=NAME".into(),
                value: "secret".into(),
            }])
            .is_err()
        );
        assert!(
            validate_container_environment(&[ContainerEnvironment {
                name: "BAD_VALUE".into(),
                value: "nul\0byte".into(),
            }])
            .is_err()
        );
        assert!(
            validate_container_environment(&[ContainerEnvironment {
                name: "LARGE".into(),
                value: "x".repeat(MAX_CONTAINER_ENVIRONMENT_BYTES),
            }])
            .is_err()
        );
    }

    #[test]
    fn container_seed_file_debug_redacts_config_and_tmpfs_is_narrow() {
        let seed = ContainerSeedFile {
            volume_name: "config".into(),
            filename: "config.yaml".into(),
            contents: "sensitive-config-value".into(),
        };
        assert!(!format!("{seed:?}").contains("sensitive-config-value"));
        assert!(
            validate_container_tmpfs_mounts(
                &[ContainerTmpfs {
                    mount_path: "/var/run/headscale".into(),
                    size_mib: 16,
                }],
                true,
            )
            .is_ok()
        );
        for invalid in [
            ContainerTmpfs {
                mount_path: "/etc".into(),
                size_mib: 16,
            },
            ContainerTmpfs {
                mount_path: "/tmp".into(),
                size_mib: 0,
            },
            ContainerTmpfs {
                mount_path: "/tmp".into(),
                size_mib: 65,
            },
        ] {
            assert!(validate_container_tmpfs_mounts(&[invalid], true).is_err());
        }
        assert!(
            validate_container_tmpfs_mounts(
                &[ContainerTmpfs {
                    mount_path: "/tmp".into(),
                    size_mib: 16,
                }],
                false,
            )
            .is_err()
        );
    }

    #[test]
    fn container_volumes_reject_unsupported_apfs_and_arbitrary_host_paths() {
        let valid = serde_json::json!({"name": "data", "mount_path": "/data"});
        assert!(serde_json::from_value::<ContainerVolume>(valid.clone()).is_ok());
        for (field, value) in [
            ("apfs", serde_json::json!({"id": "workload"})),
            ("host_path", serde_json::json!("/etc")),
        ] {
            let mut invalid = valid.clone();
            invalid[field] = value;
            assert!(serde_json::from_value::<ContainerVolume>(invalid).is_err());
        }
    }

    #[test]
    fn managed_volumes_reject_unsafe_mount_targets_and_duplicates() {
        let safe = ContainerVolume {
            name: "app-data".into(),
            mount_path: "/var/lib/app".into(),
            read_only: false,
            storage_root: Some("fast-btrfs".into()),
            shared_scope: None,
            btrfs_compression: Some(ContainerVolumeBtrfsCompression::Zstd),
            owner_uid: None,
            owner_gid: None,
        };
        assert!(validate_container_volumes(std::slice::from_ref(&safe)).is_ok());
        assert!(
            validate_container_volumes(&[ContainerVolume {
                mount_path: "/var/lib/app,data".into(),
                ..safe.clone()
            }])
            .is_err()
        );
        let incomplete_owner = ContainerVolume {
            owner_uid: Some(1000),
            ..safe.clone()
        };
        assert!(validate_container_volumes(&[incomplete_owner]).is_err());
        assert!(validate_container_volumes(&[safe.clone(), safe]).is_err());
        assert!(
            validate_container_volumes(&[
                ContainerVolume {
                    name: "config".into(),
                    mount_path: "/var/lib/app".into(),
                    read_only: false,
                    storage_root: None,
                    shared_scope: None,
                    btrfs_compression: None,
                    owner_uid: None,
                    owner_gid: None,
                },
                ContainerVolume {
                    name: "state".into(),
                    mount_path: "/var/lib/app".into(),
                    read_only: false,
                    storage_root: None,
                    shared_scope: None,
                    btrfs_compression: None,
                    owner_uid: None,
                    owner_gid: None,
                },
            ])
            .is_err()
        );
        for invalid_name in [
            ".",
            "..",
            "homekhelper-copy-00000000-0000-0000-0000-000000000001",
        ] {
            assert!(
                validate_container_volumes(&[ContainerVolume {
                    name: invalid_name.into(),
                    mount_path: "/var/lib/app".into(),
                    read_only: false,
                    storage_root: None,
                    shared_scope: None,
                    btrfs_compression: None,
                    owner_uid: None,
                    owner_gid: None,
                }])
                .is_err(),
                "accepted unsafe managed-volume name {invalid_name}"
            );
        }
        assert!(
            validate_container_volumes(&[ContainerVolume {
                name: "app-data".into(),
                mount_path: "/var/lib/app".into(),
                read_only: false,
                storage_root: Some("/etc".into()),
                shared_scope: None,
                btrfs_compression: None,
                owner_uid: None,
                owner_gid: None,
            }])
            .is_err()
        );
        assert!(
            validate_container_volumes(&[ContainerVolume {
                name: "app-data".into(),
                mount_path: "/var/../etc".into(),
                read_only: false,
                storage_root: None,
                shared_scope: None,
                btrfs_compression: None,
                owner_uid: None,
                owner_gid: None,
            }])
            .is_err()
        );
        for mount_path in ["/var/lib/app/", "/var/./lib/app"] {
            assert!(
                validate_container_volumes(&[ContainerVolume {
                    name: "app-data".into(),
                    mount_path: mount_path.into(),
                    read_only: false,
                    storage_root: None,
                    shared_scope: None,
                    btrfs_compression: None,
                    owner_uid: None,
                    owner_gid: None,
                }])
                .is_err()
            );
        }
    }

    #[test]
    fn creation_accepts_only_a_portable_existing_network_name() {
        let image = format!("registry.example/app@sha256:{}", "c".repeat(64));
        assert!(
            validate_container_request(
                &ContainerAction::Create,
                Some("app"),
                Some(&image),
                &[],
                &[],
                &[],
                Some("media-private"),
            )
            .is_ok()
        );
        assert!(
            validate_container_request(
                &ContainerAction::Create,
                Some("app"),
                Some(&image),
                &[],
                &[],
                &[],
                Some("media;shutdown"),
            )
            .is_err()
        );
    }

    #[test]
    fn openvscode_helper_protocol_is_typed_digest_pinned_and_bounded() {
        let id = Uuid::new_v4();
        let image = format!("registry.example/openvscode@sha256:{}", "d".repeat(64));
        let create = OpenVsCodeAction::Create {
            id,
            image: image.clone(),
        };
        assert!(validate_openvscode_action(&create).is_ok());
        assert!(validate_openvscode_action(&OpenVsCodeAction::Stop { id }).is_ok());
        assert!(validate_openvscode_action(&OpenVsCodeAction::Remove { id }).is_ok());
        assert!(
            validate_openvscode_action(&OpenVsCodeAction::Create {
                id,
                image: "registry.example/openvscode:latest".into(),
            })
            .is_err()
        );
        let request = PrivilegedRequest::OpenVsCode {
            runtime: ContainerRuntime::Podman,
            command: create,
        };
        let serialized = serde_json::to_string(&request).unwrap();
        assert!(serialized.contains("open_vs_code"));
        assert!(serialized.contains("podman"));
        let parsed: PrivilegedRequest = serde_json::from_str(&serialized).unwrap();
        assert_eq!(parsed, request);
        assert!(
            serde_json::from_str::<PrivilegedRequest>(
                &serialized.replace("\"image\":", "\"devices\":[],\"image\":")
            )
            .is_err()
        );
    }

    #[test]
    fn openvscode_endpoint_is_bound_to_the_validated_container_and_private_bridge() {
        let id = Uuid::new_v4();
        let valid = OpenVsCodeEndpoint {
            container_id: format!("hk-openvscode-{id}"),
            address: "172.22.0.2:3000".parse().unwrap(),
        };
        assert!(validate_openvscode_endpoint(&valid, id).is_ok());

        for (container_id, address) in [
            (
                format!("hk-openvscode-{}", Uuid::new_v4()),
                "172.22.0.2:3000",
            ),
            (format!("hk-openvscode-{id}"), "8.8.8.8:3000"),
            (format!("hk-openvscode-{id}"), "127.0.0.1:3000"),
            (format!("hk-openvscode-{id}"), "172.22.0.2:80"),
        ] {
            let endpoint = OpenVsCodeEndpoint {
                container_id,
                address: address.parse().unwrap(),
            };
            assert!(validate_openvscode_endpoint(&endpoint, id).is_err());
        }

        let userinfo_payload = format!(
            r#"{{"container_id":"hk-openvscode-{id}","address":"172.22.0.2:3000","target":"http://169.254.169.254"}}"#
        );
        assert!(serde_json::from_str::<OpenVsCodeEndpoint>(&userinfo_payload).is_err());
    }

    #[test]
    fn network_attachment_requires_a_valid_container_and_network() {
        assert!(
            validate_container_request(
                &ContainerAction::NetworkConnect,
                Some("app"),
                None,
                &[],
                &[],
                &[],
                Some("media-private"),
            )
            .is_ok()
        );
        assert!(
            validate_container_request(
                &ContainerAction::NetworkDisconnect,
                Some("app;shutdown"),
                None,
                &[],
                &[],
                &[],
                Some("media-private"),
            )
            .is_err()
        );
        assert!(
            validate_container_request(
                &ContainerAction::NetworkConnect,
                Some("app"),
                None,
                &[],
                &[],
                &[],
                Some("media;shutdown"),
            )
            .is_err()
        );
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
        assert!(
            plan.files[0]
                .content
                .contains("hosts allow = 192.168.1.0/24")
        );
        assert!(plan.files[1].content.contains("192.168.1.0/24(rw,sync)"));
    }

    #[test]
    fn helper_response_messages_are_bounded_on_utf8_boundaries() {
        let message = bounded_response_message("é".repeat(MAX_RESPONSE_MESSAGE_BYTES));
        assert!(message.ends_with('…'));
        assert!(message.len() <= MAX_RESPONSE_MESSAGE_BYTES);
        assert_eq!(message.chars().last(), Some('…'));
    }

    #[test]
    fn tpm_credential_protocol_round_trips_and_redacts_payloads() {
        let actions = TestActions::stable();
        let paths = HelperPaths::default();
        let secret = b"never-print-this-credential";
        let request = PrivilegedRequest::EncryptTpmCredential {
            plaintext: TpmCredentialPayload::from_bytes(secret),
        };
        assert!(!format!("{request:?}").contains("never-print-this-credential"));
        let encoded = serde_json::to_vec(&request).unwrap();
        let request: PrivilegedRequest = serde_json::from_slice(&encoded).unwrap();
        let PrivilegedResponse::TpmCredential { payload } =
            handle_request(&request, &paths, &actions)
        else {
            panic!("TPM encryption request did not return a typed credential")
        };
        let ciphertext = payload.decode(MAX_TPM_CIPHERTEXT_BYTES).unwrap();

        let request = PrivilegedRequest::DecryptTpmCredential {
            ciphertext: TpmCredentialPayload::from_bytes(&ciphertext),
        };
        let PrivilegedResponse::TpmCredential { payload } =
            handle_request(&request, &paths, &actions)
        else {
            panic!("TPM decryption request did not return a typed credential")
        };
        assert_eq!(payload.decode(MAX_TPM_CREDENTIAL_BYTES).unwrap(), secret);
    }

    #[test]
    fn tpm_credential_protocol_rejects_malformed_and_oversized_payloads() {
        let actions = TestActions::stable();
        assert!(
            TpmCredentialPayload::from_bytes(b"secret")
                .decode(5)
                .is_err()
        );
        let oversized = PrivilegedRequest::EncryptTpmCredential {
            plaintext: TpmCredentialPayload::from_bytes(&vec![0_u8; MAX_TPM_CREDENTIAL_BYTES + 1]),
        };
        assert!(matches!(
            handle_request(&oversized, &HelperPaths::default(), &actions),
            PrivilegedResponse::Rejected { .. }
        ));

        let malformed: TpmCredentialPayload = serde_json::from_str("\"%%%\"").unwrap();
        let request = PrivilegedRequest::DecryptTpmCredential {
            ciphertext: malformed,
        };
        assert!(matches!(
            handle_request(&request, &HelperPaths::default(), &actions),
            PrivilegedResponse::Rejected { .. }
        ));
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
                &PrivilegedRequest::ApplyShares {
                    shares: vec![nfs.clone()],
                },
                &paths("nfs")
            )
            .is_err()
        );
        nfs.allowed_clients = vec![];
        assert!(
            plan(
                &PrivilegedRequest::ApplyShares { shares: vec![nfs] },
                &paths("nfs-without-client")
            )
            .is_err()
        );
        for client in [
            "192.0.2.0/999",
            "256.256.256.256",
            "bad..host",
            "-bad-host.example",
            "bad-host-.example",
            "bad_name.example",
        ] {
            assert!(
                validate_client(&ShareProvider::Nfs, client).is_err(),
                "invalid NFS client {client:?} should be rejected before export rendering"
            );
        }
        for client in [
            "127.0.0.1",
            "192.0.2.0/24",
            "2001:db8::1",
            "2001:db8::/64",
            "nas",
            "nas.example.test",
            "nas.example.test.",
        ] {
            assert!(
                validate_client(&ShareProvider::Nfs, client).is_ok(),
                "valid NFS client {client:?} should be accepted"
            );
        }
        let mut webdav = share(ShareProvider::Webdav);
        webdav.allowed_clients = vec!["files.example.test".into()];
        assert!(
            plan(
                &PrivilegedRequest::ApplyShares {
                    shares: vec![webdav]
                },
                &paths("webdav-hostname")
            )
            .is_err()
        );
        let mut many_clients = share(ShareProvider::Smb);
        many_clients.allowed_clients = vec!["192.0.2.1".into(); 65];
        assert!(
            plan(
                &PrivilegedRequest::ApplyShares {
                    shares: vec![many_clients]
                },
                &paths("too-many-clients")
            )
            .is_err()
        );
    }

    #[test]
    fn helper_refuses_paths_outside_the_managed_share_root() {
        let paths = paths("outside-root");
        let mut definition = share(ShareProvider::Smb);
        definition.path = PathBuf::from("/");
        assert!(
            plan(
                &PrivilegedRequest::ApplyShares {
                    shares: vec![definition],
                },
                &paths,
            )
            .is_err()
        );
    }

    #[cfg(unix)]
    #[test]
    fn helper_refuses_a_symlink_that_escapes_the_managed_share_root() {
        use std::os::unix::fs::symlink;

        let root = std::env::temp_dir().join(format!("homekhelper-share-root-{}", Uuid::new_v4()));
        let managed = root.join("managed");
        let outside = root.join("outside");
        fs::create_dir_all(&managed).unwrap();
        fs::create_dir_all(&outside).unwrap();
        symlink(&outside, managed.join("escape")).unwrap();
        let mut paths = paths("symlink-escape");
        paths.managed_share_root = managed.clone();
        let mut definition = share(ShareProvider::Smb);
        definition.path = managed.join("escape");
        assert!(
            plan(
                &PrivilegedRequest::ApplyShares {
                    shares: vec![definition],
                },
                &paths,
            )
            .is_err()
        );
        fs::remove_dir_all(root).unwrap();
    }

    #[test]
    fn missing_samba_passdb_user_blocks_share_apply_before_any_config_or_reload() {
        let paths = paths("samba-missing-passdb-user");
        fs::write(&paths.samba_include, "previous managed Samba config\n").unwrap();
        let actions = TestActions::stable();
        let mut definition = share(ShareProvider::Smb);
        definition.allowed_users = vec!["family".into()];
        let request = PrivilegedRequest::ApplyShares {
            shares: vec![definition],
        };

        let error = apply(&request, &paths, &actions).unwrap_err();

        assert!(
            error
                .to_string()
                .contains("Samba account family does not exist")
        );
        assert_eq!(actions.samba_account_checks.get(), 1);
        assert_eq!(actions.samba_validations.get(), 0);
        assert_eq!(actions.samba_reloads.get(), 0);
        assert_eq!(
            fs::read_to_string(&paths.samba_include).unwrap(),
            "previous managed Samba config\n"
        );
        assert!(!paths.nfs_exports.exists());
        assert!(!paths.webdav_config.exists());

        // Invalid restrictions are rejected by the pure plan validator before invoking the
        // passdb lookup, and still cannot touch provider files.
        let mut malformed = share(ShareProvider::Smb);
        malformed.allowed_users = vec!["family\ninclude = /etc/shadow".into()];
        assert!(
            apply(
                &PrivilegedRequest::ApplyShares {
                    shares: vec![malformed],
                },
                &paths,
                &actions,
            )
            .is_err()
        );
        assert_eq!(actions.samba_account_checks.get(), 1);
        assert_eq!(actions.samba_validations.get(), 0);
        assert_eq!(actions.samba_reloads.get(), 0);
        assert_eq!(
            fs::read_to_string(&paths.samba_include).unwrap(),
            "previous managed Samba config\n"
        );

        // A failed passdb inspection is an error, never permission to publish `valid users` based
        // on stale or unverifiable account state.
        actions.fail_samba_account_lookup.set(true);
        let mut lookup_failure = share(ShareProvider::Smb);
        lookup_failure.allowed_users = vec!["family".into()];
        let error = apply(
            &PrivilegedRequest::ApplyShares {
                shares: vec![lookup_failure],
            },
            &paths,
            &actions,
        )
        .unwrap_err();
        assert!(
            error
                .to_string()
                .contains("injected Samba passdb lookup failure")
        );
        assert_eq!(actions.samba_account_checks.get(), 2);
        assert_eq!(actions.samba_validations.get(), 0);
        assert_eq!(actions.samba_reloads.get(), 0);
        assert_eq!(
            fs::read_to_string(&paths.samba_include).unwrap(),
            "previous managed Samba config\n"
        );
        fs::remove_dir_all(paths.samba_include.parent().unwrap()).unwrap();
    }

    #[test]
    fn apply_restores_files_and_live_providers_after_a_reload_failure() {
        let paths = paths("rollback");
        fs::create_dir_all(paths.samba_include.parent().unwrap()).unwrap();
        fs::create_dir_all(paths.nfs_exports.parent().unwrap()).unwrap();
        fs::create_dir_all(paths.webdav_config.parent().unwrap()).unwrap();
        fs::write(&paths.samba_include, "old samba").unwrap();
        fs::write(&paths.nfs_exports, "old nfs").unwrap();
        fs::write(&paths.webdav_config, "old webdav").unwrap();
        let actions = TestActions {
            fail_first_nfs_reload: Cell::new(true),
            ..TestActions::stable()
        };
        let request = PrivilegedRequest::ApplyShares {
            shares: vec![share(ShareProvider::Smb), share(ShareProvider::Nfs)],
        };
        assert!(apply(&request, &paths, &actions).is_err());
        assert_eq!(
            fs::read_to_string(&paths.samba_include).unwrap(),
            "old samba"
        );
        assert_eq!(fs::read_to_string(&paths.nfs_exports).unwrap(), "old nfs");
        assert_eq!(
            fs::read_to_string(&paths.webdav_config).unwrap(),
            "old webdav"
        );
        assert_eq!(actions.samba_reloads.get(), 2);
        assert_eq!(actions.nfs_reloads.get(), 2);
        // The previous WebDAV configuration existed, so a failed provider apply must reconcile
        // the sidecar with that restored file as well as restoring SMB/NFS.
        assert_eq!(actions.webdav_updates.get(), 1);
        fs::remove_dir_all(paths.samba_include.parent().unwrap()).unwrap();
    }

    #[test]
    fn share_plan_fails_closed_when_samba_main_cannot_be_inspected() {
        let paths = paths("samba-main-read-failure");
        let request = PrivilegedRequest::ApplyShares { shares: vec![] };

        fs::remove_file(&paths.samba_main).unwrap();
        assert!(plan(&request, &paths).unwrap().files.is_empty());

        fs::create_dir(&paths.samba_main).unwrap();
        let error = plan(&request, &paths).unwrap_err();
        let message = format!("{error:#}");
        assert!(message.contains("read administrator-owned Samba configuration"));

        fs::remove_dir_all(paths.samba_include.parent().unwrap()).unwrap();
    }

    #[test]
    fn provider_rollback_attempts_all_changed_providers_after_samba_failure() {
        let paths = paths("provider-rollback-continues-after-samba-failure");
        let actions = TestActions {
            samba_reload_failures: Cell::new(1),
            fail_first_nfs_reload: Cell::new(true),
            ..TestActions::stable()
        };

        let error = restore_live_provider_state(&actions, &paths, true, true, true)
            .unwrap_err()
            .to_string();

        assert!(error.contains("reload restored Samba configuration"));
        assert!(error.contains("reload restored NFS configuration"));
        assert_eq!(actions.samba_reloads.get(), 1);
        assert_eq!(actions.nfs_reloads.get(), 1);
        assert_eq!(actions.webdav_updates.get(), 1);
    }

    #[test]
    fn samba_reload_failure_restores_previous_configuration_and_reloads_it() {
        let paths = paths("samba-reload-rollback");
        fs::write(&paths.samba_include, "old samba configuration\n").unwrap();
        let actions = TestActions {
            samba_reload_failures: Cell::new(1),
            ..TestActions::stable()
        };
        let request = PrivilegedRequest::ApplyShares {
            shares: vec![share(ShareProvider::Smb)],
        };

        let error = apply(&request, &paths, &actions).unwrap_err();

        assert!(
            error
                .to_string()
                .contains("intentional Samba reload failure")
        );
        assert_eq!(
            fs::read_to_string(&paths.samba_include).unwrap(),
            "old samba configuration\n"
        );
        assert_eq!(actions.samba_reloads.get(), 2);
        fs::remove_dir_all(paths.samba_include.parent().unwrap()).unwrap();
    }

    #[test]
    fn samba_validation_failure_keeps_all_provider_files_and_services_untouched() {
        let paths = paths("samba-validation-failure");
        fs::create_dir_all(paths.nfs_exports.parent().unwrap()).unwrap();
        fs::create_dir_all(paths.webdav_config.parent().unwrap()).unwrap();
        fs::write(&paths.samba_include, "old samba configuration\n").unwrap();
        fs::write(&paths.nfs_exports, "old nfs configuration\n").unwrap();
        fs::write(&paths.webdav_config, "old webdav configuration\n").unwrap();
        let actions = TestActions {
            samba_validation_failures: Cell::new(1),
            ..TestActions::stable()
        };
        let request = PrivilegedRequest::ApplyShares {
            shares: vec![share(ShareProvider::Smb), share(ShareProvider::Nfs)],
        };

        let error = apply(&request, &paths, &actions).unwrap_err();

        assert!(
            error
                .to_string()
                .contains("intentional Samba configuration validation failure")
        );
        assert_eq!(actions.samba_validations.get(), 1);
        assert_eq!(actions.samba_reloads.get(), 0);
        assert_eq!(actions.nfs_reloads.get(), 0);
        assert_eq!(actions.webdav_updates.get(), 0);
        assert_eq!(
            fs::read_to_string(&paths.samba_include).unwrap(),
            "old samba configuration\n"
        );
        assert_eq!(
            fs::read_to_string(&paths.nfs_exports).unwrap(),
            "old nfs configuration\n"
        );
        assert_eq!(
            fs::read_to_string(&paths.webdav_config).unwrap(),
            "old webdav configuration\n"
        );
        assert!(
            fs::read_dir(paths.samba_include.parent().unwrap())
                .unwrap()
                .all(|entry| !entry
                    .unwrap()
                    .file_name()
                    .to_string_lossy()
                    .ends_with(".validate"))
        );
        fs::remove_dir_all(paths.samba_include.parent().unwrap()).unwrap();
    }

    #[test]
    fn samba_rollback_reload_failure_is_reported_with_the_original_failure() {
        let paths = paths("samba-rollback-reload-failure");
        fs::write(&paths.samba_include, "old samba configuration\n").unwrap();
        let actions = TestActions {
            samba_reload_failures: Cell::new(2),
            ..TestActions::stable()
        };
        let request = PrivilegedRequest::ApplyShares {
            shares: vec![share(ShareProvider::Smb)],
        };

        let error = apply(&request, &paths, &actions).unwrap_err();
        let message = format!("{error:#}");

        assert!(message.contains("share apply failed and rollback also failed"));
        assert!(message.matches("intentional Samba reload failure").count() >= 2);
        assert_eq!(
            fs::read_to_string(&paths.samba_include).unwrap(),
            "old samba configuration\n"
        );
        assert_eq!(actions.samba_reloads.get(), 2);
        fs::remove_dir_all(paths.samba_include.parent().unwrap()).unwrap();
    }

    #[test]
    fn apply_skips_service_actions_when_rendered_configuration_is_unchanged() {
        let paths = paths("unchanged");
        let actions = TestActions::stable();
        let request = PrivilegedRequest::ApplyShares {
            shares: vec![share(ShareProvider::Smb)],
        };
        apply(&request, &paths, &actions).unwrap();
        let calls = (
            actions.samba_reloads.get(),
            actions.nfs_reloads.get(),
            actions.webdav_updates.get(),
        );
        apply(&request, &paths, &actions).unwrap();
        assert_eq!(
            (
                actions.samba_reloads.get(),
                actions.nfs_reloads.get(),
                actions.webdav_updates.get(),
            ),
            calls
        );
        fs::remove_dir_all(paths.samba_include.parent().unwrap()).unwrap();
    }

    #[test]
    fn smb_apply_does_not_require_an_uninstalled_webdav_sidecar() {
        struct NoWebdav(TestActions);
        impl SystemActions for NoWebdav {
            fn validate_samba(&self, configuration: &Path) -> Result<()> {
                self.0.validate_samba(configuration)
            }
            fn reload_samba(&self) -> Result<()> {
                self.0.reload_samba()
            }
            fn reload_nfs(&self) -> Result<()> {
                self.0.reload_nfs()
            }
            fn manage_webdav(&self, _: &Path) -> Result<()> {
                bail!("WebDAV sidecar is unavailable")
            }
            fn validate_caddy(&self, path: &Path) -> Result<()> {
                self.0.validate_caddy(path)
            }
            fn reload_caddy(&self) -> Result<()> {
                self.0.reload_caddy()
            }
            fn validate_dnsmasq(&self, path: &Path) -> Result<()> {
                self.0.validate_dnsmasq(path)
            }
            fn reload_dnsmasq(&self) -> Result<()> {
                self.0.reload_dnsmasq()
            }
            fn validate_unbound(&self, path: &Path) -> Result<()> {
                self.0.validate_unbound(path)
            }
            fn reload_unbound(&self) -> Result<()> {
                self.0.reload_unbound()
            }
            fn apply_wireguard(&self, interfaces: &[WireGuardInterfaceApply]) -> Result<()> {
                self.0.apply_wireguard(interfaces)
            }
            fn remove_wireguard(&self, names: &[String]) -> Result<()> {
                self.0.remove_wireguard(names)
            }
            fn apply_openvpn(&self, servers: &[OpenVpnServerApply], runtime: &Path) -> Result<()> {
                self.0.apply_openvpn(servers, runtime)
            }
            fn remove_openvpn(&self, ids: &[String], runtime: &Path) -> Result<()> {
                self.0.remove_openvpn(ids, runtime)
            }
            fn apply_openvpn_clients(
                &self,
                clients: &[OpenVpnClientApply],
                runtime: &Path,
            ) -> Result<()> {
                self.0.apply_openvpn_clients(clients, runtime)
            }
            fn remove_openvpn_clients(&self, ids: &[String], runtime: &Path) -> Result<()> {
                self.0.remove_openvpn_clients(ids, runtime)
            }
            fn apply_openvpn_client_dns(
                &self,
                request: &OpenVpnClientDnsApply,
                runtime: &Path,
            ) -> Result<()> {
                self.0.apply_openvpn_client_dns(request, runtime)
            }
            fn clear_openvpn_client_dns(&self, id: &str, runtime: &Path) -> Result<()> {
                self.0.clear_openvpn_client_dns(id, runtime)
            }
            fn manage_container(&self, command: ContainerCommand<'_>) -> Result<String> {
                self.0.manage_container(command)
            }
            fn list_host_directory(&self, path: &Path) -> Result<Vec<HostFilesystemEntry>> {
                self.0.list_host_directory(path)
            }

            fn write_host_text_file(&self, path: &Path, content: &str) -> Result<usize> {
                self.0.write_host_text_file(path, content)
            }

            fn format_storage(&self, command: &StorageFormatCommand) -> Result<()> {
                self.0.format_storage(command)
            }
        }

        let paths = paths("smb-without-webdav");
        let actions = NoWebdav(TestActions::stable());
        apply(
            &PrivilegedRequest::ApplyShares {
                shares: vec![share(ShareProvider::Smb)],
            },
            &paths,
            &actions,
        )
        .unwrap();
        assert_eq!(actions.0.samba_reloads.get(), 1);
        fs::remove_dir_all(paths.samba_include.parent().unwrap()).unwrap();
    }

    #[test]
    fn smb_apply_requires_an_administrator_configured_include() {
        let paths = paths("missing-samba-include");
        fs::write(&paths.samba_main, "[global]\n").unwrap();
        let actions = TestActions::stable();
        assert!(
            apply(
                &PrivilegedRequest::ApplyShares {
                    shares: vec![share(ShareProvider::Smb)],
                },
                &paths,
                &actions,
            )
            .is_err()
        );
        fs::remove_dir_all(paths.samba_include.parent().unwrap()).unwrap();
    }

    #[test]
    fn webdav_apply_does_not_require_a_samba_configuration() {
        let paths = paths("webdav-without-samba");
        fs::remove_file(&paths.samba_main).unwrap();
        let actions = TestActions::stable();
        apply(
            &PrivilegedRequest::ApplyShares {
                shares: vec![share(ShareProvider::Webdav)],
            },
            &paths,
            &actions,
        )
        .unwrap();
        assert_eq!(actions.webdav_updates.get(), 1);
        assert!(!paths.samba_include.exists());
        assert!(!paths.nfs_exports.exists());
        fs::remove_dir_all(paths.webdav_config.parent().unwrap()).unwrap();
    }

    #[test]
    fn stale_samba_include_does_not_block_an_unrelated_webdav_apply() {
        let paths = paths("webdav-with-stale-samba-include");
        fs::write(&paths.samba_main, "[global]\n").unwrap();
        fs::write(&paths.samba_include, "# stale generated file\n").unwrap();
        let actions = TestActions::stable();
        apply(
            &PrivilegedRequest::ApplyShares {
                shares: vec![share(ShareProvider::Webdav)],
            },
            &paths,
            &actions,
        )
        .unwrap();
        assert_eq!(actions.webdav_updates.get(), 1);
        assert_eq!(
            fs::read_to_string(&paths.samba_include).unwrap(),
            "# stale generated file\n"
        );
        fs::remove_dir_all(paths.samba_include.parent().unwrap()).unwrap();
    }

    #[test]
    fn removing_the_final_provider_share_reloads_the_provider_with_an_empty_config() {
        let paths = paths("remove-final-share");
        let actions = TestActions::stable();
        let smb = PrivilegedRequest::ApplyShares {
            shares: vec![share(ShareProvider::Smb)],
        };
        apply(&smb, &paths, &actions).unwrap();
        assert_eq!(actions.samba_reloads.get(), 1);

        apply(
            &PrivilegedRequest::ApplyShares { shares: vec![] },
            &paths,
            &actions,
        )
        .unwrap();

        assert_eq!(fs::read_to_string(&paths.samba_include).unwrap(), "");
        assert_eq!(actions.samba_reloads.get(), 2);
        fs::remove_dir_all(paths.samba_include.parent().unwrap()).unwrap();
    }

    #[test]
    fn removing_the_final_webdav_share_notifies_an_existing_sidecar() {
        let paths = paths("remove-final-webdav");
        let actions = TestActions::stable();
        let webdav = PrivilegedRequest::ApplyShares {
            shares: vec![share(ShareProvider::Webdav)],
        };
        apply(&webdav, &paths, &actions).unwrap();
        assert_eq!(actions.webdav_updates.get(), 1);

        apply(
            &PrivilegedRequest::ApplyShares { shares: vec![] },
            &paths,
            &actions,
        )
        .unwrap();

        assert_eq!(fs::read_to_string(&paths.webdav_config).unwrap(), "[]");
        assert_eq!(actions.webdav_updates.get(), 2);
        fs::remove_dir_all(paths.samba_include.parent().unwrap()).unwrap();
    }

    #[cfg(unix)]
    #[test]
    fn apply_refuses_symbolic_configuration_targets() {
        use std::os::unix::fs::symlink;

        let paths = paths("symlink");
        fs::create_dir_all(paths.samba_include.parent().unwrap()).unwrap();
        symlink("/tmp/not-homekhelper", &paths.samba_include).unwrap();
        let actions = TestActions::stable();
        let request = PrivilegedRequest::ApplyShares {
            shares: vec![share(ShareProvider::Smb)],
        };
        assert!(apply(&request, &paths, &actions).is_err());
        fs::remove_dir_all(paths.samba_include.parent().unwrap()).unwrap();
    }
}
