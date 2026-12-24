//! Container types.

use super::*;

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
