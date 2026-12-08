//! Platform-specific action backends intentionally share this binary's typed socket transport.
//! Linux-only implementation helpers remain compiled for the Linux backend; macOS selects its
//! own narrow backend below.
#![cfg_attr(target_os = "macos", allow(dead_code, unused_imports))]

#[cfg(target_os = "linux")]
mod container_supervision;

use anyhow::{Context, Result, anyhow, bail};
use clap::{Parser, Subcommand};
#[cfg(target_os = "linux")]
use ed25519_dalek::{Signature, VerifyingKey};
use homekhelper_privileged::{
    BtrfsMountDiagnostics, ContainerAction, ContainerCommand, ContainerRuntime,
    ContainerRuntimeState, ContainerVolume, ContainerVolumeBtrfsCompression,
    ExternalFirewallBinding, HelperPaths, HostFilesystemArchiveRequest, HostFilesystemEntry,
    LibvirtAuthorityCheckCommand, LibvirtFenceCommand, LibvirtFenceReceipt,
    LuksBootUnlockProvisionCommand, LuksBootUnlockRevokeCommand, LuksCloseCommand,
    LuksEnrollRecoveryKeyCommand, LuksFormatCommand, LuksKeyMaterial, LuksOpenAndMountCommand,
    LuksOpenCommand, LuksRemoveRecoveryKeyCommand, LuksRotateKeyCommand,
    LuksRotateRecoveryKeyCommand, LuksStatusCommand, ManagedBackupSnapshotCleanup,
    ManagedBackupSnapshotLease, ManagedBackupSnapshotLeaseSummary,
    ManagedBackupSnapshotOrphanSummary, ManagedBackupVolumeRestore,
    ManagedBackupVolumeRestoreConsumer, ManagedBackupVolumeRestoreLease,
    ManagedBackupVolumeRestoreSummary, ManagedBackupVolumeSource, ManagedStorageFilesystem,
    ManagedStorageMount, ManagedTreeBackupRoot, ManagedVolumeCopy, ManagedVolumeCopyReceiptSummary,
    ManagedVolumeCopyRecovery, ManagedVolumeCopyRollback, ManagedVolumePurgeReceipt,
    ManagedVolumePurgeReceiptEntry, ManagedVolumePurgeState, ManagedVolumeRetirement,
    ManagedVolumeRoot, MdRaidAssembleCommand, MdRaidCreateCommand, MdRaidMemberIdentity,
    OPENVSCODE_HELPER_ACTION_TIMEOUT, OpenVpnClientApply, OpenVpnClientDnsApply,
    OpenVpnServerApply, OpenVsCodeAction, OpenVsCodeCommand, OpenVsCodeEndpoint, PowerAction,
    PrivilegedRequest, PrivilegedResponse, SambaAccountApply, ShareDefinition, ShareProvider,
    StorageFilesystemFormat, StorageFormatCommand, StorageMountCommand,
    StorageMountRecoveryCommand, StorageUnmountCommand, SystemActions, SystemPackageAction,
    SystemPackageInfo, SystemPackageSet, SystemPackageSetStatus, TailnetDnsApply,
    WireGuardInterfaceApply, handle_request, md_raid_assemble_arguments, md_raid_create_arguments,
    parse_md_raid_member_identity, plan, redact_openvscode_diagnostic, request_from_reader,
    validate_md_raid_member_identities, validate_openvscode_endpoint,
};
use serde::{Deserialize, Serialize};
#[cfg(any(target_os = "linux", target_os = "macos"))]
use std::os::fd::AsRawFd;
use std::{
    collections::{BTreeMap, BTreeSet},
    ffi::OsString,
    fs::{self, File, OpenOptions},
    io::{Read, Write},
    os::unix::{
        fs::{DirBuilderExt, FileTypeExt, MetadataExt, OpenOptionsExt, PermissionsExt},
        net::{UnixListener, UnixStream},
    },
    path::{Component, Path, PathBuf},
    process::{Child, Command, ExitStatus, Stdio},
    sync::Mutex,
    time::{Duration, Instant, SystemTime, UNIX_EPOCH},
};

/// Root-owned inventory of interfaces the helper itself created. It is intentionally separate
/// from daemon state: losing daemon state must never turn an administrator interface into a
/// deletable one.
const PRIVILEGED_STATE_DIRECTORY: &str = "/var/lib/homekhelper-privileged";
#[cfg(target_os = "linux")]
const CORE_RELEASE_PREPARED_ROOT: &str = "/var/lib/homekhelper-privileged/core-release-prepared";
#[cfg(target_os = "linux")]
const CORE_RELEASE_PREPARE_ENV_ROOT: &str = "/run/homekhelper/core-release-prepare";
#[cfg(target_os = "linux")]
const CORE_RELEASE_CANDIDATE_MAX_AGE: Duration = Duration::from_secs(7 * 24 * 60 * 60);
#[cfg(target_os = "linux")]
const SYSTEM_PACKAGE_LOG_ROOT: &str = "/run/homekhelper/package-operations";
#[cfg(target_os = "linux")]
const SYSTEM_PACKAGE_LOG_MAX_BYTES: u64 = 512 * 1024;
/// Optional administrator provisioned libvirt mapping. It must be root-owned and not writable
/// by group or other users; only this allowlist may be controlled by the helper.
const LIBVIRT_FENCING_CONFIG_FILE: &str = "/etc/homekhelper/libvirt-fencing.json";
const LIBVIRT_FENCING_TRUST_FILE: &str = "/etc/homekhelper/libvirt-fencing-keys.json";
const LIBVIRT_FENCING_RECEIPTS_FILE: &str =
    "/var/lib/homekhelper-privileged/libvirt-fencing-receipts.json";
const LIBVIRT_FENCING_LOCK_FILE: &str = "/var/lib/homekhelper-privileged/libvirt-fencing.lock";
const LIBVIRT_VIRSH_PATH: &str = "/usr/bin/virsh";
const WIREGUARD_OWNERSHIP_FILE: &str = "/var/lib/homekhelper-privileged/wireguard-interfaces";
const TAILNET_DNS_STATE_FILE: &str = "/var/lib/homekhelper-privileged/tailnet-dns.json";
const MANAGED_STATE_BACKUP_ROOT: &str = "/var/lib/homekhelper";
const MANAGED_STATE_BACKUP_SNAPSHOT_ROOT: &str =
    "/var/lib/homekhelper-privileged/state-backup-snapshots";
const MANAGED_STATE_BACKUP_LEASES_FILE: &str =
    "/var/lib/homekhelper-privileged/state-backup-snapshots.json";
const LEGACY_WIREGUARD_OWNERSHIP_FILE: &str =
    "/var/lib/homekhelper/privileged-wireguard-interfaces";
/// Administrator-owned registry of named managed container storage roots. The daemon can select
/// a name, but never supplies a path. The built-in `default` remains available when this file is
/// absent so upgrades retain the original managed-volume boundary.
const CONTAINER_VOLUME_ROOTS_FILE: &str = "/etc/homekhelper/container-volume-roots.json";
const DEFAULT_CONTAINER_VOLUME_ROOT: &str = "/var/lib/homekhelper-privileged/containers";
/// Durable, root-owned receipts for managed-volume copies. The pending record is committed
/// before publishing the destination so a retry after a lost response can identify it safely.
const MANAGED_VOLUME_COPY_RECEIPTS_FILE: &str =
    "/var/lib/homekhelper-privileged/managed-volume-copy-receipts.json";
const MANAGED_VOLUME_PURGE_RECEIPTS_FILE: &str =
    "/var/lib/homekhelper-privileged/managed-volume-purge-receipts.json";
const MANAGED_BACKUP_VOLUME_RESTORES_FILE: &str =
    "/var/lib/homekhelper-privileged/managed-backup-volume-restores.json";
/// Durable recovery intent written before a gracefully consistent app-volume snapshot stops a
/// running workload. It names both the runtime and full runtime ID so recovery cannot start a
/// same-name replacement after an interrupted helper request.
const CONTAINER_SNAPSHOT_QUIESCENCE_FILE: &str =
    "/var/lib/homekhelper-privileged/container-snapshot-quiescence.json";
const CONTAINER_SNAPSHOT_QUIESCENCE_LOCK_FILE: &str =
    "/var/lib/homekhelper-privileged/container-snapshot-quiescence.lock";
#[cfg(target_os = "linux")]
const PODMAN_RUNTIME_OVERRIDE_FILE: &str =
    "/etc/systemd/system/homekhelperd.service.d/99-homekhelper-podman.conf";
const MAX_MANAGED_VOLUME_COPY_RECEIPTS: usize = 4096;
const MAX_MANAGED_VOLUME_PURGE_RECEIPTS: usize = 1024;
/// Root-owned records for transient mounts created by the optional storage.mount provider.
const STORAGE_MOUNTS_FILE: &str = "/etc/homekhelper/storage-mounts.json";
const STORAGE_MOUNT_ROOT: &str = "/mnt/homekhelper/storage";
// The installer creates this root as root:homekhelper mode 0750 so the unprivileged daemon can
// traverse it. Individual mount targets and managed data directories remain root-controlled.
const STORAGE_MOUNT_ROOT_MODE: u32 = 0o750;
/// Encrypted per-volume systemd credentials and their root-owned, secret-free inventory.
/// The directory is deliberately separate from daemon state and never writable by the daemon.
const LUKS_BOOT_DIRECTORY: &str = "/var/lib/homekhelper-privileged/luks-boot";
const LUKS_BOOT_CREDENTIAL_DIRECTORY: &str =
    "/var/lib/homekhelper-privileged/luks-boot/credentials";
const LUKS_BOOT_REGISTRY_FILE: &str = "/var/lib/homekhelper-privileged/luks-boot/registry.json";
/// Root-owned lease ledger for temporary Btrfs snapshots exposed to backup providers.
const BACKUP_SNAPSHOT_LEASES_FILE: &str = "/etc/homekhelper/backup-snapshot-leases.json";
const MAX_UNTRACKED_BACKUP_SNAPSHOT_ENTRIES: usize = 4096;
/// Durable desired state for explicitly enabled, HomeKhelper-owned inbound HTTPS rules. The
/// privileged service reapplies this exact set at startup after distro firewall restoration.
const EXTERNAL_FIREWALL_STATE_FILE: &str = "/var/lib/homekhelper-privileged/external-firewall.json";
const EXTERNAL_NFTABLES_STATE_FILE: &str =
    "/var/lib/homekhelper-privileged/external-firewall-nftables.json";
// The unprivileged share client waits five seconds for a helper reply. Keep Samba identity
// commands below that transport deadline so a stuck local passdb tool is killed and reaped
// before the caller gives up and retries.
const SAMBA_ACCOUNT_COMMAND_TIMEOUT: Duration = Duration::from_secs(3);
const SAMBA_ACCOUNT_LIST_OUTPUT_LIMIT: usize = 8 * 1024 * 1024;
/// A local immutable-image lookup should never inherit the (potentially long) registry pull
/// deadline. This command must remain a short, offline-only cache probe.
const CONTAINER_IMAGE_CACHE_PROBE_TIMEOUT: Duration = Duration::from_secs(10);
const MD_RAID_CREATE_TIMEOUT: Duration = Duration::from_secs(120);
const MD_RAID_EXAMINE_TIMEOUT: Duration = Duration::from_secs(8);
const MD_RAID_EXAMINE_OUTPUT_LIMIT: u64 = 16 * 1024;
const MD_RAID_LOCK_FILE: &str = "/run/lock/homekhelper-mdraid.lock";
const LEGACY_EXTERNAL_FIREWALL_STATE_FILE: &str =
    "/var/lib/homekhelper/privileged-external-firewall.json";

/// macOS build deployments always use this root-owned worker.  The daemon can submit only an
/// opaque UUID over the local authenticated socket; it never controls a program, a path, or
/// worker flags.
#[cfg(target_os = "macos")]
const MACOS_BUILDD_PATH: &str = "/usr/local/libexec/homekhelper-buildd";

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct ContainerVolumeRootRegistry {
    roots: BTreeMap<String, PathBuf>,
}

#[derive(serde::Serialize)]
struct ContainerVolumeRootRegistryWrite<'a> {
    roots: BTreeMap<&'a str, &'a Path>,
}

#[cfg(target_os = "linux")]
#[derive(Clone, Debug, Deserialize, Serialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
struct ManagedVolumeCopyReceipt {
    source_root: String,
    target_root: String,
    container: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    shared_scope: Option<String>,
    volume: String,
    /// Token used for both temporary snapshot names. It is generated by the helper, never by the
    /// daemon, and lets a retry resume exactly this prepared transfer.
    token: String,
    target_subvolume_uuid: String,
    published: bool,
}

#[derive(Clone, Debug, Deserialize, Serialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
struct ManagedVolumeCopyReceiptLedger {
    version: u32,
    receipts: BTreeMap<String, ManagedVolumeCopyReceipt>,
}

#[cfg(target_os = "linux")]
#[derive(Clone, Debug, Deserialize, Serialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
struct ManagedVolumePurgeReceiptRecord {
    runtime: ContainerRuntime,
    request_id: uuid::Uuid,
    container: String,
    requested_volumes: Vec<ContainerVolume>,
    receipt: ManagedVolumePurgeReceipt,
    #[serde(default)]
    acknowledged: bool,
}

#[cfg(target_os = "linux")]
#[derive(Clone, Debug, Deserialize, Serialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
struct ManagedVolumePurgeReceiptLedger {
    version: u32,
    receipts: BTreeMap<String, ManagedVolumePurgeReceiptRecord>,
}

#[cfg(target_os = "linux")]
impl Default for ManagedVolumePurgeReceiptLedger {
    fn default() -> Self {
        Self {
            version: 1,
            receipts: BTreeMap::new(),
        }
    }
}

impl Default for ManagedVolumeCopyReceiptLedger {
    fn default() -> Self {
        Self {
            version: 1,
            receipts: BTreeMap::new(),
        }
    }
}

#[derive(Clone, Debug, Deserialize, serde::Serialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
struct StorageMountRecord {
    id: String,
    filesystem_uuid: String,
    filesystem: ManagedStorageFilesystem,
    mount_path: PathBuf,
    device_source: PathBuf,
    description: String,
    /// Legacy mountinfo identity retained for registry compatibility and diagnostics only.
    #[serde(
        default,
        alias = "device_major_minor",
        skip_serializing_if = "Option::is_none"
    )]
    legacy_mount_major_minor: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    block_device_major_minor: Option<String>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct StorageMountRegistry {
    mounts: BTreeMap<String, StorageMountRecord>,
}

#[derive(serde::Serialize)]
struct StorageMountRegistryWrite<'a> {
    mounts: BTreeMap<&'a str, &'a StorageMountRecord>,
}

#[cfg(target_os = "linux")]
#[derive(Clone, Debug, Deserialize, Serialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
struct LuksBootUnlockRecord {
    id: String,
    device: PathBuf,
    device_identity: String,
    mapper: String,
    secret_key: String,
    mount: StorageMountCommand,
    credential_name: String,
}

#[cfg(target_os = "linux")]
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct LuksBootUnlockRegistry {
    volumes: BTreeMap<String, LuksBootUnlockRecord>,
}

#[cfg(target_os = "linux")]
#[derive(Serialize)]
struct LuksBootUnlockRegistryWrite<'a> {
    volumes: BTreeMap<&'a str, &'a LuksBootUnlockRecord>,
}

#[derive(Clone, Debug, Deserialize, serde::Serialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
struct BackupSnapshotLeaseRecord {
    source: ManagedBackupVolumeSource,
    #[serde(default)]
    created_at_unix_seconds: u64,
}

#[cfg(target_os = "linux")]
#[derive(Clone, Debug, Deserialize, Serialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
struct ManagedBackupVolumeRestoreRecord {
    target: ManagedBackupVolumeRestore,
    staging_uuid: String,
    original_uuid: String,
    #[serde(default)]
    state: ManagedBackupVolumeRestoreState,
    #[serde(default)]
    was_running: bool,
    #[serde(default)]
    consumers: Vec<ManagedBackupVolumeRestoreConsumerRecord>,
}

#[cfg(target_os = "linux")]
#[derive(Clone, Copy, Debug, Default, Deserialize, Serialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
enum ManagedBackupVolumeRestoreState {
    #[default]
    Prepared,
    Quiescing,
    Swapping,
    Published,
    Finalizing,
    RestartIncomplete,
    Committed,
}

#[cfg(target_os = "linux")]
#[derive(Clone, Debug, Deserialize, Serialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
struct ManagedBackupVolumeRestoreConsumerRecord {
    runtime: ContainerRuntime,
    container_id: String,
    container_name: String,
    was_running: bool,
    #[serde(default)]
    state: ManagedBackupVolumeRestoreConsumerState,
}

#[cfg(target_os = "linux")]
#[derive(Clone, Copy, Debug, Default, Deserialize, Serialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
enum ManagedBackupVolumeRestoreConsumerState {
    #[default]
    PendingStop,
    StopIntent,
    Stopped,
    StartIntent,
    Started,
    UnchangedStopped,
}

#[cfg(target_os = "linux")]
#[derive(Default, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
struct ManagedBackupVolumeRestoreLedger {
    version: u32,
    restores: BTreeMap<String, ManagedBackupVolumeRestoreRecord>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct BackupSnapshotLeaseRegistry {
    leases: BTreeMap<String, BackupSnapshotLeaseRecord>,
}

#[derive(serde::Serialize)]
struct BackupSnapshotLeaseRegistryWrite<'a> {
    leases: BTreeMap<&'a str, &'a BackupSnapshotLeaseRecord>,
}

#[derive(Clone, Copy, Debug, Deserialize, Serialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
struct ManagedStateBackupLeaseRecord {
    root: ManagedTreeBackupRoot,
    created_at_unix_seconds: u64,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct ManagedStateBackupLeaseRegistry {
    leases: BTreeMap<String, ManagedStateBackupLeaseRecord>,
}

#[derive(Serialize)]
struct ManagedStateBackupLeaseRegistryWrite<'a> {
    leases: BTreeMap<&'a str, &'a ManagedStateBackupLeaseRecord>,
}

struct BoundedCapture {
    bytes: Vec<u8>,
    exceeded: bool,
}

/// A directory created while preparing a container.  Container runtimes do not have a
/// transaction spanning `create` and the helper-created bind mounts, so this small record lets
/// us roll back only paths made by the failing request.  Existing application data is never
/// included here.
struct NewlyCreatedManagedVolume {
    path: PathBuf,
    is_btrfs_subvolume: bool,
}

/// Drain a child pipe completely while retaining only a bounded prefix. Draining after the limit
/// is essential: stopping the reader would leave the child blocked on a full pipe.
fn drain_bounded<R: Read>(mut reader: R, limit: usize) -> std::io::Result<BoundedCapture> {
    let mut capture = BoundedCapture {
        bytes: Vec::with_capacity(limit.min(8192)),
        exceeded: false,
    };
    let mut buffer = [0_u8; 8192];
    loop {
        let count = reader.read(&mut buffer)?;
        if count == 0 {
            return Ok(capture);
        }
        let remaining = limit.saturating_sub(capture.bytes.len());
        let retained = remaining.min(count);
        capture.bytes.extend_from_slice(&buffer[..retained]);
        capture.exceeded |= retained != count;
    }
}

fn join_capture(
    capture: std::thread::JoinHandle<std::io::Result<BoundedCapture>>,
    name: &str,
) -> Result<BoundedCapture> {
    Ok(capture
        .join()
        .map_err(|_| anyhow::anyhow!("{name} capture thread panicked"))??)
}

#[derive(Parser)]
#[command(
    name = "homekhelper-privileged",
    about = "HomeKhelper restricted privileged helper"
)]
struct Cli {
    #[command(subcommand)]
    command: CommandName,
}

#[derive(Subcommand)]
enum CommandName {
    /// Read exactly one typed JSON request from stdin and apply it.
    Apply,
    /// Read a typed JSON request and print its safe rendered plan without changing the system.
    Plan,
    /// Serve one typed request per connection on a restricted local Unix socket.
    Serve {
        #[arg(long, default_value = default_socket_path())]
        socket: PathBuf,
        /// Only this unprivileged daemon account may submit typed requests over the socket.
        #[arg(long, default_value = "homekhelper")]
        allowed_user: String,
    },
    /// Best-effort restore of registered storage mounts after boot. Every volume is rechecked
    /// against its recorded UUID, filesystem and major:minor identity before mounting.
    RestoreStorageMounts,
    /// One-shot entry point used only by a future, explicitly installed systemd credential unit.
    LuksBootUnlock { id: String },
    /// Restore root-owned firewall rules and registered storage mounts after service startup.
    RestoreStartupState,
}

#[derive(Default)]
struct LinuxActions {
    pending_podman_runtime_change:
        Mutex<Option<homekhelper_privileged::podman_runtime::PendingPodmanRuntimeChange>>,
}

#[cfg(target_os = "linux")]
struct LinuxPodmanRuntimeConfig;

#[cfg(target_os = "linux")]
impl homekhelper_privileged::podman_runtime::PodmanRuntimeConfigBackend
    for LinuxPodmanRuntimeConfig
{
    fn read_override(&mut self) -> Result<Option<Vec<u8>>> {
        let path = Path::new(PODMAN_RUNTIME_OVERRIDE_FILE);
        ensure_root_owned_directory(
            path.parent()
                .context("Podman runtime override has no parent")?,
            0o755,
        )?;
        read_podman_runtime_override(path)
    }

    fn write_override(&mut self, contents: &[u8]) -> Result<()> {
        if contents != b"# Managed by HomeKhelper. Do not edit.\n[Service]\nEnvironment=HOMEKHELPER_PODMAN_RUNTIME=true\n"
            && contents
                != b"# Managed by HomeKhelper. Do not edit.\n[Service]\nEnvironment=HOMEKHELPER_PODMAN_RUNTIME=false\n"
        {
            bail!("Podman runtime override content is not one of the fixed settings")
        }
        write_podman_runtime_override(Path::new(PODMAN_RUNTIME_OVERRIDE_FILE), contents)
    }

    fn remove_override(&mut self) -> Result<()> {
        let path = Path::new(PODMAN_RUNTIME_OVERRIDE_FILE);
        let Some(contents) = read_podman_runtime_override(path)? else {
            return Ok(());
        };
        if contents != b"# Managed by HomeKhelper. Do not edit.\n[Service]\nEnvironment=HOMEKHELPER_PODMAN_RUNTIME=true\n"
            && contents
                != b"# Managed by HomeKhelper. Do not edit.\n[Service]\nEnvironment=HOMEKHELPER_PODMAN_RUNTIME=false\n"
        {
            bail!("refusing to remove an unrecognized Podman runtime override")
        }
        fs::remove_file(path).context("remove HomeKhelper Podman runtime override")?;
        sync_directory(
            path.parent()
                .context("Podman runtime override has no parent")?,
        )
    }

    fn reload_and_restart_homekhelper(&mut self) -> Result<()> {
        run_podman_systemctl(&["daemon-reload"], Duration::from_secs(20))
            .context("reload systemd for Podman runtime configuration")?;
        run_podman_systemctl(
            &["restart", "homekhelperd.service"],
            Duration::from_secs(90),
        )
        .context("restart HomeKhelper after Podman runtime configuration")?;

        let deadline = Instant::now() + Duration::from_secs(15);
        loop {
            match run_podman_systemctl(
                &["is-active", "--quiet", "homekhelperd.service"],
                Duration::from_secs(5),
            ) {
                Ok(()) => return Ok(()),
                Err(error) if Instant::now() < deadline => {
                    let _ = error;
                    std::thread::sleep(Duration::from_millis(250));
                }
                Err(error) => {
                    return Err(error).context(
                        "HomeKhelper did not become active after the Podman runtime restart",
                    );
                }
            }
        }
    }
}

#[cfg(target_os = "linux")]
fn run_podman_systemctl(args: &[&str], timeout: Duration) -> Result<()> {
    let mut child = system_command("/usr/bin/systemctl")
        .args(args)
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .spawn()
        .context("start fixed systemd action for Podman runtime change")?;
    let status = wait_for_child_with_timeout(
        &mut child,
        timeout,
        "systemd action for Podman runtime change",
    )?;
    if !status.success() {
        bail!("fixed systemd action for Podman runtime change failed")
    }
    Ok(())
}

#[cfg(target_os = "linux")]
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct LibvirtFencingConfig {
    clusters: BTreeMap<String, BTreeMap<String, String>>,
}

#[cfg(target_os = "linux")]
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct LibvirtFencingTrust {
    threshold: usize,
    keys: BTreeMap<String, String>,
}

#[cfg(target_os = "linux")]
#[derive(Clone, Debug, Deserialize, Serialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
struct LibvirtFenceRecord {
    cluster_id: String,
    node_id: String,
    domain_uuid: String,
    authority_epoch: u64,
    operation_id: String,
    /// A pending record is written and synced before changing hypervisor state. It blocks
    /// authority after a crash in the stop/disable window, and a retry may complete only the
    /// exact same operation. Records written before this field existed were committed only
    /// after fencing, so they deserialize as `Fenced`.
    #[serde(default = "default_libvirt_fence_record_state")]
    state: LibvirtFenceRecordState,
}

#[cfg(target_os = "linux")]
fn default_libvirt_fence_record_state() -> LibvirtFenceRecordState {
    LibvirtFenceRecordState::Fenced
}

#[cfg(target_os = "linux")]
#[derive(Clone, Copy, Debug, Deserialize, Serialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
enum LibvirtFenceRecordState {
    Pending,
    Fenced,
}

#[cfg(target_os = "linux")]
#[derive(Default, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
struct LibvirtFenceLedger {
    fences: BTreeMap<String, LibvirtFenceRecord>,
}

#[cfg(target_os = "linux")]
struct LibvirtFenceBackend<'a> {
    config_path: &'a Path,
    ledger_path: &'a Path,
    lock_path: &'a Path,
    trust_path: &'a Path,
    virsh: &'a Path,
    owner_uid: u32,
    now_unix_seconds: u64,
}

// TPM-backed boot unlock is supported on Linux after the disposable-VM lifecycle gate passed.
const LUKS_BOOT_UNLOCK_SUPPORTED: bool = cfg!(target_os = "linux");

const fn default_socket_path() -> &'static str {
    if cfg!(target_os = "macos") {
        "/var/run/homekhelper/privileged.sock"
    } else {
        "/run/homekhelper/privileged.sock"
    }
}

#[cfg(target_os = "macos")]
fn prepare_macos_socket_directory(socket: &Path) -> Result<()> {
    if socket != Path::new(default_socket_path()) {
        bail!("macOS helper requires the fixed privileged socket path")
    }
    let parent = socket.parent().context("privileged socket parent")?;
    match fs::symlink_metadata(parent) {
        Ok(metadata) => {
            if !metadata.is_dir()
                || metadata.file_type().is_symlink()
                || metadata.uid() != 0
                || metadata.mode() & 0o022 != 0
            {
                bail!("macOS privileged socket directory must be root-owned and non-writable")
            }
        }
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => {
            // /var/run is recreated on boot. The fixed parent is created by the root helper,
            // never from an API-provided path, before accepting any daemon requests.
            std::fs::DirBuilder::new().mode(0o755).create(parent)?;
        }
        Err(error) => return Err(error).context("inspect macOS socket directory"),
    }
    Ok(())
}

/// Named provider commands must not inherit a caller-controlled execution environment. The
/// helper intentionally has no generic command API, and its fixed PATH prevents binary shadowing
/// when it is launched by a service manager or a future local transport.
fn system_command(program: &str) -> Command {
    let mut command = Command::new(program);
    command
        .env_clear()
        .env("PATH", "/usr/sbin:/usr/bin:/sbin:/bin")
        .env("LANG", "C");
    command
}

#[cfg(target_os = "linux")]
fn require_debian_package_backend() -> Result<()> {
    let release =
        fs::read_to_string("/etc/os-release").context("read Linux distribution identity")?;
    let id = release
        .lines()
        .find_map(|line| line.strip_prefix("ID="))
        .map(|value| value.trim().trim_matches('"').trim_matches('\''));
    if id != Some("debian") {
        bail!("system package operations are enabled only on Debian")
    }
    if !Path::new("/usr/bin/apt-get").is_file() || !Path::new("/usr/bin/dpkg-query").is_file() {
        bail!("Debian APT or dpkg-query is unavailable at the reviewed system path")
    }
    Ok(())
}

#[cfg(target_os = "linux")]
fn inspect_debian_system_packages(
    requested: &[SystemPackageSet],
) -> Result<Vec<SystemPackageSetStatus>> {
    require_debian_package_backend()?;
    requested
        .iter()
        .copied()
        .map(|id| {
            let mut installed = Vec::new();
            let mut missing = Vec::new();
            for package in id.debian_packages() {
                let output = system_command("/usr/bin/dpkg-query")
                    .args(["-W", "-f=${db:Status-Status}", "--", package])
                    .output()
                    .context("run Debian package status query")?;
                if output.status.success() {
                    if String::from_utf8_lossy(&output.stdout).trim() == "installed" {
                        installed.push((*package).to_owned());
                    } else {
                        // dpkg-query exits successfully and prints `not-installed` for a
                        // package known to the package database but not present on disk.
                        missing.push((*package).to_owned());
                    }
                } else if output.status.code() == Some(1) && output.stdout.is_empty() {
                    // A package can be absent from the dpkg database entirely.
                    missing.push((*package).to_owned());
                } else {
                    let detail = String::from_utf8_lossy(&output.stderr);
                    bail!(
                        "Debian package status query failed for {package}: {}",
                        detail.trim()
                    )
                }
            }
            Ok(SystemPackageSetStatus {
                id,
                installed,
                missing,
            })
        })
        .collect()
}

#[cfg(target_os = "linux")]
fn list_debian_system_packages(
    query: &str,
    offset: u32,
    limit: u16,
) -> Result<Vec<SystemPackageInfo>> {
    use homekhelper_privileged::validate_system_package_query;

    require_debian_package_backend()?;
    validate_system_package_query(query, offset, limit)?;
    let output = system_command("/usr/bin/dpkg-query")
        .args([
            "-W",
            "-f=${binary:Package}\t${Version}\t${db:Status-Status}\n",
        ])
        .output()
        .context("run Debian installed package inventory")?;
    if !output.status.success() {
        bail!("dpkg-query could not list installed packages")
    }
    let mut installed = BTreeMap::new();
    for line in String::from_utf8_lossy(&output.stdout).lines() {
        let mut fields = line.splitn(3, '\t');
        let Some(name) = fields.next() else { continue };
        let Some(version) = fields.next() else {
            continue;
        };
        let Some(status) = fields.next() else {
            continue;
        };
        if status.trim() == "installed" {
            let base_name = name.split(':').next().unwrap_or(name).to_owned();
            installed.insert(base_name, version.to_owned());
        }
    }

    if query.trim().is_empty() {
        return Ok(installed
            .into_iter()
            .skip(offset as usize)
            .take(usize::from(limit))
            .map(|(name, version)| SystemPackageInfo {
                name,
                version: Some(version),
                description: String::new(),
                installed: true,
            })
            .collect());
    }

    let output = system_command("/usr/bin/apt-cache")
        .args(["search", "--", query])
        .output()
        .context("search Debian package indexes")?;
    if !output.status.success() {
        bail!("apt-cache could not search the current package indexes")
    }
    let mut packages = Vec::new();
    for line in String::from_utf8_lossy(&output.stdout)
        .lines()
        .skip(offset as usize)
    {
        let Some((name, description)) = line.split_once(" - ") else {
            continue;
        };
        if !is_debian_package_name(name) {
            continue;
        }
        packages.push(SystemPackageInfo {
            name: name.to_owned(),
            version: installed.get(name).cloned(),
            description: description.chars().take(256).collect(),
            installed: installed.contains_key(name),
        });
        if packages.len() >= usize::from(limit) {
            break;
        }
    }
    Ok(packages)
}

#[cfg(target_os = "linux")]
fn is_debian_package_name(value: &str) -> bool {
    let (name, architecture) = value
        .split_once(':')
        .map_or((value, None), |parts| (parts.0, Some(parts.1)));
    !name.is_empty()
        && name.len() <= 128
        && (name.as_bytes()[0].is_ascii_lowercase() || name.as_bytes()[0].is_ascii_digit())
        && name.bytes().all(|byte| {
            byte.is_ascii_lowercase() || byte.is_ascii_digit() || b"+.-".contains(&byte)
        })
        && architecture.is_none_or(|architecture| {
            !architecture.is_empty()
                && architecture.len() <= 32
                && architecture
                    .bytes()
                    .all(|byte| byte.is_ascii_lowercase() || byte.is_ascii_digit() || byte == b'-')
        })
}

#[cfg(target_os = "linux")]
fn apply_debian_system_package_names(
    action: SystemPackageAction,
    operation_id: uuid::Uuid,
    requested: &[String],
) -> Result<()> {
    let log_path = create_system_package_log(operation_id)?;
    append_system_package_log(&log_path, b"APT package operation started.\n")?;
    let result = apply_debian_system_package_names_inner(action, operation_id, requested);
    let footer = if result.is_ok() {
        b"\n[HomeKhelper operation complete: success]\n".as_slice()
    } else {
        b"\n[HomeKhelper operation complete: failure]\n".as_slice()
    };
    let _ = append_system_package_log(&log_path, footer);
    result
}

#[cfg(target_os = "linux")]
fn apply_debian_system_package_names_inner(
    action: SystemPackageAction,
    operation_id: uuid::Uuid,
    requested: &[String],
) -> Result<()> {
    use homekhelper_privileged::validate_system_package_names;

    require_debian_package_backend()?;
    validate_system_package_names(requested)?;
    let requested = requested
        .iter()
        .map(String::as_str)
        .collect::<BTreeSet<_>>();
    if requested.contains("tailscale") || requested.contains("headscale") {
        bail!(
            "Tailscale and Headscale are managed as container applications, not host APT packages"
        )
    }
    if action == SystemPackageAction::Install {
        let packages = requested
            .iter()
            .map(|name| (*name).to_owned())
            .collect::<BTreeSet<_>>();
        run_apt_package_operation_logged(
            "install",
            &packages.into_iter().collect::<Vec<_>>(),
            operation_id,
        )
    } else {
        run_apt_package_operation_logged(
            "remove",
            &requested.into_iter().map(str::to_owned).collect::<Vec<_>>(),
            operation_id,
        )
    }
}

#[cfg(target_os = "linux")]
fn apply_debian_system_packages(
    action: SystemPackageAction,
    requested: &[SystemPackageSet],
) -> Result<()> {
    require_debian_package_backend()?;
    if requested.iter().any(|package_set| {
        matches!(
            package_set,
            SystemPackageSet::Tailscale | SystemPackageSet::Headscale
        )
    }) {
        bail!(
            "Tailscale and Headscale are managed as container applications, not host APT packages"
        )
    }
    let package_sets = requested.iter().copied().collect::<BTreeSet<_>>();
    let mut packages = package_sets
        .iter()
        .flat_map(|set| set.debian_packages().iter().map(|name| (*name).to_owned()))
        .collect::<BTreeSet<_>>();

    if action == SystemPackageAction::Install {
        let uses_vendor_packages = package_sets.contains(&SystemPackageSet::Tailscale)
            || package_sets.contains(&SystemPackageSet::Headscale);
        if uses_vendor_packages {
            run_apt_package_operation(
                "install",
                &["curl".to_owned(), "ca-certificates".to_owned()],
            )
            .context("install the HTTPS tools needed for official VPN packages")?;
        }
        if package_sets.contains(&SystemPackageSet::Tailscale) {
            prepare_tailscale_apt_source(None)?;
        }

        let temporary_directory = if package_sets.contains(&SystemPackageSet::Headscale) {
            let directory = create_private_package_directory()?;
            let package_path = match download_headscale_deb(&directory) {
                Ok(path) => path,
                Err(error) => {
                    let _ = fs::remove_dir_all(&directory);
                    return Err(error);
                }
            };
            packages.remove("headscale");
            packages.insert(package_path.to_string_lossy().into_owned());
            Some(directory)
        } else {
            None
        };

        let result =
            run_apt_package_operation("install", &packages.iter().cloned().collect::<Vec<_>>());
        if let Some(directory) = temporary_directory {
            let _ = fs::remove_dir_all(directory);
        }
        result?;
    } else {
        run_apt_package_operation("remove", &packages.iter().cloned().collect::<Vec<_>>())?;
    }
    Ok(())
}

#[cfg(target_os = "linux")]
fn run_apt_package_operation(action: &str, packages: &[String]) -> Result<()> {
    let mut command = system_command("/usr/bin/apt-get");
    command
        .env("DEBIAN_FRONTEND", "noninteractive")
        .env("APT_LISTCHANGES_FRONTEND", "none")
        // Avoid failing immediately when another package manager is finishing an update.
        .args(["-o", "DPkg::Lock::Timeout=300"]);
    match action {
        "install" => command.args(["install", "--yes", "--no-install-recommends", "--"]),
        "remove" => command.args(["remove", "--yes", "--"]),
        "update" => command.arg("update"),
        _ => bail!("unsupported fixed APT package action"),
    };
    let output = command
        .args(packages)
        .output()
        .context("start the Debian APT package operation")?;
    if !output.status.success() {
        let detail = String::from_utf8_lossy(&output.stderr);
        let detail = detail.trim();
        if detail.is_empty() {
            bail!(
                "APT exited with {} and returned no error details; inspect /var/log/apt/term.log",
                output.status
            );
        }
        let detail = detail.chars().take(1800).collect::<String>();
        bail!("APT exited with {}: {detail}", output.status);
    }
    Ok(())
}

#[cfg(target_os = "linux")]
fn run_apt_package_operation_logged(
    action: &str,
    packages: &[String],
    operation_id: uuid::Uuid,
) -> Result<()> {
    use std::{sync::Mutex, thread};

    let path = system_package_log_path(operation_id);
    let log = OpenOptions::new()
        .append(true)
        .custom_flags(libc::O_NOFOLLOW)
        .open(&path)
        .context("open the active system package log")?;
    let metadata = log.metadata()?;
    let expected_gid = gid_for_user("homekhelper")?;
    if !metadata.is_file()
        || metadata.uid() != 0
        || metadata.gid() != expected_gid
        || metadata.mode() & 0o777 != 0o640
    {
        bail!("system package log permissions are unsafe")
    }
    let mut command = system_command("/usr/bin/apt-get");
    command
        .env("DEBIAN_FRONTEND", "noninteractive")
        .env("APT_LISTCHANGES_FRONTEND", "none")
        .args(["-o", "DPkg::Lock::Timeout=300"]);
    match action {
        "install" => command.args(["install", "--yes", "--no-install-recommends", "--"]),
        "remove" => command.args(["remove", "--yes", "--"]),
        "update" => command.arg("update"),
        _ => bail!("unsupported fixed APT package action"),
    };
    let mut child = command
        .args(packages)
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .context("start the Debian APT package operation")?;
    let stdout = child.stdout.take().context("capture APT stdout")?;
    let stderr = child.stderr.take().context("capture APT stderr")?;
    let log = Mutex::new(log);
    let status = thread::scope(|scope| {
        let stdout_reader = scope.spawn(|| copy_apt_stream(stdout, &log));
        let stderr_reader = scope.spawn(|| copy_apt_stream(stderr, &log));
        let status = child.wait().context("wait for APT package operation")?;
        stdout_reader
            .join()
            .map_err(|_| anyhow!("APT stdout reader panicked"))??;
        stderr_reader
            .join()
            .map_err(|_| anyhow!("APT stderr reader panicked"))??;
        Ok::<_, anyhow::Error>(status)
    })?;
    log.lock()
        .map_err(|_| anyhow!("system package log lock is unavailable"))?
        .flush()?;
    if !status.success() {
        bail!("APT exited with {status}; see the live operation log")
    }
    Ok(())
}

#[cfg(target_os = "linux")]
fn copy_apt_stream(mut reader: impl Read, log: &Mutex<File>) -> Result<()> {
    use std::os::unix::fs::MetadataExt;

    let mut buffer = [0u8; 8192];
    loop {
        let count = reader.read(&mut buffer)?;
        if count == 0 {
            return Ok(());
        }
        let mut log = log
            .lock()
            .map_err(|_| anyhow!("system package log lock is unavailable"))?;
        let current = log.metadata()?.size();
        if current < SYSTEM_PACKAGE_LOG_MAX_BYTES {
            let remaining = (SYSTEM_PACKAGE_LOG_MAX_BYTES - current) as usize;
            log.write_all(&buffer[..count.min(remaining)])?;
            log.flush()?;
        }
    }
}

#[cfg(target_os = "linux")]
fn system_package_log_path(operation_id: uuid::Uuid) -> PathBuf {
    Path::new(SYSTEM_PACKAGE_LOG_ROOT).join(format!("{operation_id}.log"))
}

#[cfg(target_os = "linux")]
fn create_system_package_log(operation_id: uuid::Uuid) -> Result<PathBuf> {
    use std::os::unix::fs::{MetadataExt, OpenOptionsExt, PermissionsExt};

    if operation_id.is_nil() {
        bail!("system package operation id is invalid")
    }
    let parent = Path::new("/run/homekhelper");
    let parent_metadata = fs::symlink_metadata(parent)?;
    let daemon_gid = gid_for_user("homekhelper")?;
    if !parent_metadata.is_dir()
        || parent_metadata.file_type().is_symlink()
        || parent_metadata.uid() != 0
        || parent_metadata.gid() != daemon_gid
        || parent_metadata.mode() & 0o077 != 0o050
    {
        bail!("system package log parent is not safely restricted to the daemon")
    }
    let root = Path::new(SYSTEM_PACKAGE_LOG_ROOT);
    match fs::create_dir(root) {
        Ok(()) => {
            fs::set_permissions(root, fs::Permissions::from_mode(0o750))?;
            let c_root = std::ffi::CString::new(root.as_os_str().as_encoded_bytes())?;
            // SAFETY: `c_root` is NUL-terminated, points inside the fixed /run/homekhelper
            // directory, and remains alive for this single ownership update.
            if unsafe { libc::chown(c_root.as_ptr(), 0, daemon_gid) } != 0 {
                let _ = fs::remove_dir(root);
                bail!(
                    "set system package log directory group: {}",
                    std::io::Error::last_os_error()
                )
            }
        }
        Err(error) if error.kind() == std::io::ErrorKind::AlreadyExists => {}
        Err(error) => return Err(error).context("create system package log directory"),
    }
    let directory_metadata = fs::symlink_metadata(root)?;
    if !directory_metadata.is_dir()
        || directory_metadata.file_type().is_symlink()
        || directory_metadata.uid() != 0
        || directory_metadata.gid() != daemon_gid
        || directory_metadata.mode() & 0o027 != 0
    {
        bail!("system package log directory permissions are unsafe")
    }
    let path = system_package_log_path(operation_id);
    let file = OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(0o640)
        .custom_flags(libc::O_NOFOLLOW)
        .open(&path)
        .context("create system package log")?;
    // SAFETY: `file` owns a live descriptor for the just-created, no-follow log file.
    if unsafe { libc::fchown(file.as_raw_fd(), 0, daemon_gid) } != 0 {
        let _ = fs::remove_file(&path);
        bail!(
            "set system package log group: {}",
            std::io::Error::last_os_error()
        )
    }
    Ok(path)
}

#[cfg(target_os = "linux")]
fn append_system_package_log(path: &Path, bytes: &[u8]) -> Result<()> {
    let mut file = OpenOptions::new()
        .append(true)
        .custom_flags(libc::O_NOFOLLOW)
        .open(path)?;
    file.write_all(bytes)?;
    file.sync_data()?;
    Ok(())
}

#[cfg(target_os = "linux")]
fn prepare_tailscale_apt_source(operation_id: Option<uuid::Uuid>) -> Result<()> {
    let release = fs::read_to_string("/etc/os-release").context("read Debian release")?;
    let codename = release
        .lines()
        .find_map(|line| line.strip_prefix("VERSION_CODENAME="))
        .map(|value| value.trim().trim_matches(['\"', '\'']))
        .context("Debian release has no VERSION_CODENAME")?;
    if !matches!(codename, "bookworm" | "trixie") {
        bail!("official Tailscale packages are currently enabled only for Debian 12 and 13")
    }

    let keyring_url = format!("https://pkgs.tailscale.com/stable/debian/{codename}.noarmor.gpg");
    let source_url =
        format!("https://pkgs.tailscale.com/stable/debian/{codename}.tailscale-keyring.list");
    let keyring_path = Path::new("/usr/share/keyrings/tailscale-archive-keyring.gpg");
    let source_path = Path::new("/etc/apt/sources.list.d/tailscale.list");
    let keyring = curl_https_bytes(&keyring_url, 1024 * 1024)?;
    if keyring.is_empty() {
        bail!("Tailscale returned an empty APT signing key")
    }
    let source = curl_https_bytes(&source_url, 16 * 1024)?;
    let source = String::from_utf8(source).context("Tailscale APT source is not UTF-8")?;
    let expected = format!(
        "deb [signed-by=/usr/share/keyrings/tailscale-archive-keyring.gpg] https://pkgs.tailscale.com/stable/debian {codename} main"
    );
    let entries = source
        .lines()
        .map(str::trim)
        .filter(|line| !line.is_empty() && !line.starts_with('#'))
        .collect::<Vec<_>>();
    if entries.as_slice() != [expected.as_str()] {
        bail!("Tailscale returned an unexpected APT source definition")
    }
    write_root_owned_config_atomic(keyring_path, &keyring, 0o644)?;
    write_root_owned_config_atomic(source_path, format!("{expected}\n").as_bytes(), 0o644)?;
    let update = if let Some(operation_id) = operation_id {
        run_apt_package_operation_logged("update", &[], operation_id)
    } else {
        run_apt_package_operation("update", &[])
    };
    update.context("refresh APT indexes for the official Tailscale repository")?;
    Ok(())
}

#[cfg(target_os = "linux")]
fn create_private_package_directory() -> Result<PathBuf> {
    use std::os::unix::fs::{MetadataExt, PermissionsExt};

    let parent = Path::new("/var/tmp");
    let parent_metadata = fs::symlink_metadata(parent)?;
    if !parent_metadata.is_dir() || parent_metadata.file_type().is_symlink() {
        bail!("temporary package directory parent is unsafe")
    }
    for _ in 0..4 {
        let directory = parent.join(format!("homekhelper-package-{}", uuid::Uuid::new_v4()));
        match fs::create_dir(&directory) {
            Ok(()) => {
                fs::set_permissions(&directory, fs::Permissions::from_mode(0o700))?;
                let metadata = fs::symlink_metadata(&directory)?;
                if metadata.uid() != 0 || metadata.mode() & 0o077 != 0 {
                    let _ = fs::remove_dir(&directory);
                    bail!("temporary package directory permissions are unsafe")
                }
                return Ok(directory);
            }
            Err(error) if error.kind() == std::io::ErrorKind::AlreadyExists => continue,
            Err(error) => return Err(error).context("create temporary package directory"),
        }
    }
    bail!("could not create a unique temporary package directory")
}

#[cfg(target_os = "linux")]
fn download_headscale_deb(directory: &Path) -> Result<PathBuf> {
    let metadata = curl_https_bytes(
        "https://api.github.com/repos/juanfont/headscale/releases/latest",
        1024 * 1024,
    )?;
    let release: serde_json::Value =
        serde_json::from_slice(&metadata).context("parse official Headscale release metadata")?;
    let tag = release
        .get("tag_name")
        .and_then(serde_json::Value::as_str)
        .context("GitHub release has no tag name")?;
    let version = tag
        .strip_prefix('v')
        .context("invalid Headscale release tag")?;
    semver::Version::parse(version).context("invalid Headscale release version")?;
    let architecture = system_command("/usr/bin/dpkg")
        .args(["--print-architecture"])
        .output()
        .context("read Debian package architecture")?;
    if !architecture.status.success() {
        bail!("dpkg could not report the machine architecture")
    }
    let architecture = String::from_utf8_lossy(&architecture.stdout)
        .trim()
        .to_owned();
    if !matches!(architecture.as_str(), "amd64" | "arm64") {
        bail!("official Headscale Debian packages are available only for amd64 and arm64")
    }
    let asset_name = format!("headscale_{version}_linux_{architecture}.deb");
    let asset = release
        .get("assets")
        .and_then(serde_json::Value::as_array)
        .and_then(|assets| {
            assets.iter().find(|asset| {
                asset.get("name").and_then(serde_json::Value::as_str) == Some(&asset_name)
            })
        })
        .context("official Headscale release has no Debian package for this architecture")?;
    let expected_digest = asset
        .get("digest")
        .and_then(serde_json::Value::as_str)
        .and_then(|digest| digest.strip_prefix("sha256:"))
        .context("GitHub release does not provide a SHA-256 digest for the Headscale package")?;
    if expected_digest.len() != 64 || !expected_digest.bytes().all(|byte| byte.is_ascii_hexdigit())
    {
        bail!("GitHub provided an invalid Headscale package digest")
    }
    let url = asset
        .get("browser_download_url")
        .and_then(serde_json::Value::as_str)
        .context("GitHub release asset has no download URL")?;
    let expected_url =
        format!("https://github.com/juanfont/headscale/releases/download/{tag}/{asset_name}");
    if url != expected_url {
        bail!("GitHub release returned an unexpected Headscale package URL")
    }
    let package_path = directory.join(&asset_name);
    curl_https_to_file(url, &package_path, 256 * 1024 * 1024)?;
    let digest = system_command("/usr/bin/sha256sum")
        .arg(&package_path)
        .output()
        .context("verify the downloaded Headscale package digest")?;
    if !digest.status.success()
        || String::from_utf8_lossy(&digest.stdout)
            .split_whitespace()
            .next()
            != Some(expected_digest)
    {
        let _ = fs::remove_file(&package_path);
        bail!("downloaded Headscale package does not match GitHub's SHA-256 digest")
    }
    Ok(package_path)
}

#[cfg(target_os = "linux")]
fn curl_https_bytes(url: &str, maximum_bytes: usize) -> Result<Vec<u8>> {
    let output = system_command("/usr/bin/curl")
        .args([
            "--fail",
            "--silent",
            "--show-error",
            "--location",
            "--proto",
            "=https",
            "--tlsv1.2",
            "--max-time",
            "120",
            "--max-filesize",
            &maximum_bytes.to_string(),
            "--user-agent",
            "HomeKhelper system package manager",
            url,
        ])
        .output()
        .context("start fixed HTTPS download")?;
    if !output.status.success() {
        let message = String::from_utf8_lossy(&output.stderr);
        bail!(
            "HTTPS download failed: {}",
            message.trim().chars().take(600).collect::<String>()
        )
    }
    if output.stdout.len() > maximum_bytes {
        bail!("HTTPS response exceeds the allowed size")
    }
    Ok(output.stdout)
}

#[cfg(target_os = "linux")]
fn curl_https_to_file(url: &str, path: &Path, maximum_bytes: usize) -> Result<()> {
    let output = system_command("/usr/bin/curl")
        .args([
            "--fail",
            "--silent",
            "--show-error",
            "--location",
            "--proto",
            "=https",
            "--tlsv1.2",
            "--max-time",
            "300",
            "--max-filesize",
            &maximum_bytes.to_string(),
            "--user-agent",
            "HomeKhelper system package manager",
            "--output",
        ])
        .arg(path)
        .arg(url)
        .output()
        .context("start fixed HTTPS package download")?;
    if !output.status.success() {
        let message = String::from_utf8_lossy(&output.stderr);
        bail!(
            "package download failed: {}",
            message.trim().chars().take(600).collect::<String>()
        )
    }
    let metadata = fs::symlink_metadata(path).context("inspect downloaded package")?;
    if !metadata.is_file()
        || metadata.file_type().is_symlink()
        || metadata.len() > maximum_bytes as u64
    {
        bail!("downloaded package is not a regular file within the size limit")
    }
    Ok(())
}

#[cfg(target_os = "linux")]
fn write_root_owned_config_atomic(path: &Path, bytes: &[u8], mode: u32) -> Result<()> {
    use std::os::unix::fs::{MetadataExt, OpenOptionsExt, PermissionsExt};

    let parent = path.parent().context("configuration path has no parent")?;
    let parent_metadata = fs::symlink_metadata(parent)?;
    if !parent_metadata.is_dir()
        || parent_metadata.file_type().is_symlink()
        || parent_metadata.uid() != 0
        || parent_metadata.mode() & 0o022 != 0
    {
        bail!("configuration directory is not safely root-owned")
    }
    if let Ok(metadata) = fs::symlink_metadata(path) {
        if metadata.file_type().is_symlink()
            || !metadata.is_file()
            || metadata.uid() != 0
            || metadata.mode() & 0o022 != 0
        {
            bail!("existing configuration file is not safely root-owned")
        }
        if fs::read(path)? == bytes {
            return Ok(());
        }
        bail!(
            "existing configuration differs; refusing to replace administrator-managed APT configuration"
        )
    }
    let temporary = parent.join(format!(".homekhelper-package-{}.tmp", uuid::Uuid::new_v4()));
    let mut file = OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(mode)
        .custom_flags(libc::O_NOFOLLOW)
        .open(&temporary)?;
    let result = (|| -> Result<()> {
        file.write_all(bytes)?;
        file.sync_all()?;
        fs::set_permissions(&temporary, fs::Permissions::from_mode(mode))?;
        fs::rename(&temporary, path)?;
        sync_directory(parent)?;
        Ok(())
    })();
    if result.is_err() {
        let _ = fs::remove_file(&temporary);
    }
    result
}

fn container_image_probe_args<'a>(runtime: &ContainerRuntime, image: &'a str) -> [&'a str; 3] {
    match runtime {
        ContainerRuntime::Docker => ["image", "inspect", image],
        ContainerRuntime::Podman => ["image", "exists", image],
    }
}

/// Check only the exact immutable image reference in the local runtime cache. The selected CLI
/// operations are local queries; a cache hit avoids contacting the registry entirely.
fn container_runtime_image_exists(
    binary: &str,
    runtime: &ContainerRuntime,
    image: &str,
) -> Result<bool> {
    let args = container_image_probe_args(runtime, image);
    let runtime_name = match runtime {
        ContainerRuntime::Docker => "Docker",
        ContainerRuntime::Podman => "Podman",
    };
    let mut child = system_command(binary)
        .args(args)
        .stdout(Stdio::null())
        .stderr(Stdio::piped())
        .spawn()
        .with_context(|| format!("probe local {runtime_name} image cache"))?;
    let stderr = child
        .stderr
        .take()
        .context("container image cache probe stderr was not captured")?;
    let stderr_capture = std::thread::spawn(move || drain_bounded(stderr, 1024));
    let status_result = wait_for_child_with_timeout(
        &mut child,
        CONTAINER_IMAGE_CACHE_PROBE_TIMEOUT,
        "container image cache probe",
    );
    let stderr_result = join_capture(stderr_capture, "container image cache probe stderr");
    let status = status_result?;
    if stderr_result?.exceeded {
        bail!("container image cache probe error output exceeds its limit")
    }
    Ok(status.success())
}

fn run_container_runtime_command(
    mut command: Command,
    timeout: Duration,
    display_name: &str,
    operation: &str,
) -> Result<String> {
    command.stdout(Stdio::piped()).stderr(Stdio::piped());
    let mut child = command
        .spawn()
        .with_context(|| format!("run {display_name} {operation}"))?;
    let stdout = child
        .stdout
        .take()
        .context("container runtime stdout was not captured")?;
    let stderr = child
        .stderr
        .take()
        .context("container runtime stderr was not captured")?;
    let stdout_capture = std::thread::spawn(move || {
        drain_bounded(stdout, homekhelper_privileged::MAX_CONTAINER_OUTPUT_BYTES)
    });
    // Error details are useful for an authorized administrator, but only a small prefix is
    // retained. The rest is still drained to avoid deadlocking a noisy runtime process.
    let stderr_capture = std::thread::spawn(move || drain_bounded(stderr, 1024));
    let status_result = wait_for_child_with_timeout(&mut child, timeout, operation);
    let stdout_result = join_capture(stdout_capture, "container runtime stdout");
    let stderr_result = join_capture(stderr_capture, "container runtime stderr");
    let status = status_result?;
    let stdout = stdout_result?;
    let stderr = stderr_result?;
    if stdout.exceeded {
        bail!("{display_name} {operation} output exceeds its limit")
    }
    if !status.success() {
        let stderr = String::from_utf8_lossy(&stderr.bytes);
        let detail = stderr.trim();
        if detail.is_empty() {
            bail!("{display_name} {operation} failed")
        }
        // This response crosses back to an authorized container administrator. Bound it so a
        // malicious image/runtime cannot turn an error into an unbounded helper response.
        let detail: String = detail.chars().take(1024).collect();
        bail!("{display_name} {operation} failed: {detail}")
    }
    String::from_utf8(stdout.bytes)
        .with_context(|| format!("{display_name} {operation} output is not UTF-8"))
}

fn pull_container_image_if_missing(
    binary: &str,
    runtime: &ContainerRuntime,
    display_name: &str,
    image: &str,
) -> Result<String> {
    if container_runtime_image_exists(binary, runtime, image)? {
        return Ok("immutable image digest is already present locally".to_owned());
    }

    let mut command = system_command(binary);
    command.args(["image", "pull", image]);
    run_container_runtime_command(
        command,
        homekhelper_privileged::container_action_timeout(&ContainerAction::PullImage),
        display_name,
        "image pull",
    )
}

const TPM_CREDENTIAL_COMMAND_TIMEOUT: Duration = Duration::from_secs(10);

fn finish_tpm_credential_output(
    output: std::io::Result<zeroize::Zeroizing<Vec<u8>>>,
    status: Result<ExitStatus>,
    max_output: usize,
) -> Result<Vec<u8>> {
    let mut output = output.context("read systemd-creds TPM output")?;
    if output.len() > max_output {
        bail!("systemd-creds TPM output exceeds its size limit")
    }
    if !status?.success() {
        bail!("systemd-creds TPM operation failed")
    }
    Ok(std::mem::take(&mut *output))
}

/// Run only the fixed systemd-creds TPM profile. Plaintext and ciphertext travel through pipes;
/// the daemon supplies no filename, key selector, or command arguments.
fn systemd_creds_tpm(operation: &str, input: &[u8], max_output: usize) -> Result<Vec<u8>> {
    systemd_creds_tpm_named(operation, input, max_output, "homekhelper-secret")
}

/// Use the fixed TPM backend while binding the ciphertext to a validated credential name.
/// The name is not a path or command selector; systemd-creds embeds it for authenticated
/// decryption by `LoadCredentialEncrypted=`.
fn systemd_creds_tpm_named(
    operation: &str,
    input: &[u8],
    max_output: usize,
    credential_name: &str,
) -> Result<Vec<u8>> {
    if !matches!(operation, "encrypt" | "decrypt") {
        bail!("unsupported TPM credential operation")
    }
    if credential_name.is_empty()
        || credential_name.len() > 128
        || !credential_name.bytes().all(|byte| {
            byte.is_ascii_lowercase() || byte.is_ascii_digit() || matches!(byte, b'-' | b'_')
        })
    {
        bail!("systemd credential name is invalid")
    }
    if input.len() > homekhelper_privileged::MAX_TPM_CIPHERTEXT_BYTES {
        bail!("TPM credential input exceeds its size limit")
    }
    let name_argument = format!("--name={credential_name}");
    let mut child = system_command("systemd-creds")
        .args([operation, "--with-key=tpm2"])
        .arg(name_argument)
        .args(["-", "-"])
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::null())
        .spawn()
        .context("start fixed systemd-creds TPM operation")?;
    let mut stdout = child
        .stdout
        .take()
        .context("open systemd-creds TPM output")?;
    let output_reader = std::thread::spawn(move || {
        let mut output = zeroize::Zeroizing::new(Vec::new());
        stdout
            .by_ref()
            .take(max_output as u64 + 1)
            .read_to_end(&mut output)
            .map(|_| output)
    });
    let mut stdin = child.stdin.take().context("open systemd-creds TPM input")?;
    let input_result = stdin.write_all(input);
    drop(stdin);
    if let Err(error) = input_result {
        let _ = child.kill();
        let _ = child.wait();
        let _ = output_reader.join();
        return Err(error).context("write transient TPM credential input");
    }
    let status = wait_for_child_with_timeout(
        &mut child,
        TPM_CREDENTIAL_COMMAND_TIMEOUT,
        "systemd-creds TPM operation",
    );
    let output = output_reader
        .join()
        .map_err(|_| anyhow::anyhow!("systemd-creds TPM output worker panicked"))?;
    finish_tpm_credential_output(output, status, max_output)
}

/// Wait for a fixed privileged provider command without allowing a stuck runtime client to
/// block the helper forever. On timeout the child is killed and reaped before returning.
fn wait_for_child_with_timeout(
    child: &mut Child,
    timeout: Duration,
    operation: &str,
) -> Result<ExitStatus> {
    let deadline = Instant::now() + timeout;
    loop {
        if let Some(status) = child
            .try_wait()
            .with_context(|| format!("wait for {operation}"))?
        {
            return Ok(status);
        }

        let now = Instant::now();
        if now >= deadline {
            // `kill` can report that the process exited between try_wait and kill. In either
            // case wait() reaps the child; if kill genuinely fails while it is still alive,
            // return that error rather than risk waiting without a deadline.
            if let Err(kill_error) = child.kill()
                && child
                    .try_wait()
                    .with_context(|| format!("check {operation} after timeout"))?
                    .is_none()
            {
                return Err(kill_error).with_context(|| format!("terminate timed-out {operation}"));
            }
            child
                .wait()
                .with_context(|| format!("reap timed-out {operation}"))?;
            bail!(
                "{operation} timed out after {:.3} seconds",
                timeout.as_secs_f64()
            )
        }

        std::thread::sleep(Duration::from_millis(25).min(deadline.saturating_duration_since(now)));
    }
}

fn wireguard_config(interface: &WireGuardInterfaceApply) -> String {
    let mut config = format!(
        "[Interface]\nPrivateKey = {}\nListenPort = {}\n",
        interface.private_key, interface.listen_port
    );
    for peer in &interface.peers {
        config.push_str("\n[Peer]\n");
        config.push_str(&format!("PublicKey = {}\n", peer.public_key));
        config.push_str(&format!("AllowedIPs = {}\n", peer.allowed_ips.join(", ")));
        if let Some(endpoint) = &peer.endpoint {
            config.push_str(&format!("Endpoint = {endpoint}\n"));
        }
    }
    config
}

fn run_wireguard_status(command: &mut Command, action: &str) -> Result<()> {
    let status = command
        .status()
        .with_context(|| format!("run WireGuard {action}"))?;
    if !status.success() {
        bail!("WireGuard {action} failed")
    }
    Ok(())
}

fn delete_wireguard_interface(name: &str) -> Result<()> {
    let inspection = system_command("/usr/sbin/ip")
        .args(["link", "show", "dev", name])
        .output()
        .context("inspect WireGuard interface before removal")?;
    if !inspection.status.success()
        && String::from_utf8_lossy(&inspection.stderr).contains("does not exist")
    {
        return Ok(());
    }
    run_wireguard_status(
        system_command("/usr/sbin/ip").args(["link", "delete", "dev", name]),
        "rollback",
    )
}

fn validate_privileged_state_parent(path: &Path, require_root_owner: bool) -> Result<()> {
    let parent = path
        .parent()
        .context("privileged state file has no parent")?;
    let metadata = fs::symlink_metadata(parent).context("inspect privileged state directory")?;
    let permissions = metadata.mode() & 0o777;
    let private_mode_is_safe = !require_root_owner
        || permissions == 0o700
        || (permissions == 0o710 && has_only_homekhelper_traverse_acl(parent)?);
    if metadata.file_type().is_symlink()
        || !metadata.is_dir()
        || (require_root_owner && (metadata.uid() != 0 || !private_mode_is_safe))
    {
        bail!("privileged state directory has unsafe ownership, permissions, or ACLs")
    }
    Ok(())
}

/// Permit the unprivileged daemon to traverse the default app-volume snapshot path without
/// allowing it to list this directory or read any of the helper's private state files.
#[cfg(target_os = "linux")]
fn grant_daemon_traversal_to_privileged_state() -> Result<()> {
    let path = Path::new(PRIVILEGED_STATE_DIRECTORY);
    let metadata = fs::symlink_metadata(path).context("inspect privileged state directory")?;
    let permissions = metadata.mode() & 0o777;
    if metadata.file_type().is_symlink()
        || !metadata.is_dir()
        || metadata.uid() != 0
        || (permissions != 0o700
            && !(permissions == 0o710 && has_only_homekhelper_traverse_acl(path)?))
    {
        bail!("privileged state directory has unexpected ownership, permissions, or ACLs")
    }
    if permissions == 0o700 {
        let status = system_command("/usr/bin/setfacl")
            .args(["-m", "u:homekhelper:--x", "--"])
            .arg(path)
            .status()
            .context("grant daemon traversal to privileged state directory")?;
        if !status.success() {
            bail!("could not grant daemon traversal to privileged state directory")
        }
    }
    let metadata = fs::symlink_metadata(path)?;
    if metadata.mode() & 0o777 != 0o710 || !has_only_homekhelper_traverse_acl(path)? {
        bail!("privileged state directory traversal ACL does not match policy")
    }
    Ok(())
}

fn open_checked_state_file(path: &Path, require_root_owner: bool) -> Result<Option<fs::File>> {
    validate_privileged_state_parent(path, require_root_owner)?;
    let mut options = OpenOptions::new();
    options
        .read(true)
        .custom_flags(libc::O_NOFOLLOW | libc::O_CLOEXEC);
    let file = match options.open(path) {
        Ok(file) => file,
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => return Ok(None),
        Err(error) => return Err(error).context("open privileged state without following links"),
    };
    let metadata = file.metadata().context("inspect opened privileged state")?;
    if !metadata.is_file()
        || metadata.nlink() != 1
        || metadata.mode() & 0o777 != 0o600
        || (require_root_owner && metadata.uid() != 0)
    {
        bail!("privileged state file has unsafe owner, mode, type or link count")
    }
    Ok(Some(file))
}

fn publish_privileged_state(path: &Path, bytes: &[u8], require_root_owner: bool) -> Result<()> {
    validate_privileged_state_parent(path, require_root_owner)?;
    let parent = path
        .parent()
        .context("privileged state file has no parent")?;
    let name = path
        .file_name()
        .context("privileged state file has no name")?
        .to_string_lossy();
    let temporary = parent.join(format!(".{name}.{}.tmp", uuid::Uuid::new_v4()));
    let result = (|| -> Result<()> {
        let mut file = OpenOptions::new()
            .write(true)
            .create_new(true)
            .mode(0o600)
            .open(&temporary)
            .context("create temporary privileged state file")?;
        file.write_all(bytes)?;
        file.sync_all()?;
        fs::rename(&temporary, path).context("publish privileged state file")?;
        fs::File::open(parent)?.sync_all()?;
        Ok(())
    })();
    if result.is_err() {
        let _ = fs::remove_file(&temporary);
    }
    result
}

fn read_legacy_state_file(path: &Path, require_root_owner: bool) -> Result<Option<Vec<u8>>> {
    let parent = path
        .parent()
        .context("legacy privileged state file has no parent")?;
    let parent_metadata = match fs::symlink_metadata(parent) {
        Ok(metadata) => metadata,
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => return Ok(None),
        Err(error) => return Err(error).context("inspect legacy state parent"),
    };
    if parent_metadata.file_type().is_symlink() || !parent_metadata.is_dir() {
        bail!("legacy privileged state parent is not a real directory")
    }
    let mut options = OpenOptions::new();
    options
        .read(true)
        .custom_flags(libc::O_NOFOLLOW | libc::O_CLOEXEC);
    let mut file = match options.open(path) {
        Ok(file) => file,
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => return Ok(None),
        Err(error) => {
            return Err(error).context("open legacy privileged state without following links");
        }
    };
    let metadata = file
        .metadata()
        .context("inspect opened legacy privileged state")?;
    if !metadata.is_file()
        || metadata.nlink() != 1
        || metadata.mode() & 0o777 != 0o600
        || (require_root_owner && metadata.uid() != 0)
        || metadata.len() > homekhelper_privileged::MAX_REQUEST_BYTES
    {
        bail!(
            "legacy privileged state has unsafe owner, mode, type, link count or size; preserve it and follow the documented recovery steps"
        )
    }
    let mut bytes = Vec::with_capacity(metadata.len() as usize);
    file.read_to_end(&mut bytes)?;
    Ok(Some(bytes))
}

fn migrate_legacy_firewall_state_at(
    legacy: &Path,
    current: &Path,
    backup: &Path,
    require_root_owner: bool,
) -> Result<bool> {
    if open_checked_state_file(current, require_root_owner)?.is_some() {
        return Ok(false);
    }
    let Some(bytes) = read_legacy_state_file(legacy, require_root_owner)? else {
        return Ok(false);
    };
    let parsed: Vec<ExternalFirewallBinding> = serde_json::from_slice(&bytes).context(
        "decode legacy external firewall intent; preserve it and follow recovery instructions",
    )?;
    homekhelper_privileged::validate_external_firewall_bindings(&parsed).context(
        "legacy external firewall intent is invalid; preserve it and follow recovery instructions",
    )?;
    if let Some(mut previous) = open_checked_state_file(backup, require_root_owner)? {
        let mut saved = Vec::new();
        previous.read_to_end(&mut saved)?;
        if saved != bytes {
            bail!(
                "legacy firewall migration backup conflicts with the source; preserve both for manual recovery"
            )
        }
    } else {
        publish_privileged_state(backup, &bytes, require_root_owner)?;
    }
    publish_privileged_state(current, &bytes, require_root_owner)?;
    Ok(true)
}

fn migrate_legacy_wireguard_state_at(
    legacy: &Path,
    current: &Path,
    backup: &Path,
    require_root_owner: bool,
) -> Result<bool> {
    if open_checked_state_file(current, require_root_owner)?.is_some() {
        return Ok(false);
    }
    let Some(bytes) = read_legacy_state_file(legacy, require_root_owner)? else {
        return Ok(false);
    };
    let contents = std::str::from_utf8(&bytes).context("legacy WireGuard intent is not UTF-8")?;
    valid_wireguard_inventory(contents).context(
        "legacy WireGuard intent is invalid; preserve it and follow recovery instructions",
    )?;
    if let Some(mut previous) = open_checked_state_file(backup, require_root_owner)? {
        let mut saved = Vec::new();
        previous.read_to_end(&mut saved)?;
        if saved != bytes {
            bail!(
                "legacy WireGuard migration backup conflicts with the source; preserve both for manual recovery"
            )
        }
    } else {
        publish_privileged_state(backup, &bytes, require_root_owner)?;
    }
    publish_privileged_state(current, &bytes, require_root_owner)?;
    Ok(true)
}

struct LegacyPrivilegedStatePaths<'a> {
    legacy_firewall: &'a Path,
    firewall: &'a Path,
    firewall_backup: &'a Path,
    legacy_wireguard: &'a Path,
    wireguard: &'a Path,
    wireguard_backup: &'a Path,
    completion_receipt: &'a Path,
}

fn migrate_legacy_privileged_state_at(
    paths: &LegacyPrivilegedStatePaths<'_>,
    require_root_owner: bool,
) -> Result<()> {
    if let Some(mut receipt) =
        open_checked_state_file(paths.completion_receipt, require_root_owner)?
    {
        let mut contents = String::new();
        receipt.read_to_string(&mut contents)?;
        if contents != "homekhelper-legacy-imports-complete-v1\n" {
            bail!(
                "privileged state migration receipt is invalid; preserve the state for manual recovery"
            )
        }
        return Ok(());
    }
    migrate_legacy_firewall_state_at(
        paths.legacy_firewall,
        paths.firewall,
        paths.firewall_backup,
        require_root_owner,
    )?;
    migrate_legacy_wireguard_state_at(
        paths.legacy_wireguard,
        paths.wireguard,
        paths.wireguard_backup,
        require_root_owner,
    )?;
    publish_privileged_state(
        paths.completion_receipt,
        b"homekhelper-legacy-imports-complete-v1\n",
        require_root_owner,
    )?;
    Ok(())
}

#[cfg(target_os = "linux")]
fn migrate_legacy_privileged_state() -> Result<()> {
    let root = Path::new(PRIVILEGED_STATE_DIRECTORY);
    validate_privileged_state_parent(&root.join(".check"), true)?;
    let backup_directory = root.join("legacy-imports");
    if fs::symlink_metadata(&backup_directory).is_err() {
        fs::create_dir(&backup_directory)
            .context("create root-only legacy state backup directory")?;
        fs::set_permissions(&backup_directory, fs::Permissions::from_mode(0o700))?;
    }
    let backup_metadata = fs::symlink_metadata(&backup_directory)
        .context("inspect root-only legacy state backup directory")?;
    if backup_metadata.file_type().is_symlink()
        || !backup_metadata.is_dir()
        || backup_metadata.uid() != 0
        || backup_metadata.mode() & 0o777 != 0o700
    {
        bail!("legacy privileged state backup directory is not root-owned mode 0700")
    }
    let paths = LegacyPrivilegedStatePaths {
        legacy_firewall: Path::new(LEGACY_EXTERNAL_FIREWALL_STATE_FILE),
        firewall: Path::new(EXTERNAL_FIREWALL_STATE_FILE),
        firewall_backup: &backup_directory.join("external-firewall.json"),
        legacy_wireguard: Path::new(LEGACY_WIREGUARD_OWNERSHIP_FILE),
        wireguard: Path::new(WIREGUARD_OWNERSHIP_FILE),
        wireguard_backup: &backup_directory.join("wireguard-interfaces"),
        completion_receipt: &backup_directory.join("legacy-imports-complete-v1"),
    };
    migrate_legacy_privileged_state_at(&paths, true)
}

fn valid_wireguard_inventory(contents: &str) -> Result<BTreeSet<String>> {
    contents
        .lines()
        .filter(|line| !line.is_empty())
        .map(|line| {
            if line.len() > 15
                || !line
                    .bytes()
                    .all(|byte| byte.is_ascii_alphanumeric() || byte == b'_' || byte == b'-')
            {
                bail!("helper-owned WireGuard interface inventory is invalid")
            }
            Ok(line.to_owned())
        })
        .collect()
}

fn read_owned_wireguard_interfaces_at(
    path: &Path,
    require_root_owner: bool,
) -> Result<BTreeSet<String>> {
    let Some(mut file) = open_checked_state_file(path, require_root_owner)? else {
        return Ok(BTreeSet::new());
    };
    let mut contents = String::new();
    file.read_to_string(&mut contents)
        .context("read helper-owned WireGuard interface inventory")?;
    valid_wireguard_inventory(&contents)
}

fn owned_wireguard_interfaces() -> Result<BTreeSet<String>> {
    read_owned_wireguard_interfaces_at(Path::new(WIREGUARD_OWNERSHIP_FILE), true)
}

fn write_owned_wireguard_interfaces(names: &BTreeSet<String>) -> Result<()> {
    let path = Path::new(WIREGUARD_OWNERSHIP_FILE);
    validate_privileged_state_parent(path, true)?;
    let mut contents = Vec::new();
    for name in names {
        if name.len() > 15
            || !name
                .bytes()
                .all(|byte| byte.is_ascii_alphanumeric() || byte == b'_' || byte == b'-')
        {
            bail!("helper-owned WireGuard interface inventory is invalid")
        }
        writeln!(contents, "{name}")?;
    }
    publish_privileged_state(path, &contents, true)
}

fn record_owned_wireguard_interface(name: &str) -> Result<()> {
    let mut names = owned_wireguard_interfaces()?;
    names.insert(name.to_owned());
    write_owned_wireguard_interfaces(&names)
}

fn forget_owned_wireguard_interfaces(remove: &[String]) -> Result<()> {
    let mut names = owned_wireguard_interfaces()?;
    for name in remove {
        names.remove(name);
    }
    write_owned_wireguard_interfaces(&names)
}

fn wireguard_interface_exists(name: &str) -> Result<bool> {
    let inspection = system_command("/usr/sbin/ip")
        .args(["link", "show", "dev", name])
        .output()
        .context("inspect WireGuard interface ownership")?;
    if inspection.status.success() {
        return Ok(true);
    }
    if String::from_utf8_lossy(&inspection.stderr).contains("does not exist") {
        return Ok(false);
    }
    bail!("could not determine whether WireGuard interface exists")
}

/// Create only a previously absent interface. A pre-existing interface could belong to an
/// administrator or another provider, and mutating it would make a failed apply impossible to
/// restore safely without retaining its private key.
fn apply_new_wireguard_interface(
    interface: &WireGuardInterfaceApply,
    dns_applier: &dyn WireGuardDnsApplier,
) -> Result<()> {
    if wireguard_interface_exists(&interface.name)? {
        bail!("WireGuard interface already exists and is not helper-owned")
    }
    run_wireguard_status(
        system_command("/usr/sbin/ip").args([
            "link",
            "add",
            "dev",
            &interface.name,
            "type",
            "wireguard",
        ]),
        "interface creation",
    )?;
    let result = (|| {
        let mut command = system_command("/usr/bin/wg");
        command.args(["setconf", &interface.name, "/dev/stdin"]);
        command.stdin(Stdio::piped());
        let mut child = command.spawn().context("start WireGuard configuration")?;
        child
            .stdin
            .take()
            .context("open WireGuard configuration input")?
            .write_all(wireguard_config(interface).as_bytes())
            .context("write WireGuard configuration")?;
        if !child.wait()?.success() {
            bail!("WireGuard configuration failed")
        }
        for address in &interface.addresses {
            run_wireguard_status(
                system_command("/usr/sbin/ip").args([
                    "address",
                    "add",
                    address,
                    "dev",
                    &interface.name,
                ]),
                "address configuration",
            )?;
        }
        run_wireguard_status(
            system_command("/usr/sbin/ip").args(["link", "set", "up", "dev", &interface.name]),
            "interface activation",
        )?;
        for peer in &interface.peers {
            for route in &peer.allowed_ips {
                run_wireguard_status(
                    system_command("/usr/sbin/ip").args([
                        "route",
                        "add",
                        route,
                        "dev",
                        &interface.name,
                    ]),
                    "route configuration",
                )?;
            }
        }
        if !interface.dns_resolvers.is_empty() || !interface.dns_domains.is_empty() {
            apply_wireguard_dns(
                dns_applier,
                &interface.name,
                &WireGuardDnsSnapshot {
                    resolvers: interface.dns_resolvers.clone(),
                    domains: interface.dns_domains.clone(),
                },
            )?;
        }
        Ok(())
    })();
    if result.is_err() {
        let _ = dns_applier.revert(&interface.name);
        let _ = delete_wireguard_interface(&interface.name);
    }
    result
}

/// A short-lived snapshot of an interface owned by this helper.  `configuration` contains the
/// WireGuard private key returned by `wg showconf`, so it must remain in process memory only.
/// It is never logged, persisted, or sent back to the daemon.
struct WireGuardRuntimeSnapshot {
    configuration: Vec<u8>,
    addresses: Vec<String>,
    routes: Vec<String>,
    was_up: bool,
    dns: Option<WireGuardDnsSnapshot>,
}

#[derive(Clone, Debug, Default, Deserialize, Serialize, PartialEq, Eq)]
struct WireGuardDnsSnapshot {
    resolvers: Vec<std::net::IpAddr>,
    domains: Vec<String>,
}

#[derive(Clone, Debug, Deserialize, Serialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
struct TailnetDnsManagedState {
    tailnet_self_id: String,
    previous: WireGuardDnsSnapshot,
    applied: WireGuardDnsSnapshot,
}

#[derive(Deserialize)]
struct TailnetStatusIdentity {
    #[serde(rename = "BackendState")]
    backend_state: String,
    #[serde(rename = "Self")]
    self_node: Option<TailnetSelfNode>,
}

#[derive(Deserialize)]
struct TailnetSelfNode {
    #[serde(rename = "ID")]
    id: String,
    #[serde(rename = "TailscaleIPs")]
    ips: Vec<String>,
}

#[derive(Clone, Debug, PartialEq, Eq)]
struct VerifiedTailnetIdentity {
    self_id: String,
    ips: BTreeSet<std::net::IpAddr>,
}

fn parse_tailnet_identity(bytes: &[u8]) -> Result<VerifiedTailnetIdentity> {
    if bytes.len() > 1024 * 1024 {
        bail!("Tailnet status response exceeds the size limit")
    }
    let status: TailnetStatusIdentity =
        serde_json::from_slice(bytes).context("parse local Tailnet identity status")?;
    let self_node = status
        .self_node
        .context("local Tailnet identity is unavailable")?;
    let ips: BTreeSet<_> = self_node
        .ips
        .iter()
        .filter_map(|ip| ip.parse::<std::net::IpAddr>().ok())
        .filter(|ip| is_tailnet_ip(*ip))
        .collect();
    if status.backend_state != "Running" || !valid_tailnet_self_id(&self_node.id) || ips.is_empty()
    {
        bail!("local Tailnet identity is not verified and running")
    }
    Ok(VerifiedTailnetIdentity {
        self_id: self_node.id,
        ips,
    })
}

fn valid_tailnet_self_id(id: &str) -> bool {
    !id.is_empty() && id.len() <= 128 && id.bytes().all(|byte| byte.is_ascii_graphic())
}

fn is_tailnet_ip(ip: std::net::IpAddr) -> bool {
    match ip {
        std::net::IpAddr::V4(ip) => ip.octets()[0] == 100 && (64..=127).contains(&ip.octets()[1]),
        std::net::IpAddr::V6(ip) => ip.octets()[..6] == [0xfd, 0x7a, 0x11, 0x5c, 0xa1, 0xe0],
    }
}

fn verified_tailnet_identity() -> Result<VerifiedTailnetIdentity> {
    let mut command = system_command("/usr/bin/tailscale")
        .args(["status", "--json"])
        .stdout(Stdio::piped())
        .stderr(Stdio::null())
        .spawn()
        .context("start local Tailnet identity check")?;
    let stdout = command
        .stdout
        .take()
        .context("capture local Tailnet identity status")?;
    let capture = std::thread::spawn(move || drain_bounded(stdout, 1024 * 1024));
    let status = wait_for_child_with_timeout(
        &mut command,
        Duration::from_secs(2),
        "local Tailnet identity check",
    )?;
    if !status.success() {
        let _ = capture.join();
        bail!("local Tailnet identity check failed")
    }
    let output = join_capture(capture, "local Tailnet identity status")?;
    if output.exceeded {
        bail!("local Tailnet identity status exceeds the size limit")
    }
    parse_tailnet_identity(&output.bytes)
}

trait WireGuardDnsApplier: Send + Sync {
    fn snapshot(&self, interface: &str) -> Result<Option<WireGuardDnsSnapshot>>;
    fn apply(&self, interface: &str, snapshot: &WireGuardDnsSnapshot) -> Result<()>;
    fn revert(&self, interface: &str) -> Result<()>;
}

struct ResolvectlWireGuardDnsApplier;

impl WireGuardDnsApplier for ResolvectlWireGuardDnsApplier {
    fn snapshot(&self, interface: &str) -> Result<Option<WireGuardDnsSnapshot>> {
        if !Path::new("/usr/bin/resolvectl").is_file() {
            return Ok(None);
        }
        Ok(Some(WireGuardDnsSnapshot {
            resolvers: resolvectl_output_values(interface, "dns")?
                .into_iter()
                .map(|value| value.parse().context("parse resolved DNS server"))
                .collect::<Result<_>>()?,
            domains: resolvectl_output_values(interface, "domain")?,
        }))
    }

    fn apply(&self, interface: &str, snapshot: &WireGuardDnsSnapshot) -> Result<()> {
        if !Path::new("/usr/bin/resolvectl").is_file() {
            bail!("WireGuard split DNS requires systemd-resolved's resolvectl")
        }
        if snapshot.resolvers.is_empty() || snapshot.domains.is_empty() {
            bail!("WireGuard split DNS requires both resolver addresses and route domains")
        }
        let mut dns_arguments = vec!["dns".to_owned(), interface.to_owned()];
        dns_arguments.extend(snapshot.resolvers.iter().map(ToString::to_string));
        run_resolvectl(&dns_arguments, "set WireGuard link DNS servers")?;

        let mut domain_arguments = vec!["domain".to_owned(), interface.to_owned()];
        domain_arguments.extend(snapshot.domains.iter().map(|domain| {
            if domain.starts_with('~') {
                domain.clone()
            } else {
                format!("~{domain}")
            }
        }));
        run_resolvectl(&domain_arguments, "set WireGuard split-DNS route domains")
    }

    fn revert(&self, interface: &str) -> Result<()> {
        if !Path::new("/usr/bin/resolvectl").is_file() {
            return Ok(());
        }
        run_resolvectl(
            &["revert".into(), interface.into()],
            "revert HomeKhelper WireGuard link DNS",
        )
    }
}

fn read_tailnet_dns_state_at(
    path: &Path,
    require_root_owner: bool,
) -> Result<Option<TailnetDnsManagedState>> {
    let Some(file) = open_checked_state_file(path, require_root_owner)? else {
        return Ok(None);
    };
    let mut bytes = Vec::new();
    file.take(64 * 1024 + 1).read_to_end(&mut bytes)?;
    if bytes.len() > 64 * 1024 {
        bail!("managed Tailnet DNS state exceeds the size limit")
    }
    Ok(Some(
        serde_json::from_slice(&bytes).context("parse managed Tailnet DNS state")?,
    ))
}

fn publish_tailnet_dns_state_at(
    path: &Path,
    state: &TailnetDnsManagedState,
    require_root_owner: bool,
) -> Result<()> {
    publish_privileged_state(path, &serde_json::to_vec(state)?, require_root_owner)
}

fn restore_link_dns(
    applier: &dyn WireGuardDnsApplier,
    interface: &str,
    snapshot: &WireGuardDnsSnapshot,
) -> Result<()> {
    if snapshot.resolvers.is_empty() && snapshot.domains.is_empty() {
        applier.revert(interface)
    } else {
        applier.apply(interface, snapshot)
    }
}

fn apply_tailnet_dns_at(
    path: &Path,
    require_root_owner: bool,
    self_id: &str,
    settings: &TailnetDnsApply,
    applier: &dyn WireGuardDnsApplier,
) -> Result<()> {
    if !valid_tailnet_self_id(self_id) {
        bail!("verified Tailnet identity is invalid")
    }
    let before = applier
        .snapshot("tailscale0")?
        .context("systemd-resolved is required for local Tailnet DNS")?;
    let existing = read_tailnet_dns_state_at(path, require_root_owner)?;
    let previous = if let Some(existing) = existing {
        if existing.tailnet_self_id != self_id {
            bail!("Tailnet identity changed; clear the existing DNS assignment before applying")
        }
        if before != existing.applied {
            bail!("Tailnet link DNS changed outside HomeKhelper; refusing to overwrite it")
        }
        existing.previous
    } else {
        before.clone()
    };
    let applied = WireGuardDnsSnapshot {
        resolvers: settings.resolvers.clone(),
        domains: settings
            .domains
            .iter()
            .map(|domain| {
                if domain.starts_with('~') {
                    domain.clone()
                } else {
                    format!("~{domain}")
                }
            })
            .collect(),
    };
    if let Err(error) = applier.apply("tailscale0", &applied) {
        return match restore_link_dns(applier, "tailscale0", &before) {
            Ok(()) => {
                Err(error).context("Tailnet DNS apply failed and prior link state was restored")
            }
            Err(rollback) => Err(error).context(format!(
                "Tailnet DNS apply failed; prior link-state rollback also failed: {rollback:#}"
            )),
        };
    }
    let state = TailnetDnsManagedState {
        tailnet_self_id: self_id.to_owned(),
        previous,
        applied,
    };
    if let Err(error) = publish_tailnet_dns_state_at(path, &state, require_root_owner) {
        return match restore_link_dns(applier, "tailscale0", &before) {
            Ok(()) => Err(error)
                .context("could not persist Tailnet DNS ownership; prior link state was restored"),
            Err(rollback) => Err(error).context(format!(
                "could not persist Tailnet DNS ownership; rollback also failed: {rollback:#}"
            )),
        };
    }
    Ok(())
}

fn clear_tailnet_dns_at(
    path: &Path,
    require_root_owner: bool,
    self_id: &str,
    applier: &dyn WireGuardDnsApplier,
) -> Result<()> {
    let state = read_tailnet_dns_state_at(path, require_root_owner)?
        .context("no HomeKhelper Tailnet DNS assignment is recorded")?;
    if state.tailnet_self_id != self_id {
        bail!("Tailnet identity changed; refusing to restore a different node's DNS snapshot")
    }
    let current = applier
        .snapshot("tailscale0")?
        .context("systemd-resolved is required to clear local Tailnet DNS")?;
    if current != state.applied {
        bail!("Tailnet link DNS changed outside HomeKhelper; refusing to clear it")
    }
    if let Err(error) = restore_link_dns(applier, "tailscale0", &state.previous) {
        return match applier.apply("tailscale0", &state.applied) {
            Ok(()) => Err(error).context("restoring prior Tailnet DNS failed; managed settings were reapplied"),
            Err(rollback) => Err(error).context(format!(
                "restoring prior Tailnet DNS failed and reapplying managed settings also failed: {rollback:#}"
            )),
        };
    }
    if let Err(error) = fs::remove_file(path)
        .context("remove Tailnet DNS ownership snapshot")
        .and_then(|()| {
            File::open(path.parent().context("Tailnet DNS state has no parent")?)?.sync_all()?;
            Ok(())
        })
    {
        return match applier.apply("tailscale0", &state.applied) {
            Ok(()) => {
                let persist = publish_tailnet_dns_state_at(path, &state, require_root_owner);
                match persist {
                    Ok(()) => Err(error).context(
                        "could not remove Tailnet DNS ownership snapshot; managed settings were restored",
                    ),
                    Err(rollback) => Err(error).context(format!(
                        "could not remove Tailnet DNS ownership snapshot and could not restore it: {rollback:#}"
                    )),
                }
            }
            Err(rollback) => Err(error).context(format!(
                "could not remove Tailnet DNS ownership snapshot; reapplying managed settings failed: {rollback:#}"
            )),
        };
    }
    Ok(())
}

fn verify_tailnet_dns_link() -> Result<String> {
    let identity = verified_tailnet_identity()?;
    let output = system_command("/usr/sbin/ip")
        .args(["link", "show", "dev", "tailscale0"])
        .output()
        .context("inspect verified Tailnet interface")?;
    if !output.status.success() {
        bail!("verified Tailnet interface tailscale0 is unavailable")
    }
    let link = String::from_utf8_lossy(&output.stdout);
    let flags = link
        .split_once('<')
        .and_then(|(_, remainder)| remainder.split_once('>'))
        .map(|(flags, _)| flags.split(',').any(|flag| flag == "UP"))
        .unwrap_or(false);
    if !flags {
        bail!("verified Tailnet interface tailscale0 is not up")
    }
    let addresses = system_command("/usr/sbin/ip")
        .args(["-o", "address", "show", "dev", "tailscale0"])
        .output()
        .context("verify addresses on local Tailnet interface")?;
    if !addresses.status.success() {
        bail!("could not verify addresses on local Tailnet interface")
    }
    let link_ips: BTreeSet<_> = String::from_utf8_lossy(&addresses.stdout)
        .split_ascii_whitespace()
        .filter_map(|word| word.split('/').next())
        .filter_map(|word| word.parse::<std::net::IpAddr>().ok())
        .filter(|ip| is_tailnet_ip(*ip))
        .collect();
    if identity.ips.is_disjoint(&link_ips) {
        bail!("tailscale0 does not contain an address from the verified local Tailnet identity")
    }
    Ok(identity.self_id)
}

fn run_resolvectl(arguments: &[String], action: &str) -> Result<()> {
    let status = system_command("/usr/bin/resolvectl")
        .args(arguments)
        .status()
        .with_context(|| format!("run {action}"))?;
    if !status.success() {
        bail!("{action} failed")
    }
    Ok(())
}

fn resolvectl_output_values(interface: &str, property: &str) -> Result<Vec<String>> {
    let output = system_command("/usr/bin/resolvectl")
        .args([property, interface])
        .output()
        .with_context(|| format!("read WireGuard link {property}"))?;
    if !output.status.success() {
        bail!("could not read WireGuard link {property}")
    }
    let text = String::from_utf8(output.stdout).context("resolvectl output is not UTF-8")?;
    let Some((_, values)) = text.trim().split_once("):") else {
        bail!("resolvectl returned an invalid per-link {property} row")
    };
    Ok(values
        .trim()
        .split_ascii_whitespace()
        .map(str::to_owned)
        .collect())
}

fn apply_wireguard_dns(
    applier: &dyn WireGuardDnsApplier,
    interface: &str,
    snapshot: &WireGuardDnsSnapshot,
) -> Result<()> {
    if snapshot.resolvers.is_empty() && snapshot.domains.is_empty() {
        applier.revert(interface)
    } else {
        applier.apply(interface, snapshot)
    }
}

fn restore_wireguard_dns(
    applier: &dyn WireGuardDnsApplier,
    interface: &str,
    snapshot: Option<&WireGuardDnsSnapshot>,
) -> Result<()> {
    if let Some(snapshot) = snapshot {
        if snapshot.resolvers.is_empty() && snapshot.domains.is_empty() {
            applier.revert(interface)
        } else {
            applier.apply(interface, snapshot)
        }
    } else {
        applier.revert(interface)
    }
}

fn remove_wireguard_interface_with_dns(
    interface: &str,
    dns_applier: &dyn WireGuardDnsApplier,
    remove_interface: impl FnOnce(&str) -> Result<()>,
) -> Result<()> {
    let previous_dns = dns_applier.snapshot(interface)?;
    dns_applier.revert(interface)?;
    if let Err(error) = remove_interface(interface) {
        return match restore_wireguard_dns(dns_applier, interface, previous_dns.as_ref()) {
            Ok(()) => Err(error),
            Err(rollback) => Err(error.context(format!(
                "WireGuard interface removal failed and per-link DNS rollback also failed: {rollback:#}"
            ))),
        };
    }
    Ok(())
}

fn wireguard_command_output(command: &mut Command, action: &str) -> Result<Vec<u8>> {
    let output = command
        .output()
        .with_context(|| format!("run WireGuard {action}"))?;
    if !output.status.success() {
        bail!("WireGuard {action} failed")
    }
    if output.stdout.len() > 256 * 1024 {
        bail!("WireGuard {action} returned too much output")
    }
    Ok(output.stdout)
}

fn owned_wireguard_snapshot(
    name: &str,
    dns_applier: &dyn WireGuardDnsApplier,
) -> Result<WireGuardRuntimeSnapshot> {
    let configuration = wireguard_command_output(
        system_command("/usr/bin/wg").args(["showconf", name]),
        "configuration snapshot",
    )?;
    let addresses = wireguard_command_output(
        system_command("/usr/sbin/ip").args(["-o", "address", "show", "dev", name]),
        "address snapshot",
    )?;
    let routes = wireguard_command_output(
        system_command("/usr/sbin/ip").args(["-o", "route", "show", "dev", name]),
        "route snapshot",
    )?;
    let link = wireguard_command_output(
        system_command("/usr/sbin/ip").args(["link", "show", "dev", name]),
        "link-state snapshot",
    )?;

    let addresses = String::from_utf8(addresses)
        .context("WireGuard address snapshot is not UTF-8")?
        .lines()
        .filter_map(|line| {
            let mut fields = line.split_ascii_whitespace();
            while let Some(field) = fields.next() {
                if matches!(field, "inet" | "inet6") {
                    return fields.next().map(str::to_owned);
                }
            }
            None
        })
        .collect();
    // HomeKhelper only creates CIDR routes from validated peer allowed-IPs.  Do not attempt to
    // replay policy-routing attributes or a default route from an older/manual configuration.
    let routes = String::from_utf8(routes)
        .context("WireGuard route snapshot is not UTF-8")?
        .lines()
        .filter_map(|line| line.split_ascii_whitespace().next())
        .filter_map(normalise_wireguard_route)
        .collect();
    let link = String::from_utf8(link).context("WireGuard link-state snapshot is not UTF-8")?;
    let was_up = link.contains('<') && link.contains("UP");
    Ok(WireGuardRuntimeSnapshot {
        configuration,
        addresses,
        routes,
        was_up,
        dns: dns_applier.snapshot(name)?,
    })
}

fn valid_wireguard_cidr(value: &str) -> bool {
    let Some((address, prefix)) = value.split_once('/') else {
        return false;
    };
    let Ok(prefix) = prefix.parse::<u8>() else {
        return false;
    };
    match address.parse::<std::net::IpAddr>() {
        Ok(std::net::IpAddr::V4(_)) => prefix <= 32,
        Ok(std::net::IpAddr::V6(_)) => prefix <= 128,
        Err(_) => false,
    }
}

/// `ip route show dev` shortens host routes to a bare address (for example `10.44.0.2`).
/// Convert that presentation back to a CIDR before rollback so the route is not silently lost.
fn normalise_wireguard_route(value: &str) -> Option<String> {
    if valid_wireguard_cidr(value) {
        return Some(value.to_owned());
    }
    match value.parse::<std::net::IpAddr>() {
        Ok(std::net::IpAddr::V4(_)) => Some(format!("{value}/32")),
        Ok(std::net::IpAddr::V6(_)) => Some(format!("{value}/128")),
        Err(_) => None,
    }
}

fn set_wireguard_configuration(name: &str, configuration: &[u8], action: &str) -> Result<()> {
    let mut command = system_command("/usr/bin/wg");
    command.args(["setconf", name, "/dev/stdin"]);
    command.stdin(Stdio::piped());
    let mut child = command
        .spawn()
        .with_context(|| format!("start WireGuard {action}"))?;
    child
        .stdin
        .take()
        .context("open WireGuard configuration input")?
        .write_all(configuration)
        .with_context(|| format!("write WireGuard {action}"))?;
    if !child.wait()?.success() {
        bail!("WireGuard {action} failed")
    }
    Ok(())
}

fn flush_wireguard_network(name: &str) -> Result<()> {
    run_wireguard_status(
        system_command("/usr/sbin/ip").args(["address", "flush", "dev", name, "scope", "global"]),
        "address replacement",
    )?;
    run_wireguard_status(
        system_command("/usr/sbin/ip").args(["route", "flush", "dev", name]),
        "route replacement",
    )
}

fn configure_wireguard_network(
    name: &str,
    addresses: &[String],
    routes: impl Iterator<Item = String>,
    up: bool,
    replace_routes: bool,
) -> Result<()> {
    for address in addresses {
        run_wireguard_status(
            system_command("/usr/sbin/ip").args(["address", "add", address, "dev", name]),
            "address configuration",
        )?;
    }
    for route in routes {
        run_wireguard_status(
            system_command("/usr/sbin/ip").args([
                "route",
                if replace_routes { "replace" } else { "add" },
                &route,
                "dev",
                name,
            ]),
            "route configuration",
        )?;
    }
    run_wireguard_status(
        system_command("/usr/sbin/ip").args([
            "link",
            "set",
            if up { "up" } else { "down" },
            "dev",
            name,
        ]),
        "interface activation",
    )
}

fn restore_wireguard_snapshot(
    name: &str,
    snapshot: &WireGuardRuntimeSnapshot,
    dns_applier: &dyn WireGuardDnsApplier,
) -> Result<()> {
    set_wireguard_configuration(name, &snapshot.configuration, "configuration rollback")?;
    flush_wireguard_network(name)?;
    configure_wireguard_network(
        name,
        &snapshot.addresses,
        snapshot.routes.clone().into_iter(),
        snapshot.was_up,
        true,
    )?;
    restore_wireguard_dns(dns_applier, name, snapshot.dns.as_ref())
}

/// Update an interface only when it was created by this helper. The old private key is kept only
/// in an in-memory `wg showconf` snapshot and is restored if any replacement step fails.
fn update_owned_wireguard_interface(
    interface: &WireGuardInterfaceApply,
    dns_applier: &dyn WireGuardDnsApplier,
) -> Result<()> {
    let snapshot = owned_wireguard_snapshot(&interface.name, dns_applier)?;
    let new_configuration = wireguard_config(interface);
    let new_routes = interface
        .peers
        .iter()
        .flat_map(|peer| peer.allowed_ips.iter().cloned())
        .collect::<Vec<_>>();
    apply_with_rollback(
        || {
            set_wireguard_configuration(
                &interface.name,
                new_configuration.as_bytes(),
                "configuration replacement",
            )?;
            flush_wireguard_network(&interface.name)?;
            configure_wireguard_network(
                &interface.name,
                &interface.addresses,
                new_routes.into_iter(),
                true,
                false,
            )?;
            apply_wireguard_dns(
                dns_applier,
                &interface.name,
                &WireGuardDnsSnapshot {
                    resolvers: interface.dns_resolvers.clone(),
                    domains: interface.dns_domains.clone(),
                },
            )
        },
        || restore_wireguard_snapshot(&interface.name, &snapshot, dns_applier),
        "WireGuard rollback also failed",
    )
}

fn apply_with_rollback(
    apply: impl FnOnce() -> Result<()>,
    rollback: impl FnOnce() -> Result<()>,
    rollback_context: &str,
) -> Result<()> {
    match apply() {
        Ok(()) => Ok(()),
        Err(error) => match rollback() {
            Ok(()) => Err(error),
            Err(rollback) => Err(error.context(format!("{rollback_context}: {rollback:#}"))),
        },
    }
}

fn openvpn_server_config(server: &OpenVpnServerApply, directory: &Path) -> Result<String> {
    // OpenVPN's `server` directive takes a network address and a dotted netmask, not CIDR
    // notation. Keep the public typed protocol in CIDR form, then perform this fixed rendering
    // in the privileged helper after its independent validation.
    let network = server
        .network
        .parse::<ipnet::IpNet>()
        .context("parse validated OpenVPN network")?;
    let ipnet::IpNet::V4(network) = network else {
        bail!("OpenVPN server network must be IPv4")
    };
    let prefix = directory.join(&server.id);
    Ok(format!(
        "proto udp\nlocal {}\nport {}\ndev tun\ntopology subnet\nserver {} {}\ndh none\nca {}\ncert {}\nkey {}\npersist-key\npersist-tun\n",
        server.bind_address,
        server.port,
        network.network(),
        network.netmask(),
        prefix.join("ca.crt").display(),
        prefix.join("server.crt").display(),
        prefix.join("server.key").display(),
    ))
}

/// Store transient root-only OpenVPN inputs, then hand them to an administrator-provisioned
/// template unit. OpenVPN's `--test-crypto` only supports static-key configurations and rejects
/// valid TLS server plans, so the controlled systemd restart is the authoritative validation.
/// The old directory is retained until that service is up and is restored if it fails.
fn apply_openvpn_runtime(
    id: &str,
    config: String,
    ca_certificate: &str,
    certificate: &str,
    private_key: &str,
    runtime: &Path,
    unit: &str,
) -> Result<()> {
    ensure_private_openvpn_directory(runtime)?;
    apply_openvpn_runtime_with(
        OpenVpnRuntimeApply {
            id,
            config,
            ca_certificate,
            certificate,
            private_key,
            runtime,
            unit,
        },
        restart_openvpn_service,
    )
}

struct OpenVpnRuntimeApply<'a> {
    id: &'a str,
    config: String,
    ca_certificate: &'a str,
    certificate: &'a str,
    private_key: &'a str,
    runtime: &'a Path,
    unit: &'a str,
}

fn apply_openvpn_runtime_with(
    apply: OpenVpnRuntimeApply<'_>,
    mut restart: impl FnMut(&str) -> Result<()>,
) -> Result<()> {
    let OpenVpnRuntimeApply {
        id,
        config,
        ca_certificate,
        certificate,
        private_key,
        runtime,
        unit,
    } = apply;
    let live = runtime.join(id);
    let staged = runtime.join(format!(".{id}-{}.new", std::process::id()));
    let backup = runtime.join(format!(".{id}-{}.old", std::process::id()));
    if staged.exists() || backup.exists() {
        bail!("OpenVPN staging path already exists")
    }
    let had_previous_runtime = live.exists();
    fs::create_dir(&staged).context("create OpenVPN staging directory")?;
    fs::set_permissions(&staged, fs::Permissions::from_mode(0o700))?;
    let write = |name: &str, value: &[u8]| -> Result<()> {
        let path = staged.join(name);
        let mut file = OpenOptions::new()
            .write(true)
            .create_new(true)
            .mode(0o600)
            .open(&path)?;
        file.write_all(value)?;
        file.sync_all()?;
        Ok(())
    };
    let result = (|| {
        write("ca.crt", ca_certificate.as_bytes())?;
        write("server.crt", certificate.as_bytes())?;
        write("server.key", private_key.as_bytes())?;
        write("server.conf", config.as_bytes())?;
        if live.exists() {
            fs::rename(&live, &backup).context("backup active OpenVPN runtime")?;
        }
        fs::rename(&staged, &live).context("activate OpenVPN runtime")?;
        restart(unit)?;
        if backup.exists() {
            fs::remove_dir_all(&backup).context("remove OpenVPN runtime backup")?;
        }
        Ok(())
    })();
    if let Err(error) = result {
        let rollback = if backup.exists() {
            let failed = runtime.join(format!(".{id}-{}.failed", std::process::id()));
            restore_openvpn_runtime_files(&live, &backup, &failed).and_then(|displaced| {
                let restart = restart(unit);
                let cleanup = if displaced {
                    fs::remove_dir_all(&failed).context("remove failed OpenVPN runtime")
                } else {
                    Ok(())
                };
                match (restart, cleanup) {
                    (Ok(()), Ok(())) => Ok(()),
                    (Err(restart), Ok(())) => Err(restart),
                    (Ok(()), Err(cleanup)) => Err(cleanup),
                    (Err(restart), Err(cleanup)) => Err(restart.context(format!(
                        "OpenVPN failed-runtime cleanup also failed: {cleanup:#}"
                    ))),
                }
            })
        } else if !had_previous_runtime && live.exists() {
            let status = system_command("/usr/bin/systemctl")
                .args(["stop", unit])
                .status()
                .context("stop failed first OpenVPN activation");
            match status {
                Ok(status) if status.success() => {
                    fs::remove_dir_all(&live).context("remove failed OpenVPN runtime")
                }
                Ok(_) => Err(anyhow::anyhow!(
                    "failed first OpenVPN activation could not be stopped"
                )),
                Err(error) => Err(error),
            }
        } else if live.exists() {
            // The old live directory is still in place if the rename to backup did not happen.
            Ok(())
        } else {
            Ok(())
        };
        let staging_cleanup = if staged.exists() {
            fs::remove_dir_all(&staged).context("remove failed OpenVPN staging directory")
        } else {
            Ok(())
        };
        return match (rollback, staging_cleanup) {
            (Ok(()), Ok(())) => Err(error),
            (Err(rollback), Ok(())) => Err(error.context(format!(
                "OpenVPN rollback also failed: {rollback:#}"
            ))),
            (Ok(()), Err(cleanup)) => Err(error.context(format!(
                "OpenVPN staging cleanup also failed: {cleanup:#}"
            ))),
            (Err(rollback), Err(cleanup)) => Err(error.context(format!(
                "OpenVPN rollback also failed: {rollback:#}; staging cleanup also failed: {cleanup:#}"
            ))),
        };
    }
    Ok(())
}

/// Restore the prior helper-owned runtime even when activation failed after the old directory
/// was moved aside but before the staged replacement became the live directory.
fn restore_openvpn_runtime_files(live: &Path, backup: &Path, failed: &Path) -> Result<bool> {
    if !backup.is_dir() {
        bail!("OpenVPN backup runtime is unavailable for rollback")
    }
    if failed.exists() {
        bail!("OpenVPN failed-runtime rollback path already exists")
    }
    let displaced = live.exists();
    if displaced {
        fs::rename(live, failed).context("move failed OpenVPN runtime aside")?;
    }
    if let Err(error) = fs::rename(backup, live) {
        if displaced && let Err(restore_error) = fs::rename(failed, live) {
            return Err(error).context(format!(
                "restore prior OpenVPN runtime failed; recovery of displaced runtime also failed: {restore_error}"
            ));
        }
        return Err(error).context("restore previous OpenVPN runtime directory");
    }
    Ok(displaced)
}

/// `systemctl restart` succeeds once a `Type=simple` process has been spawned, even when
/// OpenVPN exits moments later after parsing a bad credential. Wait briefly, then query the unit
/// state so a malformed replacement triggers the runtime-directory rollback instead of replacing
/// an otherwise healthy VPN with a failed service.
fn restart_openvpn_service(unit: &str) -> Result<()> {
    let status = system_command("/usr/bin/systemctl")
        .args(["restart", unit])
        .status()
        .context("restart OpenVPN service")?;
    if !status.success() {
        bail!("OpenVPN service restart failed")
    }
    std::thread::sleep(std::time::Duration::from_millis(300));
    let status = system_command("/usr/bin/systemctl")
        .args(["is-active", "--quiet", unit])
        .status()
        .context("check OpenVPN service health")?;
    if !status.success() {
        bail!("OpenVPN service did not remain active after restart")
    }
    Ok(())
}

fn apply_openvpn_server(server: &OpenVpnServerApply, runtime: &Path) -> Result<()> {
    apply_openvpn_runtime(
        &server.id,
        openvpn_server_config(server, runtime)?,
        &server.ca_certificate,
        &server.certificate,
        &server.private_key,
        runtime,
        &format!("homekhelper-openvpn@{}.service", server.id),
    )
}

fn openvpn_client_device_name(id: &str) -> String {
    // Stable 48-bit FNV-1a suffix, prefixed with `hk`; the resulting Linux interface name is
    // always 14 characters and deterministic across daemon restarts/builds.
    let hash = id.bytes().fold(0xcbf29ce484222325u64, |hash, byte| {
        (hash ^ u64::from(byte)).wrapping_mul(0x100000001b3)
    });
    format!("hk{:012x}", hash & 0x0000_ffff_ffff_ffff)
}

fn openvpn_client_config(client: &OpenVpnClientApply, directory: &Path) -> String {
    let prefix = directory.join(&client.id);
    format!(
        "client\nnobind\nproto udp\nremote {} {}\ndev {}\nca {}\ncert {}\nkey {}\npersist-key\npersist-tun\n",
        client.remote_host,
        client.remote_port,
        openvpn_client_device_name(&client.id),
        prefix.join("ca.crt").display(),
        prefix.join("server.crt").display(),
        prefix.join("server.key").display(),
    )
}

fn apply_openvpn_client(client: &OpenVpnClientApply, runtime: &Path) -> Result<()> {
    ensure_private_openvpn_directory(runtime)?;
    let client_runtime = runtime.join("clients");
    ensure_openvpn_client_device_name_is_unique(&client_runtime, &client.id)?;
    apply_openvpn_runtime(
        &client.id,
        openvpn_client_config(client, &client_runtime),
        &client.ca_certificate,
        &client.certificate,
        &client.private_key,
        &client_runtime,
        &format!("homekhelper-openvpn-client@{}.service", client.id),
    )
}

fn ensure_private_openvpn_directory(directory: &Path) -> Result<()> {
    fs::create_dir_all(directory).context("create HomeKhelper OpenVPN runtime directory")?;
    let metadata =
        fs::symlink_metadata(directory).context("inspect HomeKhelper OpenVPN runtime directory")?;
    if metadata.file_type().is_symlink() || !metadata.is_dir() || metadata.uid() != 0 {
        bail!("HomeKhelper OpenVPN runtime directory is not a root-owned directory")
    }
    fs::set_permissions(directory, fs::Permissions::from_mode(0o700))
        .context("restrict HomeKhelper OpenVPN runtime directory")?;
    ensure_root_owned_directory(directory, 0o700)
}

fn ensure_openvpn_client_device_name_is_unique(runtime: &Path, id: &str) -> Result<()> {
    if !valid_openvpn_client_id(id) {
        bail!("OpenVPN client id is invalid")
    }
    if !runtime.exists() {
        return Ok(());
    }
    for entry in fs::read_dir(runtime).context("inspect managed OpenVPN clients")? {
        let entry = entry?;
        let other_id = entry.file_name();
        let Some(other_id) = other_id.to_str() else {
            bail!("managed OpenVPN client id is not UTF-8")
        };
        if other_id != id
            && valid_openvpn_client_id(other_id)
            && openvpn_client_device_name(other_id) == openvpn_client_device_name(id)
        {
            bail!("OpenVPN client tunnel interface name collides with another managed client")
        }
    }
    Ok(())
}

fn validate_owned_openvpn_client_runtime(id: &str, runtime: &Path) -> Result<String> {
    if !valid_openvpn_client_id(id) {
        bail!("OpenVPN client id is invalid")
    }
    let clients = runtime.join("clients");
    let client_directory = clients.join(id);
    for directory in [runtime, &clients, &client_directory] {
        let metadata = fs::symlink_metadata(directory).with_context(|| {
            format!(
                "inspect HomeKhelper OpenVPN directory {}",
                directory.display()
            )
        })?;
        if metadata.file_type().is_symlink()
            || !metadata.is_dir()
            || metadata.uid() != 0
            || metadata.mode() & 0o777 != 0o700
        {
            bail!("OpenVPN client runtime directory is not root-owned and private")
        }
    }
    let config = client_directory.join("server.conf");
    let metadata =
        fs::symlink_metadata(&config).context("inspect managed OpenVPN client config")?;
    if metadata.file_type().is_symlink()
        || !metadata.is_file()
        || metadata.uid() != 0
        || metadata.mode() & 0o777 != 0o600
        || metadata.len() > 64 * 1024
    {
        bail!("OpenVPN client config is not a root-owned private regular file")
    }
    let contents = fs::read_to_string(config).context("read managed OpenVPN client config")?;
    let expected = format!("dev {}\n", openvpn_client_device_name(id));
    if !contents.lines().any(|line| line == expected.trim_end()) {
        bail!("OpenVPN client config does not declare its HomeKhelper tunnel interface")
    }
    Ok(openvpn_client_device_name(id))
}

fn valid_openvpn_client_id(value: &str) -> bool {
    !value.is_empty()
        && value.len() <= 63
        && value
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || byte == b'-')
}

fn apply_openvpn_client_dns(request: &OpenVpnClientDnsApply, runtime: &Path) -> Result<()> {
    let interface = validate_owned_openvpn_client_runtime(&request.id, runtime)?;
    if !wireguard_interface_exists(&interface)? {
        bail!("OpenVPN client tunnel link is not active; split DNS was not applied")
    }
    let dns = ResolvectlWireGuardDnsApplier;
    let previous = dns.snapshot(&interface)?.unwrap_or_default();
    let desired = WireGuardDnsSnapshot {
        resolvers: request.resolvers.clone(),
        domains: request.domains.clone(),
    };
    if let Err(error) = dns.apply(&interface, &desired) {
        let rollback = if previous.resolvers.is_empty() && previous.domains.is_empty() {
            dns.revert(&interface)
        } else {
            dns.apply(&interface, &previous)
        };
        return match rollback {
            Ok(()) => Err(error).context("OpenVPN split-DNS apply failed and previous link DNS was restored"),
            Err(rollback_error) => Err(error).context(format!(
                "OpenVPN split-DNS apply failed; restoring previous link DNS also failed: {rollback_error:#}"
            )),
        };
    }
    Ok(())
}

fn clear_openvpn_client_dns(id: &str, runtime: &Path) -> Result<()> {
    let interface = validate_owned_openvpn_client_runtime(id, runtime)?;
    if !wireguard_interface_exists(&interface)? {
        return Ok(());
    }
    ResolvectlWireGuardDnsApplier.revert(&interface)
}

fn remove_openvpn_runtime(
    ids: &[String],
    runtime_directory: &Path,
    unit_prefix: &str,
) -> Result<()> {
    remove_openvpn_runtime_with(ids, runtime_directory, unit_prefix, |unit| {
        let status = system_command("/usr/bin/systemctl")
            .args(["stop", unit])
            .status()
            .context("stop OpenVPN service")?;
        if !status.success() {
            bail!("OpenVPN service stop failed")
        }
        Ok(())
    })
}

fn remove_openvpn_runtime_with(
    ids: &[String],
    runtime_directory: &Path,
    unit_prefix: &str,
    mut stop: impl FnMut(&str) -> Result<()>,
) -> Result<()> {
    for id in ids {
        if id.is_empty()
            || id.len() > 64
            || !id
                .bytes()
                .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'_' | b'-'))
        {
            bail!("OpenVPN runtime id is invalid")
        }
        let live = runtime_directory.join(id);
        if !live.is_dir() {
            bail!("OpenVPN runtime is not owned by the privileged helper")
        }
        stop(&format!("{unit_prefix}@{id}.service"))?;
        fs::remove_dir_all(&live).context("remove OpenVPN runtime material")?;
    }
    Ok(())
}

const EXTERNAL_FIREWALL_COMMENT_PREFIX: &str = "homekhelper-managed-exposure:";

fn external_firewall_rule_args(binding: &ExternalFirewallBinding) -> Vec<String> {
    vec![
        "-d".into(),
        binding.address.to_string(),
        "-p".into(),
        "tcp".into(),
        "-m".into(),
        "tcp".into(),
        "--dport".into(),
        binding.port.to_string(),
        "-m".into(),
        "comment".into(),
        "--comment".into(),
        format!("{EXTERNAL_FIREWALL_COMMENT_PREFIX}{}", binding.exposure_id),
        "-m".into(),
        "conntrack".into(),
        "--ctstate".into(),
        "NEW,ESTABLISHED".into(),
        "-j".into(),
        "ACCEPT".into(),
    ]
}

fn firewall_program(binding: &ExternalFirewallBinding) -> &'static str {
    if binding.address.is_ipv4() {
        "/usr/sbin/iptables"
    } else {
        "/usr/sbin/ip6tables"
    }
}

fn firewall_save_program(ipv4: bool) -> &'static str {
    if ipv4 {
        "/usr/sbin/iptables-save"
    } else {
        "/usr/sbin/ip6tables-save"
    }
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

fn parse_local_global_ipv6_addresses(
    value: &serde_json::Value,
) -> Result<BTreeSet<std::net::Ipv6Addr>> {
    let interfaces = value
        .as_array()
        .context("Linux IPv6 address inventory is not an array")?;
    let mut addresses = BTreeSet::new();
    for interface in interfaces {
        let Some(addresses_for_interface) = interface
            .get("addr_info")
            .and_then(|value| value.as_array())
        else {
            continue;
        };
        for entry in addresses_for_interface {
            if entry.get("family").and_then(|value| value.as_str()) != Some("inet6")
                || entry.get("scope").and_then(|value| value.as_str()) != Some("global")
            {
                continue;
            }
            let Some(local) = entry.get("local").and_then(|value| value.as_str()) else {
                continue;
            };
            let address = local.parse::<std::net::Ipv6Addr>()?;
            if !is_global_unicast_ipv6(address) {
                continue;
            }
            let flags = entry
                .get("flags")
                .and_then(|value| value.as_array())
                .into_iter()
                .flatten()
                .filter_map(serde_json::Value::as_str)
                .collect::<BTreeSet<_>>();
            if flags.iter().any(|flag| {
                matches!(
                    *flag,
                    "temporary"
                        | "tentative"
                        | "deprecated"
                        | "dadfailed"
                        | "dynamic"
                        | "mngtmpaddr"
                )
            }) {
                continue;
            }
            addresses.insert(address);
        }
    }
    Ok(addresses)
}

fn validate_global_ipv6_bindings_are_local(bindings: &[ExternalFirewallBinding]) -> Result<()> {
    let requested = bindings
        .iter()
        .filter_map(|binding| match binding.address {
            std::net::IpAddr::V6(address) if is_global_unicast_ipv6(address) => Some(address),
            _ => None,
        })
        .collect::<BTreeSet<_>>();
    if requested.is_empty() {
        return Ok(());
    }
    let output = system_command("/usr/sbin/ip")
        .args(["-j", "-6", "address", "show"])
        .output()
        .context("inspect host IPv6 addresses before firewall apply")?;
    if !output.status.success() {
        bail!("could not verify the host's IPv6 destination addresses")
    }
    let value: serde_json::Value =
        serde_json::from_slice(&output.stdout).context("decode host IPv6 address inventory")?;
    let local = parse_local_global_ipv6_addresses(&value)?;
    validate_global_ipv6_destinations(&requested, &local)
}

fn validate_global_ipv6_destinations(
    requested: &BTreeSet<std::net::Ipv6Addr>,
    local: &BTreeSet<std::net::Ipv6Addr>,
) -> Result<()> {
    for address in requested {
        if !local.contains(address) {
            bail!("global IPv6 firewall destination is not a stable address assigned to this host")
        }
    }
    Ok(())
}

fn owned_firewall_rules(program: &str, ipv4: bool) -> Result<Vec<ExternalFirewallBinding>> {
    let output = system_command(firewall_save_program(ipv4))
        .args(["-t", "filter"])
        .output()
        .context("read current Linux firewall filter rules")?;
    if !output.status.success() {
        bail!("could not read current Linux firewall rules")
    }
    let listing = String::from_utf8(output.stdout).context("firewall rule listing is not UTF-8")?;
    parse_owned_firewall_rules(program, &listing)
}

fn check_external_firewall_live(bindings: &[ExternalFirewallBinding]) -> Result<()> {
    homekhelper_privileged::validate_external_firewall_bindings(bindings)?;
    validate_global_ipv6_bindings_are_local(bindings)?;
    for program in [
        "/usr/sbin/iptables",
        "/usr/sbin/ip6tables",
        "/usr/sbin/iptables-save",
        "/usr/sbin/ip6tables-save",
    ] {
        if !Path::new(program).is_file() {
            bail!("configured Linux firewall frontend is unavailable: {program}")
        }
    }
    // Read both active address families and reject malformed or foreign-shaped marked rules
    // before the caller proceeds with DNS, proxy, NAT, or firewall mutations.
    owned_firewall_rules("/usr/sbin/iptables", true)?;
    owned_firewall_rules("/usr/sbin/ip6tables", false)?;
    Ok(())
}

fn nft_rule_prefix(binding: &ExternalFirewallBinding) -> String {
    let address = if binding.address.is_ipv4() {
        format!("ip daddr {}", binding.address)
    } else {
        format!("ip6 daddr {}", binding.address)
    };
    format!("{address} tcp dport 443")
}

fn nft_rule_command(binding: &ExternalFirewallBinding) -> String {
    format!(
        "{} ct state {{ established, new }} accept comment \"homekhelper-managed-exposure:{}\"",
        nft_rule_prefix(binding),
        binding.exposure_id
    )
}

#[cfg(test)]
fn nft_rule_listing(binding: &ExternalFirewallBinding) -> String {
    format!(
        "{} ct state established,new accept comment \"homekhelper-managed-exposure:{}\"",
        nft_rule_prefix(binding),
        binding.exposure_id
    )
}

fn parse_owned_nft_rules(listing: &str) -> Result<Vec<(ExternalFirewallBinding, u64)>> {
    let mut bindings = Vec::new();
    for line in listing
        .lines()
        .filter(|line| line.contains(EXTERNAL_FIREWALL_COMMENT_PREFIX))
    {
        let (rule, handle) = line
            .rsplit_once(" # handle ")
            .context("managed nftables rule has no handle")?;
        let handle = handle.parse::<u64>().context("managed nftables handle")?;
        let fields: Vec<_> = rule.split_whitespace().collect();
        if fields.len() != 12
            || !matches!(fields[0], "ip" | "ip6")
            || fields[1] != "daddr"
            || fields[3] != "tcp"
            || fields[4] != "dport"
            || fields[5] != "443"
            || fields[6] != "ct"
            || fields[7] != "state"
            || fields[8] != "established,new"
            || fields[9] != "accept"
            || fields[10] != "comment"
        {
            bail!("managed nftables rule has an unexpected shape; refusing to alter it")
        }
        let address: std::net::IpAddr = fields[2].parse().context("nftables destination")?;
        if (fields[0] == "ip") != address.is_ipv4() {
            bail!("managed nftables rule is in the wrong address family")
        }
        let marker = fields[11..].join(" ");
        let marker = marker
            .strip_prefix('"')
            .and_then(|value| value.strip_suffix('"'))
            .context("managed nftables marker has malformed quotes")?;
        let exposure_id = marker
            .strip_prefix(EXTERNAL_FIREWALL_COMMENT_PREFIX)
            .context("managed nftables marker is malformed")?;
        let binding = ExternalFirewallBinding {
            exposure_id: exposure_id.into(),
            address,
            port: 443,
        };
        homekhelper_privileged::validate_external_firewall_bindings(std::slice::from_ref(
            &binding,
        ))?;
        if bindings.iter().any(|(prior, _)| prior == &binding) {
            bail!("duplicate managed nftables rules require manual repair")
        }
        bindings.push((binding, handle));
    }
    if bindings.len() > 128 {
        bail!("managed nftables rule limit exceeded")
    }
    Ok(bindings)
}

fn render_nftables_reconcile_script(
    current: &[(ExternalFirewallBinding, u64)],
    desired: &[ExternalFirewallBinding],
) -> Result<String> {
    homekhelper_privileged::validate_external_firewall_bindings(desired)?;
    let mut script = String::new();
    for (_, handle) in current {
        script.push_str(&format!("delete rule inet filter input handle {handle}\n"));
    }
    for binding in desired {
        script.push_str(&format!(
            "insert rule inet filter input {}\n",
            nft_rule_command(binding)
        ));
    }
    Ok(script)
}

fn owned_nft_rules() -> Result<Vec<(ExternalFirewallBinding, u64)>> {
    let output = system_command("/usr/sbin/nft")
        .args(["-a", "list", "chain", "inet", "filter", "input"])
        .output()
        .context("read current nftables input chain")?;
    if !output.status.success() {
        bail!("could not read inet filter input chain from nftables")
    }
    let listing = String::from_utf8(output.stdout).context("nftables listing is not UTF-8")?;
    parse_owned_nft_rules(&listing)
}

fn check_external_nftables_live(bindings: &[ExternalFirewallBinding]) -> Result<()> {
    homekhelper_privileged::validate_external_firewall_bindings(bindings)?;
    validate_global_ipv6_bindings_are_local(bindings)?;
    if !Path::new("/usr/sbin/nft").is_file() {
        bail!("configured Linux nftables frontend is unavailable")
    }
    owned_nft_rules()?;
    Ok(())
}

fn apply_nftables_batch(script: &str) -> Result<()> {
    if script.is_empty() {
        return Ok(());
    }
    let mut child = system_command("/usr/sbin/nft")
        .args(["-f", "-"])
        .stdin(Stdio::piped())
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .spawn()
        .context("start fixed nftables batch")?;
    child
        .stdin
        .take()
        .context("open nftables batch input")?
        .write_all(script.as_bytes())
        .context("write nftables batch")?;
    let status = child.wait().context("wait for nftables batch")?;
    if !status.success() {
        bail!("nftables rejected the managed firewall transaction")
    }
    Ok(())
}

fn apply_external_nftables_live(bindings: &[ExternalFirewallBinding]) -> Result<()> {
    homekhelper_privileged::validate_external_firewall_bindings(bindings)?;
    validate_global_ipv6_bindings_are_local(bindings)?;
    let current = owned_nft_rules()?;
    let script = render_nftables_reconcile_script(&current, bindings)?;
    apply_nftables_batch(&script)
}

fn apply_external_nftables_rules(bindings: &[ExternalFirewallBinding]) -> Result<()> {
    reconcile_persisted_firewall_bindings(
        Path::new(EXTERNAL_NFTABLES_STATE_FILE),
        bindings,
        true,
        apply_external_nftables_live,
    )
}

/// Parse only rules carrying HomeKhelper's ownership marker. Kept pure so reconciliation shape
/// and fail-closed behavior can be tested without reading or changing the host firewall.
fn parse_owned_firewall_rules(
    program: &str,
    listing: &str,
) -> Result<Vec<ExternalFirewallBinding>> {
    let mut bindings = Vec::new();
    for line in listing
        .lines()
        .filter(|line| line.contains(EXTERNAL_FIREWALL_COMMENT_PREFIX))
    {
        let fields: Vec<_> = line.split_whitespace().collect();
        if fields.len() != 20
            || fields[0] != "-A"
            || fields[1] != "INPUT"
            || fields[2] != "-d"
            || fields[4] != "-p"
            || fields[5] != "tcp"
            || fields[6] != "-m"
            || fields[7] != "tcp"
            || fields[8] != "--dport"
            || fields[10] != "-m"
            || fields[11] != "comment"
            || fields[12] != "--comment"
            || fields[14] != "-m"
            || fields[15] != "conntrack"
            || fields[16] != "--ctstate"
            || fields[17] != "NEW,ESTABLISHED"
            || fields[18] != "-j"
            || fields[19] != "ACCEPT"
        {
            bail!("managed firewall rule has an unexpected shape; refusing to alter it")
        }
        let address_text = fields[3];
        let address_text = if let Some((address, prefix)) = address_text.split_once('/') {
            let ip: std::net::IpAddr = address.parse().context("managed firewall address")?;
            let expected_prefix = if ip.is_ipv4() { "32" } else { "128" };
            if prefix != expected_prefix {
                bail!("managed firewall destination is broader than one host address")
            }
            address
        } else {
            address_text
        };
        let address: std::net::IpAddr = address_text.parse().context("managed firewall address")?;
        let marker = fields[13];
        let marker = match (marker.strip_prefix('"'), marker.strip_suffix('"')) {
            (Some(without_opening_quote), Some(_)) => without_opening_quote
                .strip_suffix('"')
                .context("managed firewall marker has mismatched quotes")?,
            (None, None) if !marker.contains('"') => marker,
            _ => bail!("managed firewall marker has malformed quotes"),
        };
        let exposure_id = marker
            .strip_prefix(EXTERNAL_FIREWALL_COMMENT_PREFIX)
            .ok_or_else(|| anyhow::anyhow!("managed firewall marker is malformed"))?;
        let port = fields[9].parse().context("managed firewall port")?;
        let binding = ExternalFirewallBinding {
            exposure_id: exposure_id.into(),
            address,
            port,
        };
        homekhelper_privileged::validate_external_firewall_bindings(std::slice::from_ref(
            &binding,
        ))?;
        if firewall_program(&binding) != program {
            bail!("managed firewall rule is in the wrong address-family table")
        }
        if bindings.contains(&binding) {
            bail!("duplicate managed firewall rules require manual repair")
        }
        bindings.push(binding);
    }
    if bindings.len() > 128 {
        bail!("managed firewall rule limit exceeded")
    }
    Ok(bindings)
}

fn read_persisted_firewall_bindings(
    path: &Path,
    require_root_owner: bool,
) -> Result<Vec<ExternalFirewallBinding>> {
    let Some(mut file) = open_checked_state_file(path, require_root_owner)? else {
        return Ok(Vec::new());
    };
    let metadata = file.metadata()?;
    if metadata.len() > homekhelper_privileged::MAX_REQUEST_BYTES {
        bail!("persisted external firewall state exceeds its size limit")
    }
    let mut bytes = Vec::with_capacity(metadata.len() as usize);
    file.read_to_end(&mut bytes)
        .context("read persisted external firewall state")?;
    let bindings: Vec<ExternalFirewallBinding> =
        serde_json::from_slice(&bytes).context("decode persisted external firewall state")?;
    homekhelper_privileged::validate_external_firewall_bindings(&bindings)?;
    Ok(bindings)
}

fn write_persisted_firewall_bindings(
    path: &Path,
    bindings: &[ExternalFirewallBinding],
    require_root_owner: bool,
) -> Result<()> {
    homekhelper_privileged::validate_external_firewall_bindings(bindings)?;
    publish_privileged_state(path, &serde_json::to_vec(bindings)?, require_root_owner)
}

/// Persist and apply a complete managed set as one lifecycle operation. The durable intent is
/// written first so a crash during activation is repaired at the next helper startup. Failed
/// activation restores both the old state file and the old live set.
fn reconcile_persisted_firewall_bindings(
    path: &Path,
    desired: &[ExternalFirewallBinding],
    require_root_owner: bool,
    mut apply_live: impl FnMut(&[ExternalFirewallBinding]) -> Result<()>,
) -> Result<()> {
    homekhelper_privileged::validate_external_firewall_bindings(desired)?;
    let previous = read_persisted_firewall_bindings(path, require_root_owner)?;
    write_persisted_firewall_bindings(path, desired, require_root_owner)?;
    if let Err(error) = apply_live(desired) {
        let mut rollback_failures = Vec::new();
        if let Err(rollback) =
            write_persisted_firewall_bindings(path, &previous, require_root_owner)
        {
            rollback_failures.push(format!("restore persistent firewall state: {rollback:#}"));
        }
        if let Err(rollback) = apply_live(&previous) {
            rollback_failures.push(format!("restore live firewall rules: {rollback:#}"));
        }
        return if rollback_failures.is_empty() {
            Err(error).context("restore previous firewall state after failed apply")
        } else {
            Err(error).context(format!(
                "firewall apply failed and rollback also failed: {}",
                rollback_failures.join("; ")
            ))
        };
    }
    Ok(())
}

fn run_firewall_rule(program: &str, action: &str, binding: &ExternalFirewallBinding) -> Result<()> {
    let mut command = system_command(program);
    command.args([action, "INPUT"]);
    if action == "-I" {
        command.arg("1");
    }
    command.args(external_firewall_rule_args(binding));
    let output = command
        .output()
        .context("run fixed Linux firewall rule operation")?;
    if !output.status.success() {
        bail!("Linux firewall rule operation failed")
    }
    Ok(())
}

fn reconcile_firewall_rules(
    current: &[ExternalFirewallBinding],
    desired: &[ExternalFirewallBinding],
    mut remove: impl FnMut(&ExternalFirewallBinding) -> Result<()>,
    mut insert: impl FnMut(&ExternalFirewallBinding) -> Result<()>,
) -> Result<()> {
    let mut apply = || -> Result<()> {
        for binding in current {
            remove(binding)?;
        }
        for binding in desired.iter().rev() {
            insert(binding)?;
        }
        Ok(())
    };
    if let Err(error) = apply() {
        for binding in current.iter().chain(desired) {
            let _ = remove(binding);
        }
        return match current.iter().rev().try_for_each(&mut insert) {
            Ok(()) => Err(error).context("restore prior managed firewall rules"),
            Err(rollback) => Err(error).context(format!(
                "firewall apply failed and rollback also failed: {rollback:#}"
            )),
        };
    }
    Ok(())
}

fn replace_firewall_family(
    program: &str,
    current: &[ExternalFirewallBinding],
    desired: &[ExternalFirewallBinding],
) -> Result<()> {
    reconcile_firewall_rules(
        current,
        desired,
        |binding| run_firewall_rule(program, "-D", binding),
        |binding| run_firewall_rule(program, "-I", binding),
    )
}

fn apply_external_firewall_live(bindings: &[ExternalFirewallBinding]) -> Result<()> {
    homekhelper_privileged::validate_external_firewall_bindings(bindings)?;
    validate_global_ipv6_bindings_are_local(bindings)?;
    let ipv4: Vec<_> = bindings
        .iter()
        .filter(|binding| binding.address.is_ipv4())
        .cloned()
        .collect();
    let ipv6: Vec<_> = bindings
        .iter()
        .filter(|binding| binding.address.is_ipv6())
        .cloned()
        .collect();
    let old_ipv4 = owned_firewall_rules("/usr/sbin/iptables", true)?;
    let old_ipv6 = owned_firewall_rules("/usr/sbin/ip6tables", false)?;
    replace_firewall_family("/usr/sbin/iptables", &old_ipv4, &ipv4)?;
    if let Err(error) = replace_firewall_family("/usr/sbin/ip6tables", &old_ipv6, &ipv6) {
        return match replace_firewall_family("/usr/sbin/iptables", &ipv4, &old_ipv4) {
            Ok(()) => Err(error).context("restore prior IPv4 firewall rules after IPv6 failure"),
            Err(rollback) => Err(error).context(format!(
                "IPv6 firewall apply failed and IPv4 rollback also failed: {rollback:#}"
            )),
        };
    }
    Ok(())
}

fn apply_external_firewall_rules(bindings: &[ExternalFirewallBinding]) -> Result<()> {
    reconcile_persisted_firewall_bindings(
        Path::new(EXTERNAL_FIREWALL_STATE_FILE),
        bindings,
        true,
        apply_external_firewall_live,
    )
}

fn samba_account_exists_in_listing(
    command_succeeded: bool,
    output: &BoundedCapture,
    username: &str,
) -> Result<bool> {
    if !command_succeeded {
        bail!("Samba passdb listing failed")
    }
    if output.exceeded {
        bail!("Samba passdb listing exceeds its output limit")
    }
    Ok(output.bytes.split(|byte| *byte == b'\n').any(|line| {
        line.iter()
            .position(|byte| *byte == b':')
            .is_some_and(|separator| &line[..separator] == username.as_bytes())
    }))
}

/// Check every backing Unix identity before changing any Samba passdb entry. The privileged
/// protocol accepts bounded batches, so discovering a missing later user must not leave earlier
/// accounts half-provisioned.
/// Apply a privileged Samba account batch as one recoverable passdb operation. Unix identities
/// and existing passdb state are read before the first mutation; if a later account fails, every
/// already-applied account is compensated in reverse order. The current account's callback is
/// responsible for compensating its own partial apply.
fn apply_samba_accounts_transactionally(
    accounts: &[SambaAccountApply],
    mut unix_user_exists: impl FnMut(&str) -> Result<bool>,
    mut account_exists: impl FnMut(&str) -> Result<bool>,
    mut apply_account: impl FnMut(&SambaAccountApply, bool) -> Result<()>,
    mut rollback_account: impl FnMut(&SambaAccountApply, bool) -> Result<()>,
) -> Result<()> {
    for account in accounts {
        if !unix_user_exists(&account.username)? {
            bail!("local account {} does not exist", account.username)
        }
    }
    let existed = accounts
        .iter()
        .map(|account| account_exists(&account.username))
        .collect::<Result<Vec<_>>>()?;

    let mut applied = Vec::with_capacity(accounts.len());
    for (account, existed) in accounts.iter().zip(existed) {
        if let Err(apply_error) = apply_account(account, existed) {
            let mut rollback_errors = Vec::new();
            for (previous, previous_existed) in applied.into_iter().rev() {
                if let Err(error) = rollback_account(previous, previous_existed) {
                    rollback_errors.push(format!("{}: {error:#}", previous.username));
                }
            }
            if rollback_errors.is_empty() {
                return Err(apply_error)
                    .context("Samba account batch failed; prior passdb changes were restored");
            }
            bail!(
                "Samba account batch failed ({apply_error:#}); rollback also failed: {}",
                rollback_errors.join("; ")
            )
        }
        applied.push((account, existed));
    }
    Ok(())
}

fn set_samba_password(username: &str, password: &str, is_new: bool) -> Result<()> {
    let mut command = system_command("/usr/bin/smbpasswd");
    if is_new {
        command.args(["-a", "-s", username]);
    } else {
        command.args(["-s", username]);
    }
    let mut child = command
        .stdin(Stdio::piped())
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .spawn()
        .context("start Samba account password update")?;
    let Some(mut stdin) = child.stdin.take() else {
        let _ = wait_for_child_with_timeout(
            &mut child,
            Duration::ZERO,
            "clean up Samba password update without input",
        );
        bail!("open Samba password input")
    };
    let password_write = stdin
        .write_all(password.as_bytes())
        .and_then(|()| stdin.write_all(b"\n"))
        .and_then(|()| stdin.write_all(password.as_bytes()))
        .and_then(|()| stdin.write_all(b"\n"));
    drop(stdin);
    if let Err(error) = password_write {
        let _ = wait_for_child_with_timeout(
            &mut child,
            Duration::ZERO,
            "clean up Samba password update after input failure",
        );
        return Err(error).context("write Samba password input");
    }
    let status = wait_for_child_with_timeout(
        &mut child,
        SAMBA_ACCOUNT_COMMAND_TIMEOUT,
        "Samba account password update",
    )?;
    if !status.success() {
        bail!("Samba account password update failed")
    }
    Ok(())
}

fn set_samba_enabled_state(username: &str, enabled: bool) -> Result<()> {
    let action = if enabled { "-e" } else { "-d" };
    let mut child = system_command("/usr/bin/smbpasswd")
        .args([action, username])
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .spawn()
        .context("start Samba account state update")?;
    let status = wait_for_child_with_timeout(
        &mut child,
        SAMBA_ACCOUNT_COMMAND_TIMEOUT,
        "Samba account state update",
    )?;
    if !status.success() {
        bail!("Samba account enabled state update failed")
    }
    Ok(())
}

fn run_samba_command(command: &mut Command, operation: &str) -> Result<()> {
    let mut child = command
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .spawn()
        .with_context(|| format!("start {operation}"))?;
    let status = wait_for_child_with_timeout(&mut child, SAMBA_ACCOUNT_COMMAND_TIMEOUT, operation)?;
    if !status.success() {
        bail!("{operation} failed")
    }
    Ok(())
}

fn remove_samba_passdb_entry(username: &str) -> Result<()> {
    let mut child = system_command("/usr/bin/pdbedit")
        .args(["-x", username])
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .spawn()
        .context("start Samba passdb account removal")?;
    let status = wait_for_child_with_timeout(
        &mut child,
        SAMBA_ACCOUNT_COMMAND_TIMEOUT,
        "Samba passdb account removal",
    )?;
    if !status.success() {
        bail!("remove Samba passdb account failed")
    }
    Ok(())
}

/// Remove a newly created passdb entry only if it exists. `smbpasswd -a` can fail before it
/// creates anything, so asking `pdbedit -x` to remove a nonexistent account is not a successful
/// compensation. A listing error still fails closed instead of assuming the account is absent.
fn remove_new_samba_account_if_present(
    username: &str,
    mut account_exists: impl FnMut(&str) -> Result<bool>,
    mut remove_account: impl FnMut(&str) -> Result<()>,
) -> Result<bool> {
    if !account_exists(username)? {
        return Ok(false);
    }
    remove_account(username)?;
    Ok(true)
}

/// Apply one account's passdb state as a small transaction. Creating accounts is compensated by
/// removing a partial passdb entry. Rotations require the prior SecretStore password so a failed
/// service reload can restore the old credential without ever serializing it to disk.
fn apply_samba_account_with_compensation(
    account: &SambaAccountApply,
    existed: bool,
    mut set_password: impl FnMut(&str, bool) -> Result<()>,
    mut set_enabled: impl FnMut(bool) -> Result<()>,
    mut reload: impl FnMut() -> Result<()>,
    mut remove_new: impl FnMut() -> Result<bool>,
) -> Result<()> {
    if existed && account.previous_password.is_none() {
        bail!("rotating an existing Samba account requires its prior SecretStore credential")
    }
    if existed && account.previous_enabled.is_none() {
        bail!("rotating an existing Samba account requires its prior enabled state")
    }

    let apply = set_password(&account.password, !existed)
        .and_then(|()| set_enabled(account.enabled))
        .and_then(|()| reload());
    let Err(apply_error) = apply else {
        return Ok(());
    };

    let rollback = if existed {
        let old_password = account.previous_password.as_deref().unwrap_or_default();
        let old_enabled = account.previous_enabled.unwrap_or(true);
        set_password(old_password, false)
            .and_then(|()| set_enabled(old_enabled))
            .and_then(|()| reload())
    } else {
        remove_new().and_then(|removed| if removed { reload() } else { Ok(()) })
    };
    match rollback {
        Ok(()) => Err(apply_error).context("Samba account apply failed; previous passdb state restored"),
        Err(rollback_error) => Err(apply_error).context(format!(
            "Samba account apply failed and passdb/service compensation also failed: {rollback_error:#}"
        )),
    }
}

fn set_samba_account_enabled_with_compensation(
    previous_enabled: bool,
    enabled: bool,
    mut set_enabled: impl FnMut(bool) -> Result<()>,
    mut reload: impl FnMut() -> Result<()>,
) -> Result<()> {
    let apply = set_enabled(enabled).and_then(|()| reload());
    let Err(apply_error) = apply else {
        return Ok(());
    };
    match set_enabled(previous_enabled).and_then(|()| reload()) {
        Ok(()) => Err(apply_error).context("Samba service reload failed; previous account state restored"),
        Err(rollback_error) => Err(apply_error).context(format!(
            "Samba account state apply failed and service compensation also failed: {rollback_error:#}"
        )),
    }
}

impl SystemActions for LinuxActions {
    fn purge_managed_volumes(
        &self,
        runtime: &ContainerRuntime,
        request_id: uuid::Uuid,
        container: &str,
        volumes: &[ContainerVolume],
        confirmation: &str,
    ) -> Result<ManagedVolumePurgeReceipt> {
        purge_managed_volume_request(
            Path::new(MANAGED_VOLUME_PURGE_RECEIPTS_FILE),
            runtime,
            request_id,
            container,
            volumes,
            confirmation,
        )
    }

    fn acknowledge_managed_volume_purge(
        &self,
        request_id: uuid::Uuid,
        receipt_id: uuid::Uuid,
    ) -> Result<()> {
        acknowledge_managed_volume_purge_receipt(
            Path::new(MANAGED_VOLUME_PURGE_RECEIPTS_FILE),
            request_id,
            receipt_id,
        )
    }

    fn set_podman_runtime_enabled(&self, enabled: bool) -> Result<()> {
        if enabled && !Path::new("/usr/bin/podman").is_file() {
            bail!("Podman is not installed at the reviewed system path")
        }
        let mut pending = self
            .pending_podman_runtime_change
            .lock()
            .map_err(|_| anyhow!("Podman runtime transaction lock is unavailable"))?;
        if pending.is_some() {
            bail!("another Podman runtime transaction is still pending")
        }
        let change = with_podman_runtime_config_lock(|| {
            let change = homekhelper_privileged::podman_runtime::prepare_change(
                &mut LinuxPodmanRuntimeConfig,
                enabled,
            )?;
            Ok(change)
        })?;
        *pending = Some(change);
        Ok(())
    }

    fn restart_homekhelper_after_podman_runtime_change(&self) -> Result<()> {
        let change = self
            .pending_podman_runtime_change
            .lock()
            .map_err(|_| anyhow!("Podman runtime transaction lock is unavailable"))?
            .take()
            .context("no prepared Podman runtime transaction exists")?;
        with_podman_runtime_config_lock(|| {
            homekhelper_privileged::podman_runtime::finish_change(
                &mut LinuxPodmanRuntimeConfig,
                change,
            )
        })
    }

    fn inspect_system_packages(
        &self,
        package_sets: &[SystemPackageSet],
    ) -> Result<Vec<SystemPackageSetStatus>> {
        inspect_debian_system_packages(package_sets)
    }

    fn list_system_packages(
        &self,
        query: &str,
        offset: u32,
        limit: u16,
    ) -> Result<Vec<SystemPackageInfo>> {
        list_debian_system_packages(query, offset, limit)
    }

    fn apply_system_packages(
        &self,
        action: SystemPackageAction,
        package_sets: &[SystemPackageSet],
    ) -> Result<()> {
        apply_debian_system_packages(action, package_sets)
    }

    fn apply_system_package_names(
        &self,
        action: SystemPackageAction,
        operation_id: uuid::Uuid,
        packages: &[String],
    ) -> Result<()> {
        apply_debian_system_package_names(action, operation_id, packages)
    }

    fn encrypt_tpm_credential(&self, plaintext: &[u8]) -> Result<Vec<u8>> {
        if plaintext.len() > homekhelper_privileged::MAX_TPM_CREDENTIAL_BYTES {
            bail!("TPM plaintext exceeds its size limit")
        }
        systemd_creds_tpm(
            "encrypt",
            plaintext,
            homekhelper_privileged::MAX_TPM_CIPHERTEXT_BYTES,
        )
    }

    fn decrypt_tpm_credential(&self, ciphertext: &[u8]) -> Result<Vec<u8>> {
        if ciphertext.len() > homekhelper_privileged::MAX_TPM_CIPHERTEXT_BYTES {
            bail!("TPM ciphertext exceeds its size limit")
        }
        systemd_creds_tpm(
            "decrypt",
            ciphertext,
            homekhelper_privileged::MAX_TPM_CREDENTIAL_BYTES,
        )
    }

    #[cfg(target_os = "linux")]
    fn enable_luks_boot_unlock(&self, command: &LuksBootUnlockProvisionCommand) -> Result<()> {
        if !LUKS_BOOT_UNLOCK_SUPPORTED {
            bail!("LUKS boot unlock is only supported on Linux")
        }
        provision_luks_boot_unlock(command).map(|_| ())
    }

    #[cfg(target_os = "linux")]
    fn disable_luks_boot_unlock(&self, command: &LuksBootUnlockRevokeCommand) -> Result<()> {
        if !LUKS_BOOT_UNLOCK_SUPPORTED {
            bail!("LUKS boot unlock is only supported on Linux")
        }
        revoke_luks_boot_unlock(command)
    }

    fn apply_external_firewall(&self, bindings: &[ExternalFirewallBinding]) -> Result<()> {
        apply_external_firewall_rules(bindings)
    }

    fn check_external_firewall(&self, bindings: &[ExternalFirewallBinding]) -> Result<()> {
        check_external_firewall_live(bindings)
    }

    fn apply_external_nftables(&self, bindings: &[ExternalFirewallBinding]) -> Result<()> {
        apply_external_nftables_rules(bindings)
    }

    fn check_external_nftables(&self, bindings: &[ExternalFirewallBinding]) -> Result<()> {
        check_external_nftables_live(bindings)
    }

    fn validate_samba(&self, configuration: &Path) -> Result<()> {
        let mut command = system_command("testparm");
        command.args([
            "--suppress-prompt",
            configuration.to_str().context("Samba path")?,
        ]);
        run_samba_command(&mut command, "Samba configuration validation")
    }

    fn reload_samba(&self) -> Result<()> {
        let mut command = system_command("systemctl");
        command.args(["reload", "smb"]);
        run_samba_command(&mut command, "Samba reload")
    }

    fn apply_samba_accounts(&self, accounts: &[SambaAccountApply]) -> Result<()> {
        apply_samba_accounts_transactionally(
            accounts,
            |username| {
                let mut lookup = system_command("/usr/bin/getent")
                    .args(["passwd", username])
                    .stdout(Stdio::null())
                    .stderr(Stdio::null())
                    .spawn()
                    .context("start local account lookup for Samba provisioning")?;
                let status = wait_for_child_with_timeout(
                    &mut lookup,
                    SAMBA_ACCOUNT_COMMAND_TIMEOUT,
                    "local account lookup for Samba provisioning",
                )?;
                Ok(status.success())
            },
            |username| self.samba_account_exists(username),
            |account, existed| {
                apply_samba_account_with_compensation(
                    account,
                    existed,
                    |password, is_new| set_samba_password(&account.username, password, is_new),
                    |enabled| set_samba_enabled_state(&account.username, enabled),
                    || self.reload_samba(),
                    || {
                        remove_new_samba_account_if_present(
                            &account.username,
                            |username| self.samba_account_exists(username),
                            remove_samba_passdb_entry,
                        )
                    },
                )
            },
            |account, existed| {
                if existed {
                    let previous_password = account
                        .previous_password
                        .as_ref()
                        .context("Samba batch rollback lacks the previous password")?;
                    let previous_enabled = account
                        .previous_enabled
                        .context("Samba batch rollback lacks the previous enabled state")?;
                    let rollback = SambaAccountApply {
                        username: account.username.clone(),
                        password: previous_password.clone(),
                        previous_password: Some(account.password.clone()),
                        enabled: previous_enabled,
                        previous_enabled: Some(account.enabled),
                    };
                    apply_samba_account_with_compensation(
                        &rollback,
                        true,
                        |password, is_new| set_samba_password(&rollback.username, password, is_new),
                        |enabled| set_samba_enabled_state(&rollback.username, enabled),
                        || self.reload_samba(),
                        || Ok(false),
                    )
                } else {
                    let removed = remove_new_samba_account_if_present(
                        &account.username,
                        |username| self.samba_account_exists(username),
                        remove_samba_passdb_entry,
                    )?;
                    if removed { self.reload_samba() } else { Ok(()) }
                }
            },
        )
    }

    fn set_samba_account_enabled(
        &self,
        username: &str,
        previous_enabled: bool,
        enabled: bool,
    ) -> Result<()> {
        if !self.samba_account_exists(username)? {
            bail!("Samba account does not exist")
        }
        set_samba_account_enabled_with_compensation(
            previous_enabled,
            enabled,
            |state| set_samba_enabled_state(username, state),
            || self.reload_samba(),
        )
    }

    fn remove_samba_accounts(&self, usernames: &[String]) -> Result<()> {
        for username in usernames {
            // `pdbedit` mutates only Samba's password database. It must never delete the
            // corresponding Unix user, home directory, or files. Names were validated by the
            // helper protocol before reaching this method.
            if !self.samba_account_exists(username)? {
                continue;
            }
            let mut child = system_command("/usr/bin/pdbedit")
                .args(["-x", username])
                .stdout(Stdio::null())
                .stderr(Stdio::null())
                .spawn()
                .context("remove Samba passdb account")?;
            let status = wait_for_child_with_timeout(
                &mut child,
                SAMBA_ACCOUNT_COMMAND_TIMEOUT,
                "Samba passdb removal",
            )?;
            if !status.success() {
                bail!("Samba passdb removal failed for {username}")
            }
        }
        Ok(())
    }

    fn samba_account_exists(&self, username: &str) -> Result<bool> {
        let mut child = system_command("/usr/bin/pdbedit")
            .args(["-L"])
            .stdout(Stdio::piped())
            .stderr(Stdio::null())
            .spawn()
            .context("inspect Samba account")?;
        let stdout = child
            .stdout
            .take()
            .context("capture Samba account listing")?;
        let stdout_capture =
            std::thread::spawn(move || drain_bounded(stdout, SAMBA_ACCOUNT_LIST_OUTPUT_LIMIT));
        let status_result = wait_for_child_with_timeout(
            &mut child,
            SAMBA_ACCOUNT_COMMAND_TIMEOUT,
            "Samba passdb listing",
        );
        // The child is killed and reaped by the timeout path before its pipe reader is joined.
        // Always join so the bounded reader cannot outlive this request.
        let output_result = join_capture(stdout_capture, "Samba account listing");
        let status = status_result?;
        let output = output_result?;
        samba_account_exists_in_listing(status.success(), &output, username)
    }

    fn reload_nfs(&self) -> Result<()> {
        let status = system_command("exportfs").arg("-ra").status()?;
        if !status.success() {
            bail!("NFS export reload failed")
        }
        Ok(())
    }

    fn manage_webdav(&self, configuration: &Path) -> Result<()> {
        let action = if webdav_sidecar_should_run(configuration)? {
            "restart"
        } else {
            "stop"
        };
        let status = system_command("systemctl")
            .args([action, "homekhelper-webdav"])
            .status()?;
        if !status.success() {
            bail!("WebDAV sidecar {action} failed")
        }
        Ok(())
    }

    fn validate_caddy(&self, configuration: &Path) -> Result<()> {
        let status = system_command("caddy")
            .args([
                "validate",
                "--config",
                configuration.to_str().context("Caddy configuration path")?,
                "--adapter",
                "caddyfile",
            ])
            .status()?;
        if !status.success() {
            bail!("Caddy configuration validation failed")
        }
        Ok(())
    }

    fn reload_caddy(&self) -> Result<()> {
        let status = system_command("systemctl")
            .args(["reload", "caddy"])
            .status()?;
        if !status.success() {
            bail!("Caddy reload failed")
        }
        Ok(())
    }

    fn validate_traefik(&self, configuration: &Path) -> Result<()> {
        let status = system_command("traefik")
            .args(["check-config", "--configFile"])
            .arg(configuration)
            .status()
            .context("run Traefik configuration validation")?;
        if !status.success() {
            bail!("Traefik configuration validation failed")
        }
        Ok(())
    }

    fn reload_traefik(&self) -> Result<()> {
        let status = system_command("systemctl")
            .args(["reload", "traefik"])
            .status()?;
        if !status.success() {
            bail!("Traefik reload failed")
        }
        Ok(())
    }

    fn validate_dnsmasq(&self, configuration: &Path) -> Result<()> {
        let status = system_command("/usr/sbin/dnsmasq")
            .arg("--test")
            .arg(format!(
                "--conf-file={}",
                configuration
                    .to_str()
                    .context("dnsmasq configuration path")?
            ))
            .status()
            .context("run dnsmasq configuration validation")?;
        if !status.success() {
            bail!("dnsmasq configuration validation failed")
        }
        Ok(())
    }

    fn reload_dnsmasq(&self) -> Result<()> {
        let status = system_command("/usr/bin/systemctl")
            // dnsmasq SIGHUP refreshes hosts and resolver data but does not reliably reread
            // generated `conf-file` directives. A bounded service restart is therefore the
            // only honest apply boundary for this provider.
            .args(["restart", "dnsmasq.service"])
            .status()
            .context("reload dnsmasq")?;
        if !status.success() {
            bail!("dnsmasq reload failed")
        }
        Ok(())
    }

    fn validate_unbound(&self, configuration: &Path) -> Result<()> {
        let status = system_command("/usr/sbin/unbound-checkconf")
            .arg(configuration)
            .status()
            .context("run Unbound configuration validation")?;
        if !status.success() {
            bail!("Unbound configuration validation failed")
        }
        Ok(())
    }

    fn reload_unbound(&self) -> Result<()> {
        let status = system_command("/usr/bin/systemctl")
            // Generated includes are read at process startup on common Unbound packages. A
            // restart is therefore the narrow, honest transactional apply boundary.
            .args(["restart", "unbound.service"])
            .status()
            .context("reload Unbound")?;
        if !status.success() {
            bail!("Unbound reload failed")
        }
        Ok(())
    }

    fn apply_wireguard(&self, interfaces: &[WireGuardInterfaceApply]) -> Result<()> {
        let mut created: Vec<&str> = Vec::new();
        let dns_applier = ResolvectlWireGuardDnsApplier;
        for interface in interfaces {
            let owned = owned_wireguard_interfaces()?;
            let exists = wireguard_interface_exists(&interface.name)?;
            let result = if owned.contains(&interface.name) && exists {
                update_owned_wireguard_interface(interface, &dns_applier)
            } else {
                apply_new_wireguard_interface(interface, &dns_applier)
            };
            if let Err(error) = result {
                for name in created.iter().rev() {
                    let _ = dns_applier.revert(name);
                    let _ = delete_wireguard_interface(name);
                    let _ = forget_owned_wireguard_interfaces(&[(*name).to_owned()]);
                }
                return Err(error);
            }
            // An already-owned interface retains its ownership record. New interfaces are
            // recorded only after their complete configuration succeeds.
            if owned.contains(&interface.name) {
                continue;
            }
            if let Err(error) = record_owned_wireguard_interface(&interface.name) {
                let _ = dns_applier.revert(&interface.name);
                let _ = delete_wireguard_interface(&interface.name);
                for name in created.iter().rev() {
                    let _ = dns_applier.revert(name);
                    let _ = delete_wireguard_interface(name);
                    let _ = forget_owned_wireguard_interfaces(&[(*name).to_owned()]);
                }
                return Err(error);
            }
            created.push(interface.name.as_str());
        }
        Ok(())
    }

    fn remove_wireguard(&self, names: &[String]) -> Result<()> {
        let owned = owned_wireguard_interfaces()?;
        if names.iter().any(|name| !owned.contains(name)) {
            bail!("WireGuard interface is not owned by the privileged helper")
        }
        let dns_applier = ResolvectlWireGuardDnsApplier;
        for name in names {
            remove_wireguard_interface_with_dns(name, &dns_applier, delete_wireguard_interface)?;
        }
        forget_owned_wireguard_interfaces(names)
    }

    fn apply_openvpn(
        &self,
        servers: &[OpenVpnServerApply],
        runtime_directory: &Path,
    ) -> Result<()> {
        for server in servers {
            // Each server retains its prior runtime directory until its own restart completes.
            // Independently managed VPNs are not interrupted because another endpoint is bad.
            apply_openvpn_server(server, runtime_directory)?;
        }
        Ok(())
    }

    fn remove_openvpn(&self, ids: &[String], runtime_directory: &Path) -> Result<()> {
        remove_openvpn_runtime(ids, runtime_directory, "homekhelper-openvpn")
    }

    fn apply_openvpn_clients(
        &self,
        clients: &[OpenVpnClientApply],
        runtime_directory: &Path,
    ) -> Result<()> {
        for client in clients {
            apply_openvpn_client(client, runtime_directory)?;
        }
        Ok(())
    }

    fn remove_openvpn_clients(&self, ids: &[String], runtime_directory: &Path) -> Result<()> {
        for id in ids {
            clear_openvpn_client_dns(id, runtime_directory)?;
        }
        remove_openvpn_runtime(
            ids,
            &runtime_directory.join("clients"),
            "homekhelper-openvpn-client",
        )
    }

    fn apply_openvpn_client_dns(
        &self,
        request: &OpenVpnClientDnsApply,
        runtime_directory: &Path,
    ) -> Result<()> {
        apply_openvpn_client_dns(request, runtime_directory)
    }

    fn clear_openvpn_client_dns(&self, id: &str, runtime_directory: &Path) -> Result<()> {
        clear_openvpn_client_dns(id, runtime_directory)
    }

    fn apply_tailnet_dns(&self, settings: &TailnetDnsApply) -> Result<()> {
        let self_id = verify_tailnet_dns_link()?;
        apply_tailnet_dns_at(
            Path::new(TAILNET_DNS_STATE_FILE),
            true,
            &self_id,
            settings,
            &ResolvectlWireGuardDnsApplier,
        )
    }

    fn clear_tailnet_dns(&self) -> Result<()> {
        let self_id = verify_tailnet_dns_link()?;
        clear_tailnet_dns_at(
            Path::new(TAILNET_DNS_STATE_FILE),
            true,
            &self_id,
            &ResolvectlWireGuardDnsApplier,
        )
    }

    fn manage_container(&self, request: ContainerCommand<'_>) -> Result<String> {
        recover_pending_container_snapshot_quiescence()?;
        if !matches!(&request.action, ContainerAction::Create)
            && let (Some(workload_id), Some(runtime_name)) =
                (request.workload_id, request.runtime_name)
            && runtime_name != workload_id
        {
            let binary = binary_for_container_runtime(request.runtime);
            if container_runtime_has_id(binary, runtime_name)? {
                verify_container_runtime_workload_id(
                    binary,
                    request.runtime,
                    runtime_name,
                    workload_id,
                )?;
            }
        }
        let operation_locks = if matches!(
            &request.action,
            ContainerAction::Create
                | ContainerAction::Start
                | ContainerAction::Stop
                | ContainerAction::Restart
                | ContainerAction::Remove
                | ContainerAction::ImageRemove
                | ContainerAction::Rename
                | ContainerAction::NetworkCreate
                | ContainerAction::NetworkRemove
                | ContainerAction::PurgeManagedVolumes
                | ContainerAction::SetManagedVolumeCompression
                | ContainerAction::RecompressManagedVolume
        ) {
            let id = request
                .workload_id
                .context("container operation lock requires a container id")?;
            let mut ids = vec![id.to_owned()];
            if matches!(
                &request.action,
                ContainerAction::Create
                    | ContainerAction::PurgeManagedVolumes
                    | ContainerAction::SetManagedVolumeCompression
                    | ContainerAction::RecompressManagedVolume
            ) {
                ids.extend(
                    request
                        .volumes
                        .iter()
                        .filter_map(|volume| volume.shared_scope.clone()),
                );
            }
            if matches!(
                &request.action,
                ContainerAction::Start
                    | ContainerAction::Stop
                    | ContainerAction::Restart
                    | ContainerAction::Remove
                    | ContainerAction::Rename
            ) {
                let binary = match &request.runtime {
                    ContainerRuntime::Docker => "/usr/bin/docker",
                    ContainerRuntime::Podman => "/usr/bin/podman",
                };
                let runtime_name = request.runtime_name.unwrap_or(id);
                if container_runtime_has_id(binary, runtime_name)? {
                    let mounts =
                        container_runtime_inspect(binary, "{{json .Mounts}}", runtime_name)?;
                    ids.extend(managed_shared_scope_locks_from_mounts(&mounts)?);
                }
            }
            if matches!(&request.action, ContainerAction::Rename) {
                ids.push(
                    request
                        .new_id
                        .context("container rename operation lock requires a destination id")?
                        .to_owned(),
                );
            }
            let lock_ids = ids.iter().map(String::as_str).collect::<Vec<_>>();
            Some(managed_container_operation_locks(&lock_ids)?)
        } else {
            None
        };
        let _operation_locks = operation_locks;
        let ContainerCommand {
            runtime,
            action,
            workload_id: id,
            runtime_name,
            new_id,
            image,
            devices,
            ports,
            volumes,
            environment,
            seed_files,
            tmpfs_mounts,
            command: container_command,
            network,
            confirmation,
            expected_runtime_id,
            expected_runtime_state,
        } = request;
        let (binary, display_name) = match runtime {
            ContainerRuntime::Docker => ("/usr/bin/docker", "Docker"),
            ContainerRuntime::Podman => ("/usr/bin/podman", "Podman"),
        };
        let runtime_name = runtime_name.or(id);
        let resolved_runtime_id = if let Some(expected_runtime_id) = expected_runtime_id {
            let runtime_name =
                runtime_name.context("expected runtime identity requires a runtime name")?;
            let actual_runtime_id = container_runtime_full_id(binary, runtime, runtime_name)?;
            verify_container_runtime_identity(expected_runtime_id, &actual_runtime_id)?;
            Some(expected_runtime_id.to_ascii_lowercase())
        } else if matches!(
            action,
            ContainerAction::Start
                | ContainerAction::Stop
                | ContainerAction::Remove
                | ContainerAction::Rename
                | ContainerAction::NetworkConnect
                | ContainerAction::NetworkDisconnect
        ) {
            match runtime_name {
                Some(runtime_name) if container_runtime_has_id(binary, runtime_name)? => {
                    Some(container_runtime_full_id(binary, runtime, runtime_name)?)
                }
                _ => None,
            }
        } else {
            None
        };
        if let Some(expected_state) = expected_runtime_state {
            let id = runtime_name.context("expected runtime state requires a runtime name")?;
            let runtime_id = resolved_runtime_id
                .as_deref()
                .context("expected runtime state requires a resolved runtime identity")?;
            verify_expected_container_state(binary, runtime, id, runtime_id, expected_state)?;
        }
        let rollback_after_failure = matches!(action, ContainerAction::Create);
        let container_id_for_rollback = runtime_name.map(str::to_owned);
        let command_timeout = homekhelper_privileged::container_action_timeout(action);
        let mut newly_created_volumes = Vec::new();
        let result = (|| -> Result<String> {
            let mut command = system_command(binary);
            match action {
                ContainerAction::PurgeManagedVolumes => {
                    let id = id.expect("validated container id");
                    if container_runtime_has_id(binary, runtime_name.expect("runtime name"))? {
                        bail!("remove the container before purging its managed volumes")
                    }
                    purge_managed_container_volumes(id, volumes)?;
                    return Ok(String::new());
                }
                ContainerAction::SetManagedVolumeCompression => {
                    let id = id.expect("validated container id");
                    // A runtime can keep file handles and create new files while this policy is
                    // being changed. Requiring a removed workload makes this a deliberate
                    // prepare-before-recreate action rather than a racy live mutation.
                    if container_runtime_has_id(binary, runtime_name.expect("runtime name"))? {
                        bail!("remove the container before changing managed volume compression")
                    }
                    let volume = volumes.first().expect("validated single managed volume");
                    with_container_volume_registry_lock(|| {
                        set_managed_volume_compression(id, volume)
                    })?;
                    return Ok(String::new());
                }
                ContainerAction::RecompressManagedVolume => {
                    let id = id.expect("validated container id");
                    if container_runtime_has_id(binary, runtime_name.expect("runtime name"))? {
                        bail!("remove the container before recompressing its managed volume")
                    }
                    let volume = volumes.first().expect("validated single managed volume");
                    with_container_volume_registry_lock(|| recompress_managed_volume(id, volume))?;
                    return Ok(String::new());
                }
                ContainerAction::List => {
                    command.args(["ps", "--all", "--no-trunc", "--format", "{{json .}}"]);
                }
                ContainerAction::NetworkList => {
                    command.args(["network", "ls", "--format", "{{json .}}"]);
                }
                ContainerAction::ImageList => {
                    command.args([
                        "image",
                        "ls",
                        "--digests",
                        "--no-trunc",
                        "--format",
                        "{{json .}}",
                    ]);
                }
                ContainerAction::ImageRemove => {
                    let id = id.expect("validated image id");
                    let image_id = format!("sha256:{id}");
                    if confirmation.as_deref() != Some(format!("REMOVE IMAGE {image_id}").as_str())
                    {
                        bail!("image removal confirmation does not match the requested image")
                    }
                    command.args(["image", "rm"]).arg(image_id);
                }
                ContainerAction::Inspect => {
                    let runtime_name = runtime_name.expect("validated runtime name");
                    let template = match runtime {
                        ContainerRuntime::Docker => {
                            r#"{"state":{{json .State.Status}},"exit_code":{{.State.ExitCode}},"has_healthcheck":{{if .Config.Healthcheck}}{{if .Config.Healthcheck.Test}}{{if eq (index .Config.Healthcheck.Test 0) "NONE"}}false{{else}}true{{end}}{{else}}false{{end}}{{else}}false{{end}},"health_status":{{if .State.Health}}{{json .State.Health.Status}}{{else}}null{{end}}}"#
                        }
                        ContainerRuntime::Podman => {
                            r#"{"state":{{json .State.Status}},"exit_code":{{.State.ExitCode}},"has_healthcheck":{{if .Config.Healthcheck}}{{if .Config.Healthcheck.Test}}{{if eq (index .Config.Healthcheck.Test 0) "NONE"}}false{{else}}true{{end}}{{else}}false{{end}}{{else}}false{{end}},"health_status":{{if .State.Healthcheck}}{{json .State.Healthcheck.Status}}{{else}}null{{end}}}"#
                        }
                    };
                    command.args(["inspect", "--format", template, runtime_name]);
                }
                ContainerAction::Stats => {
                    command.args([
                        "stats",
                        "--no-stream",
                        "--format",
                        "{{json .}}",
                        runtime_name.expect("validated runtime name"),
                    ]);
                }
                ContainerAction::PullImage => {
                    return pull_container_image_if_missing(
                        binary,
                        runtime,
                        display_name,
                        image.expect("validated container image"),
                    );
                }
                ContainerAction::Create => {
                    let id = id.expect("validated container id");
                    let runtime_name = runtime_name.expect("validated runtime name");
                    // Refuse a known runtime-name collision before provisioning managed storage.
                    // The rollback path intentionally preserves volumes when runtime state is
                    // ambiguous; allocating them first would strand a fresh subvolume beside an
                    // unrelated container that already owns this name.
                    if container_runtime_has_id(binary, runtime_name)? {
                        bail!("{display_name} container {runtime_name} already exists")
                    }
                    if let Some(network) = network
                        && container_network_is_homekhelper_owned(binary, network)? != Some(true)
                    {
                        bail!(
                            "container network {network} is not a verified HomeKhelper-managed network"
                        )
                    }
                    command.args(["create", "--pull", "never", "--name", runtime_name]);
                    command.arg("--label").arg(homekhelper_workload_label(id)?);
                    if let Some(network) = network {
                        command.args(["--network", network]);
                    }
                    for variable in environment {
                        command.arg("--env").arg(&variable.name);
                        command.env(&variable.name, &variable.value);
                    }
                    for device in devices {
                        let device_path = verified_device_path(&device.host_path)?;
                        let access = if device.read_only { "r" } else { "rwm" };
                        command.arg("--device").arg(format!(
                            "{}:{}:{access}",
                            device_path.display(),
                            device_path.display()
                        ));
                    }
                    for port in ports {
                        command.arg("--publish").arg(port.publish_argument());
                    }
                    for mount in tmpfs_mounts {
                        let mode = if mount.mount_path == "/tmp" {
                            "1777"
                        } else {
                            "0755"
                        };
                        command.arg("--tmpfs").arg(format!(
                            "{}:rw,noexec,nosuid,nodev,size={}m,mode={mode}",
                            mount.mount_path, mount.size_mib
                        ));
                    }
                    for volume in volumes {
                        let source = managed_volume_path(id, volume)?;
                        newly_created_volumes.extend(source.created);
                        let mode = if volume.read_only { ",readonly" } else { "" };
                        command.arg("--mount").arg(format!(
                            "type=bind,src={},dst={}{}",
                            source.path.display(),
                            volume.mount_path,
                            mode
                        ));
                    }
                    write_managed_container_seed_files(id, volumes, seed_files)?;
                    command.arg(image.expect("validated container image"));
                    command.args(container_command);
                }
                ContainerAction::Logs => {
                    command.args([
                        "logs",
                        "--tail",
                        "200",
                        runtime_name.expect("validated runtime name"),
                    ]);
                }
                ContainerAction::NetworkCreate => {
                    let network = id.expect("validated network id");
                    match container_network_is_homekhelper_owned(binary, network)? {
                        Some(true) => return Ok(String::new()),
                        Some(false) => {
                            bail!(
                                "container network {network} already exists but is not managed by HomeKhelper"
                            )
                        }
                        None => {}
                    }
                    command.args(homekhelper_network_create_arguments(network));
                }
                ContainerAction::NetworkRemove => {
                    let network = id.expect("validated network id");
                    // Network removal is used by rollback. A lost reply after a successful
                    // removal must not turn a retry into a false failure.
                    match container_network_is_homekhelper_owned(binary, network)? {
                        Some(true) => {}
                        Some(false) => {
                            bail!(
                                "refusing to remove container network {network}: it is not managed by HomeKhelper"
                            )
                        }
                        None => return Ok(String::new()),
                    }
                    command.args(["network", "rm", network]);
                }
                ContainerAction::NetworkConnect => {
                    let container = runtime_name.expect("validated runtime name");
                    let network = network.expect("validated network id");
                    let target =
                        container_runtime_action_target(container, resolved_runtime_id.as_deref());
                    if container_network_is_attached(binary, target, network)? {
                        return Ok(String::new());
                    }
                    command.args(["network", "connect", network, target]);
                }
                ContainerAction::NetworkDisconnect => {
                    let container = runtime_name.expect("validated runtime name");
                    let network = network.expect("validated network id");
                    let target =
                        container_runtime_action_target(container, resolved_runtime_id.as_deref());
                    if !container_network_is_attached(binary, target, network)? {
                        return Ok(String::new());
                    }
                    command.args(["network", "disconnect", network, target]);
                }
                ContainerAction::Start => {
                    let id = id.expect("validated container id");
                    let runtime_name = runtime_name.expect("validated runtime name");
                    let runtime_id = resolved_runtime_id.as_deref().unwrap_or(runtime_name);
                    let exists = container_runtime_target_exists(
                        binary,
                        runtime_name,
                        resolved_runtime_id.as_deref(),
                    )?;
                    let running = if exists {
                        container_runtime_is_running(binary, runtime_id)?
                    } else {
                        false
                    };
                    if container_action_already_satisfied(action, exists, running) {
                        return Ok(String::new());
                    }
                    if exists
                        && let Some(mount_units) =
                            managed_container_supervisor_mount_units(binary, runtime, id)?
                    {
                        start_supervised_container(id, runtime, runtime_id, &mount_units)?;
                        return Ok(String::new());
                    }
                    if exists {
                        command.args(["start", runtime_id]);
                    } else {
                        command.args(["start", runtime_name]);
                    }
                }
                ContainerAction::Stop => {
                    let id = id.expect("validated container id");
                    let runtime_name = runtime_name.expect("validated runtime name");
                    let runtime_id = resolved_runtime_id.as_deref().unwrap_or(runtime_name);
                    if let Some(expected_state) = expected_runtime_state {
                        verify_expected_container_state(
                            binary,
                            runtime,
                            runtime_name,
                            expected_runtime_id.unwrap_or(runtime_id),
                            expected_state,
                        )?;
                    }
                    let exists = container_runtime_target_exists(
                        binary,
                        runtime_name,
                        resolved_runtime_id.as_deref(),
                    )?;
                    if !exists {
                        return Ok(String::new());
                    }
                    let running = if exists {
                        container_runtime_is_running(binary, runtime_id)?
                    } else {
                        false
                    };
                    if container_action_already_satisfied(action, exists, running) {
                        #[cfg(target_os = "linux")]
                        if stop_supervised_container(id, runtime, runtime_id, running)? {
                            return Ok(String::new());
                        }
                        return Ok(String::new());
                    }
                    #[cfg(target_os = "linux")]
                    if stop_supervised_container(id, runtime, runtime_id, running)? {
                        return Ok(String::new());
                    }
                    command.args(["stop", "--time", "10", runtime_id]);
                }
                ContainerAction::Restart => {
                    let id = id.expect("validated container id");
                    let runtime_name = runtime_name.expect("validated runtime name");
                    if container_runtime_has_id(binary, runtime_name)? {
                        let runtime_id = container_runtime_full_id(binary, runtime, runtime_name)?;
                        if let Some(mount_units) =
                            managed_container_supervisor_mount_units(binary, runtime, id)?
                        {
                            start_supervised_container(id, runtime, &runtime_id, &mount_units)?;
                            return Ok(String::new());
                        }
                        command.args(["restart", "--time", "10", runtime_id.as_str()]);
                    } else {
                        command.args(["restart", "--time", "10", runtime_name]);
                    }
                }
                ContainerAction::Remove => {
                    let id = id.expect("validated container id");
                    let runtime_name = runtime_name.expect("validated runtime name");
                    let runtime_id = resolved_runtime_id.as_deref().unwrap_or(runtime_name);
                    if let Some(expected_state) = expected_runtime_state {
                        verify_expected_container_state(
                            binary,
                            runtime,
                            runtime_name,
                            expected_runtime_id.unwrap_or(runtime_id),
                            expected_state,
                        )?;
                    }
                    let exists = container_runtime_target_exists(
                        binary,
                        runtime_name,
                        resolved_runtime_id.as_deref(),
                    )?;
                    if !exists {
                        return Ok(String::new());
                    }
                    #[cfg(target_os = "linux")]
                    if remove_supervised_container(binary, id, runtime, runtime_id)? {
                        return Ok(String::new());
                    }
                    if container_action_already_satisfied(action, exists, false) {
                        return Ok(String::new());
                    }
                    command.args(["rm", "--force", runtime_id]);
                }
                ContainerAction::Rename => {
                    let id = id.expect("validated container id");
                    let _stable_workload_id = id;
                    let runtime_id = resolved_runtime_id
                        .as_deref()
                        .context("container identity was not captured before rename")?;
                    if let Some(expected_state) = expected_runtime_state {
                        verify_expected_container_state(
                            binary,
                            runtime,
                            id,
                            runtime_id,
                            expected_state,
                        )?;
                    }
                    command.args([
                        "rename",
                        runtime_id,
                        new_id.expect("validated new container id"),
                    ]);
                }
            };
            run_container_runtime_command(
                command,
                command_timeout,
                display_name,
                "lifecycle command",
            )
        })();
        if rollback_after_failure && result.is_err() {
            // A failed/lost runtime response does not prove that `create` failed. Query the fixed
            // runtime before deleting fresh subvolumes; if the workload exists or its state
            // cannot be inspected, retain its data and return an explicit ambiguous outcome.
            let absence_confirmed =
                container_id_for_rollback
                    .as_deref()
                    .is_some_and(|container_id| {
                        container_absence_allows_volume_rollback(container_runtime_has_id(
                            binary,
                            container_id,
                        ))
                    });
            if !absence_confirmed {
                return Err(result.expect_err("checked failed container operation").context(
                    "managed volumes were retained because container creation may have succeeded; inspect the runtime before retrying",
                ));
            }
            if let Err(cleanup_error) =
                rollback_newly_created_managed_volumes(&newly_created_volumes)
            {
                let operation_error = result.expect_err("checked failed container operation");
                return Err(operation_error.context(format!(
                    "cleanup of newly created managed volumes also failed: {cleanup_error:#}"
                )));
            }
        }
        result
    }

    fn manage_openvscode(&self, request: OpenVsCodeCommand<'_>) -> Result<String> {
        let binary = match request.runtime {
            ContainerRuntime::Docker => "/usr/bin/docker",
            ContainerRuntime::Podman => "/usr/bin/podman",
        };
        match request.action {
            OpenVsCodeAction::Create { id, image } => {
                let workspace = checked_openvscode_workspace(
                    request.workspace_root,
                    *id,
                    request.uid,
                    request.gid,
                )?;
                let container = openvscode_container_id(*id);
                let network = openvscode_network_id(*id);
                run_openvscode_stage(
                    binary,
                    openvscode_network_create_argv(&network),
                    "network_create",
                )?;
                if let Err(error) = run_openvscode_stage(
                    binary,
                    openvscode_create_argv(
                        &container,
                        &network,
                        image,
                        &workspace,
                        request.uid,
                        request.gid,
                    ),
                    "container_create",
                ) {
                    let _ = run_openvscode_argv(
                        binary,
                        vec!["network".into(), "rm".into(), network.into()],
                    );
                    return Err(error).context("create isolated OpenVSCode container");
                }
                if let Err(error) = run_openvscode_stage(
                    binary,
                    vec!["start".into(), container.clone().into()],
                    "container_start",
                ) {
                    let _ = run_openvscode_argv(
                        binary,
                        vec!["rm".into(), "--force".into(), container.into()],
                    );
                    let _ = run_openvscode_argv(
                        binary,
                        vec!["network".into(), "rm".into(), network.into()],
                    );
                    return Err(error).context("start OpenVSCode container");
                }
                match openvscode_container_endpoint(binary, *id) {
                    Ok(endpoint) => serde_json::to_string(&endpoint)
                        .context("encode isolated OpenVSCode endpoint"),
                    Err(error) => {
                        let _ = run_openvscode_argv(
                            binary,
                            vec!["rm".into(), "--force".into(), container.into()],
                        );
                        let _ = run_openvscode_argv(
                            binary,
                            vec!["network".into(), "rm".into(), network.into()],
                        );
                        Err(error).context("resolve isolated OpenVSCode endpoint")
                    }
                }
            }
            OpenVsCodeAction::Stop { id } => {
                let container = openvscode_container_id(*id);
                run_openvscode_argv(
                    binary,
                    vec!["stop".into(), "--time".into(), "5".into(), container.into()],
                )?;
                Ok(String::new())
            }
            OpenVsCodeAction::Remove { id } => {
                let container = openvscode_container_id(*id);
                let remove = run_openvscode_argv(
                    binary,
                    vec!["rm".into(), "--force".into(), container.into()],
                );
                let network_remove = run_openvscode_argv(
                    binary,
                    vec![
                        "network".into(),
                        "rm".into(),
                        openvscode_network_id(*id).into(),
                    ],
                );
                remove.context("remove OpenVSCode container")?;
                network_remove.context("remove isolated OpenVSCode network")?;
                Ok(String::new())
            }
        }
    }

    fn format_storage(&self, command: &StorageFormatCommand) -> Result<()> {
        let metadata = fs::metadata(&command.device)
            .with_context(|| format!("inspect storage device {}", command.device.display()))?;
        if !metadata.file_type().is_block_device() {
            bail!("storage format target is not a block device")
        }
        ensure_storage_device_is_unmounted(&command.device)?;
        let (program, force) = match command.filesystem {
            StorageFilesystemFormat::Btrfs => ("/usr/sbin/mkfs.btrfs", "-f"),
            StorageFilesystemFormat::Ext4 => ("/usr/sbin/mkfs.ext4", "-F"),
            StorageFilesystemFormat::Ntfs => ("/usr/sbin/mkfs.ntfs", "-F"),
        };
        let mut format = system_command(program);
        format.arg(force);
        if let Some(label) = &command.label {
            format.args(["-L", label]);
        }
        let status = format.arg(&command.device).status()?;
        if !status.success() {
            bail!("storage formatting command failed")
        }
        Ok(())
    }

    fn create_md_raid(&self, command: &MdRaidCreateCommand) -> Result<()> {
        create_linux_md_raid(command)
    }

    fn assemble_md_raid(&self, command: &MdRaidAssembleCommand) -> Result<()> {
        assemble_linux_md_raid(command)
    }

    fn mount_storage(&self, command: &StorageMountCommand) -> Result<PathBuf> {
        mount_managed_storage(command)
    }

    fn unmount_storage(&self, command: &StorageUnmountCommand) -> Result<bool> {
        unmount_managed_storage(command)
    }

    fn recover_storage_mount(
        &self,
        command: &homekhelper_privileged::StorageMountRecoveryCommand,
    ) -> Result<(PathBuf, bool)> {
        recover_managed_storage_mount(command)
    }

    fn list_storage_mounts(&self) -> Result<Vec<ManagedStorageMount>> {
        list_managed_storage_mounts()
    }

    fn inspect_btrfs_mount(&self, id: &str) -> Result<BtrfsMountDiagnostics> {
        inspect_registered_btrfs_mount(id)
    }

    fn format_luks(&self, command: &LuksFormatCommand) -> Result<()> {
        verify_luks_device_identity(&command.device, &command.device_identity)?;
        ensure_storage_device_is_unmounted(&command.device)?;
        ensure_luks_device_has_no_holders(&command.device)?;
        let mapper = command.mapper_name();
        let status = luks_mapper_status(&command.device, &command.device_identity, &mapper)?;
        if status {
            bail!("cannot format a device while its HomeKhelper mapper is open")
        }
        let mut child = system_command("/usr/sbin/cryptsetup")
            .args([
                "luksFormat",
                "--batch-mode",
                "--type",
                "luks2",
                "--key-file",
                "-",
                "--",
            ])
            .arg(&command.device)
            .stdin(Stdio::piped())
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .spawn()
            .context("start fixed LUKS formatter")?;
        write_luks_key(&mut child, &command.key.0)?;
        if !child
            .wait()
            .context("wait for fixed LUKS formatter")?
            .success()
        {
            bail!("LUKS formatting command failed")
        }
        Ok(())
    }

    fn open_luks(&self, command: &LuksOpenCommand) -> Result<bool> {
        verify_luks_device_identity(&command.device, &command.device_identity)?;
        let already_open =
            luks_mapper_status(&command.device, &command.device_identity, &command.mapper)?;
        if already_open {
            return Ok(true);
        }
        ensure_storage_device_is_unmounted(&command.device)?;
        ensure_luks_device_has_no_holders(&command.device)?;
        let mut child = system_command("/usr/sbin/cryptsetup")
            .args(["open", "--type", "luks", "--key-file", "-", "--"])
            .arg(&command.device)
            .arg(&command.mapper)
            .stdin(Stdio::piped())
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .spawn()
            .context("start fixed LUKS opener")?;
        write_luks_key(&mut child, &command.key.0)?;
        if !child
            .wait()
            .context("wait for fixed LUKS opener")?
            .success()
        {
            bail!("LUKS open command failed")
        }
        if !luks_mapper_status(&command.device, &command.device_identity, &command.mapper)? {
            bail!("LUKS mapper did not become active")
        }
        Ok(false)
    }

    fn open_luks_and_mount(
        &self,
        command: &LuksOpenAndMountCommand,
    ) -> Result<(PathBuf, bool, bool)> {
        verify_luks_device_identity(&command.device, &command.device_identity)?;
        let existing_mount = list_managed_storage_mounts()?
            .into_iter()
            .find(|mount| mount.id == command.mount.id);
        if existing_mount.as_ref().is_some_and(|mount| {
            mount.filesystem_uuid != command.mount.filesystem_uuid
                || mount.filesystem != command.mount.filesystem
        }) {
            bail!("storage mount id is already registered to a different encrypted filesystem")
        }
        let already_mounted = existing_mount.as_ref().is_some_and(|mount| mount.mounted);
        let already_open = self.open_luks(&LuksOpenCommand {
            device: command.device.clone(),
            device_identity: command.device_identity.clone(),
            mapper: command.mapper.clone(),
            key: command.key.clone(),
        })?;
        let result = (|| {
            verify_luks_filesystem_matches_mount(command)?;
            if existing_mount.is_some() {
                recover_managed_storage_mount(&StorageMountRecoveryCommand {
                    id: command.mount.id.clone(),
                })
                .map(|(mount_path, _)| mount_path)
            } else {
                mount_managed_storage(&command.mount)
            }
        })();
        match result {
            Ok(mount_path) => Ok((mount_path, already_open, already_mounted)),
            Err(error) if already_open => Err(error).context(
                "encrypted filesystem was already open; mount failed and the mapper was left open",
            ),
            Err(error) => match self.close_luks(&LuksCloseCommand {
                device: command.device.clone(),
                device_identity: command.device_identity.clone(),
                mapper: command.mapper.clone(),
            }) {
                Ok(_) => {
                    Err(error).context("encrypted mount failed; newly opened mapper was closed")
                }
                Err(rollback_error) => Err(error).context(format!(
                    "encrypted mount failed and mapper rollback also failed: {rollback_error:#}"
                )),
            },
        }
    }

    fn close_luks(&self, command: &LuksCloseCommand) -> Result<bool> {
        verify_luks_device_identity(&command.device, &command.device_identity)?;
        if !luks_mapper_status(&command.device, &command.device_identity, &command.mapper)? {
            return Ok(true);
        }
        let mapper_device = Path::new("/dev/mapper").join(&command.mapper);
        ensure_storage_device_is_unmounted(&mapper_device)?;
        ensure_luks_device_has_no_holders(&mapper_device)?;
        let status = system_command("/usr/sbin/cryptsetup")
            .args(["close", "--", &command.mapper])
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .status()
            .context("close fixed HomeKhelper LUKS mapper")?;
        if !status.success() {
            bail!("LUKS close command failed")
        }
        if luks_mapper_status(&command.device, &command.device_identity, &command.mapper)? {
            bail!("LUKS mapper remained active after close")
        }
        Ok(false)
    }

    fn luks_status(&self, command: &LuksStatusCommand) -> Result<bool> {
        verify_luks_device_identity(&command.device, &command.device_identity)?;
        luks_mapper_status(&command.device, &command.device_identity, &command.mapper)
    }

    #[cfg(target_os = "linux")]
    fn rotate_luks_key(&self, command: &LuksRotateKeyCommand) -> Result<()> {
        with_luks_boot_registry_lock(|| rotate_luks_key_locked(command))
    }

    #[cfg(target_os = "linux")]
    fn enroll_luks_recovery_key(&self, command: &LuksEnrollRecoveryKeyCommand) -> Result<()> {
        verify_luks_device_identity(&command.device, &command.device_identity)?;
        ensure_storage_device_is_unmounted(&command.device)?;
        ensure_luks_device_has_no_holders(&command.device)?;
        if command.current_key.0 == command.recovery_key.0 {
            bail!("recovery LUKS key must differ from the current key")
        }
        if !test_luks_key(
            &command.device,
            &command.device_identity,
            &command.current_key.0,
        )? {
            bail!("current LUKS key is invalid")
        }
        // A lost response is safe to retry. Require the current key on every retry, then
        // confirm the recovery credential is present before reporting the desired state.
        if test_luks_key(
            &command.device,
            &command.device_identity,
            &command.recovery_key.0,
        )? {
            return Ok(());
        }
        add_luks_key(
            &command.device,
            &command.device_identity,
            &command.current_key.0,
            &command.recovery_key.0,
        )?;
        if !test_luks_key(
            &command.device,
            &command.device_identity,
            &command.recovery_key.0,
        )? {
            bail!("recovery LUKS key verification failed; the current key remains usable")
        }
        Ok(())
    }

    #[cfg(target_os = "linux")]
    fn remove_luks_recovery_key(&self, command: &LuksRemoveRecoveryKeyCommand) -> Result<()> {
        verify_luks_device_identity(&command.device, &command.device_identity)?;
        ensure_storage_device_is_unmounted(&command.device)?;
        ensure_luks_device_has_no_holders(&command.device)?;
        if command.current_key.0 == command.recovery_key.0 {
            bail!("recovery LUKS key must differ from the current key")
        }
        remove_luks_recovery_key_slots(
            &command.device,
            &command.device_identity,
            &command.current_key.0,
            &command.recovery_key.0,
        )
    }

    #[cfg(target_os = "linux")]
    fn rotate_luks_recovery_key(&self, command: &LuksRotateRecoveryKeyCommand) -> Result<()> {
        verify_luks_device_identity(&command.device, &command.device_identity)?;
        ensure_storage_device_is_unmounted(&command.device)?;
        ensure_luks_device_has_no_holders(&command.device)?;
        rotate_luks_recovery_key_slots(
            &command.device,
            &command.device_identity,
            &command.current_key.0,
            &command.old_recovery_key.0,
            &command.new_recovery_key.0,
        )
    }

    fn power(&self, action: &PowerAction) -> Result<()> {
        let verb = match action {
            PowerAction::Poweroff => "poweroff",
            PowerAction::Reboot => "reboot",
        };
        let status = system_command("/usr/bin/systemctl")
            .args([verb, "--no-wall"])
            .status()
            .context("request host power transition")?;
        if !status.success() {
            bail!("host power transition request failed")
        }
        Ok(())
    }

    #[cfg(target_os = "linux")]
    fn fence_libvirt_node(&self, command: &LibvirtFenceCommand) -> Result<LibvirtFenceReceipt> {
        let backend = LibvirtFenceBackend {
            config_path: Path::new(LIBVIRT_FENCING_CONFIG_FILE),
            ledger_path: Path::new(LIBVIRT_FENCING_RECEIPTS_FILE),
            lock_path: Path::new(LIBVIRT_FENCING_LOCK_FILE),
            trust_path: Path::new(LIBVIRT_FENCING_TRUST_FILE),
            virsh: Path::new(LIBVIRT_VIRSH_PATH),
            owner_uid: 0,
            now_unix_seconds: unix_time_seconds()?,
        };
        fence_libvirt_domain_with(command, &backend)
    }

    #[cfg(target_os = "linux")]
    fn verify_libvirt_fence(&self, command: &LibvirtFenceCommand) -> Result<LibvirtFenceReceipt> {
        let backend = LibvirtFenceBackend {
            config_path: Path::new(LIBVIRT_FENCING_CONFIG_FILE),
            ledger_path: Path::new(LIBVIRT_FENCING_RECEIPTS_FILE),
            lock_path: Path::new(LIBVIRT_FENCING_LOCK_FILE),
            trust_path: Path::new(LIBVIRT_FENCING_TRUST_FILE),
            virsh: Path::new(LIBVIRT_VIRSH_PATH),
            owner_uid: 0,
            now_unix_seconds: unix_time_seconds()?,
        };
        verify_libvirt_fence_with(command, &backend)
    }

    #[cfg(target_os = "linux")]
    fn check_libvirt_authority(&self, command: &LibvirtAuthorityCheckCommand) -> Result<()> {
        let backend = LibvirtFenceBackend {
            config_path: Path::new(LIBVIRT_FENCING_CONFIG_FILE),
            ledger_path: Path::new(LIBVIRT_FENCING_RECEIPTS_FILE),
            lock_path: Path::new(LIBVIRT_FENCING_LOCK_FILE),
            trust_path: Path::new(LIBVIRT_FENCING_TRUST_FILE),
            virsh: Path::new(LIBVIRT_VIRSH_PATH),
            owner_uid: 0,
            now_unix_seconds: unix_time_seconds()?,
        };
        check_libvirt_authority_with(command, &backend)
    }

    fn run_generation_job(&self, job_id: uuid::Uuid) -> Result<()> {
        let unit = format!("homekhelper-buildd@{job_id}.service");
        let status = system_command("/usr/bin/systemctl")
            // The generation worker can hash and publish a large signed payload. Queue the
            // oneshot and let the daemon report its durable job state instead of holding the
            // privileged socket request open until the entire installation finishes.
            .args(["start", "--no-block", &unit])
            .status()
            .context("queue signed generation deployment job")?;
        if !status.success() {
            bail!("signed generation deployment job could not be queued")
        }
        Ok(())
    }

    fn refresh_core_release(&self, tag: &str, target: &str) -> Result<()> {
        // Network access for the GitHub request lives only in this dedicated, sandboxed
        // one-shot. The helper passes a validated semantic-version tag as a systemd instance;
        // repository, URL, corec path, target, and snapshot path are fixed by packaged units.
        let unit = match target {
            "linux-x86_64" => format!("homekhelper-core-release-refresh@{tag}.service"),
            "linux-aarch64" => {
                format!("homekhelper-core-release-refresh-arm64@{tag}.service")
            }
            _ => bail!("core release refresh target is unsupported"),
        };
        run_podman_systemctl(&["start", &unit], Duration::from_secs(110))
            .context("run the isolated HomeKhelper GitHub release verifier")
    }

    #[cfg(target_os = "linux")]
    fn prepare_core_release(
        &self,
        job_id: uuid::Uuid,
        tag: &str,
        target: &str,
    ) -> Result<uuid::Uuid> {
        use std::os::unix::fs::MetadataExt;

        let version = tag.strip_prefix('v').unwrap_or_default();
        if tag.len() > 128 || version.contains('+') || semver::Version::parse(version).is_err() {
            bail!("core release preparation tag is invalid")
        }
        let unit_template = match target {
            "linux-x86_64" => "homekhelper-core-release-prepare",
            "linux-aarch64" => "homekhelper-core-release-prepare-arm64",
            _ => bail!("core release preparation target is unsupported"),
        };

        let prepared_root = Path::new(CORE_RELEASE_PREPARED_ROOT);
        validate_privileged_state_parent(
            &Path::new(PRIVILEGED_STATE_DIRECTORY).join(".check"),
            true,
        )?;
        match fs::symlink_metadata(prepared_root) {
            Ok(metadata)
                if metadata.is_dir()
                    && !metadata.file_type().is_symlink()
                    && metadata.uid() == 0
                    && metadata.mode() & 0o777 == 0o700 => {}
            Ok(_) => bail!("core release candidate root has unsafe ownership or permissions"),
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => {
                fs::create_dir(prepared_root).context("create root-only core release directory")?;
                fs::set_permissions(prepared_root, fs::Permissions::from_mode(0o700))?;
                sync_directory(
                    prepared_root
                        .parent()
                        .context("core release root has no parent")?,
                )?;
            }
            Err(error) => return Err(error).context("inspect core release candidate root"),
        }
        prune_expired_core_release_candidates(prepared_root, job_id)?;

        let job_directory = prepared_root.join(job_id.to_string());
        let candidate = job_directory.join("generation");
        if let Ok(metadata) = fs::symlink_metadata(&candidate) {
            if !metadata.is_dir()
                || metadata.file_type().is_symlink()
                || metadata.uid() != 0
                || metadata.mode() & 0o077 != 0
            {
                bail!("existing core release candidate has unsafe metadata")
            }
            if let Ok(id) = read_root_core_release_candidate_id(&candidate) {
                return Ok(id);
            }
        }
        if let Ok(metadata) = fs::symlink_metadata(&job_directory) {
            if !metadata.is_dir()
                || metadata.file_type().is_symlink()
                || metadata.uid() != 0
                || metadata.mode() & 0o077 != 0
            {
                bail!("existing core release job staging directory has unsafe metadata")
            }
            fs::remove_dir_all(&job_directory)
                .context("remove incomplete root-owned core release candidate")?;
        }
        fs::create_dir(&job_directory).context("create root-only core release job directory")?;
        fs::set_permissions(&job_directory, fs::Permissions::from_mode(0o700))?;

        let env_root = Path::new(CORE_RELEASE_PREPARE_ENV_ROOT);
        match fs::symlink_metadata(env_root) {
            Ok(metadata)
                if metadata.is_dir()
                    && !metadata.file_type().is_symlink()
                    && metadata.uid() == 0
                    && metadata.mode() & 0o777 == 0o700 => {}
            Ok(_) => bail!("core release service environment directory is unsafe"),
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => {
                fs::create_dir(env_root).context("create private core release env directory")?;
                fs::set_permissions(env_root, fs::Permissions::from_mode(0o700))?;
            }
            Err(error) => return Err(error).context("inspect core release service environment"),
        }
        let env_path = env_root.join(format!("{job_id}.env"));
        let env = format!("HOMEKHELPER_CORE_RELEASE_TAG={tag}\n");
        write_root_owned_atomic(&env_path, env.as_bytes(), 0o600)
            .context("write private core release service parameters")?;
        let unit = format!("{unit_template}@{job_id}.service");
        let start = run_podman_systemctl(&["start", &unit], Duration::from_secs(8 * 60));
        let remove_env = fs::remove_file(&env_path);
        start.context("run the isolated root-pinned core release preparer")?;
        remove_env.context("remove private core release service parameters")?;
        let generation_id = read_root_core_release_candidate_id(&candidate)?;
        Ok(generation_id)
    }

    fn list_managed_volume_roots(&self) -> Result<Vec<ManagedVolumeRoot>> {
        list_managed_volume_roots()
    }

    fn list_managed_volume_copies(
        &self,
        container: &str,
    ) -> Result<Vec<ManagedVolumeCopyReceiptSummary>> {
        list_managed_volume_copies(container)
    }

    fn register_managed_volume_root(
        &self,
        id: &str,
        mount_path: &Path,
    ) -> Result<ManagedVolumeRoot> {
        register_managed_volume_root(id, mount_path)
    }

    fn unregister_managed_volume_root(&self, id: &str) -> Result<()> {
        unregister_managed_volume_root(id)
    }

    fn preflight_managed_volume_copy(&self, copy: &ManagedVolumeCopy) -> Result<()> {
        preflight_managed_volume_copy(copy)
    }

    fn copy_managed_volume(&self, copy: &ManagedVolumeCopy) -> Result<String> {
        copy_managed_volume(copy)
    }

    fn recover_managed_volume_copies(&self, recovery: &ManagedVolumeCopyRecovery) -> Result<usize> {
        recover_managed_volume_copies(recovery)
    }

    fn rollback_managed_volume_copy(&self, rollback: &ManagedVolumeCopyRollback) -> Result<bool> {
        rollback_managed_volume_copy(rollback)
    }

    fn retire_managed_volume(&self, retirement: &ManagedVolumeRetirement) -> Result<()> {
        retire_managed_volume(retirement)
    }

    fn create_managed_backup_snapshot(
        &self,
        source: &ManagedBackupVolumeSource,
        lease_id: &str,
    ) -> Result<ManagedBackupSnapshotLease> {
        create_managed_backup_snapshot(source, lease_id)
    }

    fn create_managed_state_backup_snapshot(
        &self,
        root: ManagedTreeBackupRoot,
        lease_id: &str,
    ) -> Result<ManagedBackupSnapshotLease> {
        create_managed_state_backup_snapshot(root, lease_id)
    }

    fn release_managed_state_backup_snapshot(&self, lease_id: &str) -> Result<bool> {
        release_managed_state_backup_snapshot(lease_id)
    }

    fn release_managed_backup_snapshot(&self, lease_id: &str) -> Result<bool> {
        release_managed_backup_snapshot(lease_id)
    }

    fn list_managed_backup_snapshots(&self) -> Result<Vec<ManagedBackupSnapshotLeaseSummary>> {
        list_managed_backup_snapshots()
    }

    fn list_untracked_managed_backup_snapshots(
        &self,
    ) -> Result<Vec<ManagedBackupSnapshotOrphanSummary>> {
        list_untracked_managed_backup_snapshots()
    }

    fn cleanup_managed_backup_snapshot(
        &self,
        cleanup: &ManagedBackupSnapshotCleanup,
    ) -> Result<bool> {
        cleanup_managed_backup_snapshot(cleanup)
    }

    fn prepare_managed_backup_volume_restore(
        &self,
        target: &ManagedBackupVolumeRestore,
        restore_id: &str,
    ) -> Result<ManagedBackupVolumeRestoreLease> {
        prepare_managed_backup_volume_restore(target, restore_id)
    }

    fn commit_managed_backup_volume_restore(
        &self,
        target: &ManagedBackupVolumeRestore,
        restore_id: &str,
        job_id: &str,
        version: &str,
        confirmation: &str,
    ) -> Result<()> {
        commit_managed_backup_volume_restore(target, restore_id, job_id, version, confirmation)
    }

    fn finalize_managed_backup_volume_restore(
        &self,
        target: &ManagedBackupVolumeRestore,
        restore_id: &str,
    ) -> Result<()> {
        finalize_managed_backup_volume_restore(target, restore_id)
    }

    fn abort_managed_backup_volume_restore(
        &self,
        target: &ManagedBackupVolumeRestore,
        restore_id: &str,
    ) -> Result<bool> {
        abort_managed_backup_volume_restore(target, restore_id)
    }

    fn resume_managed_backup_volume_restore(
        &self,
        target: &ManagedBackupVolumeRestore,
        restore_id: &str,
    ) -> Result<()> {
        resume_managed_backup_volume_restore(target, restore_id)
    }

    fn list_managed_backup_volume_restores(
        &self,
    ) -> Result<Vec<ManagedBackupVolumeRestoreSummary>> {
        list_managed_backup_volume_restores()
    }

    fn list_host_directory(&self, path: &Path) -> Result<Vec<HostFilesystemEntry>> {
        homekhelper_privileged::hostfs::list(path)
    }

    fn read_host_text_file(&self, path: &Path) -> Result<String> {
        homekhelper_privileged::hostfs::read_text(path)
    }

    fn write_host_text_file(&self, path: &Path, content: &str) -> Result<usize> {
        homekhelper_privileged::hostfs::write_text(path, content)
    }

    fn create_host_archive(&self, request: &HostFilesystemArchiveRequest) -> Result<(usize, u64)> {
        homekhelper_privileged::hostfs::create_archive(request)
    }
}

fn managed_shared_scope_locks_from_mounts(output: &str) -> Result<Vec<String>> {
    let mounts: Option<Vec<ContainerRuntimeMount>> = serde_json::from_str(output)
        .context("parse runtime mount inventory for shared-volume lock")?;
    let roots = configured_managed_volume_roots()?;
    let mut scopes = BTreeSet::new();
    for mount in mounts.unwrap_or_default() {
        let source = Path::new(&mount.source);
        if !source.is_absolute() {
            continue;
        }
        let Some(root) = roots
            .values()
            .filter(|root| source.starts_with(root))
            .max_by_key(|root| root.components().count())
        else {
            continue;
        };
        let relative = source.strip_prefix(root)?;
        let components = relative.components().collect::<Vec<_>>();
        if let [
            Component::Normal(shared_root),
            Component::Normal(scope),
            Component::Normal(_),
        ] = components.as_slice()
            && *shared_root == std::ffi::OsStr::new(".homekhelper-shared")
        {
            let scope = scope.to_string_lossy().into_owned();
            if !valid_container_component(&scope) {
                bail!("runtime reports an invalid HomeKhelper shared-volume scope")
            }
            scopes.insert(scope);
        }
    }
    Ok(scopes.into_iter().collect())
}

/// Narrow macOS privileged backend.  It deliberately implements only operations with a reviewed
/// macOS equivalent.  In particular, generation jobs are executed by the fixed root-owned
/// build worker, which in turn activates a generation through `corec activate-launchd` when the
/// submitted job requests activation.  There is no generic command execution surface.
#[cfg(target_os = "macos")]
struct MacosActions;

#[cfg(target_os = "macos")]
fn macos_system_command(program: &str) -> Command {
    let mut command = Command::new(program);
    command
        .env_clear()
        .env("PATH", "/usr/bin:/bin:/usr/sbin:/sbin")
        .env("LANG", "C");
    command
}

#[cfg(target_os = "macos")]
fn validate_macos_buildd() -> Result<()> {
    let path = Path::new(MACOS_BUILDD_PATH);
    let metadata = fs::metadata(path).context("inspect fixed macOS generation worker")?;
    if !metadata.is_file() || metadata.uid() != 0 || metadata.mode() & 0o022 != 0 {
        bail!("fixed macOS generation worker is not a root-owned non-writable executable")
    }
    if metadata.mode() & 0o111 == 0 {
        bail!("fixed macOS generation worker is not executable")
    }
    Ok(())
}

#[cfg(target_os = "macos")]
impl SystemActions for MacosActions {
    fn manage_apfs_volume(
        &self,
        command: &homekhelper_privileged::ApfsVolumeCommand,
    ) -> Result<homekhelper_privileged::ManagedApfsVolume> {
        homekhelper_privileged::apfs::manage(command)
    }

    fn validate_samba(&self, _: &Path) -> Result<()> {
        bail!("Samba configuration is unavailable through the macOS helper")
    }

    fn reload_samba(&self) -> Result<()> {
        bail!("Samba configuration is unavailable through the macOS helper")
    }

    fn reload_nfs(&self) -> Result<()> {
        bail!("NFS configuration is unavailable through the macOS helper")
    }

    fn manage_webdav(&self, _: &Path) -> Result<()> {
        bail!("WebDAV service management is unavailable through the macOS helper")
    }

    fn validate_caddy(&self, _: &Path) -> Result<()> {
        bail!("Caddy configuration is unavailable through the macOS helper")
    }

    fn reload_caddy(&self) -> Result<()> {
        bail!("Caddy configuration is unavailable through the macOS helper")
    }

    fn validate_dnsmasq(&self, _: &Path) -> Result<()> {
        bail!("dnsmasq configuration is unavailable through the macOS helper")
    }

    fn reload_dnsmasq(&self) -> Result<()> {
        bail!("dnsmasq configuration is unavailable through the macOS helper")
    }

    fn validate_unbound(&self, _: &Path) -> Result<()> {
        bail!("Unbound configuration is unavailable through the macOS helper")
    }

    fn reload_unbound(&self) -> Result<()> {
        bail!("Unbound configuration is unavailable through the macOS helper")
    }

    fn apply_wireguard(&self, _: &[WireGuardInterfaceApply]) -> Result<()> {
        bail!("WireGuard configuration is unavailable through the macOS helper")
    }

    fn remove_wireguard(&self, _: &[String]) -> Result<()> {
        bail!("WireGuard configuration is unavailable through the macOS helper")
    }

    fn apply_openvpn(&self, _: &[OpenVpnServerApply], _: &Path) -> Result<()> {
        bail!("OpenVPN configuration is unavailable through the macOS helper")
    }

    fn remove_openvpn(&self, _: &[String], _: &Path) -> Result<()> {
        bail!("OpenVPN configuration is unavailable through the macOS helper")
    }

    fn apply_openvpn_clients(&self, _: &[OpenVpnClientApply], _: &Path) -> Result<()> {
        bail!("OpenVPN configuration is unavailable through the macOS helper")
    }

    fn remove_openvpn_clients(&self, _: &[String], _: &Path) -> Result<()> {
        bail!("OpenVPN configuration is unavailable through the macOS helper")
    }

    fn apply_openvpn_client_dns(&self, _: &OpenVpnClientDnsApply, _: &Path) -> Result<()> {
        bail!("OpenVPN DNS is unavailable through the macOS helper")
    }

    fn clear_openvpn_client_dns(&self, _: &str, _: &Path) -> Result<()> {
        bail!("OpenVPN DNS is unavailable through the macOS helper")
    }

    fn manage_container(&self, _: ContainerCommand<'_>) -> Result<String> {
        bail!("container management is unavailable through the macOS helper")
    }

    fn list_host_directory(&self, path: &Path) -> Result<Vec<HostFilesystemEntry>> {
        homekhelper_privileged::hostfs::list(path)
    }

    fn read_host_text_file(&self, path: &Path) -> Result<String> {
        homekhelper_privileged::hostfs::read_text(path)
    }

    fn write_host_text_file(&self, path: &Path, content: &str) -> Result<usize> {
        homekhelper_privileged::hostfs::write_text(path, content)
    }

    fn create_host_archive(&self, request: &HostFilesystemArchiveRequest) -> Result<(usize, u64)> {
        homekhelper_privileged::hostfs::create_archive(request)
    }

    fn format_storage(&self, _: &StorageFormatCommand) -> Result<()> {
        bail!("storage formatting is unavailable through the macOS helper")
    }

    fn power(&self, action: &PowerAction) -> Result<()> {
        let arguments = match action {
            PowerAction::Poweroff => ["-h", "now"],
            PowerAction::Reboot => ["-r", "now"],
        };
        let status = macos_system_command("/sbin/shutdown")
            .args(arguments)
            .status()
            .context("request macOS host power transition")?;
        if !status.success() {
            bail!("macOS host power transition request failed")
        }
        Ok(())
    }

    fn run_generation_job(&self, job_id: uuid::Uuid) -> Result<()> {
        validate_macos_buildd()?;
        let status = macos_system_command(MACOS_BUILDD_PATH)
            .arg(job_id.to_string())
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .status()
            .context("run fixed macOS signed generation deployment job")?;
        if !status.success() {
            bail!("macOS signed generation deployment job failed")
        }
        Ok(())
    }
}

#[cfg(target_os = "linux")]
#[derive(Clone, Debug, PartialEq, Eq)]
struct MdRaidDeviceFacts {
    device_type: String,
    read_only: bool,
    has_children: bool,
    has_mounts: bool,
    filesystem: Option<String>,
    partition_table: Option<String>,
    has_holders: bool,
}

#[cfg(target_os = "linux")]
fn validate_md_raid_member_facts(facts: &MdRaidDeviceFacts) -> Result<()> {
    if facts.device_type != "disk" {
        bail!("RAID members must be whole disks, not partitions or virtual devices")
    }
    if facts.read_only {
        bail!("refusing read-only RAID member device")
    }
    if facts.has_children {
        bail!("RAID member disks must not contain partitions")
    }
    if facts.has_mounts {
        bail!("refusing mounted or active-swap RAID member device")
    }
    if facts
        .filesystem
        .as_deref()
        .is_some_and(|value| !value.is_empty())
    {
        bail!("RAID member already contains a recognized filesystem signature")
    }
    if facts
        .partition_table
        .as_deref()
        .is_some_and(|value| !value.is_empty())
    {
        bail!("RAID member already contains a partition table")
    }
    if facts.has_holders {
        bail!("refusing RAID member device already held by another block device")
    }
    Ok(())
}

#[cfg(target_os = "linux")]
fn validate_md_raid_assembly_member_facts(facts: &MdRaidDeviceFacts) -> Result<()> {
    if facts.device_type != "disk" {
        bail!("RAID assembly members must be whole disks, not partitions or virtual devices")
    }
    if facts.read_only {
        bail!("refusing read-only RAID assembly member")
    }
    if facts.has_children {
        bail!("RAID assembly member disks must not contain partitions")
    }
    if facts.has_mounts {
        bail!("refusing mounted or active-swap RAID assembly member")
    }
    if facts
        .filesystem
        .as_deref()
        .is_some_and(|value| !value.is_empty() && value != "linux_raid_member")
    {
        bail!("RAID assembly member contains a non-md filesystem signature")
    }
    if facts
        .partition_table
        .as_deref()
        .is_some_and(|value| !value.is_empty())
    {
        bail!("RAID assembly member contains a partition table")
    }
    if facts.has_holders {
        bail!("refusing RAID assembly member already held by another block device")
    }
    Ok(())
}

#[cfg(target_os = "linux")]
fn live_md_raid_device_facts(device: &Path) -> Result<MdRaidDeviceFacts> {
    let metadata = fs::symlink_metadata(device)
        .with_context(|| format!("inspect RAID member {}", device.display()))?;
    if !metadata.file_type().is_block_device() {
        bail!(
            "RAID member {} is not a direct block device",
            device.display()
        )
    }
    let output = system_command("/usr/bin/lsblk")
        .args([
            "--json",
            "--tree",
            "--output",
            "PATH,TYPE,RO,MOUNTPOINTS,FSTYPE,PTTYPE",
            "--",
            &device.display().to_string(),
        ])
        .output()
        .context("inspect RAID member using lsblk")?;
    if !output.status.success() || output.stdout.len() > 256 * 1024 {
        bail!("could not safely inspect RAID member {}", device.display())
    }
    let inventory: serde_json::Value =
        serde_json::from_slice(&output.stdout).context("lsblk returned invalid RAID JSON")?;
    let blockdevices = inventory["blockdevices"]
        .as_array()
        .filter(|devices| devices.len() == 1)
        .ok_or_else(|| anyhow::anyhow!("lsblk did not identify exactly one RAID member"))?;
    let block = &blockdevices[0];
    if block["path"].as_str() != Some(device.to_string_lossy().as_ref()) {
        bail!("lsblk resolved the RAID member to a different device")
    }
    Ok(MdRaidDeviceFacts {
        device_type: block["type"].as_str().unwrap_or_default().to_owned(),
        read_only: block["ro"].as_u64().unwrap_or(1) != 0,
        has_children: block["children"]
            .as_array()
            .is_some_and(|children| !children.is_empty()),
        has_mounts: storage_mounts_present(&inventory)?,
        filesystem: block["fstype"].as_str().map(str::to_owned),
        partition_table: block["pttype"].as_str().map(str::to_owned),
        has_holders: block_device_has_holders(metadata.rdev())?,
    })
}

#[cfg(target_os = "linux")]
fn inspect_md_raid_member(device: &Path) -> Result<MdRaidMemberIdentity> {
    let mut child = system_command("/usr/sbin/mdadm")
        .args(["--examine", "--export", &device.display().to_string()])
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::null())
        .spawn()
        .context("start fixed read-only mdadm examine command")?;
    let status = wait_for_child_with_timeout(
        &mut child,
        MD_RAID_EXAMINE_TIMEOUT,
        "mdadm member metadata inspection",
    )?;
    if !status.success() {
        bail!(
            "mdadm could not verify RAID metadata on {}",
            device.display()
        )
    }
    let mut output = Vec::new();
    child
        .stdout
        .take()
        .ok_or_else(|| anyhow::anyhow!("mdadm metadata output pipe is unavailable"))?
        .take(MD_RAID_EXAMINE_OUTPUT_LIMIT + 1)
        .read_to_end(&mut output)?;
    if output.len() as u64 > MD_RAID_EXAMINE_OUTPUT_LIMIT {
        bail!("mdadm metadata output exceeds the inspection limit")
    }
    let output = std::str::from_utf8(&output).context("mdadm metadata output is not UTF-8")?;
    parse_md_raid_member_identity(output)
}

#[cfg(target_os = "linux")]
fn validate_md_raid_target_inactive(
    device_node_exists: bool,
    sysfs_array_exists: bool,
) -> Result<()> {
    if device_node_exists || sysfs_array_exists {
        bail!("RAID array target is already active or already allocated")
    }
    Ok(())
}

#[cfg(target_os = "linux")]
fn assemble_linux_md_raid(command: &MdRaidAssembleCommand) -> Result<()> {
    with_md_raid_lock(|| assemble_linux_md_raid_locked(command))
}

#[cfg(target_os = "linux")]
fn assemble_linux_md_raid_locked(command: &MdRaidAssembleCommand) -> Result<()> {
    command.validate()?;
    let target = &command.array_device;
    let device_node_exists = match fs::symlink_metadata(target) {
        Ok(_) => true,
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => false,
        Err(error) => return Err(error).context("inspect RAID array target"),
    };
    let sys_target = Path::new("/sys/block").join(
        target
            .file_name()
            .ok_or_else(|| anyhow::anyhow!("invalid RAID target"))?,
    );
    validate_md_raid_target_inactive(device_node_exists, sys_target.exists())?;

    let mut identities = Vec::with_capacity(command.members.len());
    for member in &command.members {
        let facts = live_md_raid_device_facts(&member.device)?;
        validate_md_raid_assembly_member_facts(&facts).with_context(|| {
            format!(
                "RAID assembly member {} failed live safety checks",
                member.device.display()
            )
        })?;
        identities.push(inspect_md_raid_member(&member.device)?);
    }
    validate_md_raid_member_identities(command, &identities)?;

    let arguments = md_raid_assemble_arguments(command)?;
    let mut child = system_command("/usr/sbin/mdadm")
        .args(arguments)
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .spawn()
        .context("start fixed mdadm array assembly command")?;
    let status = wait_for_child_with_timeout(
        &mut child,
        MD_RAID_CREATE_TIMEOUT,
        "mdadm RAID array assembly",
    )?;
    if !status.success() {
        bail!("mdadm RAID array assembly failed")
    }
    Ok(())
}

#[cfg(target_os = "linux")]
fn with_md_raid_lock<T>(operation: impl FnOnce() -> Result<T>) -> Result<T> {
    let lock = OpenOptions::new()
        .write(true)
        .create(true)
        .mode(0o600)
        .custom_flags(libc::O_NOFOLLOW)
        .open(MD_RAID_LOCK_FILE)
        .context("open md RAID operation lock")?;
    let metadata = fs::symlink_metadata(MD_RAID_LOCK_FILE)?;
    if metadata.file_type().is_symlink()
        || !metadata.is_file()
        || metadata.uid() != 0
        || metadata.mode() & 0o077 != 0
    {
        bail!("md RAID operation lock is not securely owned")
    }
    // SAFETY: the root-owned lock descriptor remains live until it is explicitly unlocked.
    if unsafe { libc::flock(lock.as_raw_fd(), libc::LOCK_EX | libc::LOCK_NB) } != 0 {
        return Err(std::io::Error::last_os_error()).context("another md RAID operation is active");
    }
    let result = operation();
    // SAFETY: unlock uses the same live file descriptor successfully locked above.
    if unsafe { libc::flock(lock.as_raw_fd(), libc::LOCK_UN) } != 0 {
        return Err(std::io::Error::last_os_error()).context("unlock md RAID operation lock");
    }
    result
}

#[cfg(target_os = "linux")]
fn create_linux_md_raid(command: &MdRaidCreateCommand) -> Result<()> {
    with_md_raid_lock(|| create_linux_md_raid_locked(command))
}

#[cfg(target_os = "linux")]
fn create_linux_md_raid_locked(command: &MdRaidCreateCommand) -> Result<()> {
    command.validate()?;
    let target = &command.array_device;
    match fs::symlink_metadata(target) {
        Ok(_) => bail!("RAID array target already exists"),
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => {}
        Err(error) => return Err(error).context("inspect RAID array target"),
    }
    let sys_target = Path::new("/sys/block").join(
        target
            .file_name()
            .ok_or_else(|| anyhow::anyhow!("invalid RAID target"))?,
    );
    if sys_target.exists() {
        bail!("RAID array target is already active in sysfs")
    }

    for device in &command.members {
        let metadata = fs::symlink_metadata(device)
            .with_context(|| format!("inspect RAID member {}", device.display()))?;
        if !metadata.file_type().is_block_device() {
            bail!(
                "RAID member {} is not a direct block device",
                device.display()
            )
        }
        let output = system_command("/usr/bin/lsblk")
            .args([
                "--json",
                "--tree",
                "--output",
                "PATH,TYPE,RO,MOUNTPOINTS,FSTYPE,PTTYPE",
                "--",
                &device.display().to_string(),
            ])
            .output()
            .context("inspect RAID member using lsblk")?;
        if !output.status.success() || output.stdout.len() > 256 * 1024 {
            bail!("could not safely inspect RAID member {}", device.display())
        }
        let inventory: serde_json::Value = serde_json::from_slice(&output.stdout)
            .context("lsblk returned invalid RAID member JSON")?;
        let blockdevices = inventory["blockdevices"]
            .as_array()
            .filter(|devices| devices.len() == 1)
            .ok_or_else(|| anyhow::anyhow!("lsblk did not identify exactly one RAID member"))?;
        let block = &blockdevices[0];
        let path_matches = block["path"].as_str() == Some(device.to_string_lossy().as_ref());
        if !path_matches {
            bail!("lsblk resolved the RAID member to a different device")
        }
        let facts = MdRaidDeviceFacts {
            device_type: block["type"].as_str().unwrap_or_default().to_owned(),
            read_only: block["ro"].as_u64().unwrap_or(1) != 0,
            has_children: block["children"]
                .as_array()
                .is_some_and(|children| !children.is_empty()),
            has_mounts: storage_mounts_present(&inventory)?,
            filesystem: block["fstype"].as_str().map(str::to_owned),
            partition_table: block["pttype"].as_str().map(str::to_owned),
            has_holders: block_device_has_holders(metadata.rdev())?,
        };
        validate_md_raid_member_facts(&facts).with_context(|| {
            format!("RAID member {} failed live safety checks", device.display())
        })?;
    }

    let arguments = md_raid_create_arguments(command)?;
    let mut child = system_command("/usr/sbin/mdadm")
        .args(arguments)
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .spawn()
        .context("start fixed mdadm array creation command")?;
    let status = wait_for_child_with_timeout(
        &mut child,
        MD_RAID_CREATE_TIMEOUT,
        "mdadm RAID array creation",
    )?;
    if !status.success() {
        bail!("mdadm RAID array creation failed")
    }
    Ok(())
}

#[cfg(target_os = "linux")]
fn block_device_has_holders(device_number: u64) -> Result<bool> {
    let major = libc::major(device_number);
    let minor = libc::minor(device_number);
    let sysfs = Path::new("/sys/dev/block").join(format!("{major}:{minor}"));
    let resolved = fs::canonicalize(&sysfs)
        .with_context(|| format!("resolve block device {} in sysfs", sysfs.display()))?;
    if resolved.join("partition").exists() {
        bail!("RAID member is a partition, not a whole disk")
    }
    let holders = resolved.join("holders");
    let mut entries = fs::read_dir(&holders)
        .with_context(|| format!("inspect block device holders at {}", holders.display()))?;
    Ok(entries.next().transpose()?.is_some())
}

/// `lsblk` is used only as a preflight check, never as a source of an argument. We fail closed
/// if it cannot prove that neither the selected device nor one of its children is mounted.
fn ensure_storage_device_is_unmounted(device: &Path) -> Result<()> {
    let output = system_command("/usr/bin/lsblk")
        .args([
            "--json",
            "--tree",
            "--output",
            "PATH,MAJ:MIN,MOUNTPOINTS,FSTYPE",
            "--",
            &device.display().to_string(),
        ])
        .output()?;
    if !output.status.success() {
        bail!("could not inspect storage device mounts")
    }
    if output.stdout.len() > 256 * 1024 {
        bail!("storage mount inspection output exceeds its limit")
    }
    let value: serde_json::Value = serde_json::from_slice(&output.stdout)
        .context("storage mount inspection returned invalid JSON")?;
    if storage_mounts_present(&value)? {
        bail!("refusing to alter mounted or active-swap storage")
    }
    ensure_storage_inventory_has_no_active_holders(&value, Path::new("/sys/dev/block"))?;
    Ok(())
}

fn ensure_storage_inventory_has_no_active_holders(
    inventory: &serde_json::Value,
    sysfs_devices: &Path,
) -> Result<()> {
    fn inspect_device(device: &serde_json::Value, sysfs_devices: &Path) -> Result<()> {
        let device_number = device
            .get("maj:min")
            .and_then(serde_json::Value::as_str)
            .context("storage device inventory omitted its major:minor identity")?;
        let Some((major, minor)) = device_number.split_once(':') else {
            bail!("storage device inventory has an invalid major:minor identity")
        };
        if major.is_empty()
            || minor.is_empty()
            || !major.bytes().all(|byte| byte.is_ascii_digit())
            || !minor.bytes().all(|byte| byte.is_ascii_digit())
        {
            bail!("storage device inventory has an invalid major:minor identity")
        }

        let sysfs_path = sysfs_devices.join(device_number);
        let resolved = fs::canonicalize(&sysfs_path)
            .with_context(|| format!("resolve block device {} in sysfs", sysfs_path.display()))?;
        let holders_path = resolved.join("holders");
        let mut holders = fs::read_dir(&holders_path).with_context(|| {
            format!("inspect active block holders at {}", holders_path.display())
        })?;
        if holders.next().transpose()?.is_some() {
            bail!("refusing to format storage with active block-device holders")
        }

        if let Some(children) = device.get("children") {
            let children = children
                .as_array()
                .context("storage device inventory has invalid children")?;
            for child in children {
                inspect_device(child, sysfs_devices)?;
            }
        }
        Ok(())
    }

    let devices = inventory
        .get("blockdevices")
        .and_then(serde_json::Value::as_array)
        .filter(|devices| devices.len() == 1)
        .context("storage device inventory did not identify exactly one device")?;
    inspect_device(&devices[0], sysfs_devices)
}

#[cfg(target_os = "linux")]
fn managed_storage_mount_path(id: &str) -> Result<PathBuf> {
    homekhelper_privileged::validate_storage_mount_id(id)?;
    Ok(Path::new(STORAGE_MOUNT_ROOT).join(id))
}

#[cfg(target_os = "linux")]
fn validate_storage_mount_record(
    registry_id: &str,
    record: &StorageMountRecord,
    mount_root: &Path,
) -> Result<()> {
    homekhelper_privileged::validate_storage_mount_id(registry_id)?;
    let command = StorageMountCommand {
        id: registry_id.to_owned(),
        filesystem_uuid: record.filesystem_uuid.clone(),
        filesystem: record.filesystem.clone(),
    };
    command.validate()?;
    if record.id != registry_id
        || record.mount_path != mount_root.join(registry_id)
        || !valid_systemd_device_source(&record.device_source)
        || record.description != storage_mount_description(registry_id)
        || record
            .legacy_mount_major_minor
            .as_deref()
            .is_some_and(|identity| !valid_major_minor(identity))
        || record
            .block_device_major_minor
            .as_deref()
            .is_some_and(|identity| !valid_major_minor(identity))
    {
        bail!("storage mount registry entry is inconsistent")
    }
    Ok(())
}

#[cfg(target_os = "linux")]
fn ensure_root_owned_directory(path: &Path, final_mode: u32) -> Result<()> {
    use std::os::unix::fs::{DirBuilderExt, MetadataExt, PermissionsExt};

    if !path.is_absolute() || path == Path::new("/") {
        bail!("storage mount directory must be a non-root absolute path")
    }
    let mut current = PathBuf::from("/");
    for component in path.components() {
        let std::path::Component::Normal(name) = component else {
            if matches!(component, std::path::Component::RootDir) {
                continue;
            }
            bail!("storage mount directory contains an unsafe component")
        };
        current.push(name);
        match fs::symlink_metadata(&current) {
            Ok(metadata) => {
                if metadata.file_type().is_symlink()
                    || !metadata.is_dir()
                    || metadata.uid() != 0
                    || metadata.mode() & 0o022 != 0
                {
                    bail!("storage mount directory has unsafe ownership or permissions")
                }
            }
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => {
                fs::DirBuilder::new()
                    .mode(if current == path { final_mode } else { 0o755 })
                    .create(&current)
                    .with_context(|| {
                        format!("create storage mount directory {}", current.display())
                    })?;
                let metadata = fs::symlink_metadata(&current)?;
                if metadata.file_type().is_symlink()
                    || !metadata.is_dir()
                    || metadata.uid() != 0
                    || metadata.mode() & 0o022 != 0
                {
                    bail!("created storage mount directory has unsafe ownership or permissions")
                }
                if current == path {
                    // DirBuilder's mode is filtered through the helper's systemd UMask=0007.
                    // Apply the already-validated exact mode after creation so secure 0755
                    // systemd drop-in directories do not become stranded at 0750.
                    fs::set_permissions(&current, fs::Permissions::from_mode(final_mode))
                        .context("set managed directory permissions")?;
                }
            }
            Err(error) => return Err(error).context("inspect storage mount directory"),
        }
    }
    if fs::symlink_metadata(path)?.permissions().mode() & 0o777 != final_mode {
        bail!("storage mount directory permissions do not match the managed policy")
    }
    Ok(())
}

#[cfg(target_os = "linux")]
fn with_storage_mount_registry_lock<T>(operation: impl FnOnce() -> Result<T>) -> Result<T> {
    use std::os::fd::AsRawFd;
    use std::os::unix::fs::{MetadataExt, OpenOptionsExt};

    let parent = Path::new(STORAGE_MOUNTS_FILE)
        .parent()
        .context("storage mount registry has no parent")?;
    let metadata = fs::symlink_metadata(parent).context("inspect storage mount registry parent")?;
    if metadata.file_type().is_symlink()
        || !metadata.is_dir()
        || metadata.uid() != 0
        || metadata.mode() & 0o022 != 0
    {
        bail!("storage mount registry parent is not securely owned")
    }
    let lock_path = parent.join(".storage-mounts.lock");
    let lock = OpenOptions::new()
        .write(true)
        .create(true)
        .mode(0o600)
        .custom_flags(libc::O_NOFOLLOW)
        .open(&lock_path)
        .context("open storage mount registry lock")?;
    let lock_metadata = fs::symlink_metadata(&lock_path)?;
    if lock_metadata.file_type().is_symlink()
        || !lock_metadata.is_file()
        || lock_metadata.uid() != 0
        || lock_metadata.mode() & 0o077 != 0
    {
        bail!("storage mount registry lock is not securely owned")
    }
    // SAFETY: `lock` remains live for the complete critical section and is unlocked before drop.
    if unsafe { libc::flock(lock.as_raw_fd(), libc::LOCK_EX) } != 0 {
        return Err(std::io::Error::last_os_error()).context("lock storage mount registry");
    }
    let result = operation();
    // SAFETY: this is the same live descriptor successfully locked above.
    if unsafe { libc::flock(lock.as_raw_fd(), libc::LOCK_UN) } != 0 {
        return Err(std::io::Error::last_os_error()).context("unlock storage mount registry");
    }
    result
}

#[cfg(target_os = "linux")]
fn with_managed_storage_topology_lock<T>(operation: impl FnOnce() -> Result<T>) -> Result<T> {
    let parent = Path::new(CONTAINER_VOLUME_ROOTS_FILE)
        .parent()
        .context("managed volume registry has no parent directory")?;
    with_managed_storage_topology_lock_at(parent, 0, || with_storage_mount_registry_lock(operation))
}

#[cfg(target_os = "linux")]
fn with_managed_storage_topology_lock_at<T>(
    parent: &Path,
    expected_owner: u32,
    operation: impl FnOnce() -> Result<T>,
) -> Result<T> {
    with_container_volume_registry_lock_at(parent, expected_owner, operation)
}

#[cfg(target_os = "linux")]
fn ensure_luks_boot_directories() -> Result<()> {
    use std::os::unix::fs::{MetadataExt, PermissionsExt};

    let root = Path::new(PRIVILEGED_STATE_DIRECTORY);
    let root_metadata = fs::symlink_metadata(root).context("inspect privileged state directory")?;
    if !root_metadata.is_dir()
        || root_metadata.file_type().is_symlink()
        || root_metadata.uid() != 0
        || root_metadata.mode() & 0o022 != 0
    {
        bail!("privileged state directory is not securely root-owned")
    }
    for directory in [
        Path::new(LUKS_BOOT_DIRECTORY),
        Path::new(LUKS_BOOT_CREDENTIAL_DIRECTORY),
    ] {
        match fs::symlink_metadata(directory) {
            Ok(metadata)
                if metadata.is_dir()
                    && !metadata.file_type().is_symlink()
                    && metadata.uid() == 0
                    && metadata.mode() & 0o077 == 0 => {}
            Ok(_) => bail!("LUKS boot credential directory is not securely root-owned"),
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => {
                if directory.parent() != Some(root)
                    && directory.parent() != Some(Path::new(LUKS_BOOT_DIRECTORY))
                {
                    bail!("LUKS boot credential directory escaped its fixed parent")
                }
                fs::create_dir(directory).context("create fixed LUKS boot credential directory")?;
                fs::set_permissions(directory, fs::Permissions::from_mode(0o700))?;
                let metadata = fs::symlink_metadata(directory)?;
                if metadata.uid() != 0 || metadata.mode() & 0o077 != 0 {
                    bail!("new LUKS boot credential directory is not securely owned")
                }
            }
            Err(error) => return Err(error).context("inspect LUKS boot credential directory"),
        }
    }
    Ok(())
}

#[cfg(target_os = "linux")]
fn with_luks_boot_registry_lock<T>(operation: impl FnOnce() -> Result<T>) -> Result<T> {
    use std::os::unix::fs::{MetadataExt, OpenOptionsExt};

    ensure_luks_boot_directories()?;
    let lock_path = Path::new(LUKS_BOOT_DIRECTORY).join("registry.lock");
    let lock = OpenOptions::new()
        .read(true)
        .write(true)
        .create(true)
        .mode(0o600)
        .custom_flags(libc::O_NOFOLLOW)
        .open(lock_path)
        .context("open LUKS boot registry lock")?;
    let metadata = lock.metadata()?;
    if !metadata.is_file() || metadata.uid() != 0 || metadata.mode() & 0o077 != 0 {
        bail!("LUKS boot registry lock is not securely root-owned")
    }
    // SAFETY: `lock` is an open descriptor to a fixed root-owned regular file and remains alive
    // until after the matching unlock below.
    if unsafe { libc::flock(lock.as_raw_fd(), libc::LOCK_EX) } != 0 {
        return Err(std::io::Error::last_os_error()).context("lock LUKS boot registry");
    }
    let result = operation();
    // SAFETY: the same live descriptor is still locked by this function.
    if unsafe { libc::flock(lock.as_raw_fd(), libc::LOCK_UN) } != 0 {
        return Err(std::io::Error::last_os_error()).context("unlock LUKS boot registry");
    }
    result
}

#[cfg(target_os = "linux")]
fn validate_luks_boot_record(id: &str, record: &LuksBootUnlockRecord) -> Result<()> {
    homekhelper_privileged::validate_luks_boot_unlock_id(id)?;
    if record.id != id
        || record.credential_name != format!("homekhelper-luks-{id}")
        || record.mapper != homekhelper_privileged::luks_mapper_for_device(&record.device)?
        || record.secret_key.is_empty()
        || record.secret_key.len() > 128
        || !record
            .secret_key
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'.' | b'_' | b'-'))
    {
        bail!("LUKS boot registry entry is invalid")
    }
    homekhelper_privileged::validate_luks_boot_record_fields(
        &record.device,
        &record.device_identity,
        &record.mapper,
        &record.mount,
    )
}

#[cfg(target_os = "linux")]
fn read_luks_boot_registry() -> Result<BTreeMap<String, LuksBootUnlockRecord>> {
    use std::os::unix::fs::MetadataExt;

    let path = Path::new(LUKS_BOOT_REGISTRY_FILE);
    let metadata = match fs::symlink_metadata(path) {
        Ok(metadata) => metadata,
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => return Ok(BTreeMap::new()),
        Err(error) => return Err(error).context("inspect LUKS boot registry"),
    };
    if metadata.file_type().is_symlink()
        || !metadata.is_file()
        || metadata.uid() != 0
        || metadata.mode() & 0o077 != 0
        || metadata.len() > 64 * 1024
    {
        bail!("LUKS boot registry is not securely owned or exceeds its limit")
    }
    let registry: LuksBootUnlockRegistry =
        serde_json::from_slice(&fs::read(path)?).context("parse LUKS boot registry")?;
    if registry.volumes.len() > 128 {
        bail!("LUKS boot registry exceeds its entry limit")
    }
    for (id, record) in &registry.volumes {
        validate_luks_boot_record(id, record)?;
    }
    Ok(registry.volumes)
}

#[cfg(target_os = "linux")]
fn write_luks_boot_registry(volumes: &BTreeMap<String, LuksBootUnlockRecord>) -> Result<()> {
    use std::os::unix::fs::MetadataExt;

    let parent = Path::new(LUKS_BOOT_DIRECTORY);
    let parent_metadata = fs::symlink_metadata(parent)?;
    if !parent_metadata.is_dir()
        || parent_metadata.file_type().is_symlink()
        || parent_metadata.uid() != 0
        || parent_metadata.mode() & 0o077 != 0
    {
        bail!("LUKS boot registry parent is not securely root-owned")
    }
    for (id, record) in volumes {
        validate_luks_boot_record(id, record)?;
    }
    let borrowed = volumes
        .iter()
        .map(|(id, record)| (id.as_str(), record))
        .collect();
    let bytes = serde_json::to_vec(&LuksBootUnlockRegistryWrite { volumes: borrowed })?;
    if bytes.len() > 64 * 1024 {
        bail!("LUKS boot registry exceeds its size limit")
    }
    write_root_owned_atomic(Path::new(LUKS_BOOT_REGISTRY_FILE), &bytes, 0o600)
}

#[cfg(target_os = "linux")]
fn validate_libvirt_domain_uuid(value: &str) -> Result<()> {
    let bytes = value.as_bytes();
    if bytes.len() != 36
        || ![8, 13, 18, 23].iter().all(|index| bytes[*index] == b'-')
        || !bytes
            .iter()
            .enumerate()
            .all(|(index, byte)| [8, 13, 18, 23].contains(&index) || byte.is_ascii_hexdigit())
    {
        bail!("configured libvirt domain UUID is invalid")
    }
    Ok(())
}

#[cfg(target_os = "linux")]
fn read_secure_libvirt_config_owned_by(
    path: &Path,
    owner_uid: u32,
) -> Result<LibvirtFencingConfig> {
    use std::os::unix::fs::MetadataExt;

    let parent = path
        .parent()
        .context("libvirt fencing configuration has no parent")?;
    let parent_metadata = fs::symlink_metadata(parent)?;
    if !parent_metadata.is_dir()
        || parent_metadata.file_type().is_symlink()
        || parent_metadata.uid() != owner_uid
        || parent_metadata.mode() & 0o022 != 0
    {
        bail!("libvirt fencing configuration directory is not securely owned")
    }
    let metadata =
        fs::symlink_metadata(path).context("read libvirt fencing configuration metadata")?;
    if !metadata.is_file()
        || metadata.file_type().is_symlink()
        || metadata.uid() != owner_uid
        || metadata.mode() & 0o022 != 0
        || metadata.len() > 64 * 1024
    {
        bail!("libvirt fencing configuration is not a secure root-owned regular file")
    }
    let bytes = fs::read(path).context("read libvirt fencing configuration")?;
    let config: LibvirtFencingConfig =
        serde_json::from_slice(&bytes).context("parse libvirt fencing configuration")?;
    if config.clusters.is_empty() {
        bail!("libvirt fencing configuration has no cluster allowlist")
    }
    let valid_identity = |value: &str| {
        !value.is_empty()
            && value.len() <= 128
            && value
                .bytes()
                .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'.' | b'_' | b'-'))
    };
    let mut configured_domains = BTreeSet::new();
    for (cluster, nodes) in &config.clusters {
        if !valid_identity(cluster) || nodes.is_empty() {
            bail!("libvirt fencing cluster allowlist has no nodes")
        }
        for (node, domain_uuid) in nodes {
            if !valid_identity(node) {
                bail!("libvirt fencing node identifier is invalid")
            }
            validate_libvirt_domain_uuid(domain_uuid)?;
            if !configured_domains.insert(domain_uuid.to_ascii_lowercase()) {
                bail!("libvirt fencing domain UUID is assigned more than once")
            }
        }
    }
    Ok(config)
}

#[cfg(target_os = "linux")]
fn decode_fixed_hex<const N: usize>(value: &str, description: &str) -> Result<[u8; N]> {
    if value.len() != N * 2 {
        bail!("{description} has an invalid encoded length")
    }
    let mut decoded = [0_u8; N];
    for (index, chunk) in value.as_bytes().chunks_exact(2).enumerate() {
        let nibble = |byte: u8| match byte {
            b'0'..=b'9' => Some(byte - b'0'),
            b'a'..=b'f' => Some(byte - b'a' + 10),
            b'A'..=b'F' => Some(byte - b'A' + 10),
            _ => None,
        };
        let high = nibble(chunk[0]).context("invalid hexadecimal encoding")?;
        let low = nibble(chunk[1]).context("invalid hexadecimal encoding")?;
        decoded[index] = (high << 4) | low;
    }
    Ok(decoded)
}

#[cfg(target_os = "linux")]
fn read_secure_libvirt_trust_owned_by(path: &Path, owner_uid: u32) -> Result<LibvirtFencingTrust> {
    use std::os::unix::fs::MetadataExt;

    let parent = path
        .parent()
        .context("libvirt trust configuration has no parent")?;
    let parent_metadata = fs::symlink_metadata(parent)?;
    if !parent_metadata.is_dir()
        || parent_metadata.file_type().is_symlink()
        || parent_metadata.uid() != owner_uid
        || parent_metadata.mode() & 0o022 != 0
    {
        bail!("libvirt trust configuration directory is not securely owned")
    }
    let metadata = fs::symlink_metadata(path).context("inspect libvirt trust configuration")?;
    if !metadata.is_file()
        || metadata.file_type().is_symlink()
        || metadata.uid() != owner_uid
        || metadata.mode() & 0o022 != 0
        || metadata.len() > 16 * 1024
    {
        bail!("libvirt trust configuration is not a secure owner-owned file")
    }
    let bytes = fs::read(path).context("read libvirt trust configuration")?;
    let trust: LibvirtFencingTrust =
        serde_json::from_slice(&bytes).context("parse libvirt trust configuration")?;
    if trust.keys.is_empty()
        || trust.keys.len() > 32
        || trust.threshold == 0
        || trust.threshold > trust.keys.len()
    {
        bail!("libvirt fencing trust threshold or key count is invalid")
    }
    for (key_id, encoded_key) in &trust.keys {
        if key_id.is_empty()
            || key_id.len() > 64
            || !key_id
                .bytes()
                .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'.' | b'_' | b'-'))
        {
            bail!("libvirt fencing trust key ID is invalid")
        }
        let key_bytes = decode_fixed_hex::<32>(encoded_key, "public key")?;
        VerifyingKey::from_bytes(&key_bytes).context("parse Ed25519 trust key")?;
    }
    Ok(trust)
}

#[cfg(target_os = "linux")]
fn libvirt_grant_signing_bytes(
    claims: &homekhelper_privileged::LibvirtFenceGrantClaims,
) -> Result<Vec<u8>> {
    let mut bytes = b"HomeKhelper-LibvirtFenceGrant-v1\0".to_vec();
    bytes.extend(serde_json::to_vec(claims).context("serialize libvirt fencing grant")?);
    Ok(bytes)
}

#[cfg(target_os = "linux")]
fn unix_time_seconds() -> Result<u64> {
    Ok(SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .context("system clock predates Unix epoch")?
        .as_secs())
}

#[cfg(target_os = "linux")]
fn verify_libvirt_fence_grant_at(
    command: &LibvirtFenceCommand,
    trust_path: &Path,
    owner_uid: u32,
    now_unix_seconds: u64,
) -> Result<()> {
    use std::collections::BTreeSet;

    homekhelper_privileged::validate_libvirt_fence_command(command)?;
    let claims = &command.grant.claims;
    if claims.issued_at_unix_seconds > now_unix_seconds
        || claims.expires_at_unix_seconds <= now_unix_seconds
        || claims.expires_at_unix_seconds - claims.issued_at_unix_seconds > 300
        || now_unix_seconds - claims.issued_at_unix_seconds > 300
    {
        bail!("libvirt fencing grant is stale or expired")
    }
    let trust = read_secure_libvirt_trust_owned_by(trust_path, owner_uid)?;
    let message = libvirt_grant_signing_bytes(claims)?;
    let mut accepted = BTreeSet::new();
    for signed in &command.grant.signatures {
        if !accepted.insert(signed.key_id.as_str()) {
            bail!("libvirt fencing grant repeats a signing key")
        }
        let encoded_key = trust
            .keys
            .get(&signed.key_id)
            .context("libvirt fencing grant uses an untrusted key")?;
        let key_bytes = decode_fixed_hex::<32>(encoded_key, "public key")?;
        let verifying_key =
            VerifyingKey::from_bytes(&key_bytes).context("parse Ed25519 trust key")?;
        let signature_bytes = decode_fixed_hex::<64>(&signed.signature_hex, "signature")?;
        let signature = Signature::from_bytes(&signature_bytes);
        verifying_key
            .verify_strict(&message, &signature)
            .context("libvirt fencing grant signature is invalid")?;
    }
    if accepted.len() < trust.threshold {
        bail!("libvirt fencing grant does not meet the trusted signing threshold")
    }
    Ok(())
}

#[cfg(target_os = "linux")]
fn read_libvirt_fence_ledger_owned_by(path: &Path, owner_uid: u32) -> Result<LibvirtFenceLedger> {
    use std::os::unix::fs::MetadataExt;

    match fs::symlink_metadata(path) {
        Ok(metadata) => {
            if !metadata.is_file()
                || metadata.file_type().is_symlink()
                || metadata.uid() != owner_uid
                || metadata.mode() & 0o077 != 0
                || metadata.len() > 256 * 1024
            {
                bail!("libvirt fencing ledger is not a secure root-owned file")
            }
            let bytes = fs::read(path).context("read libvirt fencing ledger")?;
            serde_json::from_slice(&bytes).context("parse libvirt fencing ledger")
        }
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => {
            Ok(LibvirtFenceLedger::default())
        }
        Err(error) => Err(error).context("inspect libvirt fencing ledger"),
    }
}

#[cfg(target_os = "linux")]
fn write_libvirt_fence_ledger_owned_by(
    path: &Path,
    ledger: &LibvirtFenceLedger,
    owner_uid: u32,
) -> Result<()> {
    use std::os::unix::fs::{MetadataExt, OpenOptionsExt};

    let bytes = serde_json::to_vec(ledger).context("serialize libvirt fencing ledger")?;
    if bytes.len() > 256 * 1024 {
        bail!("libvirt fencing ledger exceeds its size limit")
    }
    let parent = path
        .parent()
        .context("libvirt fencing ledger has no parent")?;
    let metadata = fs::symlink_metadata(parent)?;
    if !metadata.is_dir()
        || metadata.file_type().is_symlink()
        || metadata.uid() != owner_uid
        || metadata.mode() & 0o077 != 0
    {
        bail!("libvirt fencing ledger directory is not securely owned")
    }
    let temporary = parent.join(format!(".libvirt-fencing-{}.tmp", std::process::id()));
    let mut file = OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(0o600)
        .open(&temporary)
        .context("create temporary libvirt fencing ledger")?;
    let result = (|| {
        file.write_all(&bytes)
            .context("write libvirt fencing ledger")?;
        file.sync_all().context("sync libvirt fencing ledger")?;
        fs::rename(&temporary, path).context("install libvirt fencing ledger")?;
        File::open(parent)?
            .sync_all()
            .context("sync libvirt fencing ledger directory")?;
        Ok(())
    })();
    if result.is_err() {
        let _ = fs::remove_file(&temporary);
    }
    result
}

#[cfg(target_os = "linux")]
fn libvirt_command(virsh: &Path, arguments: &[&str]) -> Result<String> {
    let mut child = Command::new(virsh)
        .env_clear()
        .env("LANG", "C")
        .env("LC_ALL", "C")
        .args(["--connect", "qemu:///system"])
        .args(arguments)
        .stdout(Stdio::piped())
        .stderr(Stdio::null())
        .spawn()
        .context("execute fixed libvirt operation")?;
    let status = wait_for_child_with_timeout(
        &mut child,
        Duration::from_secs(10),
        "fixed libvirt operation",
    )?;
    if !status.success() {
        bail!("fixed libvirt operation failed")
    }
    let stdout = child
        .stdout
        .take()
        .context("capture fixed libvirt output")?;
    let mut output = Vec::new();
    stdout
        .take(16 * 1024 + 1)
        .read_to_end(&mut output)
        .context("read fixed libvirt output")?;
    if output.len() > 16 * 1024 {
        bail!("libvirt returned unexpectedly large output")
    }
    String::from_utf8(output).context("libvirt returned non-UTF-8 output")
}

#[cfg(target_os = "linux")]
fn validate_libvirt_persistent_off(virsh: &Path, domain_uuid: &str) -> Result<()> {
    validate_libvirt_domain_uuid(domain_uuid)?;
    let domain_state = libvirt_command(virsh, &["domstate", "--domain", domain_uuid])?;
    if domain_state.trim() != "shut off" {
        bail!("allowlisted libvirt domain is not shut off")
    }
    let info = libvirt_command(virsh, &["dominfo", "--domain", domain_uuid])?;
    let has_uuid = info.lines().any(|line| {
        line.split_once(':').is_some_and(|(key, value)| {
            key.trim() == "UUID" && value.trim().eq_ignore_ascii_case(domain_uuid)
        })
    });
    let autostart_disabled = info.lines().any(|line| {
        line.split_once(':')
            .is_some_and(|(key, value)| key.trim() == "Autostart" && value.trim() == "disable")
    });
    if !has_uuid || !autostart_disabled {
        bail!("libvirt did not confirm exact UUID and persistent autostart disablement")
    }
    Ok(())
}

#[cfg(target_os = "linux")]
struct LibvirtFenceLock(PathBuf);

#[cfg(target_os = "linux")]
impl Drop for LibvirtFenceLock {
    fn drop(&mut self) {
        let _ = fs::remove_file(&self.0);
        if let Some(parent) = self.0.parent() {
            let _ = File::open(parent).and_then(|directory| directory.sync_all());
        }
    }
}

#[cfg(target_os = "linux")]
fn acquire_libvirt_fence_lock(path: &Path, owner_uid: u32) -> Result<LibvirtFenceLock> {
    use std::os::unix::fs::{MetadataExt, OpenOptionsExt};

    let parent = path
        .parent()
        .context("libvirt fencing lock has no parent")?;
    let metadata = fs::symlink_metadata(parent)?;
    if !metadata.is_dir()
        || metadata.file_type().is_symlink()
        || metadata.uid() != owner_uid
        || metadata.mode() & 0o077 != 0
    {
        bail!("libvirt fencing lock directory is not securely owned")
    }
    let mut file = OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(0o600)
        .open(path)
        .context("libvirt fencing lock is held or unavailable")?;
    writeln!(file, "pid={}", std::process::id())?;
    file.sync_all()?;
    File::open(parent)?.sync_all()?;
    Ok(LibvirtFenceLock(path.to_path_buf()))
}

#[cfg(target_os = "linux")]
fn fence_libvirt_domain_with(
    command: &LibvirtFenceCommand,
    backend: &LibvirtFenceBackend<'_>,
) -> Result<LibvirtFenceReceipt> {
    let _lock = acquire_libvirt_fence_lock(backend.lock_path, backend.owner_uid)?;
    verify_libvirt_fence_grant_at(
        command,
        backend.trust_path,
        backend.owner_uid,
        backend.now_unix_seconds,
    )?;
    let config = read_secure_libvirt_config_owned_by(backend.config_path, backend.owner_uid)?;
    let domain_uuid = config
        .clusters
        .get(&command.cluster_id)
        .and_then(|nodes| nodes.get(&command.node_id))
        .context("requested node is not in the libvirt fencing allowlist")?
        .clone();
    let mut ledger = read_libvirt_fence_ledger_owned_by(backend.ledger_path, backend.owner_uid)?;
    let ledger_key = format!("{}:{}", command.cluster_id, command.node_id);
    if let Some(previous) = ledger.fences.get(&ledger_key) {
        if previous.cluster_id != command.cluster_id {
            bail!("node identity is already fenced under a different cluster")
        }
        if command.authority_epoch < previous.authority_epoch {
            bail!("libvirt fence request would roll back the authority epoch")
        }
        if command.authority_epoch == previous.authority_epoch
            && previous.operation_id != command.operation_id
        {
            bail!("libvirt fence epoch is already bound to another operation")
        }
    }

    // Persist intent before the first libvirt mutation. If the helper or host stops between
    // disabling autostart and writing the completed receipt, the pending record still blocks
    // this VM from holding policy authority after restart. Repeating the same signed operation
    // is safe: the fixed libvirt operations below are idempotent and the epoch/operation binding
    // above rejects a conflicting retry.
    let record = LibvirtFenceRecord {
        cluster_id: command.cluster_id.clone(),
        node_id: command.node_id.clone(),
        domain_uuid: domain_uuid.clone(),
        authority_epoch: command.authority_epoch,
        operation_id: command.operation_id.clone(),
        state: LibvirtFenceRecordState::Pending,
    };
    ledger.fences.insert(ledger_key.clone(), record.clone());
    write_libvirt_fence_ledger_owned_by(backend.ledger_path, &ledger, backend.owner_uid)
        .context("durably record pending libvirt fence before stopping VM")?;

    if let Err(error) = libvirt_command(backend.virsh, &["autostart", "--disable", &domain_uuid]) {
        return Err(error).context("disable persistent libvirt autostart");
    }
    let state = libvirt_command(backend.virsh, &["domstate", "--domain", &domain_uuid])?;
    if state.trim() != "shut off" {
        libvirt_command(backend.virsh, &["destroy", "--domain", &domain_uuid])
            .context("force-stop allowlisted libvirt domain")?;
    }
    validate_libvirt_persistent_off(backend.virsh, &domain_uuid)?;

    let mut record = record;
    record.state = LibvirtFenceRecordState::Fenced;
    ledger.fences.insert(ledger_key, record);
    write_libvirt_fence_ledger_owned_by(backend.ledger_path, &ledger, backend.owner_uid)
        .context("durably record persistent libvirt fence")?;
    Ok(LibvirtFenceReceipt {
        cluster_id: command.cluster_id.clone(),
        node_id: command.node_id.clone(),
        domain_uuid,
        authority_epoch: command.authority_epoch,
        operation_id: command.operation_id.clone(),
    })
}

#[cfg(target_os = "linux")]
fn verify_libvirt_fence_with(
    command: &LibvirtFenceCommand,
    backend: &LibvirtFenceBackend<'_>,
) -> Result<LibvirtFenceReceipt> {
    let _lock = acquire_libvirt_fence_lock(backend.lock_path, backend.owner_uid)?;
    verify_libvirt_fence_grant_at(
        command,
        backend.trust_path,
        backend.owner_uid,
        backend.now_unix_seconds,
    )?;
    let config = read_secure_libvirt_config_owned_by(backend.config_path, backend.owner_uid)?;
    let domain_uuid = config
        .clusters
        .get(&command.cluster_id)
        .and_then(|nodes| nodes.get(&command.node_id))
        .context("requested node is not in the libvirt fencing allowlist")?;
    let ledger = read_libvirt_fence_ledger_owned_by(backend.ledger_path, backend.owner_uid)?;
    let ledger_key = format!("{}:{}", command.cluster_id, command.node_id);
    let record = ledger
        .fences
        .get(&ledger_key)
        .context("no durable libvirt fencing record exists")?;
    if record.cluster_id != command.cluster_id
        || record.domain_uuid != *domain_uuid
        || record.authority_epoch != command.authority_epoch
        || record.operation_id != command.operation_id
        || record.state != LibvirtFenceRecordState::Fenced
    {
        bail!("durable libvirt fencing record is incomplete or does not match the request")
    }
    validate_libvirt_persistent_off(backend.virsh, domain_uuid)?;
    Ok(LibvirtFenceReceipt {
        cluster_id: command.cluster_id.clone(),
        node_id: command.node_id.clone(),
        domain_uuid: domain_uuid.clone(),
        authority_epoch: command.authority_epoch,
        operation_id: command.operation_id.clone(),
    })
}

#[cfg(target_os = "linux")]
fn check_libvirt_authority_with(
    command: &LibvirtAuthorityCheckCommand,
    backend: &LibvirtFenceBackend<'_>,
) -> Result<()> {
    use homekhelper_privileged::validate_libvirt_authority_check;

    validate_libvirt_authority_check(command)?;
    let _lock = acquire_libvirt_fence_lock(backend.lock_path, backend.owner_uid)?;
    let config = read_secure_libvirt_config_owned_by(backend.config_path, backend.owner_uid)?;
    let domain_uuid = config
        .clusters
        .get(&command.cluster_id)
        .and_then(|nodes| nodes.get(&command.node_id))
        .context("requested node is not in the local libvirt fencing allowlist")?;
    let ledger = read_libvirt_fence_ledger_owned_by(backend.ledger_path, backend.owner_uid)?;
    if ledger
        .fences
        .contains_key(&format!("{}:{}", command.cluster_id, command.node_id))
    {
        bail!("node has a durable libvirt fence record and requires explicit re-enrollment")
    }

    let state = libvirt_command(backend.virsh, &["domstate", "--domain", domain_uuid])?;
    if state.trim() != "running" {
        bail!("allowlisted libvirt domain is not running")
    }
    let info = libvirt_command(backend.virsh, &["dominfo", "--domain", domain_uuid])?;
    let autostart = info
        .lines()
        .find_map(|line| {
            let (name, value) = line.split_once(':')?;
            name.trim()
                .eq_ignore_ascii_case("Autostart")
                .then_some(value.trim())
        })
        .ok_or_else(|| anyhow!("libvirt did not report domain autostart state"))?;
    if !autostart.eq_ignore_ascii_case("enable") {
        bail!("allowlisted libvirt domain does not have persistent autostart enabled")
    }
    Ok(())
}

#[cfg(target_os = "linux")]
fn write_root_owned_atomic(path: &Path, bytes: &[u8], mode: u32) -> Result<()> {
    use std::os::unix::fs::{MetadataExt, OpenOptionsExt, PermissionsExt};

    let parent = path.parent().context("atomic file has no parent")?;
    let parent_metadata = fs::symlink_metadata(parent)?;
    if !parent_metadata.is_dir()
        || parent_metadata.file_type().is_symlink()
        || parent_metadata.uid() != 0
        || parent_metadata.mode() & 0o022 != 0
    {
        bail!("atomic file parent is not securely root-owned")
    }
    if let Ok(metadata) = fs::symlink_metadata(path)
        && (metadata.file_type().is_symlink()
            || !metadata.is_file()
            || metadata.uid() != 0
            || metadata.mode() & 0o077 != 0)
    {
        bail!("atomic file destination is not securely root-owned")
    }
    let temporary = parent.join(format!(".luks-boot-{}.tmp", uuid::Uuid::new_v4()));
    let mut file = OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(mode)
        .custom_flags(libc::O_NOFOLLOW)
        .open(&temporary)?;
    let result = (|| -> Result<()> {
        file.write_all(bytes)?;
        file.sync_all()?;
        fs::set_permissions(&temporary, fs::Permissions::from_mode(mode))?;
        fs::rename(&temporary, path)?;
        sync_directory(parent)?;
        Ok(())
    })();
    if result.is_err() {
        let _ = fs::remove_file(&temporary);
    }
    result
}

#[cfg(target_os = "linux")]
fn prune_expired_core_release_candidates(root: &Path, active_job: uuid::Uuid) -> Result<()> {
    use std::os::unix::fs::MetadataExt;

    for entry in fs::read_dir(root).context("list root-only core release candidates")? {
        let entry = entry?;
        let name = entry.file_name();
        let Some(name) = name.to_str() else {
            bail!("core release candidate root contains a non-UTF-8 entry")
        };
        let Ok(job_id) = uuid::Uuid::parse_str(name) else {
            bail!("core release candidate root contains an unexpected entry")
        };
        if job_id == active_job {
            continue;
        }
        let path = entry.path();
        let metadata =
            fs::symlink_metadata(&path).context("inspect abandoned core release candidate")?;
        if !metadata.is_dir()
            || metadata.file_type().is_symlink()
            || metadata.uid() != 0
            || metadata.mode() & 0o077 != 0
        {
            bail!("abandoned core release candidate has unsafe metadata")
        }
        let expired = metadata
            .modified()
            .ok()
            .and_then(|modified| SystemTime::now().duration_since(modified).ok())
            .is_some_and(|age| age >= CORE_RELEASE_CANDIDATE_MAX_AGE);
        if expired {
            fs::remove_dir_all(&path).context("remove expired core release candidate")?;
        }
    }
    Ok(())
}

#[cfg(target_os = "linux")]
fn read_root_core_release_candidate_id(candidate: &Path) -> Result<uuid::Uuid> {
    use std::os::unix::fs::MetadataExt;

    let expected_root = Path::new(CORE_RELEASE_PREPARED_ROOT);
    let job_directory = candidate
        .parent()
        .context("core release candidate has no job directory")?;
    if job_directory.parent() != Some(expected_root) {
        bail!("core release candidate is outside its fixed root-only directory")
    }
    for path in [expected_root, job_directory, candidate] {
        let metadata = fs::symlink_metadata(path).context("inspect core release candidate path")?;
        if !metadata.is_dir()
            || metadata.file_type().is_symlink()
            || metadata.uid() != 0
            || metadata.mode() & 0o077 != 0
        {
            bail!("core release candidate directories must be root-only real directories")
        }
    }
    let manifest = candidate.join("generation.json");
    let metadata =
        fs::symlink_metadata(&manifest).context("inspect prepared generation manifest")?;
    if !metadata.is_file()
        || metadata.file_type().is_symlink()
        || metadata.uid() != 0
        || metadata.mode() & 0o022 != 0
        || metadata.len() > 1024 * 1024
    {
        bail!("prepared generation manifest has unsafe metadata")
    }
    let value: serde_json::Value =
        serde_json::from_slice(&fs::read(&manifest).context("read prepared generation manifest")?)?;
    let id = value
        .get("id")
        .or_else(|| {
            value
                .get("unsigned")
                .and_then(|unsigned| unsigned.get("id"))
        })
        .and_then(serde_json::Value::as_str)
        .context("prepared generation manifest has no unsigned id")?;
    uuid::Uuid::parse_str(id).context("prepared generation manifest id is invalid")
}

#[cfg(target_os = "linux")]
fn read_podman_runtime_override(path: &Path) -> Result<Option<Vec<u8>>> {
    let metadata = match fs::symlink_metadata(path) {
        Ok(metadata) => metadata,
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => return Ok(None),
        Err(error) => return Err(error).context("inspect Podman runtime override"),
    };
    if !metadata.is_file()
        || metadata.file_type().is_symlink()
        || metadata.uid() != 0
        || metadata.mode() & 0o777 != 0o644
        || metadata.len() > 4096
    {
        bail!("Podman runtime override is not a bounded root-owned regular file")
    }
    fs::read(path)
        .map(Some)
        .context("read HomeKhelper Podman runtime override")
}

#[cfg(target_os = "linux")]
fn write_podman_runtime_override(path: &Path, contents: &[u8]) -> Result<()> {
    if contents != b"# Managed by HomeKhelper. Do not edit.\n[Service]\nEnvironment=HOMEKHELPER_PODMAN_RUNTIME=true\n"
        && contents
            != b"# Managed by HomeKhelper. Do not edit.\n[Service]\nEnvironment=HOMEKHELPER_PODMAN_RUNTIME=false\n"
    {
        bail!("Podman runtime override content is not one of the fixed settings")
    }
    let parent = path
        .parent()
        .context("Podman runtime override has no parent")?;
    ensure_root_owned_directory(parent, 0o755)?;
    if let Some(current) = read_podman_runtime_override(path)?
        && current != b"# Managed by HomeKhelper. Do not edit.\n[Service]\nEnvironment=HOMEKHELPER_PODMAN_RUNTIME=true\n"
        && current
            != b"# Managed by HomeKhelper. Do not edit.\n[Service]\nEnvironment=HOMEKHELPER_PODMAN_RUNTIME=false\n"
    {
        bail!("refusing to replace an unrecognized Podman runtime override")
    }
    let temporary = parent.join(format!(".homekhelper-podman-{}.tmp", uuid::Uuid::new_v4()));
    let mut file = OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(0o644)
        .custom_flags(libc::O_NOFOLLOW)
        .open(&temporary)
        .context("create temporary Podman runtime override")?;
    let result = (|| -> Result<()> {
        file.write_all(contents)?;
        file.sync_all()?;
        fs::set_permissions(&temporary, fs::Permissions::from_mode(0o644))?;
        fs::rename(&temporary, path).context("publish Podman runtime override")?;
        sync_directory(parent)
    })();
    if result.is_err() {
        let _ = fs::remove_file(&temporary);
    }
    result
}

#[cfg(target_os = "linux")]
fn with_podman_runtime_config_lock<T>(operation: impl FnOnce() -> Result<T>) -> Result<T> {
    use std::os::unix::fs::{MetadataExt, OpenOptionsExt};

    const LOCK_PATH: &str = "/run/homekhelper-podman-runtime.lock";
    let parent = Path::new("/run");
    let metadata = fs::symlink_metadata(parent).context("inspect Podman runtime lock parent")?;
    if !metadata.is_dir()
        || metadata.file_type().is_symlink()
        || metadata.uid() != 0
        || metadata.mode() & 0o022 != 0
    {
        bail!("Podman runtime lock parent is not securely root-owned")
    }
    let lock = OpenOptions::new()
        .read(true)
        .write(true)
        .create(true)
        .mode(0o600)
        .custom_flags(libc::O_NOFOLLOW)
        .open(LOCK_PATH)
        .context("open Podman runtime configuration lock")?;
    let metadata = lock.metadata()?;
    if !metadata.is_file() || metadata.uid() != 0 || metadata.mode() & 0o077 != 0 {
        bail!("Podman runtime configuration lock is not a private root-owned file")
    }
    // SAFETY: `lock` owns a successfully opened regular-file descriptor and remains alive for
    // the entire lock scope; flock only changes this descriptor's advisory lock state.
    if unsafe { libc::flock(lock.as_raw_fd(), libc::LOCK_EX) } != 0 {
        return Err(std::io::Error::last_os_error()).context("lock Podman runtime configuration");
    }
    let result = operation();
    // SAFETY: the same live `lock` descriptor acquired LOCK_EX above is used to release that
    // advisory lock; no pointer or memory access is involved.
    let unlock = unsafe { libc::flock(lock.as_raw_fd(), libc::LOCK_UN) };
    if unlock != 0 {
        let error = std::io::Error::last_os_error();
        return match result {
            Ok(_) => Err(error).context("unlock Podman runtime configuration"),
            Err(operation_error) => Err(operation_error).context(format!(
                "Podman runtime configuration lock could not be released: {error}"
            )),
        };
    }
    result
}

#[cfg(target_os = "linux")]
fn luks_boot_credential_path(id: &str) -> Result<PathBuf> {
    homekhelper_privileged::validate_luks_boot_unlock_id(id)?;
    Ok(Path::new(LUKS_BOOT_CREDENTIAL_DIRECTORY).join(format!("{id}.cred")))
}

#[cfg(target_os = "linux")]
fn read_luks_boot_credential_file(path: &Path) -> Result<Option<Vec<u8>>> {
    use std::os::unix::fs::MetadataExt;

    let metadata = match fs::symlink_metadata(path) {
        Ok(metadata) => metadata,
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => return Ok(None),
        Err(error) => return Err(error).context("inspect encrypted LUKS credential"),
    };
    if metadata.file_type().is_symlink()
        || !metadata.is_file()
        || metadata.uid() != 0
        || metadata.mode() & 0o077 != 0
        || !(1..=homekhelper_privileged::MAX_TPM_CIPHERTEXT_BYTES as u64).contains(&metadata.len())
    {
        bail!("encrypted LUKS credential is not securely owned or exceeds its size limit")
    }
    let bytes = fs::read(path).context("read encrypted LUKS credential")?;
    if bytes.len() as u64 != metadata.len() {
        bail!("encrypted LUKS credential changed while it was read")
    }
    Ok(Some(bytes))
}

#[cfg(target_os = "linux")]
fn encrypt_luks_boot_key(id: &str, key: &[u8]) -> Result<Vec<u8>> {
    use zeroize::Zeroize;

    let name = format!("homekhelper-luks-{id}");
    let mut ciphertext = systemd_creds_tpm_named(
        "encrypt",
        key,
        homekhelper_privileged::MAX_TPM_CIPHERTEXT_BYTES,
        &name,
    )?;
    let mut decrypted = systemd_creds_tpm_named(
        "decrypt",
        &ciphertext,
        homekhelper_privileged::MAX_TPM_CREDENTIAL_BYTES,
        &name,
    )?;
    if decrypted.as_slice() != key {
        decrypted.zeroize();
        ciphertext.zeroize();
        bail!("systemd TPM credential round trip did not match the LUKS key")
    }
    decrypted.zeroize();
    Ok(ciphertext)
}

#[cfg(target_os = "linux")]
fn provision_luks_boot_unlock(command: &LuksBootUnlockProvisionCommand) -> Result<String> {
    command.validate()?;
    with_luks_boot_registry_lock(|| {
        verify_luks_device_identity(&command.device, &command.device_identity)?;
        if !test_luks_key(&command.device, &command.device_identity, &command.key.0)? {
            bail!("LUKS boot credential does not unlock the selected device")
        }
        let mounts = read_storage_mount_registry()?;
        let registered_mount = mounts
            .get(&command.mount.id)
            .context("LUKS boot unlock requires an already registered storage mount")?;
        if registered_mount.filesystem_uuid != command.mount.filesystem_uuid
            || registered_mount.filesystem != command.mount.filesystem
            || registered_mount.device_source != Path::new("/dev/mapper").join(&command.mapper)
        {
            bail!("registered storage mount does not match the LUKS mapper and filesystem")
        }
        let name = command.credential_name()?;
        let credential = encrypt_luks_boot_key(&command.id, &command.key.0)?;
        let path = luks_boot_credential_path(&command.id)?;
        let previous_credential = read_luks_boot_credential_file(&path)?;
        let mut volumes = read_luks_boot_registry()?;
        let previous_registry = volumes.clone();
        let record = LuksBootUnlockRecord {
            id: command.id.clone(),
            device: command.device.clone(),
            device_identity: command.device_identity.clone(),
            mapper: command.mapper.clone(),
            secret_key: command.secret_key.clone(),
            mount: command.mount.clone(),
            credential_name: name.clone(),
        };
        if volumes
            .values()
            .any(|entry| entry.device_identity == record.device_identity && entry.id != record.id)
        {
            bail!("selected LUKS device already has a different boot-unlock enrollment")
        }
        volumes.insert(command.id.clone(), record);
        let result = (|| -> Result<()> {
            write_root_owned_atomic(&path, &credential, 0o600)?;
            write_luks_boot_registry(&volumes)?;
            enable_luks_boot_unit(&command.id)
        })();
        if let Err(error) = result {
            let rollback_files = restore_luks_boot_files(
                &command.id,
                previous_credential.as_deref(),
                &previous_registry,
            );
            let rollback_unit = if previous_credential.is_none() {
                disable_luks_boot_unit(&command.id)
            } else {
                Ok(())
            };
            if let Err(rollback_error) = rollback_files {
                bail!(
                    "LUKS boot enrollment failed ({error:#}); credential/registry rollback also failed ({rollback_error:#})"
                )
            }
            if let Err(rollback_error) = rollback_unit {
                bail!(
                    "LUKS boot enrollment failed ({error:#}); unit rollback also failed ({rollback_error:#})"
                )
            }
            return Err(error).context("LUKS boot enrollment failed; prior state restored");
        }
        Ok(name)
    })
}

#[cfg(target_os = "linux")]
fn restore_luks_boot_files(
    id: &str,
    credential: Option<&[u8]>,
    volumes: &BTreeMap<String, LuksBootUnlockRecord>,
) -> Result<()> {
    let path = luks_boot_credential_path(id)?;
    match credential {
        Some(bytes) => write_root_owned_atomic(&path, bytes, 0o600)?,
        None => match fs::remove_file(&path) {
            Ok(()) => sync_directory(Path::new(LUKS_BOOT_CREDENTIAL_DIRECTORY))?,
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => {}
            Err(error) => {
                return Err(error).context("remove staged LUKS credential during rollback");
            }
        },
    }
    write_luks_boot_registry(volumes)
}

#[cfg(target_os = "linux")]
fn enable_luks_boot_unit(id: &str) -> Result<()> {
    homekhelper_privileged::validate_luks_boot_unlock_id(id)?;
    let unit = format!("homekhelper-luks-boot@{id}.service");
    let status = system_command("systemctl")
        .args(["enable", "--no-reload", &unit])
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .status()
        .context("enable fixed LUKS boot unit")?;
    if !status.success() {
        bail!("systemd refused to enable the fixed LUKS boot unit")
    }
    Ok(())
}

#[cfg(target_os = "linux")]
fn disable_luks_boot_unit(id: &str) -> Result<()> {
    homekhelper_privileged::validate_luks_boot_unlock_id(id)?;
    let unit = format!("homekhelper-luks-boot@{id}.service");
    let status = system_command("systemctl")
        .args(["disable", "--no-reload", &unit])
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .status()
        .context("disable fixed LUKS boot unit")?;
    if !status.success() {
        bail!("systemd refused to disable the fixed LUKS boot unit")
    }
    Ok(())
}

#[cfg(target_os = "linux")]
fn revoke_luks_boot_unlock(command: &LuksBootUnlockRevokeCommand) -> Result<()> {
    command.validate()?;
    with_luks_boot_registry_lock(|| {
        verify_luks_device_identity(&command.device, &command.device_identity)?;
        let mut volumes = read_luks_boot_registry()?;
        let record = volumes
            .get(&command.id)
            .context("LUKS boot-unlock enrollment is not registered")?;
        if record.device != command.device
            || record.device_identity != command.device_identity
            || record.mount.id != command.mount_id
        {
            bail!("LUKS boot-unlock record does not match the selected device")
        }
        let previous_credential =
            read_luks_boot_credential_file(&luks_boot_credential_path(&command.id)?)?
                .context("registered LUKS boot credential is missing")?;
        let previous_registry = volumes.clone();
        if let Err(error) = disable_luks_boot_unit(&command.id) {
            return match enable_luks_boot_unit(&command.id) {
                Ok(()) => Err(error).context("could not disable LUKS boot unit; previous enablement restored"),
                Err(rollback_error) => Err(error).context(format!(
                    "could not disable LUKS boot unit and could not restore enablement: {rollback_error:#}"
                )),
            };
        }
        volumes.remove(&command.id);
        let result = (|| -> Result<()> {
            write_luks_boot_registry(&volumes)?;
            fs::remove_file(luks_boot_credential_path(&command.id)?)?;
            sync_directory(Path::new(LUKS_BOOT_CREDENTIAL_DIRECTORY))?;
            Ok(())
        })();
        if let Err(error) = result {
            let rollback = restore_luks_boot_files(
                &command.id,
                Some(&previous_credential),
                &previous_registry,
            );
            let reenable = enable_luks_boot_unit(&command.id);
            if let Err(rollback_error) = rollback {
                bail!(
                    "revocation failed ({error:#}); state rollback also failed ({rollback_error:#})"
                )
            }
            if let Err(rollback_error) = reenable {
                bail!(
                    "revocation failed ({error:#}); unit re-enable rollback also failed ({rollback_error:#})"
                )
            }
            return Err(error)
                .context("LUKS boot-unlock revocation failed; previous state restored");
        }
        Ok(())
    })
}

#[cfg(target_os = "linux")]
fn rotate_luks_key_locked(command: &LuksRotateKeyCommand) -> Result<()> {
    verify_luks_device_identity(&command.device, &command.device_identity)?;
    ensure_storage_device_is_unmounted(&command.device)?;
    ensure_luks_device_has_no_holders(&command.device)?;
    if command.old_key.0 == command.new_key.0 {
        bail!("replacement LUKS key must differ from the current key")
    }
    let old_key_works = test_luks_key(
        &command.device,
        &command.device_identity,
        &command.old_key.0,
    )?;
    let new_key_works = test_luks_key(
        &command.device,
        &command.device_identity,
        &command.new_key.0,
    )?;
    if !old_key_works {
        if new_key_works {
            sync_luks_boot_credentials_for_rotation_locked(command)?;
            return Ok(());
        }
        bail!("neither supplied LUKS key is valid")
    }
    if !new_key_works {
        add_luks_key(
            &command.device,
            &command.device_identity,
            &command.old_key.0,
            &command.new_key.0,
        )?;
        if !test_luks_key(
            &command.device,
            &command.device_identity,
            &command.new_key.0,
        )? {
            bail!("replacement LUKS key verification failed; the old key remains usable")
        }
    }
    sync_luks_boot_credentials_for_rotation_locked(command)?;
    for _ in 0..32 {
        if !test_luks_key(
            &command.device,
            &command.device_identity,
            &command.old_key.0,
        )? {
            break;
        }
        let removal = remove_luks_key(
            &command.device,
            &command.device_identity,
            &command.old_key.0,
        );
        let old_key_still_works = test_luks_key(
            &command.device,
            &command.device_identity,
            &command.old_key.0,
        )?;
        if removal.is_err() && old_key_still_works {
            return removal
                .context("remove previous LUKS key while retaining the verified replacement");
        }
        if old_key_still_works {
            bail!("previous LUKS key remains valid after removing a matching keyslot")
        }
    }
    if test_luks_key(
        &command.device,
        &command.device_identity,
        &command.old_key.0,
    )? {
        bail!("previous LUKS key remains valid after keyslot rotation")
    }
    if !test_luks_key(
        &command.device,
        &command.device_identity,
        &command.new_key.0,
    )? {
        bail!("replacement LUKS key could not be verified after removing the previous key")
    }
    Ok(())
}

#[cfg(target_os = "linux")]
fn sync_luks_boot_credentials_for_rotation_locked(command: &LuksRotateKeyCommand) -> Result<()> {
    match fs::symlink_metadata(LUKS_BOOT_REGISTRY_FILE) {
        Ok(_) => {}
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => return Ok(()),
        Err(error) => return Err(error).context("inspect LUKS boot registry before key rotation"),
    }
    {
        let mut volumes = read_luks_boot_registry()?;
        let ids: Vec<String> = volumes
            .iter()
            .filter(|(_, record)| {
                record.device == command.device
                    && record.device_identity == command.device_identity
                    && record.secret_key == command.old_secret_key
            })
            .map(|(id, _)| id.clone())
            .collect();
        if ids.is_empty() {
            return Ok(());
        }
        let old_registry = volumes.clone();
        let mut old_credentials = BTreeMap::new();
        for id in &ids {
            old_credentials.insert(id.clone(), fs::read(luks_boot_credential_path(id)?)?);
        }
        let mut encrypted = BTreeMap::new();
        for id in &ids {
            encrypted.insert(id.clone(), encrypt_luks_boot_key(id, &command.new_key.0)?);
            let record = volumes.get_mut(id).context("rotation record disappeared")?;
            record.secret_key.clone_from(&command.new_secret_key);
        }
        let result = (|| -> Result<()> {
            for (id, bytes) in &encrypted {
                write_root_owned_atomic(&luks_boot_credential_path(id)?, bytes, 0o600)?;
            }
            write_luks_boot_registry(&volumes)
        })();
        if let Err(error) = result {
            for (id, bytes) in &old_credentials {
                let _ = write_root_owned_atomic(&luks_boot_credential_path(id)?, bytes, 0o600);
            }
            let _ = write_luks_boot_registry(&old_registry);
            return Err(error)
                .context("LUKS key rotation could not synchronize its TPM boot credential");
        }
        Ok(())
    }
}

#[cfg(target_os = "linux")]
fn read_luks_boot_key_from_systemd(id: &str) -> Result<LuksKeyMaterial> {
    use std::os::unix::fs::MetadataExt;

    homekhelper_privileged::validate_luks_boot_unlock_id(id)?;
    let expected_name = format!("homekhelper-luks-{id}");
    let registry = read_luks_boot_registry()?;
    let record = registry
        .get(id)
        .context("LUKS boot-unlock id is not registered")?;
    if record.credential_name != expected_name {
        bail!("LUKS boot credential name does not match its registry id")
    }
    let directory = std::env::var_os("CREDENTIALS_DIRECTORY")
        .context("systemd did not provide a credential directory")?;
    let directory = PathBuf::from(directory);
    let metadata =
        fs::symlink_metadata(&directory).context("inspect systemd credential directory")?;
    if !metadata.is_dir()
        || metadata.file_type().is_symlink()
        || metadata.uid() != 0
        || metadata.mode() & 0o077 != 0
    {
        bail!("systemd credential directory is not securely root-owned")
    }
    let path = directory.join(expected_name);
    let metadata = fs::symlink_metadata(&path).context("inspect decrypted systemd credential")?;
    if !metadata.is_file()
        || metadata.file_type().is_symlink()
        || metadata.uid() != 0
        || metadata.mode() & 0o077 != 0
        || !(8..=4096).contains(&(metadata.len() as usize))
    {
        bail!("decrypted LUKS systemd credential is not securely owned or has an invalid size")
    }
    let key = LuksKeyMaterial(fs::read(path).context("read systemd LUKS credential")?);
    homekhelper_privileged::validate_luks_key(&key)?;
    Ok(key)
}

#[cfg(target_os = "linux")]
fn run_luks_boot_unlock(id: &str) -> Result<()> {
    with_luks_boot_registry_lock(|| run_luks_boot_unlock_locked(id))
}

#[cfg(target_os = "linux")]
fn run_luks_boot_unlock_locked(id: &str) -> Result<()> {
    let volumes = read_luks_boot_registry()?;
    let record = volumes
        .get(id)
        .context("LUKS boot-unlock id is not registered")?;
    verify_luks_device_identity(&record.device, &record.device_identity)?;
    let key = read_luks_boot_key_from_systemd(id)?;
    let command = LuksOpenAndMountCommand {
        device: record.device.clone(),
        device_identity: record.device_identity.clone(),
        mapper: record.mapper.clone(),
        key,
        mount: record.mount.clone(),
    };
    let actions = LinuxActions::default();
    actions
        .open_luks_and_mount(&command)
        .map(|_| ())
        .context("LUKS boot unlock or managed mount failed")
}

#[cfg(target_os = "linux")]
fn read_storage_mount_registry() -> Result<BTreeMap<String, StorageMountRecord>> {
    use std::os::unix::fs::MetadataExt;

    let path = Path::new(STORAGE_MOUNTS_FILE);
    let metadata = match fs::symlink_metadata(path) {
        Ok(metadata) => metadata,
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => return Ok(BTreeMap::new()),
        Err(error) => return Err(error).context("inspect storage mount registry"),
    };
    if metadata.file_type().is_symlink()
        || !metadata.is_file()
        || metadata.uid() != 0
        || metadata.mode() & 0o077 != 0
        || metadata.len() > 64 * 1024
    {
        bail!("storage mount registry is not securely owned or exceeds its limit")
    }
    let registry: StorageMountRegistry =
        serde_json::from_slice(&fs::read(path)?).context("parse storage mount registry")?;
    if registry.mounts.len() > 128 {
        bail!("storage mount registry exceeds its entry limit")
    }
    for (id, record) in &registry.mounts {
        validate_storage_mount_record(id, record, Path::new(STORAGE_MOUNT_ROOT))?;
    }
    Ok(registry.mounts)
}

#[cfg(target_os = "linux")]
fn write_storage_mount_registry(mounts: &BTreeMap<String, StorageMountRecord>) -> Result<()> {
    use std::os::unix::fs::{MetadataExt, OpenOptionsExt};

    let destination = Path::new(STORAGE_MOUNTS_FILE);
    let parent = destination
        .parent()
        .context("storage mount registry has no parent")?;
    let parent_metadata = fs::symlink_metadata(parent)?;
    if parent_metadata.file_type().is_symlink()
        || !parent_metadata.is_dir()
        || parent_metadata.uid() != 0
        || parent_metadata.mode() & 0o022 != 0
    {
        bail!("storage mount registry parent is not securely owned")
    }
    if let Ok(metadata) = fs::symlink_metadata(destination)
        && (metadata.file_type().is_symlink()
            || !metadata.is_file()
            || metadata.uid() != 0
            || metadata.mode() & 0o077 != 0)
    {
        bail!("storage mount registry is not securely owned")
    }
    let borrowed = mounts
        .iter()
        .map(|(id, record)| (id.as_str(), record))
        .collect();
    let bytes = serde_json::to_vec(&StorageMountRegistryWrite { mounts: borrowed })?;
    if bytes.len() > 64 * 1024 {
        bail!("storage mount registry exceeds its size limit")
    }
    let temporary = parent.join(format!(".storage-mounts-{}.tmp", uuid::Uuid::new_v4()));
    let mut file = OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(0o600)
        .custom_flags(libc::O_NOFOLLOW)
        .open(&temporary)
        .context("create temporary storage mount registry")?;
    let result = (|| -> Result<()> {
        file.write_all(&bytes)?;
        file.sync_all()?;
        fs::rename(&temporary, destination)?;
        sync_directory(parent)?;
        Ok(())
    })();
    if result.is_err() {
        let _ = fs::remove_file(&temporary);
    }
    result
}

#[cfg(target_os = "linux")]
fn storage_mount_description(id: &str) -> String {
    format!("HomeKhelper managed storage volume {id}")
}

#[cfg(target_os = "linux")]
fn valid_major_minor(value: &str) -> bool {
    let mut parts = value.split(':');
    parts.next().is_some_and(|part| part.parse::<u32>().is_ok())
        && parts.next().is_some_and(|part| part.parse::<u32>().is_ok())
        && parts.next().is_none()
}

#[cfg(target_os = "linux")]
#[derive(Clone, Debug, PartialEq, Eq)]
struct HostMountInfo {
    mount_major_minor: String,
    mount_path: PathBuf,
    filesystem_type: String,
    source: String,
}

#[cfg(target_os = "linux")]
fn parse_host_mountinfo(input: &str) -> Vec<HostMountInfo> {
    input
        .lines()
        .filter_map(|line| {
            let (before, after) = line.split_once(" - ")?;
            let before: Vec<_> = before.split_whitespace().collect();
            let after: Vec<_> = after.split_whitespace().collect();
            if before.len() < 6 || after.len() < 2 || !valid_major_minor(before[2]) {
                return None;
            }
            Some(HostMountInfo {
                mount_major_minor: before[2].to_owned(),
                mount_path: PathBuf::from(unescape_mount_field(before[4])),
                filesystem_type: after[0].to_owned(),
                source: unescape_mount_field(after[1]),
            })
        })
        .collect()
}

#[cfg(target_os = "linux")]
fn host_mount_at(target: &Path) -> Result<Option<HostMountInfo>> {
    let contents = fs::read_to_string("/proc/1/mountinfo")
        .context("read host mount inventory through PID 1")?;
    Ok(parse_host_mountinfo(&contents)
        .into_iter()
        .rfind(|mount| mount.mount_path == target))
}

#[cfg(target_os = "linux")]
fn storage_mount_unit(target: &Path) -> Result<String> {
    let output = system_command("/usr/bin/systemd-escape")
        .args(["--path", "--suffix=mount"])
        .arg(target)
        .output()
        .context("derive transient systemd mount unit")?;
    if !output.status.success() || output.stdout.len() > 256 {
        bail!("could not derive the managed systemd mount unit")
    }
    let unit = String::from_utf8(output.stdout)?.trim().to_owned();
    if !container_supervision::valid_mount_unit(&unit) {
        bail!("systemd returned an invalid mount unit name")
    }
    Ok(unit)
}

#[cfg(target_os = "linux")]
fn systemd_mount_properties(target: &Path) -> Result<BTreeMap<String, String>> {
    let unit = storage_mount_unit(target)?;
    let output = system_command("/usr/bin/systemctl")
        .args([
            "show",
            "--no-pager",
            "--property=LoadState",
            "--property=ActiveState",
            "--property=Where",
            "--property=What",
            "--property=Type",
            "--property=Options",
            "--property=Description",
            "--property=FragmentPath",
            "--property=SubState",
            "--property=Result",
        ])
        .arg(&unit)
        .output()
        .context("inspect transient systemd mount unit")?;
    if !output.status.success() || output.stdout.len() > 16 * 1024 {
        bail!("could not inspect the transient systemd mount unit")
    }
    let text =
        std::str::from_utf8(&output.stdout).context("systemd mount properties are not UTF-8")?;
    let mut properties = BTreeMap::new();
    for line in text.lines() {
        let Some((key, value)) = line.split_once('=') else {
            continue;
        };
        if properties
            .insert(key.to_owned(), value.to_owned())
            .is_some()
        {
            bail!("systemd returned duplicate mount properties")
        }
    }
    Ok(properties)
}

#[cfg(target_os = "linux")]
fn normalized_mount_options(value: &str) -> BTreeSet<&str> {
    value
        .split(',')
        .filter(|option| !option.is_empty())
        .collect()
}

#[cfg(target_os = "linux")]
fn storage_mount_options_are_safe(
    filesystem: &ManagedStorageFilesystem,
    options: &BTreeSet<&str>,
) -> bool {
    options.iter().all(|option| {
        matches!(
            *option,
            "rw" | "nosuid"
                | "nodev"
                | "noexec"
                | "relatime"
                | "noatime"
                | "strictatime"
                | "lazytime"
                | "diratime"
                | "seclabel"
        ) || match filesystem {
            ManagedStorageFilesystem::Btrfs => {
                matches!(
                    *option,
                    "discard=async"
                        | "discard=sync"
                        | "nodiscard"
                        | "space_cache=v1"
                        | "space_cache=v2"
                        | "ssd"
                        | "ssd_spread"
                        | "nossd"
                ) || option
                    .strip_prefix("subvolid=")
                    .is_some_and(|id| id.parse::<u64>().is_ok_and(|id| id >= 5))
                    || option
                        .strip_prefix("subvol=")
                        .is_some_and(valid_btrfs_subvolume_option)
            }
            ManagedStorageFilesystem::Ext4 => false,
            ManagedStorageFilesystem::Ntfs3 => {
                matches!(
                    *option,
                    "acl"
                        | "noacsrules"
                        | "windows_names"
                        | "showmeta"
                        | "hide_dot_files"
                        | "nohidden"
                        | "sys_immutable"
                        | "sparse"
                        | "disable_sparse"
                        | "nocase"
                ) || ["uid=", "gid=", "iocharset=", "fmask=", "dmask="]
                    .iter()
                    .any(|prefix| {
                        option.strip_prefix(prefix).is_some_and(|value| {
                            !value.is_empty()
                                && value.len() <= 64
                                && value.bytes().all(|byte| {
                                    byte.is_ascii_alphanumeric()
                                        || matches!(byte, b'_' | b'-' | b'.')
                                })
                        })
                    })
            }
        }
    })
}

#[cfg(target_os = "linux")]
fn validate_inactive_storage_mount_unit(
    record: &StorageMountRecord,
    properties: &BTreeMap<String, String>,
) -> Result<()> {
    if properties.get("ActiveState").map(String::as_str) == Some("active") {
        bail!("storage recovery cannot replace an active mount unit")
    }
    match properties.get("LoadState").map(String::as_str) {
        Some("not-found") => {
            if properties.get("ActiveState").map(String::as_str) != Some("inactive") {
                bail!("missing storage mount unit has an unexpected active state")
            }
            if ["Where", "What", "Type", "Options", "FragmentPath"]
                .iter()
                .any(|key| properties.get(*key).is_some_and(|value| !value.is_empty()))
            {
                bail!("missing storage mount unit returned unexpected metadata")
            }
            return Ok(());
        }
        Some("loaded") => {}
        _ => bail!("storage recovery found an unexpected systemd unit state"),
    }
    let fragment_path = properties
        .get("FragmentPath")
        .map(String::as_str)
        .unwrap_or_default();
    let where_path = properties
        .get("Where")
        .map(String::as_str)
        .unwrap_or_default();
    let what_path = properties
        .get("What")
        .map(String::as_str)
        .unwrap_or_default();
    let fs_type = properties
        .get("Type")
        .map(String::as_str)
        .unwrap_or_default();
    let description = properties
        .get("Description")
        .map(String::as_str)
        .unwrap_or_default();
    let actual_options = normalized_mount_options(
        properties
            .get("Options")
            .map(String::as_str)
            .unwrap_or_default(),
    );
    let required_options = normalized_mount_options("rw,nosuid,nodev,noexec");
    let unsafe_options = normalized_mount_options("ro,suid,dev,exec,bind,rbind,remount");
    if !fragment_path.starts_with("/run/systemd/transient/")
        || where_path != record.mount_path.to_string_lossy()
        || what_path != record.device_source.to_string_lossy()
        || fs_type != record.filesystem.systemd_type()
        || description != record.description
        || !required_options.is_subset(&actual_options)
        || !actual_options.is_disjoint(&unsafe_options)
        || !storage_mount_options_are_safe(&record.filesystem, &actual_options)
    {
        bail!("inactive storage mount unit does not match the recorded safe HomeKhelper mount")
    }
    Ok(())
}

#[cfg(target_os = "linux")]
fn ensure_storage_recovery_target_unoccupied(
    target: &Path,
    mount: Option<&HostMountInfo>,
) -> Result<()> {
    if mount.is_some_and(|mount| mount.mount_path == target) {
        bail!("storage recovery target is occupied by an unverified filesystem")
    }
    Ok(())
}

#[cfg(target_os = "linux")]
fn storage_blkid_filesystem_type(filesystem: &ManagedStorageFilesystem) -> &'static str {
    match filesystem {
        ManagedStorageFilesystem::Btrfs => "btrfs",
        ManagedStorageFilesystem::Ext4 => "ext4",
        ManagedStorageFilesystem::Ntfs3 => "ntfs",
    }
}

#[cfg(target_os = "linux")]
#[derive(Clone, Debug, PartialEq, Eq)]
struct StorageBlockIdentity {
    source: PathBuf,
    major_minor: String,
    filesystem_type: String,
    filesystem_uuid: String,
}

#[cfg(target_os = "linux")]
fn parse_storage_block_identity(output: &[u8]) -> Result<StorageBlockIdentity> {
    if output.len() > 4096 {
        bail!("storage device identity output exceeds its limit")
    }
    let value: serde_json::Value =
        serde_json::from_slice(output).context("storage device identity is invalid JSON")?;
    let devices = value
        .get("blockdevices")
        .and_then(serde_json::Value::as_array)
        .context("storage device identity omitted blockdevices")?;
    if devices.len() != 1 {
        bail!("storage UUID did not resolve to exactly one block device")
    }
    let device = &devices[0];
    let source = device
        .get("name")
        .and_then(serde_json::Value::as_str)
        .context("storage identity omitted the device path")?;
    let major_minor = device
        .get("maj:min")
        .and_then(serde_json::Value::as_str)
        .context("storage identity omitted the device number")?;
    let filesystem_type = device
        .get("fstype")
        .and_then(serde_json::Value::as_str)
        .context("storage identity omitted its filesystem type")?;
    let filesystem_uuid = device
        .get("uuid")
        .and_then(serde_json::Value::as_str)
        .context("storage identity omitted its filesystem UUID")?;
    let source = PathBuf::from(source);
    if !valid_systemd_device_source(&source) || !valid_major_minor(major_minor) {
        bail!("storage block identity contains an invalid source or device number")
    }
    Ok(StorageBlockIdentity {
        source,
        major_minor: major_minor.to_owned(),
        filesystem_type: filesystem_type.to_owned(),
        filesystem_uuid: filesystem_uuid.to_owned(),
    })
}

#[cfg(target_os = "linux")]
fn validate_storage_block_identity(
    identity: &StorageBlockIdentity,
    record: &StorageMountRecord,
) -> Result<()> {
    let Some(expected_major_minor) = record.block_device_major_minor.as_deref() else {
        bail!("legacy storage mount record has no block-device identity; unmount and remount it")
    };
    if identity.source != record.device_source
        || identity.major_minor != expected_major_minor
        || identity.filesystem_uuid != record.filesystem_uuid
        || identity.filesystem_type != storage_blkid_filesystem_type(&record.filesystem)
    {
        bail!("storage UUID, filesystem, or block-device identity changed since registration")
    }
    Ok(())
}

#[cfg(target_os = "linux")]
fn host_mount_matches_storage_record(mount: &HostMountInfo, record: &StorageMountRecord) -> bool {
    mount.mount_path == record.mount_path
        && mount.filesystem_type == record.filesystem.systemd_type()
        && mount.source == record.device_source.to_string_lossy()
}

#[cfg(target_os = "linux")]
fn storage_block_identity_for_uuid(filesystem_uuid: &str) -> Result<StorageBlockIdentity> {
    if filesystem_uuid.is_empty()
        || filesystem_uuid.len() > 64
        || !filesystem_uuid
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || byte == b'-')
    {
        bail!("storage UUID for block identity query is invalid")
    }
    let uuid_path = format!("/dev/disk/by-uuid/{filesystem_uuid}");
    let unit = format!(
        "homekhelper-storage-verify-{}.service",
        uuid::Uuid::new_v4()
    );
    let output = system_command("/usr/bin/systemd-run")
        .args([
            "--quiet",
            "--wait",
            "--pipe",
            "--collect",
            "--unit",
            &unit,
            "--property=PrivateDevices=no",
            "--property=ProtectSystem=strict",
            "--property=ProtectHome=yes",
            "--property=PrivateTmp=yes",
            "--property=NoNewPrivileges=yes",
            "--property=CapabilityBoundingSet=",
            "--property=RestrictAddressFamilies=AF_UNIX",
            "--property=User=root",
            "--property=Group=root",
            "--property=TimeoutStartSec=15s",
            "/usr/bin/lsblk",
            "--paths",
            "--nodeps",
            "--json",
            "--output",
            "NAME,MAJ:MIN,FSTYPE,UUID",
            "--",
            &uuid_path,
        ])
        .stdout(Stdio::piped())
        .stderr(Stdio::null())
        .output()
        .context("query host block identity for the filesystem UUID")?;
    if !output.status.success() {
        bail!("storage UUID is missing or could not be inspected")
    }
    parse_storage_block_identity(&output.stdout)
}

#[cfg(target_os = "linux")]
fn verify_recorded_storage_device(record: &StorageMountRecord) -> Result<()> {
    let identity = storage_block_identity_for_uuid(&record.filesystem_uuid)?;
    validate_storage_block_identity(&identity, record)
}

#[cfg(target_os = "linux")]
fn valid_btrfs_subvolume_option(path: &str) -> bool {
    path.starts_with('/')
        && path.len() <= 256
        && !path.contains(',')
        && !path.bytes().any(|byte| byte.is_ascii_control())
        && path
            .split('/')
            .all(|component| !matches!(component, "." | ".."))
}

#[cfg(target_os = "linux")]
fn valid_systemd_device_source(path: &Path) -> bool {
    let mut components = path.components();
    matches!(components.next(), Some(std::path::Component::RootDir))
        && matches!(components.next(), Some(std::path::Component::Normal(name)) if name == "dev")
        && components.all(|component| {
            matches!(component, std::path::Component::Normal(name)
            if !name.is_empty()
                && name.to_string_lossy().len() <= 128
                && name.to_string_lossy().bytes().all(|byte| {
                    byte.is_ascii_alphanumeric() || matches!(byte, b'_' | b'-' | b'.')
                }))
        })
        && path.components().count() >= 3
}

#[cfg(target_os = "linux")]
fn verify_homekhelper_storage_mount(record: &StorageMountRecord) -> Result<bool> {
    let properties = systemd_mount_properties(&record.mount_path)?;
    let active = properties.get("ActiveState").map(String::as_str) == Some("active");
    if !active {
        return Ok(false);
    }
    let required_options = normalized_mount_options("rw,nosuid,nodev,noexec");
    let unsafe_options = normalized_mount_options("ro,suid,dev,exec,bind,rbind,remount");
    let actual_options = normalized_mount_options(
        properties
            .get("Options")
            .map(String::as_str)
            .unwrap_or_default(),
    );
    let device_source = properties
        .get("What")
        .map(PathBuf::from)
        .unwrap_or_default();
    let fragment_path = properties
        .get("FragmentPath")
        .map(String::as_str)
        .unwrap_or_default();
    if properties.get("Where").map(String::as_str)
        != Some(record.mount_path.to_string_lossy().as_ref())
        || !valid_systemd_device_source(&device_source)
        || device_source != record.device_source
        || properties.get("Type").map(String::as_str) != Some(record.filesystem.systemd_type())
        || !required_options.is_subset(&actual_options)
        || !actual_options.is_disjoint(&unsafe_options)
        || !storage_mount_options_are_safe(&record.filesystem, &actual_options)
        || properties.get("Description").map(String::as_str) != Some(&record.description)
        || !fragment_path.starts_with("/run/systemd/transient/")
    {
        bail!("mountpoint is active but is not the recorded HomeKhelper transient mount")
    }
    let host_mount = host_mount_at(&record.mount_path)?.ok_or_else(|| {
        anyhow::anyhow!("systemd reports the mount active but the host mount table does not")
    })?;
    if !host_mount_matches_storage_record(&host_mount, record) {
        bail!("host mount identity no longer matches the HomeKhelper record")
    }
    // The mountinfo major:minor describes the mounted filesystem's current kernel identity. It
    // can differ from the underlying block device, and Btrfs can assign a new value on remount.
    // Validate the stable block identity separately through lsblk + UUID for current records.
    if record.block_device_major_minor.is_some() {
        verify_recorded_storage_device(record)?;
    }
    Ok(true)
}

#[cfg(target_os = "linux")]
fn run_systemd_mount_command(args: &[&str]) -> Result<()> {
    // The main privileged helper must keep `PrivateDevices=yes`. A minimal, one-shot
    // systemd-mount client needs host /dev only to resolve UUID=; it still asks PID 1 to mount.
    // Run that fixed client in a transient, capability-free service rather than widening the
    // long-lived helper's device namespace.
    let unit = format!("homekhelper-storage-mount-{}.service", uuid::Uuid::new_v4());
    let mut child = system_command("/usr/bin/systemd-run")
        .args([
            "--quiet",
            "--wait",
            "--collect",
            "--unit",
            &unit,
            "--property=PrivateDevices=no",
            "--property=ProtectSystem=strict",
            "--property=ProtectHome=yes",
            "--property=PrivateTmp=yes",
            "--property=NoNewPrivileges=yes",
            "--property=CapabilityBoundingSet=",
            "--property=RestrictAddressFamilies=AF_UNIX",
            "--property=User=root",
            "--property=Group=root",
            "/usr/bin/systemd-mount",
        ])
        .args(args)
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .spawn()
        .context("start the isolated systemd mount client")?;
    let deadline = std::time::Instant::now() + Duration::from_secs(60);
    loop {
        if let Some(status) = child
            .try_wait()
            .context("wait for systemd mount operation")?
        {
            if !status.success() {
                bail!("systemd mount operation failed")
            }
            return Ok(());
        }
        if std::time::Instant::now() >= deadline {
            let _ = child.kill();
            let _ = child.wait();
            bail!("systemd mount operation timed out")
        }
        std::thread::sleep(Duration::from_millis(100));
    }
}

#[cfg(target_os = "linux")]
fn mount_managed_storage(command: &StorageMountCommand) -> Result<PathBuf> {
    command.validate()?;
    let target = managed_storage_mount_path(&command.id)?;
    ensure_root_owned_directory(Path::new(STORAGE_MOUNT_ROOT), STORAGE_MOUNT_ROOT_MODE)?;
    // Serialize filesystem topology changes with managed workload-root registration. Without
    // this shared lock, a concurrent root registration could observe a mount partway through
    // activation and leave a root record whose device identity was never committed.
    with_managed_storage_topology_lock(|| {
        let mut mounts = read_storage_mount_registry()?;
        if let Some(record) = mounts.get(&command.id) {
            if record.filesystem_uuid != command.filesystem_uuid
                || record.filesystem != command.filesystem
            {
                bail!("storage mount id is already registered to a different volume")
            }
            if verify_homekhelper_storage_mount(record)? {
                return Ok(record.mount_path.clone());
            }
            bail!("recorded storage mount is inactive; recover it before reusing this id")
        }
        ensure_storage_uuid_is_unique(&mounts, &command.id, &command.filesystem_uuid)?;
        // The target directory must be private before a new filesystem covers it. Once mounted,
        // however, its mode belongs to the filesystem and must not block an idempotent request;
        // the registered systemd unit and host mount identity above are the ownership proof.
        ensure_root_owned_directory(&target, 0o700)?;
        if host_mount_at(&target)?.is_some() {
            bail!("storage mount target is already mounted outside the HomeKhelper registry")
        }
        if fs::read_dir(&target)?.next().is_some() {
            bail!("storage mount target contains files and will not be covered")
        }
        let existing = systemd_mount_properties(&target)?;
        if existing.get("ActiveState").map(String::as_str) == Some("active") {
            bail!("storage mount target is already used by another mount")
        }
        let uuid_source = format!("UUID={}", command.filesystem_uuid);
        let description = storage_mount_description(&command.id);
        let fs_type = command.filesystem.systemd_type();
        let target_text = target
            .to_str()
            .context("storage mount target is not UTF-8")?;
        let suspended_consumers = suspend_homekhelper_mount_consumers(&target)?;
        run_systemd_mount_command(&[
            "--no-block",
            "--collect",
            "--quiet",
            "--no-ask-password",
            "--fsck=no",
            "--type",
            fs_type,
            "--options",
            "rw,nosuid,nodev,noexec",
            "--description",
            &description,
            &uuid_source,
            target_text,
        ])?;
        let record_result = (|| -> Result<StorageMountRecord> {
            // The transient unit is asynchronous. Wait for its systemd state in a bounded interval,
            // then compare the host mount table before publishing ownership to the daemon.
            let deadline = std::time::Instant::now() + Duration::from_secs(60);
            let mut active_properties = None;
            while std::time::Instant::now() < deadline {
                let properties = systemd_mount_properties(&target)?;
                match properties.get("ActiveState").map(String::as_str) {
                    Some("active") => {
                        active_properties = Some(properties);
                        break;
                    }
                    Some("failed") => bail!("systemd rejected the requested filesystem mount"),
                    _ => std::thread::sleep(Duration::from_millis(250)),
                }
            }
            let properties = active_properties.ok_or_else(|| {
                anyhow::anyhow!("systemd mount did not become active before timeout")
            })?;
            let host_mount = host_mount_at(&target)?.ok_or_else(|| {
                anyhow::anyhow!("systemd mount is active but absent from the host mount table")
            })?;
            if host_mount.filesystem_type != fs_type {
                bail!("host mounted an unexpected filesystem type")
            }
            let device_source = properties
                .get("What")
                .map(PathBuf::from)
                .ok_or_else(|| anyhow::anyhow!("systemd mount has no source path"))?;
            if !valid_systemd_device_source(&device_source)
                || host_mount.source != device_source.to_string_lossy()
            {
                bail!("host mount source does not match the systemd mount source")
            }
            let block_device = storage_block_identity_for_uuid(&command.filesystem_uuid)?;
            let record = StorageMountRecord {
                id: command.id.clone(),
                filesystem_uuid: command.filesystem_uuid.clone(),
                filesystem: command.filesystem.clone(),
                mount_path: target.clone(),
                device_source,
                description,
                legacy_mount_major_minor: None,
                block_device_major_minor: Some(block_device.major_minor),
            };
            // Verify all transient unit properties and PID 1 mount identity before writing the
            // root-owned ownership record. This prevents later unmounts from trusting daemon state.
            if !verify_homekhelper_storage_mount(&record)? {
                bail!("new storage mount did not pass ownership verification")
            }
            Ok(record)
        })();
        let record = match record_result {
            Ok(record) => record,
            Err(error) => {
                let rollback = run_systemd_mount_command(&["--umount", "--quiet", target_text]);
                return match rollback {
                    Ok(()) => Err(error)
                        .context("mount validation failed; the temporary mount was rolled back"),
                    Err(rollback_error) => Err(error).context(format!(
                        "mount validation failed and rollback also failed: {rollback_error:#}"
                    )),
                };
            }
        };
        mounts.insert(command.id.clone(), record);
        if let Err(error) = write_storage_mount_registry(&mounts) {
            mounts.remove(&command.id);
            let registry_rollback = write_storage_mount_registry(&mounts);
            let mount_rollback = run_systemd_mount_command(&["--umount", "--quiet", target_text]);
            return match (registry_rollback, mount_rollback) {
                (Ok(()), Ok(())) => Err(error).context(
                    "could not persist mount ownership; the temporary mount was rolled back",
                ),
                (registry, mount) => Err(error).context(format!(
                    "could not persist mount ownership; rollback results: registry={}, mount={}",
                    registry
                        .err()
                        .map(|error| format!("failed ({error:#})"))
                        .unwrap_or_else(|| "restored".into()),
                    mount
                        .err()
                        .map(|error| format!("failed ({error:#})"))
                        .unwrap_or_else(|| "unmounted".into()),
                )),
            };
        }
        restore_homekhelper_mount_consumers(&suspended_consumers)
            .context("storage mount succeeded, but restoring workload mount dependencies failed")?;
        Ok(target)
    })
}

#[cfg(target_os = "linux")]
fn ensure_storage_uuid_is_unique(
    mounts: &BTreeMap<String, StorageMountRecord>,
    requested_id: &str,
    requested_uuid: &str,
) -> Result<()> {
    if mounts.iter().any(|(registered_id, record)| {
        registered_id != requested_id && record.filesystem_uuid.eq_ignore_ascii_case(requested_uuid)
    }) {
        bail!("filesystem UUID is already registered under another HomeKhelper mount id")
    }
    Ok(())
}

#[cfg(target_os = "linux")]
fn recover_managed_storage_mount(
    command: &homekhelper_privileged::StorageMountRecoveryCommand,
) -> Result<(PathBuf, bool)> {
    command.validate()?;
    with_managed_storage_topology_lock(|| {
        let mounts = read_storage_mount_registry()?;
        let record = mounts
            .get(&command.id)
            .ok_or_else(|| anyhow::anyhow!("storage mount has no persistent HomeKhelper record"))?;
        validate_storage_mount_record(&command.id, record, Path::new(STORAGE_MOUNT_ROOT))?;

        if verify_homekhelper_storage_mount(record)? {
            return Ok((record.mount_path.clone(), true));
        }
        // A missing legacy block identity is not inferred from the old mountinfo major:minor.
        // Only active legacy mounts can be returned above; inactive ones must be unmounted and
        // remounted to create a record with a verified lsblk identity.
        verify_recorded_storage_device(record)?;

        // A stale root-owned record is not permission to cover an arbitrary directory or mount.
        // Recovery is allowed only when the exact fixed target is presently unoccupied.
        let occupied_mount = host_mount_at(&record.mount_path)?;
        ensure_storage_recovery_target_unoccupied(&record.mount_path, occupied_mount.as_ref())?;
        let properties = systemd_mount_properties(&record.mount_path)?;
        validate_inactive_storage_mount_unit(record, &properties)?;
        ensure_root_owned_directory(Path::new(STORAGE_MOUNT_ROOT), STORAGE_MOUNT_ROOT_MODE)?;
        ensure_root_owned_directory(&record.mount_path, 0o700)?;
        if fs::read_dir(&record.mount_path)?.next().is_some() {
            bail!("storage recovery target is not empty")
        }

        // A systemd mount unit may still have Wants edges from a prior workload start. Preserve
        // their exact bytes, temporarily remove only HomeKhelper-owned edges, and reload PID 1
        // before mounting. This prevents an implicit stale workload start while allowing us to
        // restore the dependencies after the mount has passed identity verification.
        let suspended_consumers = suspend_homekhelper_mount_consumers(&record.mount_path)?;

        // The source path and every mount setting are reconstructed from the validated record
        // and fixed policy. The only source selector sent to PID 1 is its previously recorded UUID.
        let target_text = record
            .mount_path
            .to_str()
            .context("recorded storage target is not UTF-8")?;
        let uuid_source = format!("UUID={}", record.filesystem_uuid);
        run_systemd_mount_command(&[
            "--no-block",
            "--collect",
            "--quiet",
            "--no-ask-password",
            "--fsck=no",
            "--type",
            record.filesystem.systemd_type(),
            "--options",
            "rw,nosuid,nodev,noexec",
            "--description",
            &record.description,
            &uuid_source,
            target_text,
        ])?;

        let deadline = std::time::Instant::now() + Duration::from_secs(60);
        loop {
            match verify_homekhelper_storage_mount(record) {
                Ok(true) => {
                    restore_homekhelper_mount_consumers(&suspended_consumers).context(
                        "storage recovery validated, but restoring workload mount dependencies failed",
                    )?;
                    return Ok((record.mount_path.clone(), false));
                }
                Ok(false) => {}
                Err(error) => {
                    let rollback = rollback_verified_storage_mount(record);
                    return match rollback {
                        Ok(()) => Err(error).context("recovered mount failed validation and was rolled back"),
                        Err(rollback_error) => Err(error).context(format!(
                            "recovered mount failed validation and could not be safely rolled back: {rollback_error:#}"
                        )),
                    };
                }
            }
            if std::time::Instant::now() >= deadline {
                let error = anyhow::anyhow!(
                    "systemd mount did not pass recovery verification before timeout"
                );
                let rollback = rollback_verified_storage_mount(record);
                return match rollback {
                    Ok(()) => Err(error),
                    Err(rollback_error) => Err(error).context(format!(
                        "recovered mount could not be verified or safely rolled back: {rollback_error:#}"
                    )),
                };
            }
            std::thread::sleep(Duration::from_millis(250));
        }
    })
}

#[cfg(target_os = "linux")]
fn rollback_verified_storage_mount(record: &StorageMountRecord) -> Result<()> {
    if !verify_homekhelper_storage_mount(record)? {
        bail!("mount identity cannot be proven for a safe recovery rollback")
    }
    run_systemd_mount_command(&[
        "--umount",
        "--quiet",
        record
            .mount_path
            .to_str()
            .context("recorded storage target is not UTF-8")?,
    ])
}

#[cfg(target_os = "linux")]
fn unmount_managed_storage(command: &StorageUnmountCommand) -> Result<bool> {
    command.validate()?;
    let target = managed_storage_mount_path(&command.id)?;
    // Keep the managed-root inventory stable from the last root check through systemd's
    // unmount. Root registration uses this lock too, so a Btrfs root cannot appear between
    // the check and the actual unmount.
    with_managed_storage_topology_lock(|| {
        let mut mounts = read_storage_mount_registry()?;
        let Some(record) = mounts.get(&command.id).cloned() else {
            let properties = systemd_mount_properties(&target)?;
            if properties.get("ActiveState").map(String::as_str) == Some("active") {
                bail!("refusing to unmount a target not registered by HomeKhelper")
            }
            return Ok(true);
        };
        if !verify_homekhelper_storage_mount(&record)? {
            if host_mount_at(&target)?.is_some() {
                bail!("recorded systemd unit is inactive but the target remains mounted")
            }
            mounts.remove(&command.id);
            write_storage_mount_registry(&mounts)?;
            return Ok(true);
        }
        let roots = configured_managed_volume_roots()?;
        for (root_id, root) in &roots {
            if registered_managed_root_mount_path(root_id, root)?.as_deref()
                == Some(target.as_path())
            {
                bail!("unregister the managed workload root before unmounting its filesystem")
            }
        }
        let host_mounts = fs::read_to_string("/proc/1/mountinfo")
            .context("read host mount inventory before unmount")?;
        if parse_host_mountinfo(&host_mounts)
            .iter()
            .any(|mount| mount.mount_path != target && mount.mount_path.starts_with(&target))
        {
            bail!("refusing to unmount a filesystem with mounted child filesystems")
        }
        let target_text = target
            .to_str()
            .context("storage mount target is not UTF-8")?;
        run_systemd_mount_command(&["--umount", "--quiet", target_text])?;
        let properties = systemd_mount_properties(&target)?;
        if properties.get("ActiveState").map(String::as_str) == Some("active")
            || host_mount_at(&target)?.is_some()
        {
            bail!("systemd did not remove the HomeKhelper storage mount")
        }
        mounts.remove(&command.id);
        write_storage_mount_registry(&mounts)?;
        Ok(false)
    })
}

#[cfg(target_os = "linux")]
fn list_managed_storage_mounts() -> Result<Vec<ManagedStorageMount>> {
    with_storage_mount_registry_lock(|| {
        read_storage_mount_registry()?
            .into_values()
            .map(|record| {
                let mounted = verify_homekhelper_storage_mount(&record)?;
                if !mounted && host_mount_at(&record.mount_path)?.is_some() {
                    bail!("registered storage mount target is occupied by an unverified filesystem")
                }
                Ok(ManagedStorageMount {
                    id: record.id,
                    filesystem_uuid: record.filesystem_uuid,
                    filesystem: record.filesystem,
                    mount_path: record.mount_path,
                    mounted,
                })
            })
            .collect()
    })
}

#[cfg(target_os = "linux")]
fn inspect_registered_btrfs_mount(id: &str) -> Result<BtrfsMountDiagnostics> {
    homekhelper_privileged::validate_storage_mount_id(id)?;
    with_storage_mount_registry_lock(|| {
        let mounts = read_storage_mount_registry()?;
        let record = mounts
            .get(id)
            .ok_or_else(|| anyhow!("storage volume is not registered with HomeKhelper"))?;
        validate_storage_mount_record(id, record, Path::new(STORAGE_MOUNT_ROOT))?;
        if record.filesystem != ManagedStorageFilesystem::Btrfs {
            bail!("read-only Btrfs diagnostics require a registered Btrfs volume")
        }
        if !verify_homekhelper_storage_mount(record)? {
            bail!("Btrfs diagnostics require the verified HomeKhelper mount to be active")
        }

        let filesystem_usage = run_btrfs_diagnostic(
            &["filesystem", "usage", "--raw"],
            &record.mount_path,
            "filesystem usage",
        )?;
        let device_stats = run_btrfs_diagnostic(
            &["device", "stats"],
            &record.mount_path,
            "device statistics",
        )?;
        let subvolumes = run_btrfs_diagnostic(
            &["subvolume", "list"],
            &record.mount_path,
            "subvolume inventory",
        )?;
        Ok(BtrfsMountDiagnostics {
            id: record.id.clone(),
            filesystem_uuid: record.filesystem_uuid.clone(),
            mount_path: record.mount_path.clone(),
            filesystem_usage,
            device_stats,
            subvolumes,
        })
    })
}

#[cfg(target_os = "linux")]
fn run_btrfs_diagnostic(arguments: &[&str], mount_path: &Path, operation: &str) -> Result<String> {
    const OUTPUT_LIMIT: usize = 32 * 1024;
    const STDERR_LIMIT: usize = 1024;
    const TIMEOUT: Duration = Duration::from_secs(20);

    let mut child = system_command("/usr/bin/btrfs")
        .args(arguments)
        .arg(mount_path)
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .with_context(|| format!("start read-only Btrfs {operation}"))?;
    let stdout = child
        .stdout
        .take()
        .context("Btrfs stdout was not captured")?;
    let stderr = child
        .stderr
        .take()
        .context("Btrfs stderr was not captured")?;
    let stdout_capture = std::thread::spawn(move || drain_bounded(stdout, OUTPUT_LIMIT));
    let stderr_capture = std::thread::spawn(move || drain_bounded(stderr, STDERR_LIMIT));
    let status_result = wait_for_child_with_timeout(&mut child, TIMEOUT, operation);
    let stdout = join_capture(stdout_capture, "Btrfs diagnostic stdout")?;
    let stderr = join_capture(stderr_capture, "Btrfs diagnostic stderr")?;
    if stdout.exceeded {
        bail!("Btrfs {operation} output exceeded its {OUTPUT_LIMIT}-byte limit")
    }
    let status = status_result?;
    if !status.success() && !stderr.exceeded {
        let detail = String::from_utf8_lossy(&stderr.bytes);
        if !detail.trim().is_empty() {
            bail!("Btrfs {operation} failed: {}", detail.trim())
        }
    }
    if !status.success() {
        bail!("Btrfs {operation} failed with {status}")
    }
    String::from_utf8(stdout.bytes).context("Btrfs diagnostic output is not UTF-8")
}

/// Temporarily remove only HomeKhelper-generated mount Wants before PID 1 mounts a filesystem.
/// Those Wants could start workloads before this helper validates the mounted Btrfs subvolumes.
/// The caller must restore the exact returned snapshot only after successful mount verification.
#[cfg(target_os = "linux")]
fn suspend_homekhelper_mount_consumers(
    mount_path: &Path,
) -> Result<Vec<container_supervision::FileChange>> {
    let mount_unit = storage_mount_unit(mount_path)?;
    let directory = Path::new(CONTAINER_SUPERVISION_UNIT_ROOT).join(format!("{mount_unit}.d"));
    let metadata = match fs::symlink_metadata(&directory) {
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => return Ok(Vec::new()),
        Err(error) => return Err(error).context("inspect managed storage mount dependencies"),
        Ok(metadata)
            if metadata.file_type().is_symlink()
                || !metadata.is_dir()
                || metadata.uid() != 0
                || metadata.mode() & 0o022 != 0 =>
        {
            bail!("managed storage mount dependency directory is not securely root-owned")
        }
        Ok(metadata) => metadata,
    };
    let _ = metadata;

    let mut entries = fs::read_dir(&directory)
        .context("list managed storage mount dependencies")?
        .collect::<std::io::Result<Vec<_>>>()
        .context("read managed storage mount dependency entries")?;
    entries.sort_by_key(|entry| entry.file_name());
    let mut consumers = Vec::new();
    for entry in entries {
        let Some(filename) = entry.file_name().to_str().map(str::to_owned) else {
            continue;
        };
        consumers.push((entry.path(), filename));
    }
    let mut store = ContainerSupervisorFileStore;
    let suspended = container_supervision::suspend_mount_consumer_dropins(&mut store, consumers)?;
    if suspended.is_empty() {
        return Ok(suspended);
    }
    reload_systemd_units().context(
        "could not reload systemd after disabling implicit workload starts; mount recovery was not attempted",
    )?;
    Ok(suspended)
}

/// Restore validated workload dependency files exactly as they were before mount validation.
/// `daemon-reload` refreshes unit definitions without activating the restored Wants.
#[cfg(target_os = "linux")]
fn restore_homekhelper_mount_consumers(
    snapshot: &[container_supervision::FileChange],
) -> Result<()> {
    if snapshot.is_empty() {
        return Ok(());
    }
    let mut store = ContainerSupervisorFileStore;
    container_supervision::restore_file_changes(&mut store, snapshot)?;
    reload_systemd_units()
}

fn verify_luks_device_identity(device: &Path, expected: &str) -> Result<()> {
    use std::os::unix::fs::MetadataExt;

    let metadata = fs::metadata(device).context("inspect LUKS target device")?;
    if !metadata.file_type().is_block_device() {
        bail!("LUKS target is not a block device")
    }
    let actual = format!(
        "{}:{}",
        libc::major(metadata.rdev()),
        libc::minor(metadata.rdev())
    );
    if actual != expected {
        bail!("LUKS target identity changed since storage inventory")
    }
    Ok(())
}

fn ensure_luks_device_has_no_holders(device: &Path) -> Result<()> {
    use std::os::unix::fs::MetadataExt;

    let metadata = fs::metadata(device).context("inspect LUKS target device")?;
    let holders = PathBuf::from(format!(
        "/sys/dev/block/{}:{}/holders",
        libc::major(metadata.rdev()),
        libc::minor(metadata.rdev())
    ));
    let mut entries = fs::read_dir(&holders).context("inspect active LUKS device holders")?;
    if entries.next().transpose()?.is_some() {
        bail!("refusing to alter a LUKS device currently used by another storage mapping")
    }
    Ok(())
}

fn write_luks_key(child: &mut std::process::Child, key: &[u8]) -> Result<()> {
    use std::io::Write;

    let mut input = child
        .stdin
        .take()
        .context("LUKS stdin pipe is unavailable")?;
    input
        .write_all(key)
        .context("write transient LUKS key to stdin")?;
    input.flush().context("flush transient LUKS key to stdin")?;
    drop(input);
    Ok(())
}

#[cfg(target_os = "linux")]
fn test_luks_key(device: &Path, identity: &str, key: &[u8]) -> Result<bool> {
    verify_luks_device_identity(device, identity)?;
    let mut child = system_command("/usr/sbin/cryptsetup")
        .args([
            "open",
            "--type",
            "luks",
            "--test-passphrase",
            "--key-file",
            "-",
            "--",
        ])
        .arg(device)
        .stdin(Stdio::piped())
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .spawn()
        .context("start LUKS key verification")?;
    write_luks_key(&mut child, key)?;
    let status = child.wait().context("wait for LUKS key verification")?;
    match status.code() {
        Some(0) => Ok(true),
        // cryptsetup uses exit status 2 for an invalid passphrase/key file. Other errors
        // (I/O, malformed header, missing device) must remain hard failures.
        Some(2) => Ok(false),
        _ => bail!("LUKS key verification failed for a reason other than an invalid key"),
    }
}

#[cfg(target_os = "linux")]
fn test_luks_key_slot(device: &Path, identity: &str, key: &[u8], slot: u8) -> Result<bool> {
    verify_luks_device_identity(device, identity)?;
    let slot = slot.to_string();
    let mut child = system_command("/usr/sbin/cryptsetup")
        .args([
            "open",
            "--type",
            "luks",
            "--test-passphrase",
            "--key-file",
            "-",
            "--key-slot",
            &slot,
            "--",
        ])
        .arg(device)
        .stdin(Stdio::piped())
        .stdout(Stdio::null())
        .stderr(Stdio::piped())
        .spawn()
        .context("start LUKS keyslot verification")?;
    let stderr = child
        .stderr
        .take()
        .context("LUKS keyslot verification stderr was not captured")?;
    let stderr_capture = std::thread::spawn(move || drain_bounded(stderr, 1024));
    write_luks_key(&mut child, key)?;
    let status = child.wait().context("wait for LUKS keyslot verification")?;
    let stderr = join_capture(stderr_capture, "LUKS keyslot verification stderr")?;
    if stderr.exceeded {
        bail!("LUKS keyslot verification error output exceeded its limit")
    }
    classify_luks_keyslot_test(status.code(), &stderr.bytes)
}

#[cfg(target_os = "linux")]
fn classify_luks_keyslot_test(status: Option<i32>, stderr: &[u8]) -> Result<bool> {
    match status {
        Some(0) => Ok(true),
        Some(2) => Ok(false),
        // cryptsetup returns 1 (rather than 2) when the requested slot is no longer active.
        // This is the expected postcondition after removing that slot; classify only its exact
        // fixed C-locale diagnostic as absence and keep every other status fail-closed.
        Some(1) if stderr == b"No usable keyslot is available.\n" => Ok(false),
        _ => bail!("LUKS keyslot verification failed for a reason other than an invalid key"),
    }
}

#[cfg(target_os = "linux")]
fn luks2_keyslot_ids(device: &Path, identity: &str) -> Result<Vec<u8>> {
    verify_luks_device_identity(device, identity)?;
    let mut child = system_command("/usr/sbin/cryptsetup")
        .args(["luksDump", "--dump-json-metadata", "--"])
        .arg(device)
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .context("start bounded LUKS2 metadata query")?;
    let stdout = child
        .stdout
        .take()
        .context("LUKS metadata stdout was not captured")?;
    let stderr = child
        .stderr
        .take()
        .context("LUKS metadata stderr was not captured")?;
    let stdout_capture = std::thread::spawn(move || drain_bounded(stdout, 64 * 1024));
    let stderr_capture = std::thread::spawn(move || drain_bounded(stderr, 1024));
    let status = child.wait().context("wait for LUKS2 metadata query")?;
    let stdout = join_capture(stdout_capture, "LUKS metadata stdout")?;
    let _stderr = join_capture(stderr_capture, "LUKS metadata stderr")?;
    if stdout.exceeded {
        bail!("LUKS2 metadata exceeds its inspection limit")
    }
    if !status.success() {
        bail!("could not read LUKS2 keyslot metadata")
    }
    let metadata: serde_json::Value =
        serde_json::from_slice(&stdout.bytes).context("parse LUKS2 keyslot metadata")?;
    let keyslots = metadata
        .get("keyslots")
        .and_then(serde_json::Value::as_object)
        .context("LUKS2 metadata has no keyslot map")?;
    if keyslots.len() > 32 {
        bail!("LUKS2 metadata exceeds the supported keyslot count")
    }
    let mut slots = Vec::with_capacity(keyslots.len());
    for id in keyslots.keys() {
        let slot = id
            .parse::<u8>()
            .context("LUKS2 metadata contains an invalid keyslot id")?;
        if slot >= 32 {
            bail!("LUKS2 metadata contains an out-of-range keyslot id")
        }
        slots.push(slot);
    }
    slots.sort_unstable();
    Ok(slots)
}

#[cfg(target_os = "linux")]
fn add_luks_key(device: &Path, identity: &str, old_key: &[u8], new_key: &[u8]) -> Result<()> {
    use std::os::fd::AsRawFd;

    verify_luks_device_identity(device, identity)?;
    ensure_storage_device_is_unmounted(device)?;
    ensure_luks_device_has_no_holders(device)?;
    // Cryptsetup accepts separate key-file inputs for the old and replacement keys. Each
    // is exposed only through an inherited anonymous pipe descriptor, never a named file,
    // environment value, stdin concatenation, or command-line secret.
    let old_key_fd = linux_secret_pipe(old_key)?;
    let new_key_fd = linux_secret_pipe(new_key)?;
    let old_key_path = format!("/proc/self/fd/{}", old_key_fd.as_raw_fd());
    let new_key_path = format!("/proc/self/fd/{}", new_key_fd.as_raw_fd());
    let status = system_command("/usr/sbin/cryptsetup")
        .args([
            "luksAddKey",
            "--batch-mode",
            "--key-file",
            &old_key_path,
            "--new-keyfile",
            &new_key_path,
            "--",
        ])
        .arg(device)
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .status()
        .context("add replacement LUKS keyslot")?;
    if !status.success() {
        bail!("LUKS refused the replacement key; existing keys were not intentionally removed")
    }
    Ok(())
}

#[cfg(target_os = "linux")]
fn remove_luks_key(device: &Path, identity: &str, key: &[u8]) -> Result<()> {
    verify_luks_device_identity(device, identity)?;
    ensure_storage_device_is_unmounted(device)?;
    ensure_luks_device_has_no_holders(device)?;
    let mut child = system_command("/usr/sbin/cryptsetup")
        .args(["luksRemoveKey", "--key-file", "-", "--"])
        .arg(device)
        .stdin(Stdio::piped())
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .spawn()
        .context("start previous LUKS key removal")?;
    write_luks_key(&mut child, key)?;
    if !child
        .wait()
        .context("wait for previous LUKS key removal")?
        .success()
    {
        bail!("cryptsetup refused to remove the previous key")
    }
    Ok(())
}

#[cfg(target_os = "linux")]
fn remove_luks_key_slot(device: &Path, identity: &str, key: &[u8], slot: u8) -> Result<()> {
    verify_luks_device_identity(device, identity)?;
    ensure_storage_device_is_unmounted(device)?;
    ensure_luks_device_has_no_holders(device)?;
    if slot >= 32 {
        bail!("LUKS keyslot id is out of range")
    }
    let slot = slot.to_string();
    let mut child = system_command("/usr/sbin/cryptsetup")
        .args(["luksKillSlot", "--batch-mode", "--key-file", "-", "--"])
        .arg(device)
        .arg(&slot)
        .stdin(Stdio::piped())
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .spawn()
        .context("start LUKS recovery keyslot removal")?;
    write_luks_key(&mut child, key)?;
    if !child
        .wait()
        .context("wait for LUKS recovery keyslot removal")?
        .success()
    {
        bail!("cryptsetup refused to remove the selected recovery keyslot")
    }
    Ok(())
}

#[cfg(target_os = "linux")]
fn test_luks_key_in_slots(
    device: &Path,
    identity: &str,
    key: &[u8],
    slots: &BTreeSet<u8>,
) -> Result<bool> {
    for slot in slots {
        if test_luks_key_slot(device, identity, key, *slot)? {
            return Ok(true);
        }
    }
    Ok(false)
}

#[cfg(target_os = "linux")]
fn remove_luks_recovery_key_slots(
    device: &Path,
    identity: &str,
    current_key: &[u8],
    recovery_key: &[u8],
) -> Result<()> {
    if current_key == recovery_key {
        bail!("recovery LUKS key must differ from the current key")
    }
    let slots = luks2_keyslot_ids(device, identity)?;
    let mut current_slots = BTreeSet::new();
    let mut recovery_slots = Vec::new();
    for slot in slots {
        let current_matches = test_luks_key_slot(device, identity, current_key, slot)?;
        let recovery_matches = test_luks_key_slot(device, identity, recovery_key, slot)?;
        if current_matches && recovery_matches {
            bail!("current and recovery credentials resolve to the same LUKS keyslot")
        }
        if current_matches {
            current_slots.insert(slot);
        }
        if recovery_matches {
            recovery_slots.push(slot);
        }
    }
    if current_slots.is_empty() {
        bail!("current LUKS key is invalid")
    }
    if recovery_slots.is_empty() {
        return Ok(());
    }

    for slot in recovery_slots {
        if !test_luks_key_slot(device, identity, recovery_key, slot)? {
            continue;
        }
        if !test_luks_key_in_slots(device, identity, current_key, &current_slots)? {
            bail!("current LUKS key stopped verifying before recovery removal")
        }
        // Authenticate slot deletion with the distinct current key, not the recovery key
        // occupying the slot being removed. cryptsetup may refuse to kill a slot using only
        // that slot's own credential.
        let removal = remove_luks_key_slot(device, identity, current_key, slot);
        let recovery_still_works = test_luks_key_slot(device, identity, recovery_key, slot)?;
        let current_still_works =
            test_luks_key_in_slots(device, identity, current_key, &current_slots)?;
        if !current_still_works {
            if test_luks_key(device, identity, recovery_key)? {
                add_luks_key(device, identity, recovery_key, current_key).context(
                    "restore the current LUKS credential after unexpected keyslot removal",
                )?;
                if test_luks_key(device, identity, current_key)? {
                    bail!("current LUKS key was restored; recovery-key removal stopped")
                }
            }
            bail!("current LUKS key no longer verifies after recovery keyslot removal")
        }
        if recovery_still_works {
            if let Err(error) = removal {
                return Err(error).context("remove recovery keyslot while preserving current key");
            }
            bail!("recovery LUKS key remains valid in the selected keyslot")
        }
    }

    if test_luks_key(device, identity, recovery_key)? {
        bail!("recovery LUKS key remains valid after removal")
    }
    if !test_luks_key(device, identity, current_key)? {
        bail!("current LUKS key could not be verified after recovery-key removal")
    }
    Ok(())
}

#[cfg(target_os = "linux")]
fn recovery_keyslot_matches(
    device: &Path,
    identity: &str,
    current_key: &[u8],
    old_recovery_key: &[u8],
    new_recovery_key: &[u8],
) -> Result<(BTreeSet<u8>, BTreeSet<u8>, BTreeSet<u8>)> {
    let mut current_slots = BTreeSet::new();
    let mut old_slots = BTreeSet::new();
    let mut new_slots = BTreeSet::new();
    for slot in luks2_keyslot_ids(device, identity)? {
        let current = test_luks_key_slot(device, identity, current_key, slot)?;
        let old = test_luks_key_slot(device, identity, old_recovery_key, slot)?;
        let new = test_luks_key_slot(device, identity, new_recovery_key, slot)?;
        if current {
            current_slots.insert(slot);
        }
        if old {
            old_slots.insert(slot);
        }
        if new {
            new_slots.insert(slot);
        }
    }
    ensure_recovery_keyslot_sets_safe(&current_slots, &old_slots, &new_slots)?;
    Ok((current_slots, old_slots, new_slots))
}

#[cfg(target_os = "linux")]
fn ensure_recovery_keyslot_sets_safe(
    current_slots: &BTreeSet<u8>,
    old_slots: &BTreeSet<u8>,
    new_slots: &BTreeSet<u8>,
) -> Result<()> {
    for old_slot in old_slots {
        if current_slots.contains(old_slot) || new_slots.contains(old_slot) {
            bail!("LUKS credentials share a keyslot; refusing recovery-key replacement")
        }
    }
    if current_slots.iter().any(|slot| new_slots.contains(slot)) {
        bail!("LUKS credentials share a keyslot; refusing recovery-key replacement")
    }
    Ok(())
}

#[cfg(target_os = "linux")]
fn rotate_luks_recovery_key_slots(
    device: &Path,
    identity: &str,
    current_key: &[u8],
    old_recovery_key: &[u8],
    new_recovery_key: &[u8],
) -> Result<()> {
    if current_key == old_recovery_key
        || current_key == new_recovery_key
        || old_recovery_key == new_recovery_key
    {
        bail!("current and old/new recovery LUKS keys must all differ")
    }

    let (current_slots, old_slots, new_slots) = recovery_keyslot_matches(
        device,
        identity,
        current_key,
        old_recovery_key,
        new_recovery_key,
    )?;
    if current_slots.is_empty() {
        bail!("current LUKS key is invalid")
    }

    // If the old recovery credential is gone and both the current and replacement credentials
    // verify, the desired state was reached before a caller lost its response. Do not create an
    // additional keyslot on this retry.
    if old_slots.is_empty() {
        if new_slots.is_empty() {
            bail!("new recovery LUKS key is invalid and old recovery key is absent")
        }
        return Ok(());
    }

    if new_slots.is_empty() {
        let addition = add_luks_key(device, identity, current_key, new_recovery_key);
        let new_works = test_luks_key(device, identity, new_recovery_key)?;
        if !new_works {
            return match addition {
                Err(error) => Err(error)
                    .context("add replacement recovery key; the old recovery key remains usable"),
                Ok(()) => bail!(
                    "replacement recovery LUKS key verification failed; the old recovery key remains usable"
                ),
            };
        }
        // A reported add failure can mean the keyslot was committed before the response was
        // lost. Continue only after independently proving the desired credential works.
    }

    let (current_slots, old_slots, new_slots) = recovery_keyslot_matches(
        device,
        identity,
        current_key,
        old_recovery_key,
        new_recovery_key,
    )?;
    if current_slots.is_empty() || new_slots.is_empty() {
        bail!("current or replacement recovery LUKS key failed verification before removal")
    }

    for slot in old_slots {
        let (current_slots, old_slots, new_slots) = recovery_keyslot_matches(
            device,
            identity,
            current_key,
            old_recovery_key,
            new_recovery_key,
        )?;
        if current_slots.is_empty() || new_slots.is_empty() {
            bail!("current or replacement recovery LUKS key stopped verifying")
        }
        if !old_slots.contains(&slot) {
            continue;
        }
        if current_slots.contains(&slot) || new_slots.contains(&slot) {
            bail!("old recovery keyslot also accepts a retained key; refusing removal")
        }

        let removal = remove_luks_key_slot(device, identity, current_key, slot);
        let (current_slots_after, old_slots_after, new_slots_after) = recovery_keyslot_matches(
            device,
            identity,
            current_key,
            old_recovery_key,
            new_recovery_key,
        )?;
        if current_slots_after.is_empty() || new_slots_after.is_empty() {
            bail!("current or replacement recovery key failed after old-key removal")
        }
        if old_slots_after.contains(&slot) {
            return removal.context("remove old recovery keyslot while retaining both valid keys");
        }
    }

    if test_luks_key(device, identity, old_recovery_key)? {
        bail!("old recovery LUKS key remains valid after replacement")
    }
    if !test_luks_key(device, identity, current_key)?
        || !test_luks_key(device, identity, new_recovery_key)?
    {
        bail!("current or replacement recovery LUKS key failed final verification")
    }
    Ok(())
}

#[cfg(target_os = "linux")]
fn linux_secret_pipe(secret: &[u8]) -> Result<std::os::fd::OwnedFd> {
    use std::os::fd::{AsRawFd, FromRawFd, OwnedFd};

    let mut descriptors = [-1; 2];
    // SAFETY: `descriptors` points to two writable integers, and `pipe2` initializes both on
    // success. Ownership is taken immediately below; on failure the array owns no descriptors.
    if unsafe { libc::pipe2(descriptors.as_mut_ptr(), libc::O_CLOEXEC) } != 0 {
        return Err(std::io::Error::last_os_error()).context("create transient LUKS key pipe");
    }
    // SAFETY: `pipe2` returned two live, unique descriptors that are transferred into OwnedFd.
    let read_end = unsafe { OwnedFd::from_raw_fd(descriptors[0]) };
    // SAFETY: `pipe2` returned the second live, unique descriptor, transferred into OwnedFd.
    let write_end = unsafe { OwnedFd::from_raw_fd(descriptors[1]) };
    // SAFETY: F_GETFD only reads the descriptor flags for a live descriptor owned above.
    let flags = unsafe { libc::fcntl(read_end.as_raw_fd(), libc::F_GETFD) };
    if flags == -1 {
        return Err(std::io::Error::last_os_error()).context("inspect transient LUKS key pipe");
    }
    // The read descriptor must survive exec so cryptsetup can open its /proc/self/fd path.
    // SAFETY: F_SETFD updates flags for the owned descriptor and does not change its ownership.
    if unsafe {
        libc::fcntl(
            read_end.as_raw_fd(),
            libc::F_SETFD,
            flags & !libc::FD_CLOEXEC,
        )
    } == -1
    {
        return Err(std::io::Error::last_os_error()).context("prepare transient LUKS key pipe");
    }
    let mut writer = fs::File::from(write_end);
    writer
        .write_all(secret)
        .context("write transient LUKS key to anonymous pipe")?;
    writer
        .flush()
        .context("flush transient LUKS key anonymous pipe")?;
    drop(writer); // EOF makes the key-file reader terminate after the supplied key.
    Ok(read_end)
}

fn luks_mapper_status(device: &Path, identity: &str, mapper: &str) -> Result<bool> {
    let mapper_path = Path::new("/dev/mapper").join(mapper);
    if !mapper_path.exists() {
        return Ok(false);
    }
    let output = system_command("/usr/sbin/cryptsetup")
        .args(["status", "--", mapper])
        .stdout(Stdio::piped())
        .stderr(Stdio::null())
        .output()
        .context("inspect HomeKhelper LUKS mapper")?;
    if !output.status.success() || output.stdout.len() > 64 * 1024 {
        bail!("could not inspect HomeKhelper LUKS mapper")
    }
    let text = std::str::from_utf8(&output.stdout).context("LUKS status is not UTF-8")?;
    let reported_device = text
        .lines()
        .find_map(|line| line.trim().strip_prefix("device:").map(str::trim))
        .ok_or_else(|| anyhow::anyhow!("LUKS status did not identify its backing device"))?;
    if Path::new(reported_device) != device {
        bail!("HomeKhelper LUKS mapper belongs to a different device")
    }
    verify_luks_device_identity(device, identity)?;
    Ok(true)
}

#[cfg(target_os = "linux")]
fn verify_luks_filesystem_matches_mount(command: &LuksOpenAndMountCommand) -> Result<()> {
    use std::os::unix::fs::MetadataExt;

    let mapper_path = Path::new("/dev/mapper").join(&command.mapper);
    let output = system_command("/usr/sbin/blkid")
        .args([
            "--cache-file",
            "/dev/null",
            "--probe",
            "--output",
            "export",
            "--",
        ])
        .arg(&mapper_path)
        .stdout(Stdio::piped())
        .stderr(Stdio::null())
        .output()
        .context("inspect filesystem inside the opened LUKS mapper")?;
    if !output.status.success() || output.stdout.len() > 64 * 1024 {
        bail!("opened LUKS mapper does not contain a supported filesystem")
    }
    let text = std::str::from_utf8(&output.stdout)
        .context("filesystem metadata from opened LUKS mapper is not UTF-8")?;
    let mut uuid = None;
    let mut filesystem = None;
    for line in text.lines() {
        if let Some(value) = line.strip_prefix("UUID=") {
            if uuid.replace(value).is_some() {
                bail!("opened LUKS mapper reports duplicate filesystem UUID metadata")
            }
        } else if let Some(value) = line.strip_prefix("TYPE=")
            && filesystem.replace(value).is_some()
        {
            bail!("opened LUKS mapper reports duplicate filesystem type metadata")
        } else if let Some(value) = line.strip_prefix("TYPE=") {
            filesystem = Some(value);
        }
    }
    if !uuid.is_some_and(|actual| actual.eq_ignore_ascii_case(&command.mount.filesystem_uuid)) {
        bail!("filesystem UUID does not belong to the opened LUKS mapper")
    }
    let expected_type = match &command.mount.filesystem {
        ManagedStorageFilesystem::Btrfs => "btrfs",
        ManagedStorageFilesystem::Ext4 => "ext4",
        ManagedStorageFilesystem::Ntfs3 => "ntfs",
    };
    if filesystem != Some(expected_type) {
        bail!("filesystem type does not match the selected LUKS mount request")
    }

    let mapper_metadata = fs::metadata(&mapper_path).context("inspect opened LUKS mapper")?;
    if !mapper_metadata.file_type().is_block_device() {
        bail!("opened LUKS mapper is not a block device")
    }
    let uuid_path =
        Path::new("/dev/disk/by-uuid").join(command.mount.filesystem_uuid.to_ascii_lowercase());
    let uuid_metadata = fs::metadata(&uuid_path)
        .context("resolve the requested filesystem UUID to a live device")?;
    if !uuid_metadata.file_type().is_block_device()
        || uuid_metadata.rdev() != mapper_metadata.rdev()
    {
        bail!("filesystem UUID does not resolve uniquely to the opened LUKS mapper")
    }
    Ok(())
}

fn storage_mounts_present(value: &serde_json::Value) -> Result<bool> {
    match value {
        serde_json::Value::Object(map) => {
            if let Some(mountpoints) = map.get("mountpoints") {
                match mountpoints {
                    serde_json::Value::String(path) if !path.is_empty() => return Ok(true),
                    serde_json::Value::String(_) | serde_json::Value::Null => {}
                    serde_json::Value::Array(paths) => {
                        for path in paths {
                            match path {
                                serde_json::Value::String(path) if !path.is_empty() => {
                                    return Ok(true);
                                }
                                serde_json::Value::String(_) | serde_json::Value::Null => {}
                                _ => bail!("lsblk returned an invalid mountpoints entry"),
                            }
                        }
                    }
                    _ => bail!("lsblk returned invalid mountpoints data"),
                }
            }
            if map.get("fstype").and_then(serde_json::Value::as_str) == Some("swap") {
                return Ok(true);
            }
            for value in map.values() {
                if storage_mounts_present(value)? {
                    return Ok(true);
                }
            }
            Ok(false)
        }
        serde_json::Value::Array(values) => {
            for value in values {
                if storage_mounts_present(value)? {
                    return Ok(true);
                }
            }
            Ok(false)
        }
        _ => Ok(false),
    }
}

/// Network creation is an `ensure` operation at the plugin API. Check through the fixed runtime
/// command first so a retry or another workload in the same stack never fails merely because the
/// named network already exists.
fn openvscode_container_id(id: uuid::Uuid) -> String {
    format!("hk-openvscode-{id}")
}

fn openvscode_network_id(id: uuid::Uuid) -> String {
    format!("hk-openvscode-net-{id}")
}

fn openvscode_network_create_argv(network: &str) -> Vec<OsString> {
    [
        "network".into(),
        "create".into(),
        "--driver".into(),
        "bridge".into(),
        "--internal".into(),
        network.into(),
    ]
    .into()
}

fn checked_openvscode_workspace(
    root: &Path,
    id: uuid::Uuid,
    daemon_uid: u32,
    daemon_gid: u32,
) -> Result<PathBuf> {
    let root_metadata =
        fs::symlink_metadata(root).context("inspect dedicated OpenVSCode workspace root")?;
    if root_metadata.file_type().is_symlink()
        || !root_metadata.is_dir()
        || root_metadata.uid() != daemon_uid
        || root_metadata.gid() != daemon_gid
        || root_metadata.permissions().mode() & 0o777 != 0o700
    {
        bail!("dedicated OpenVSCode workspace root is not a real directory")
    }
    let root = fs::canonicalize(root).context("resolve OpenVSCode workspace root")?;
    let session = root.join(id.to_string());
    let session_metadata =
        fs::symlink_metadata(&session).context("inspect staged OpenVSCode session directory")?;
    if session_metadata.file_type().is_symlink()
        || !session_metadata.is_dir()
        || session_metadata.uid() != daemon_uid
        || session_metadata.gid() != daemon_gid
        || session_metadata.permissions().mode() & 0o777 != 0o700
    {
        bail!("staged OpenVSCode session directory is not private to the daemon identity")
    }
    let workspace = session.join("workspace");
    let metadata =
        fs::symlink_metadata(&workspace).context("inspect staged OpenVSCode workspace")?;
    if metadata.file_type().is_symlink()
        || !metadata.is_dir()
        || metadata.uid() != daemon_uid
        || metadata.gid() != daemon_gid
        || metadata.permissions().mode() & 0o777 != 0o700
    {
        bail!("staged OpenVSCode workspace is not a real directory")
    }
    let canonical = fs::canonicalize(&workspace).context("resolve staged OpenVSCode workspace")?;
    if canonical != workspace || !canonical.starts_with(&root) {
        bail!("staged OpenVSCode workspace escaped its managed root")
    }
    let entries = fs::read_dir(&canonical)
        .context("list staged OpenVSCode workspace")?
        .collect::<std::io::Result<Vec<_>>>()?;
    if entries.len() != 1 {
        bail!("staged OpenVSCode workspace must contain exactly one file")
    }
    let item_type = entries[0]
        .file_type()
        .context("inspect staged OpenVSCode file")?;
    if !item_type.is_file() {
        bail!("staged OpenVSCode workspace may contain only one regular file")
    }
    let file_metadata = entries[0]
        .metadata()
        .context("inspect staged OpenVSCode file metadata")?;
    if file_metadata.uid() != daemon_uid
        || file_metadata.gid() != daemon_gid
        || file_metadata.permissions().mode() & 0o777 != 0o600
    {
        bail!("staged OpenVSCode file ownership or mode is invalid")
    }
    Ok(canonical)
}

fn openvscode_create_argv(
    container: &str,
    network: &str,
    image: &str,
    workspace: &Path,
    uid: u32,
    gid: u32,
) -> Vec<OsString> {
    [
        "create".into(),
        "--pull".into(),
        "never".into(),
        "--name".into(),
        container.into(),
        "--user".into(),
        format!("{uid}:{gid}").into(),
        "--env".into(),
        "HOME=/tmp/home".into(),
        "--read-only".into(),
        "--cap-drop".into(),
        "ALL".into(),
        "--security-opt".into(),
        "no-new-privileges:true".into(),
        "--memory".into(),
        "2g".into(),
        "--pids-limit".into(),
        "256".into(),
        "--network".into(),
        network.into(),
        "--tmpfs".into(),
        "/tmp:rw,nosuid,nodev,size=128m".into(),
        "--mount".into(),
        // Read/write is the container runtime default; the --mount parser rejects `rw` as a
        // bare option (unlike --volume), so omit it explicitly for Docker/Podman compatibility.
        format!("type=bind,src={},dst=/workspace", workspace.display()).into(),
        "--workdir".into(),
        "/workspace".into(),
        image.into(),
    ]
    .into()
}

fn run_openvscode_argv(binary: &str, argv: Vec<OsString>) -> Result<()> {
    run_openvscode_output(binary, argv).map(|_| ())
}

/// Add timing-only diagnostics for the fixed editor lifecycle. Stage names are static and the
/// log deliberately excludes runtime arguments, paths, identities, and subprocess output.
fn run_openvscode_stage(binary: &str, argv: Vec<OsString>, stage: &'static str) -> Result<String> {
    let started = std::time::Instant::now();
    let result = run_openvscode_output(binary, argv);
    eprintln!(
        "OpenVSCode runtime stage {stage} outcome={} elapsed_ms={}",
        if result.is_ok() { "success" } else { "error" },
        started.elapsed().as_millis()
    );
    result
}

fn run_openvscode_output(binary: &str, argv: Vec<OsString>) -> Result<String> {
    let mut child = system_command(binary)
        .args(argv)
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .with_context(|| format!("run OpenVSCode runtime command via {binary}"))?;
    let stdout = child
        .stdout
        .take()
        .context("OpenVSCode runtime stdout was not captured")?;
    let stderr = child
        .stderr
        .take()
        .context("OpenVSCode runtime stderr was not captured")?;
    let stdout_capture = std::thread::spawn(move || drain_bounded(stdout, 4 * 1024));
    let stderr_capture = std::thread::spawn(move || drain_bounded(stderr, 4 * 1024));
    let status_result = wait_for_child_with_timeout(
        &mut child,
        OPENVSCODE_HELPER_ACTION_TIMEOUT,
        "OpenVSCode runtime command",
    );
    let stdout_result = join_capture(stdout_capture, "OpenVSCode runtime command stdout");
    let stderr_result = join_capture(stderr_capture, "OpenVSCode runtime command");
    let status = status_result?;
    let stdout = stdout_result?;
    let stderr = stderr_result?;
    if stdout.exceeded {
        bail!("OpenVSCode runtime response exceeds its output limit")
    }
    if !status.success() {
        let raw_details = String::from_utf8_lossy(&stderr.bytes);
        let details = redact_openvscode_diagnostic(&raw_details);
        let truncation = if stderr.exceeded { " (truncated)" } else { "" };
        bail!("OpenVSCode runtime command failed with {status}{truncation}: {details}")
    }
    String::from_utf8(stdout.bytes).context("OpenVSCode runtime response is not UTF-8")
}

#[derive(Deserialize)]
struct OpenVsCodeRuntimeNetwork {
    #[serde(rename = "IPAddress")]
    ip_address: String,
}

fn openvscode_container_endpoint(binary: &str, id: uuid::Uuid) -> Result<OpenVsCodeEndpoint> {
    let container_id = openvscode_container_id(id);
    let network = openvscode_network_id(id);
    let inspected_name = run_openvscode_stage(
        binary,
        ["inspect", "--format", "{{.Name}}", &container_id]
            .into_iter()
            .map(OsString::from)
            .collect(),
        "container_inspect_name",
    )?;
    if !openvscode_inspected_name_matches(&inspected_name, &container_id) {
        bail!("OpenVSCode runtime inspected an unexpected container")
    }
    let network_output = run_openvscode_stage(
        binary,
        [
            "inspect",
            "--format",
            "{{json .NetworkSettings.Networks}}",
            &container_id,
        ]
        .into_iter()
        .map(OsString::from)
        .collect(),
        "container_inspect_network",
    )?;
    let networks: BTreeMap<String, OpenVsCodeRuntimeNetwork> =
        serde_json::from_str(network_output.trim())
            .context("parse OpenVSCode container network inspection")?;
    let network_state = networks
        .get(&network)
        .context("OpenVSCode container is not attached to its exact private network")?;
    let address: std::net::Ipv4Addr = network_state
        .ip_address
        .parse()
        .context("OpenVSCode runtime returned an invalid private network address")?;
    let endpoint = OpenVsCodeEndpoint {
        container_id,
        address: std::net::SocketAddr::from((address, 3000)),
    };
    validate_openvscode_endpoint(&endpoint, id)?;
    Ok(endpoint)
}

fn openvscode_inspected_name_matches(inspected_name: &str, expected_name: &str) -> bool {
    let inspected_name = inspected_name.trim();
    let inspected_name = inspected_name.strip_prefix('/').unwrap_or(inspected_name);
    inspected_name == expected_name
}

const HOMEKHELPER_MANAGED_NETWORK_LABEL: &str = "io.homekhelper.managed";
const HOMEKHELPER_MANAGED_NETWORK_VALUE: &str = "true";

fn homekhelper_network_create_arguments(network: &str) -> [String; 5] {
    [
        "network".into(),
        "create".into(),
        "--label".into(),
        format!("{HOMEKHELPER_MANAGED_NETWORK_LABEL}={HOMEKHELPER_MANAGED_NETWORK_VALUE}"),
        network.to_owned(),
    ]
}

fn container_network_is_homekhelper_owned(binary: &str, network: &str) -> Result<Option<bool>> {
    let mut child = system_command(binary)
        .args([
            "network",
            "inspect",
            "--format",
            "{{json .Labels}}",
            network,
        ])
        .stdout(Stdio::piped())
        .stderr(Stdio::null())
        .spawn()
        .with_context(|| format!("inspect container network {network}"))?;
    let stdout = child
        .stdout
        .take()
        .context("container network label stdout was not captured")?;
    let capture = std::thread::spawn(move || drain_bounded(stdout, 64 * 1024));
    let status = wait_for_child_with_timeout(
        &mut child,
        Duration::from_secs(30),
        "inspect container network",
    )?;
    if !status.success() {
        let _ = capture.join();
        return Ok(None);
    }
    let output = join_capture(capture, "container network label inspection")?;
    if output.exceeded {
        bail!("container network labels exceed the inspection limit")
    }
    Ok(Some(parse_homekhelper_managed_network_labels(
        &output.bytes,
    )?))
}

fn parse_homekhelper_managed_network_labels(bytes: &[u8]) -> Result<bool> {
    let labels: serde_json::Value =
        serde_json::from_slice(bytes).context("container network labels are not valid JSON")?;
    let Some(labels) = labels.as_object() else {
        if labels.is_null() {
            return Ok(false);
        }
        bail!("container network labels have an unexpected format")
    };
    Ok(labels
        .get(HOMEKHELPER_MANAGED_NETWORK_LABEL)
        .and_then(serde_json::Value::as_str)
        == Some(HOMEKHELPER_MANAGED_NETWORK_VALUE))
}

/// Lifecycle operations used by the UI's transactional Compose flow must converge after a
/// transport failure: the helper may complete the runtime command before its reply is lost.
/// `Create` and `Rename` intentionally do not participate because an existing object does not
/// prove that it has the requested immutable image or the requested destination identity.
fn container_action_already_satisfied(
    action: &ContainerAction,
    exists: bool,
    running: bool,
) -> bool {
    match action {
        ContainerAction::Start => exists && running,
        ContainerAction::Stop => !exists || !running,
        ContainerAction::Remove => !exists,
        _ => false,
    }
}

/// Ask the selected runtime for names with a fixed, non-inspecting format. A runtime error is
/// not treated as "absent": deleting data while the runtime is unavailable would be unsafe.
fn container_runtime_has_id(binary: &str, id: &str) -> Result<bool> {
    let mut command = system_command(binary);
    command
        .args(["ps", "--all", "--format", "{{.Names}}"])
        .stdout(Stdio::piped())
        .stderr(Stdio::null());
    let mut child = command
        .spawn()
        .context("list containers before purging managed volumes")?;
    let stdout = child
        .stdout
        .take()
        .context("container list stdout was not captured")?;
    let captured = std::thread::spawn(move || drain_bounded(stdout, 32 * 1024));
    let status_result = wait_for_child_with_timeout(
        &mut child,
        Duration::from_secs(30),
        "container list before managed volume purge",
    );
    let captured_result = join_capture(captured, "container list before managed volume purge");
    let status = status_result?;
    let captured = captured_result?;
    if captured.exceeded {
        bail!("container list before managed volume purge exceeds its limit")
    }
    if !status.success() {
        bail!("container runtime could not confirm workload absence")
    }
    let output = std::str::from_utf8(&captured.bytes)
        .context("container runtime list output is not UTF-8")?;
    Ok(runtime_name_list_contains(output, id))
}

fn runtime_name_list_contains(output: &str, runtime_name: &str) -> bool {
    output.lines().any(|name| name == runtime_name)
}

fn homekhelper_workload_label(workload_id: &str) -> Result<String> {
    if !valid_container_component(workload_id) {
        bail!("invalid stable HomeKhelper workload identity")
    }
    Ok(format!("io.homekhelper.workload-id={workload_id}"))
}

fn container_runtime_has_runtime_id(binary: &str, runtime_id: &str) -> Result<bool> {
    homekhelper_privileged::validate_expected_container_runtime_id(runtime_id)?;
    let mut child = system_command(binary)
        .args(["ps", "--all", "--no-trunc", "--format", "{{.ID}}"])
        .stdout(Stdio::piped())
        .stderr(Stdio::null())
        .spawn()
        .with_context(|| format!("list full container IDs from {binary}"))?;
    let stdout = child
        .stdout
        .take()
        .context("container ID list stdout was not captured")?;
    let capture = std::thread::spawn(move || drain_bounded(stdout, 256 * 1024));
    let status_result = wait_for_child_with_timeout(
        &mut child,
        Duration::from_secs(30),
        "list full container IDs",
    );
    let capture_result = join_capture(capture, "full container ID list");
    let status = status_result?;
    let capture = capture_result?;
    if capture.exceeded {
        bail!("container runtime full ID list exceeds its response limit")
    }
    if !status.success() {
        bail!("container runtime could not confirm the pinned workload state")
    }
    let output = std::str::from_utf8(&capture.bytes)
        .context("container runtime full ID list is not UTF-8")?;
    runtime_id_list_contains(output, runtime_id)
}

fn runtime_id_list_contains(output: &str, runtime_id: &str) -> Result<bool> {
    homekhelper_privileged::validate_expected_container_runtime_id(runtime_id)?;
    for id in output.lines().map(str::trim).filter(|id| !id.is_empty()) {
        homekhelper_privileged::validate_expected_container_runtime_id(id)?;
        if id.eq_ignore_ascii_case(runtime_id) {
            return Ok(true);
        }
    }
    Ok(false)
}

fn container_runtime_target_exists(
    binary: &str,
    logical_id: &str,
    captured_runtime_id: Option<&str>,
) -> Result<bool> {
    target_presence_from_lookups(
        logical_id,
        captured_runtime_id,
        |id| container_runtime_has_id(binary, id),
        |runtime_id| container_runtime_has_runtime_id(binary, runtime_id),
    )
}

fn container_runtime_action_target<'a>(
    logical_id: &'a str,
    resolved_runtime_id: Option<&'a str>,
) -> &'a str {
    resolved_runtime_id.unwrap_or(logical_id)
}

fn target_presence_from_lookups(
    logical_id: &str,
    captured_runtime_id: Option<&str>,
    by_name: impl FnOnce(&str) -> Result<bool>,
    by_runtime_id: impl FnOnce(&str) -> Result<bool>,
) -> Result<bool> {
    match captured_runtime_id {
        Some(runtime_id) => by_runtime_id(runtime_id),
        None => by_name(logical_id),
    }
}

fn ensure_shared_volume_consumers_stopped(source: &Path) -> Result<()> {
    for binary in ["/usr/bin/docker", "/usr/bin/podman"] {
        for id in container_runtime_all_ids(binary)? {
            if container_runtime_is_running(binary, &id)?
                && container_runtime_has_managed_source_mount(binary, &id, source)?
            {
                bail!(
                    "a running container still uses this shared Compose volume; stop every stack consumer before copying"
                )
            }
        }
    }
    Ok(())
}

fn ensure_managed_volume_copy_source_quiescent(
    shared_scope: Option<&str>,
    source: &Path,
    inspect_consumers: impl FnOnce(&Path) -> Result<()>,
) -> Result<()> {
    if shared_scope.is_some() {
        inspect_consumers(source)
    } else {
        Ok(())
    }
}

fn container_runtime_all_ids(binary: &str) -> Result<Vec<String>> {
    let output = system_command(binary)
        .args(["ps", "--all", "--format", "{{.Names}}"])
        .output()
        .with_context(|| format!("list workloads in {binary} before shared-volume migration"))?;
    if !output.status.success() {
        bail!("container runtime could not confirm shared-volume consumers are stopped")
    }
    let output = std::str::from_utf8(&output.stdout)
        .context("container runtime workload list is not UTF-8")?;
    Ok(output.lines().map(str::to_owned).collect())
}

#[derive(Deserialize)]
struct ContainerRuntimeMount {
    #[serde(rename = "Type", default)]
    mount_type: Option<String>,
    #[serde(rename = "Source")]
    source: String,
}

fn container_runtime_inspect(binary: &str, format: &str, id: &str) -> Result<String> {
    let mut child = system_command(binary)
        .args(["inspect", "--format", format, id])
        .stdout(Stdio::piped())
        .stderr(Stdio::null())
        .spawn()
        .context("inspect managed-volume source workload")?;
    let stdout = child
        .stdout
        .take()
        .context("managed-volume workload inspect stdout was not captured")?;
    let captured = std::thread::spawn(move || drain_bounded(stdout, 64 * 1024));
    let status_result = wait_for_child_with_timeout(
        &mut child,
        Duration::from_secs(30),
        "inspect managed-volume source workload",
    );
    let captured_result = join_capture(captured, "managed-volume workload inspect");
    let status = status_result?;
    let captured = captured_result?;
    if captured.exceeded {
        bail!("managed-volume workload inspection exceeded its response limit")
    }
    if !status.success() {
        bail!("container runtime could not inspect the managed-volume source workload")
    }
    String::from_utf8(captured.bytes).context("managed-volume workload inspection is not UTF-8")
}

fn container_runtime_id_inspect_template(runtime: &ContainerRuntime) -> &'static str {
    match runtime {
        ContainerRuntime::Docker => "{{.Id}}",
        ContainerRuntime::Podman => "{{.ID}}",
    }
}

fn container_runtime_full_id(
    binary: &str,
    runtime: &ContainerRuntime,
    name: &str,
) -> Result<String> {
    let id =
        container_runtime_inspect(binary, container_runtime_id_inspect_template(runtime), name)?;
    let id = id.trim();
    homekhelper_privileged::validate_expected_container_runtime_id(id)?;
    Ok(id.to_ascii_lowercase())
}

fn verify_container_runtime_workload_id(
    binary: &str,
    runtime: &ContainerRuntime,
    runtime_name: &str,
    expected_workload_id: &str,
) -> Result<()> {
    let labels = container_runtime_inspect(binary, "{{json .Config.Labels}}", runtime_name)?;
    let labels = serde_json::from_str::<serde_json::Value>(labels.trim())
        .context("container runtime returned invalid labels while resolving workload identity")?;
    validate_container_runtime_workload_label(&labels, expected_workload_id).with_context(|| {
        format!(
            "{} container {runtime_name} is not bound to workload {expected_workload_id}",
            match runtime {
                ContainerRuntime::Docker => "Docker",
                ContainerRuntime::Podman => "Podman",
            }
        )
    })
}

fn validate_container_runtime_workload_label(
    labels: &serde_json::Value,
    expected_workload_id: &str,
) -> Result<()> {
    let actual = labels
        .as_object()
        .and_then(|labels| labels.get("io.homekhelper.workload-id"))
        .and_then(serde_json::Value::as_str)
        .ok_or_else(|| anyhow!("container has no HomeKhelper workload identity label"))?;
    if actual != expected_workload_id {
        bail!("container HomeKhelper workload identity does not match the requested workload")
    }
    Ok(())
}

fn verify_container_runtime_identity(expected: &str, actual: &str) -> Result<()> {
    homekhelper_privileged::validate_expected_container_runtime_id(expected)?;
    homekhelper_privileged::validate_expected_container_runtime_id(actual)?;
    if !actual.eq_ignore_ascii_case(expected) {
        bail!("container runtime identity changed after Compose preview; no mutation was made")
    }
    Ok(())
}

fn container_runtime_is_running(binary: &str, id: &str) -> Result<bool> {
    parse_container_runtime_running_state(&container_runtime_inspect(
        binary,
        "{{.State.Running}}",
        id,
    )?)
}

fn verify_expected_container_state(
    binary: &str,
    runtime: &ContainerRuntime,
    name: &str,
    expected_runtime_id: &str,
    expected_state: &ContainerRuntimeState,
) -> Result<()> {
    let actual_runtime_id = container_runtime_full_id(binary, runtime, name)?;
    verify_container_runtime_identity(expected_runtime_id, &actual_runtime_id)?;
    let actual_running = container_runtime_is_running(binary, &actual_runtime_id)?;
    validate_expected_container_running_state(expected_state, actual_running)
}

fn validate_expected_container_running_state(
    expected_state: &ContainerRuntimeState,
    actual_running: bool,
) -> Result<()> {
    let expected_running = matches!(expected_state, ContainerRuntimeState::Running);
    if actual_running == expected_running {
        Ok(())
    } else {
        bail!("container runtime state changed since the Compose operation was planned")
    }
}

fn parse_container_runtime_running_state(output: &str) -> Result<bool> {
    match output.trim() {
        "true" => Ok(true),
        "false" => Ok(false),
        _ => bail!("container runtime returned an invalid workload running state"),
    }
}

fn container_runtime_has_managed_source_mount(
    binary: &str,
    id: &str,
    expected_source: &Path,
) -> Result<bool> {
    let output = container_runtime_inspect(binary, "{{json .Mounts}}", id)?;
    container_runtime_mounts_include_source(&output, expected_source)
}

fn managed_container_mount_paths_for_start(
    output: &str,
    roots: &BTreeMap<String, PathBuf>,
    mut validate: impl FnMut(&str, &Path) -> Result<()>,
) -> Result<BTreeSet<String>> {
    let mounts: Option<Vec<ContainerRuntimeMount>> =
        serde_json::from_str(output).context("parse workload mount inventory before start")?;
    let mut used_roots = BTreeSet::new();
    for mount in mounts.unwrap_or_default() {
        match mount.mount_type.as_deref() {
            Some("bind") => {}
            Some("volume" | "tmpfs" | "npipe") => continue,
            Some(_) => bail!("container runtime reported an unsupported mount type"),
            None => bail!("container runtime omitted a mount type before workload start"),
        }
        let source = PathBuf::from(&mount.source);
        if !source.is_absolute() {
            bail!("container runtime reported a relative bind mount source")
        }
        let matching_root = roots
            .iter()
            .filter(|(_, root)| source.starts_with(root))
            .max_by_key(|(_, root)| root.components().count());
        if let Some((root_id, _)) = matching_root {
            validate(root_id, &source)?;
            used_roots.insert(root_id.to_owned());
        }
    }
    Ok(used_roots)
}

/// Before starting a previously-created workload, revalidate every HomeKhelper managed bind
/// mount against the live storage root. This prevents a stopped container from starting against
/// an ordinary directory underneath an absent removable Btrfs mount after reboot or unplug.
#[cfg(target_os = "linux")]
fn managed_container_supervisor_mount_units(
    binary: &str,
    runtime: &ContainerRuntime,
    id: &str,
) -> Result<Option<BTreeSet<String>>> {
    let output = container_runtime_inspect(binary, "{{json .Mounts}}", id)?;
    let roots = configured_managed_volume_roots()?;
    // Discover only roots named by this workload before checking subvolumes: those paths cannot
    // be inspected until an external Btrfs root is mounted. Recovery temporarily suspends the
    // exact HomeKhelper mount Wants edges, verifies the block identity and mount, then restores
    // them without activating dependent workloads before their subvolumes have been checked.
    // This lets an app start its own external disk on demand.
    let declared_roots = managed_container_mount_paths_for_start(&output, &roots, |_, _| Ok(()))?;
    for (root_id, mount_path) in managed_container_root_mount_paths(&declared_roots, &roots)? {
        ensure_managed_root_mounted(&root_id, &mount_path)
            .with_context(|| format!("mount storage root {root_id} for workload {id}"))?;
    }
    let used_roots =
        managed_container_mount_paths_for_start(&output, &roots, |root_id, source| {
            validate_live_managed_container_mount(root_id, source)
        })?;
    if used_roots.is_empty() {
        let paths = container_supervisor_all_paths(id)?;
        let mut store = ContainerSupervisorFileStore;
        let existing_unit = container_supervision::FileStore::read(&mut store, &paths[0])?;
        return container_supervisor_mount_units_for_existing_unit(
            id,
            runtime,
            existing_unit.as_deref(),
        );
    }

    let registry = read_storage_mount_registry()?;
    let mut units = BTreeSet::new();
    for root_id in used_roots {
        let root = roots
            .get(&root_id)
            .context("managed container root disappeared from its registry")?;
        let Some(mount_path) = registered_managed_root_mount_path(&root_id, root)? else {
            continue;
        };
        let record = registry
            .values()
            .find(|record| record.mount_path == mount_path)
            .context("managed volume root has no registered HomeKhelper mount")?;
        if !verify_homekhelper_storage_mount(record)? {
            bail!("managed workload storage mount is unavailable")
        }
        units.insert(storage_mount_unit(&record.mount_path)?);
    }
    Ok(Some(units))
}

#[cfg(not(target_os = "linux"))]
fn managed_container_supervisor_mount_units(
    _binary: &str,
    _runtime: &ContainerRuntime,
    _id: &str,
) -> Result<Option<BTreeSet<String>>> {
    Ok(None)
}

#[cfg(target_os = "linux")]
fn container_supervisor_mount_units_for_existing_unit(
    id: &str,
    runtime: &ContainerRuntime,
    existing_unit: Option<&[u8]>,
) -> Result<Option<BTreeSet<String>>> {
    let Some(existing_unit) = existing_unit else {
        return Ok(None);
    };
    supervised_runtime_target(id, runtime, existing_unit)
        .context("existing container unit is not a valid HomeKhelper unit for this workload")?;
    Ok(Some(BTreeSet::new()))
}

#[cfg(target_os = "linux")]
fn ensure_managed_root_mounted(root_id: &str, mount_path: &Path) -> Result<()> {
    let registry = read_storage_mount_registry()?;
    let record = registry
        .values()
        .find(|record| record.mount_path == mount_path)
        .context("managed workload root has no registered HomeKhelper mount")?;
    if verify_homekhelper_storage_mount(record)? {
        return Ok(());
    }
    recover_managed_storage_mount(&homekhelper_privileged::StorageMountRecoveryCommand {
        id: record.id.clone(),
    })
    .with_context(|| format!("recover registered storage mount for root {root_id}"))?;
    if !verify_homekhelper_storage_mount(record)? {
        bail!("managed workload storage mount did not remain active after recovery")
    }
    Ok(())
}

#[cfg(target_os = "linux")]
fn managed_container_root_mount_paths(
    root_ids: &BTreeSet<String>,
    roots: &BTreeMap<String, PathBuf>,
) -> Result<Vec<(String, PathBuf)>> {
    let mut mount_paths = Vec::new();
    for root_id in root_ids {
        let root = roots
            .get(root_id)
            .context("managed container root disappeared from registry")?;
        if let Some(mount_path) = registered_managed_root_mount_path(root_id, root)? {
            mount_paths.push((root_id.clone(), mount_path));
        }
    }
    Ok(mount_paths)
}

#[cfg(target_os = "linux")]
const CONTAINER_SUPERVISION_UNIT_ROOT: &str = "/etc/systemd/system";

#[cfg(target_os = "linux")]
struct ContainerSupervisorFileStore;

#[cfg(target_os = "linux")]
impl container_supervision::FileStore for ContainerSupervisorFileStore {
    fn read(&mut self, path: &Path) -> Result<Option<Vec<u8>>> {
        validate_container_supervisor_path(path)?;
        let parent = path.parent().context("container unit file has no parent")?;
        match fs::symlink_metadata(parent) {
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => return Ok(None),
            Err(error) => return Err(error).context("inspect container unit directory"),
            Ok(metadata)
                if metadata.file_type().is_symlink()
                    || !metadata.is_dir()
                    || metadata.uid() != 0
                    || metadata.mode() & 0o022 != 0 =>
            {
                bail!("container unit directory is not securely root-owned")
            }
            Ok(_) => {}
        }
        let metadata = match fs::symlink_metadata(path) {
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => return Ok(None),
            Err(error) => return Err(error).context("inspect container unit file"),
            Ok(metadata) => metadata,
        };
        if metadata.file_type().is_symlink()
            || !metadata.is_file()
            || metadata.uid() != 0
            || metadata.mode() & 0o777 != 0o600
            || metadata.nlink() != 1
            || metadata.len() > 16 * 1024
        {
            bail!("container unit file has unsafe owner, mode, type, link count, or size")
        }
        let mut file = OpenOptions::new()
            .read(true)
            .custom_flags(libc::O_NOFOLLOW | libc::O_CLOEXEC)
            .open(path)
            .context("open container unit file without following symlinks")?;
        let mut bytes = Vec::with_capacity(metadata.len() as usize);
        file.read_to_end(&mut bytes)?;
        if !bytes.starts_with(b"# Managed by HomeKhelper. Do not edit.\n") {
            bail!("refusing to change a unit file not owned by HomeKhelper")
        }
        Ok(Some(bytes))
    }

    fn write(&mut self, path: &Path, bytes: &[u8]) -> Result<()> {
        validate_container_supervisor_path(path)?;
        if bytes.len() > 16 * 1024
            || !bytes.starts_with(b"# Managed by HomeKhelper. Do not edit.\n")
        {
            bail!("container unit content is invalid")
        }
        let parent = path.parent().context("container unit file has no parent")?;
        let parent_mode = match fs::symlink_metadata(parent) {
            Ok(metadata)
                if metadata.is_dir()
                    && !metadata.file_type().is_symlink()
                    && metadata.uid() == 0
                    && metadata.mode() & 0o022 == 0
                    && matches!(metadata.mode() & 0o777, 0o750 | 0o755) =>
            {
                metadata.mode() & 0o777
            }
            Ok(_) => 0o755,
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => 0o755,
            Err(error) => return Err(error).context("inspect container supervision directory"),
        };
        ensure_root_owned_directory(parent, parent_mode)?;
        write_root_owned_atomic(path, bytes, 0o600)
    }

    fn remove(&mut self, path: &Path) -> Result<()> {
        validate_container_supervisor_path(path)?;
        if self.read(path)?.is_none() {
            return Ok(());
        }
        fs::remove_file(path).context("remove HomeKhelper container unit file")?;
        sync_directory(path.parent().context("container unit file has no parent")?)
    }
}

#[cfg(target_os = "linux")]
fn validate_container_supervisor_path(path: &Path) -> Result<()> {
    let root = Path::new(CONTAINER_SUPERVISION_UNIT_ROOT);
    if !path.is_absolute() || !path.starts_with(root) || path == root {
        bail!("container supervision file is outside the system unit directory")
    }
    for component in path.components() {
        if matches!(component, Component::ParentDir | Component::CurDir) {
            bail!("container supervision file contains an unsafe path component")
        }
    }
    Ok(())
}

#[cfg(target_os = "linux")]
fn container_supervisor_paths(
    id: &str,
    runtime: &ContainerRuntime,
    runtime_id: &str,
    active_mount_units: &BTreeSet<String>,
) -> Result<(PathBuf, Vec<container_supervision::FileChange>)> {
    if !valid_container_component(id) {
        bail!("container supervision id is invalid")
    }
    let root = Path::new(CONTAINER_SUPERVISION_UNIT_ROOT);
    let service_name = container_supervision::unit_name(id)?;
    let service_path = root.join(&service_name);
    let service_content =
        container_supervision::render_unit(id, runtime, runtime_id, active_mount_units)?;
    let mut changes = vec![container_supervision::FileChange {
        path: service_path.clone(),
        content: Some(service_content.into_bytes()),
    }];

    let roots = configured_managed_volume_roots()?;
    let dropin_name = container_supervision::mount_dropin_name(id)?;
    for (root_id, directory) in roots {
        let Some(mount_path) = registered_managed_root_mount_path(&root_id, &directory)? else {
            continue;
        };
        let mount_unit = storage_mount_unit(&mount_path)?;
        let path = root.join(format!("{mount_unit}.d")).join(&dropin_name);
        let content = active_mount_units
            .contains(&mount_unit)
            .then(|| container_supervision::render_mount_wants(&service_name))
            .transpose()?
            .map(String::into_bytes);
        changes.push(container_supervision::FileChange { path, content });
    }
    Ok((service_path, changes))
}

#[cfg(target_os = "linux")]
fn container_supervisor_all_paths(id: &str) -> Result<Vec<PathBuf>> {
    if !valid_container_component(id) {
        bail!("container supervision id is invalid")
    }
    let root = Path::new(CONTAINER_SUPERVISION_UNIT_ROOT);
    let service_name = container_supervision::unit_name(id)?;
    let dropin_name = container_supervision::mount_dropin_name(id)?;
    let mut paths = vec![root.join(service_name)];
    for (root_id, directory) in configured_managed_volume_roots()? {
        let Some(mount_path) = registered_managed_root_mount_path(&root_id, &directory)? else {
            continue;
        };
        let mount_unit = storage_mount_unit(&mount_path)?;
        paths.push(root.join(format!("{mount_unit}.d")).join(&dropin_name));
    }
    let service = paths.remove(0);
    paths.sort();
    paths.dedup();
    let mut all = Vec::with_capacity(paths.len() + 1);
    all.push(service);
    all.extend(paths);
    Ok(all)
}

#[cfg(target_os = "linux")]
fn reload_systemd_units() -> Result<()> {
    let status = system_command("/usr/bin/systemctl")
        .arg("daemon-reload")
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .status()
        .context("reload HomeKhelper systemd workload dependencies")?;
    if !status.success() {
        bail!("systemd refused to reload HomeKhelper workload dependencies")
    }
    Ok(())
}

#[cfg(target_os = "linux")]
fn systemd_container_action(action: &str, unit: &str) -> Result<()> {
    if !matches!(action, "start" | "restart" | "stop")
        || !unit.starts_with("homekhelper-container-")
        || !unit.ends_with(".service")
        || !unit
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'-' | b'_' | b'.'))
    {
        bail!("HomeKhelper systemd container action is invalid")
    }
    let status = system_command("/usr/bin/systemctl")
        .args([action, unit])
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .status()
        .with_context(|| format!("{action} supervised HomeKhelper container"))?;
    if !status.success() {
        bail!("systemd refused to {action} the supervised HomeKhelper container")
    }
    Ok(())
}

#[cfg(target_os = "linux")]
fn systemd_container_unit_is_active(unit: &str) -> Result<bool> {
    if !unit.starts_with("homekhelper-container-")
        || !unit.ends_with(".service")
        || !unit
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'-' | b'_' | b'.'))
    {
        bail!("HomeKhelper systemd container unit name is invalid")
    }
    let output = system_command("/usr/bin/systemctl")
        .args(["show", "--property=ActiveState", "--value", unit])
        .output()
        .context("inspect supervised HomeKhelper container state")?;
    if !output.status.success() {
        bail!("could not inspect supervised HomeKhelper container state")
    }
    match std::str::from_utf8(&output.stdout)
        .context("systemd returned a non-UTF-8 container unit state")?
        .trim()
    {
        "active" => Ok(true),
        "inactive" => Ok(false),
        state => bail!("supervised HomeKhelper container has unexpected systemd state {state:?}"),
    }
}

#[cfg(target_os = "linux")]
fn validate_loaded_container_unit_target(
    output: &str,
    runtime: &ContainerRuntime,
    expected_runtime_id: &str,
) -> Result<()> {
    homekhelper_privileged::validate_expected_container_runtime_id(expected_runtime_id)?;
    let binary = binary_for_container_runtime(runtime);
    let mut path = None;
    let mut argv = None;
    for field in output
        .trim()
        .trim_start_matches('{')
        .trim_end_matches('}')
        .split(';')
    {
        let field = field.trim();
        if let Some(value) = field.strip_prefix("path=")
            && path.replace(value.trim()).is_some()
        {
            bail!("loaded container service has multiple ExecStart paths")
        }
        if let Some(value) = field.strip_prefix("argv[]=")
            && argv.replace(value.trim()).is_some()
        {
            bail!("loaded container service has multiple ExecStart argument lists")
        }
    }
    if path != Some(binary)
        || argv != Some(format!("{binary} start {expected_runtime_id}").as_str())
    {
        bail!("loaded container service does not start the expected runtime object")
    }
    Ok(())
}

#[cfg(target_os = "linux")]
fn stop_container_runtime(runtime: &ContainerRuntime, id: &str) -> Result<()> {
    if !valid_container_component(id) {
        bail!("container id is invalid")
    }
    let binary = match runtime {
        ContainerRuntime::Docker => "/usr/bin/docker",
        ContainerRuntime::Podman => "/usr/bin/podman",
    };
    let status = system_command(binary)
        .args(["stop", "--time", "10", id])
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .status()
        .context("stop container outside an inactive systemd unit")?;
    if !status.success() {
        bail!("container runtime refused to stop the supervised workload")
    }
    Ok(())
}

#[cfg(target_os = "linux")]
fn restore_container_supervisor_snapshot(
    store: &mut ContainerSupervisorFileStore,
    snapshot: &[container_supervision::FileChange],
) -> Result<()> {
    container_supervision::restore_file_changes(store, snapshot)?;
    reload_systemd_units()
}

#[cfg(target_os = "linux")]
fn canonicalized_container_supervisor_snapshot(
    id: &str,
    runtime: &ContainerRuntime,
    runtime_id: &str,
    original: &[container_supervision::FileChange],
) -> Result<Vec<container_supervision::FileChange>> {
    let mut snapshot = original.to_vec();
    if let Some(unit) = snapshot.first_mut()
        && let Some(content) = unit.content.as_deref()
    {
        let mount_units = supervised_mount_units_from_content(content)?;
        unit.content = Some(
            container_supervision::render_unit(id, runtime, runtime_id, &mount_units)?.into_bytes(),
        );
    }
    Ok(snapshot)
}

#[cfg(target_os = "linux")]
fn start_supervised_container(
    id: &str,
    runtime: &ContainerRuntime,
    runtime_id: &str,
    mount_units: &BTreeSet<String>,
) -> Result<()> {
    let (unit_path, changes) = container_supervisor_paths(id, runtime, runtime_id, mount_units)?;
    let mut store = ContainerSupervisorFileStore;
    let snapshot = container_supervision::apply_file_changes(&mut store, &changes)?;
    let unit = unit_path
        .file_name()
        .and_then(std::ffi::OsStr::to_str)
        .context("HomeKhelper workload unit name is not UTF-8")?;
    if let Err(error) =
        reload_systemd_units().and_then(|()| systemd_container_action("restart", unit))
    {
        // A replacement may have taken over the logical workload name while the previous
        // runtime identity is still held under its rollback name. In that case restoring the
        // old unit would make the exact replacement impossible to remove during rollback. Keep
        // the new unit only when a fresh runtime inspection proves that the public name still
        // resolves to the exact ID this request was authorized for.
        let keep_requested_unit =
            container_runtime_full_id(binary_for_container_runtime(runtime), runtime, id)
                .is_ok_and(|current| {
                    !should_restore_supervisor_after_failed_start(
                        id,
                        runtime,
                        runtime_id,
                        &current,
                        snapshot.first().and_then(|file| file.content.as_deref()),
                    )
                });
        if keep_requested_unit {
            return Err(error).context(
                "supervised container start failed; requested runtime identity is still current and its unit was retained",
            );
        }
        return match restore_container_supervisor_snapshot(&mut store, &snapshot) {
            Ok(()) => Err(error).context("supervised container start failed; prior unit state restored"),
            Err(rollback_error) => Err(error).context(format!(
                "supervised container start failed and unit rollback also failed: {rollback_error:#}"
            )),
        };
    }
    Ok(())
}

#[cfg(target_os = "linux")]
fn binary_for_container_runtime(runtime: &ContainerRuntime) -> &'static str {
    match runtime {
        ContainerRuntime::Docker => "/usr/bin/docker",
        ContainerRuntime::Podman => "/usr/bin/podman",
    }
}

#[cfg(target_os = "linux")]
fn should_restore_supervisor_after_failed_start(
    id: &str,
    runtime: &ContainerRuntime,
    requested_runtime_id: &str,
    current_runtime_id: &str,
    previous_unit: Option<&[u8]>,
) -> bool {
    if current_runtime_id != requested_runtime_id {
        return true;
    }
    let Some(previous_unit) = previous_unit else {
        return false;
    };
    match supervised_runtime_target(id, runtime, previous_unit) {
        Some(previous_runtime_id) => {
            previous_runtime_id.eq_ignore_ascii_case(requested_runtime_id)
                || previous_runtime_id == id
        }
        None => true,
    }
}

#[cfg(target_os = "linux")]
fn stop_supervised_container(
    id: &str,
    runtime: &ContainerRuntime,
    runtime_id: &str,
    container_running: bool,
) -> Result<bool> {
    homekhelper_privileged::validate_expected_container_runtime_id(runtime_id)?;
    let paths = container_supervisor_all_paths(id)?;
    let mut store = ContainerSupervisorFileStore;
    let original = container_supervision::snapshot_files(&mut store, &paths)?;
    if original.iter().all(|file| file.content.is_none()) {
        return Ok(false);
    }
    let unit_exists = original.first().is_some_and(|file| file.content.is_some());
    if !unit_exists {
        return Ok(false);
    }
    if let Some(content) = original.first().and_then(|file| file.content.as_deref()) {
        validate_supervised_runtime_content(id, runtime, runtime_id, content)?;
    }
    let rollback_snapshot =
        canonicalized_container_supervisor_snapshot(id, runtime, runtime_id, &original)?;
    let service_name = paths[0]
        .file_name()
        .and_then(std::ffi::OsStr::to_str)
        .context("HomeKhelper workload unit name is not UTF-8")?;
    let mount_units = original
        .first()
        .and_then(|file| file.content.as_deref())
        .map(supervised_mount_units_from_content)
        .transpose()?
        .unwrap_or_default();
    let unit_change = original
        .first()
        .filter(|file| file.content.is_some())
        .map(|file| {
            Ok::<_, anyhow::Error>(container_supervision::FileChange {
                path: file.path.clone(),
                content: Some(
                    container_supervision::render_unit(id, runtime, runtime_id, &mount_units)?
                        .into_bytes(),
                ),
            })
        })
        .transpose()?;
    let mut changes = unit_change.into_iter().collect::<Vec<_>>();
    changes.extend(
        paths[1..]
            .iter()
            .cloned()
            .map(|path| container_supervision::FileChange {
                path,
                content: None,
            }),
    );
    if let Err(error) = container_supervision::apply_file_changes(&mut store, &changes) {
        return match restore_container_supervisor_snapshot(&mut store, &rollback_snapshot) {
            Ok(()) => Err(error).context("container stop unit update failed; pinned unit restored"),
            Err(rollback_error) => Err(error).context(format!(
                "container stop unit update failed and pinned rollback also failed: {rollback_error:#}"
            )),
        };
    }
    let result = reload_systemd_units().and_then(|()| {
        if !unit_exists {
            return Ok(());
        }
        match container_supervision::choose_stop_action(
            systemd_container_unit_is_active(service_name)?,
            container_running,
        ) {
            container_supervision::StopAction::Systemd => {
                systemd_container_action("stop", service_name)
            }
            container_supervision::StopAction::Runtime => {
                stop_container_runtime(runtime, runtime_id)
            }
            container_supervision::StopAction::Noop => Ok(()),
        }
    });
    if let Err(error) = result {
        return match restore_container_supervisor_snapshot(&mut store, &rollback_snapshot) {
            Ok(()) => Err(error).context("container stop failed; mount restart links restored"),
            Err(rollback_error) => Err(error).context(format!(
                "container stop failed and mount-link rollback also failed: {rollback_error:#}"
            )),
        };
    }
    Ok(true)
}

#[cfg(target_os = "linux")]
fn remove_supervised_container(
    binary: &str,
    id: &str,
    runtime: &ContainerRuntime,
    runtime_id: &str,
) -> Result<bool> {
    homekhelper_privileged::validate_expected_container_runtime_id(runtime_id)?;
    let paths = container_supervisor_all_paths(id)?;
    let mut store = ContainerSupervisorFileStore;
    let original = container_supervision::snapshot_files(&mut store, &paths)?;
    if original.iter().all(|file| file.content.is_none()) {
        return Ok(false);
    }
    let unit_content = original.first().and_then(|unit| unit.content.as_deref());
    let unit_exists = unit_content.is_some();
    if let Some(content) = unit_content {
        validate_supervised_runtime_content(id, runtime, runtime_id, content)?;
    }
    let rollback_snapshot =
        canonicalized_container_supervisor_snapshot(id, runtime, runtime_id, &original)?;
    let service_name = paths[0]
        .file_name()
        .and_then(std::ffi::OsStr::to_str)
        .context("HomeKhelper workload unit name is not UTF-8")?;
    let mount_units = unit_content
        .map(supervised_mount_units_from_content)
        .transpose()?
        .unwrap_or_default();
    let service_change = if unit_content.is_some() {
        Some(container_supervision::FileChange {
            path: paths[0].clone(),
            content: Some(
                container_supervision::render_unit(id, runtime, runtime_id, &mount_units)?
                    .into_bytes(),
            ),
        })
    } else {
        None
    };
    let mut wants_changes = service_change.into_iter().collect::<Vec<_>>();
    wants_changes.extend(paths[1..].iter().cloned().map(|path| {
        container_supervision::FileChange {
            path,
            content: None,
        }
    }));
    if let Err(error) = container_supervision::apply_file_changes(&mut store, &wants_changes) {
        return match restore_container_supervisor_snapshot(&mut store, &rollback_snapshot) {
            Ok(()) => Err(error).context("container removal unit update failed; pinned unit restored"),
            Err(rollback_error) => Err(error).context(format!(
                "container removal unit update failed and pinned rollback also failed: {rollback_error:#}"
            )),
        };
    }
    let stop_result = reload_systemd_units().and_then(|()| {
        if unit_exists {
            systemd_container_action("stop", service_name)
        } else {
            Ok(())
        }
    });
    if let Err(error) = stop_result {
        return match restore_container_supervisor_snapshot(&mut store, &rollback_snapshot) {
            Ok(()) => Err(error).context("container removal stop failed; unit state restored"),
            Err(rollback_error) => Err(error).context(format!(
                "container removal stop failed and unit rollback also failed: {rollback_error:#}"
            )),
        };
    }

    let remove_changes = paths
        .iter()
        .cloned()
        .map(|path| container_supervision::FileChange {
            path,
            content: None,
        })
        .collect::<Vec<_>>();
    if let Err(error) = container_supervision::apply_file_changes(&mut store, &remove_changes)
        .and_then(|_| reload_systemd_units())
    {
        return match restore_container_supervisor_snapshot(&mut store, &rollback_snapshot) {
            Ok(()) => Err(error).context("container unit cleanup failed; unit state restored"),
            Err(rollback_error) => Err(error).context(format!(
                "container unit cleanup failed and unit rollback also failed: {rollback_error:#}"
            )),
        };
    }

    let exists = match container_runtime_has_runtime_id(binary, runtime_id) {
        Ok(exists) => exists,
        Err(error) => {
            return match restore_container_supervisor_snapshot(&mut store, &rollback_snapshot) {
                Ok(()) => Err(error).context("container lookup failed; prior unit state restored"),
                Err(rollback_error) => Err(error).context(format!(
                    "container lookup failed and unit rollback also failed: {rollback_error:#}"
                )),
            };
        }
    };
    if exists {
        let result = system_command(binary)
            .args(["rm", "--force", runtime_id])
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .status()
            .context("remove supervised container workload");
        let error = match result {
            Ok(status) if status.success() => None,
            Ok(_) => Some(anyhow::anyhow!(
                "container runtime refused to remove workload"
            )),
            Err(error) => Some(error),
        };
        if let Some(error) = error {
            return match restore_container_supervisor_snapshot(&mut store, &rollback_snapshot) {
                Ok(()) => Err(error).context("container removal failed; prior unit state restored"),
                Err(rollback_error) => Err(error).context(format!(
                    "container removal failed and unit rollback also failed: {rollback_error:#}"
                )),
            };
        }
    }
    Ok(true)
}

#[cfg(target_os = "linux")]
fn validate_supervised_runtime_content(
    id: &str,
    runtime: &ContainerRuntime,
    runtime_id: &str,
    content: &[u8],
) -> Result<()> {
    let target = supervised_runtime_target(id, runtime, content)
        .context("container service unit runtime does not match the requested workload")?;
    if !target.eq_ignore_ascii_case(runtime_id) && target != id {
        bail!("container service unit runtime does not match the requested workload")
    }
    Ok(())
}

#[cfg(target_os = "linux")]
fn supervised_runtime_target<'a>(
    id: &str,
    runtime: &ContainerRuntime,
    content: &'a [u8],
) -> Option<&'a str> {
    let content = std::str::from_utf8(content).ok()?;
    if !content.starts_with("# Managed by HomeKhelper. Do not edit.\n") {
        return None;
    }
    let binary = binary_for_container_runtime(runtime);
    let mut start_target = None;
    let mut stop_target = None;
    for line in content.lines() {
        if let Some(target) = line.strip_prefix(&format!("ExecStart={binary} start "))
            && start_target.replace(target).is_some()
        {
            return None;
        }
        if let Some(target) = line.strip_prefix(&format!("ExecStop={binary} stop --time 10 "))
            && stop_target.replace(target).is_some()
        {
            return None;
        }
    }
    let target = start_target?;
    if stop_target? != target
        || (target != id
            && homekhelper_privileged::validate_expected_container_runtime_id(target).is_err())
    {
        return None;
    }
    Some(target)
}

#[cfg(target_os = "linux")]
fn supervised_mount_units_from_content(content: &[u8]) -> Result<BTreeSet<String>> {
    let content = std::str::from_utf8(content).context("container service unit is not UTF-8")?;
    let mut units = BTreeSet::new();
    for line in content.lines() {
        if let Some(value) = line.strip_prefix("BindsTo=") {
            for unit in value.split_whitespace() {
                if !container_supervision::valid_mount_unit(unit) {
                    bail!("container service unit contains an invalid mount dependency")
                }
                units.insert(unit.to_owned());
            }
        }
    }
    Ok(units)
}

fn validate_live_managed_container_mount(root_id: &str, source: &Path) -> Result<()> {
    let root = managed_volume_root(Some(root_id))?;
    let (container_id, volume_id) = managed_volume_mount_identity(&root, source)?;
    let relative = source.strip_prefix(&root)?;
    let shared = relative.components().count() == 3;
    let container_parent = if shared {
        root.join(".homekhelper-shared")
    } else {
        root.clone()
    };
    if shared {
        let metadata = fs::symlink_metadata(&container_parent)
            .context("inspect managed shared-volume root before start")?;
        if metadata.file_type().is_symlink() || !metadata.is_dir() {
            bail!("managed shared-volume root is not a real directory")
        }
        if fs::canonicalize(&container_parent)?.parent() != Some(root.as_path()) {
            bail!("managed shared-volume root escaped its registered storage root")
        }
    }
    let container_root = container_parent.join(container_id);
    let volume_path = container_root.join(volume_id);
    let btrfs = filesystem_is_btrfs(&root)?;
    let container_metadata = fs::symlink_metadata(&container_root)
        .context("inspect managed workload container storage before start")?;
    if container_metadata.file_type().is_symlink() || !container_metadata.is_dir() {
        bail!("managed workload container storage is not a real directory")
    }
    let canonical_container = fs::canonicalize(&container_root)?;
    if canonical_container.parent() != Some(container_parent.as_path()) {
        bail!("managed workload container storage escaped its registered root")
    }
    if btrfs {
        ensure_btrfs_subvolume(&canonical_container)?;
    }

    let volume_metadata = fs::symlink_metadata(&volume_path)
        .context("inspect managed workload volume before start")?;
    if volume_metadata.file_type().is_symlink() || !volume_metadata.is_dir() {
        bail!("managed workload volume is not a real directory")
    }
    let canonical_volume = fs::canonicalize(&volume_path)?;
    if canonical_volume.parent() != Some(canonical_container.as_path()) {
        bail!("managed workload volume escaped its container storage")
    }
    if btrfs {
        validate_existing_managed_subvolume(&canonical_volume, &canonical_container)?;
        ensure_no_nested_btrfs_subvolumes(&canonical_volume)?;
    }
    Ok(())
}

fn managed_volume_mount_identity(root: &Path, source: &Path) -> Result<(String, String)> {
    let relative = source
        .strip_prefix(root)
        .context("managed workload bind mount is outside its registered root")?;
    let components: Vec<_> = relative.components().collect();
    let (container_id, volume_id) = match components.as_slice() {
        [
            Component::Normal(container_id),
            Component::Normal(volume_id),
        ] => (*container_id, *volume_id),
        [
            Component::Normal(shared_root),
            Component::Normal(scope),
            Component::Normal(volume_id),
        ] if *shared_root == ".homekhelper-shared" => (*scope, *volume_id),
        _ => bail!("managed workload bind mount is not one exact app volume"),
    };
    let container_id = container_id.to_string_lossy();
    let volume_id = volume_id.to_string_lossy();
    if !valid_container_component(&container_id) || !valid_container_component(&volume_id) {
        bail!("managed workload bind mount has an invalid app volume identity")
    }
    Ok((container_id.into_owned(), volume_id.into_owned()))
}

fn container_runtime_mounts_include_source(output: &str, expected_source: &Path) -> Result<bool> {
    // A running workload may expose the volume through a bind mount of its parent directory.
    // Exact path equality would miss that consumer and allow a shared-volume copy or retirement
    // to race with writes through the parent mount.
    container_runtime_mounts_overlap_source(output, expected_source)
}

fn container_runtime_mounts_overlap_source(output: &str, expected_source: &Path) -> Result<bool> {
    let mounts: Option<Vec<ContainerRuntimeMount>> =
        serde_json::from_str(output).context("parse managed-volume workload mount inventory")?;
    let expected_source = fs::canonicalize(expected_source)
        .context("canonicalize managed-volume source subvolume")?;
    for mount in mounts.unwrap_or_default() {
        let source = PathBuf::from(mount.source);
        if !source.is_absolute() {
            bail!("container runtime returned a relative bind mount")
        }
        let source = canonicalize_allow_missing_suffix(&source)?;
        if source.starts_with(&expected_source) || expected_source.starts_with(&source) {
            return Ok(true);
        }
    }
    Ok(false)
}

/// Resolve an absolute path even when its final bind-mount components have not been created.
/// Canonicalize each existing prefix to resolve symlinks, while normalizing `.` and `..` as the
/// path is walked. This also handles stopped containers whose missing bind source contains a
/// parent component that would resolve back into a managed subvolume if the runtime recreates it.
fn canonicalize_allow_missing_suffix(path: &Path) -> Result<PathBuf> {
    if !path.is_absolute() {
        bail!("bind-mount path is not absolute")
    }

    let mut resolved = PathBuf::new();
    for component in path.components() {
        match component {
            Component::RootDir => resolved.push(Path::new("/")),
            Component::CurDir => {}
            Component::ParentDir => {
                if !resolved.pop() {
                    resolved.push(Path::new("/"));
                }
            }
            Component::Normal(name) => resolved.push(name),
            Component::Prefix(_) => bail!("bind-mount path has an unsupported prefix"),
        }

        match fs::canonicalize(&resolved) {
            Ok(canonical) => resolved = canonical,
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => {}
            Err(error) => return Err(error).context("canonicalize bind-mount path prefix"),
        }
    }
    Ok(resolved)
}

/// Inspect only the runtime's compact network map before connecting or disconnecting a workload.
/// This makes the typed attachment operations retry-safe without exposing full container inspect
/// data or accepting caller-provided runtime arguments.
fn container_network_is_attached(binary: &str, container: &str, network: &str) -> Result<bool> {
    let mut command = system_command(binary);
    command
        .args([
            "inspect",
            "--format",
            "{{json .NetworkSettings.Networks}}",
            container,
        ])
        .stdout(Stdio::piped())
        .stderr(Stdio::null());
    let mut child = command
        .spawn()
        .with_context(|| format!("inspect container network attachment for {container}"))?;
    let stdout = child
        .stdout
        .take()
        .context("container network inspection stdout was not captured")?;
    let stdout_capture = std::thread::spawn(move || drain_bounded(stdout, 32 * 1024));
    let status_result = wait_for_child_with_timeout(
        &mut child,
        Duration::from_secs(30),
        &format!("container network inspection for {container}"),
    );
    let stdout_result = join_capture(stdout_capture, "container network inspection");
    let status = status_result?;
    let stdout = stdout_result?;
    if stdout.exceeded {
        bail!("container network inspection output exceeds its limit")
    }
    if !status.success() {
        bail!("container network inspection failed")
    }
    network_map_contains(&stdout.bytes, network)
}

fn network_map_contains(output: &[u8], network: &str) -> Result<bool> {
    let networks: serde_json::Value = serde_json::from_slice(output)
        .context("container runtime returned invalid network inspection JSON")?;
    Ok(networks
        .as_object()
        .is_some_and(|networks| networks.contains_key(network)))
}

struct ManagedVolumePath {
    path: PathBuf,
    created: Vec<NewlyCreatedManagedVolume>,
}

fn managed_volume_path(container: &str, volume: &ContainerVolume) -> Result<ManagedVolumePath> {
    // Root registration/unregistration uses the same lock. Without it, a create could pass the
    // empty-root check while another helper request renames and unregisters that root, leaving a
    // newly-created subvolume stranded under the retired directory. Per-container locks alone do
    // not serialize operations against root lifecycle changes.
    with_container_volume_registry_lock(|| {
        managed_volume_path_under_registry_lock(container, volume)
    })
}

fn write_managed_container_seed_files(
    container: &str,
    volumes: &[ContainerVolume],
    seed_files: &[homekhelper_privileged::ContainerSeedFile],
) -> Result<()> {
    for seed in seed_files {
        let volume = volumes
            .iter()
            .find(|volume| volume.name == seed.volume_name)
            .context("container seed file refers to an undeclared managed volume")?;
        let root = managed_volume_path(container, volume)?.path;
        let metadata = fs::symlink_metadata(&root).context("inspect managed-volume seed target")?;
        if metadata.file_type().is_symlink() || !metadata.is_dir() {
            bail!("managed-volume seed target is not a real directory")
        }
        let target = root.join(&seed.filename);
        match fs::symlink_metadata(&target) {
            Ok(metadata) if metadata.file_type().is_symlink() || !metadata.is_file() => {
                bail!("managed-volume seed target is not a regular file")
            }
            Ok(_) => {
                let existing = fs::read(&target).context("read existing managed-volume seed")?;
                if existing != seed.contents.as_bytes() {
                    bail!("managed-volume seed already exists with different content")
                }
                continue;
            }
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => {}
            Err(error) => return Err(error).context("inspect managed-volume seed file"),
        }
        let mut options = fs::OpenOptions::new();
        options.write(true).create_new(true);
        #[cfg(unix)]
        {
            use std::os::unix::fs::OpenOptionsExt;
            options.mode(0o640);
        }
        let mut file = options
            .open(&target)
            .context("create managed-volume seed file")?;
        use std::io::Write;
        file.write_all(seed.contents.as_bytes())
            .context("write managed-volume seed file")?;
        file.sync_all().context("sync managed-volume seed file")?;
        if let Ok(directory) = fs::File::open(&root) {
            let _ = directory.sync_all();
        }
    }
    Ok(())
}

fn managed_volume_path_under_registry_lock(
    container: &str,
    volume: &ContainerVolume,
) -> Result<ManagedVolumePath> {
    let root = managed_volume_root(volume.storage_root.as_deref())?;
    let btrfs = filesystem_is_btrfs(&root)?;
    let (container_root, container_parent) =
        managed_volume_container_root(&root, container, volume.shared_scope.as_deref());
    let shared_parent = volume
        .shared_scope
        .is_some()
        .then(|| root.join(".homekhelper-shared"));
    let mut created = Vec::new();
    let mut created_shared_parent_identity = None;
    // A failure after creating a directory or subvolume used to leak it when, for example, a
    // requested Btrfs compression property was invalid. The caller only receives `created` on
    // success, so perform compensation here for every later validation or property error. Keep
    // parent creation and boundary validation inside this guarded scope too: canonicalization
    // can fail immediately after `.homekhelper-shared` was created.
    let result = (|| -> Result<PathBuf> {
        if let Some(shared_parent) = &shared_parent {
            match fs::symlink_metadata(shared_parent) {
                Ok(metadata) if metadata.file_type().is_symlink() || !metadata.is_dir() => {
                    bail!("managed shared-volume root is not a real directory")
                }
                Ok(_) => {}
                Err(error) if error.kind() == std::io::ErrorKind::NotFound => {
                    fs::create_dir(shared_parent)?;
                    let metadata = fs::symlink_metadata(shared_parent)
                        .context("identify newly created shared-volume root")?;
                    // Record the inode before validating ownership or type. If a later check
                    // fails, the compensation path can still remove only this exact empty dir.
                    created_shared_parent_identity = Some((metadata.dev(), metadata.ino()));
                    if metadata.file_type().is_symlink()
                        || !metadata.is_dir()
                        || metadata.uid() != 0
                    {
                        bail!("new shared-volume root is not securely owned")
                    }
                }
                Err(error) => return Err(error).context("inspect managed shared-volume root"),
            }
        }
        let canonical_parent = fs::canonicalize(&container_parent)?;
        if canonical_parent != container_parent
            && (volume.shared_scope.is_some() || canonical_parent != root)
        {
            bail!("managed container volume parent escaped its storage boundary")
        }
        if volume.shared_scope.is_some() && canonical_parent.parent() != Some(root.as_path()) {
            bail!("managed shared-volume root escaped its storage boundary")
        }
        if !container_root.exists() {
            if btrfs {
                run_btrfs([
                    "subvolume",
                    "create",
                    container_root
                        .to_str()
                        .context("managed container root path")?,
                ])?;
            } else {
                fs::create_dir(&container_root)?;
            }
            created.push(NewlyCreatedManagedVolume {
                path: container_root.clone(),
                is_btrfs_subvolume: btrfs,
            });
        }
        let container_metadata = fs::symlink_metadata(&container_root)?;
        if container_metadata.file_type().is_symlink() || !container_metadata.is_dir() {
            bail!("managed container root is not a real directory")
        }
        let canonical_container_root = fs::canonicalize(&container_root)?;
        if canonical_container_root.parent() != Some(canonical_parent.as_path()) {
            bail!("managed container root escaped its storage boundary")
        }
        if btrfs {
            // A managed container root is part of the per-workload isolation boundary. Never
            // silently reuse a plain directory on Btrfs; doing so would make its child volumes
            // share the parent's subvolume and weaken snapshot/purge guarantees.
            ensure_btrfs_subvolume(&canonical_container_root)?;
        }
        let path = container_root.join(&volume.name);
        if !path.exists() {
            if btrfs {
                run_btrfs([
                    "subvolume",
                    "create",
                    path.to_str().context("managed volume path")?,
                ])?;
            } else {
                fs::create_dir(&path)?;
            }
            created.push(NewlyCreatedManagedVolume {
                path: path.clone(),
                is_btrfs_subvolume: btrfs,
            });
        }
        let metadata = fs::symlink_metadata(&path)?;
        if metadata.file_type().is_symlink() || !metadata.is_dir() {
            bail!("managed container volume is not a real directory")
        }
        let path = fs::canonicalize(path)?;
        if !path.starts_with(&root) {
            bail!("managed container volume escaped its root")
        }
        if btrfs {
            ensure_btrfs_subvolume(&path)?;
            ensure_no_nested_btrfs_subvolumes(&path)?;
        }
        let created_volume = created.iter().any(|created| created.path == path);
        apply_managed_volume_owner(&path, volume, created_volume)?;
        if volume.btrfs_compression.is_some() && !btrfs {
            bail!("Btrfs compression was requested for a non-Btrfs managed volume root")
        }
        let requested_compression = volume
            .btrfs_compression
            .as_ref()
            .map(container_volume_compression_name);
        let current_compression_output = if created_volume || requested_compression.is_none() {
            None
        } else {
            let output = system_command("/usr/bin/btrfs")
                .args([
                    "property",
                    "get",
                    path.to_str().context("managed volume path")?,
                    "compression",
                ])
                .output()
                .context("inspect retained managed-volume compression policy")?;
            if !output.status.success() {
                bail!("retained managed-volume compression policy could not be verified")
            }
            Some(
                String::from_utf8(output.stdout)
                    .context("retained Btrfs compression property is not UTF-8")?,
            )
        };
        if let Some(algorithm) = managed_volume_compression_create_action(
            created_volume,
            requested_compression,
            current_compression_output.as_deref(),
        )? {
            set_btrfs_compression(path.to_str().context("managed volume path")?, algorithm)?;
        }
        // The caller immediately publishes this path as a Docker/Podman bind mount. Flush the
        // Btrfs transaction first when this request created either the workload subvolume or its
        // named volume, so a power loss cannot leave a successfully created workload pointing at
        // directory entries that were never committed. Existing-volume starts avoid the sync.
        if btrfs && !created.is_empty() {
            sync_managed_filesystem(&path)
                .context("persist newly created managed Btrfs volume before workload creation")?;
        }
        Ok(path)
    })();
    match result {
        Ok(path) => Ok(ManagedVolumePath {
            path,
            created: std::mem::take(&mut created),
        }),
        Err(error) => {
            let volume_cleanup = rollback_newly_created_managed_volumes(&created);
            let shared_parent_cleanup = if let Some(identity) = created_shared_parent_identity {
                shared_parent
                    .as_deref()
                    .map(|path| remove_created_empty_shared_volume_root(path, &root, identity, 0))
                    .transpose()
            } else {
                Ok(None)
            };
            match (volume_cleanup, shared_parent_cleanup) {
                (Ok(()), Ok(_)) => Err(error),
                (volume_cleanup, shared_parent_cleanup) => {
                    let cleanup_errors = [
                        volume_cleanup
                            .err()
                            .map(|error| format!("managed volumes: {error:#}")),
                        shared_parent_cleanup
                            .err()
                            .map(|error| format!("shared-volume root: {error:#}")),
                    ]
                    .into_iter()
                    .flatten()
                    .collect::<Vec<_>>();
                    Err(error.context(format!(
                        "cleanup of newly created managed storage also failed: {}",
                        cleanup_errors.join("; ")
                    )))
                }
            }
        }
    }
}

/// Remove only the shared-volume parent created by the current failed request. This directory
/// is outside the tracked container/subvolume list, so without explicit compensation a failed
/// create could leave an empty `.homekhelper-shared` behind and make an otherwise empty root
/// impossible to unregister. Recheck its identity and emptiness before the non-recursive remove.
fn remove_created_empty_shared_volume_root(
    path: &Path,
    root: &Path,
    expected_identity: (u64, u64),
    expected_owner_uid: u32,
) -> Result<()> {
    match fs::symlink_metadata(path) {
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => return Ok(()),
        Err(error) => return Err(error).context("inspect created shared-volume root"),
        Ok(metadata)
            if metadata.file_type().is_symlink()
                || !metadata.is_dir()
                || metadata.uid() != expected_owner_uid
                || (metadata.dev(), metadata.ino()) != expected_identity =>
        {
            bail!("created shared-volume root is no longer a real directory")
        }
        Ok(_) => {}
    }
    if fs::canonicalize(path)?.parent() != Some(root) {
        bail!("created shared-volume root escaped its registered storage root")
    }
    if fs::read_dir(path)?.next().is_some() {
        return Ok(());
    }
    fs::remove_dir(path).context("remove empty shared-volume root created by failed request")
}

fn managed_volume_container_root(
    root: &Path,
    container: &str,
    shared_scope: Option<&str>,
) -> (PathBuf, PathBuf) {
    match shared_scope {
        Some(scope) => (
            root.join(".homekhelper-shared").join(scope),
            root.join(".homekhelper-shared"),
        ),
        None => (root.join(container), root.to_path_buf()),
    }
}

fn existing_managed_volume_container_root(
    root: &Path,
    container: &str,
    shared_scope: Option<&str>,
) -> Result<PathBuf> {
    let (container_root, parent) = managed_volume_container_root(root, container, shared_scope);
    let canonical_parent =
        fs::canonicalize(&parent).context("inspect retained managed container volume parent")?;
    if shared_scope.is_some() && canonical_parent.parent() != Some(root) {
        bail!("managed shared-volume root escaped its registered storage root")
    }
    let metadata = fs::symlink_metadata(&container_root)
        .context("inspect retained managed container volume root")?;
    if metadata.file_type().is_symlink() || !metadata.is_dir() {
        bail!("managed container volume root is not a real directory")
    }
    let canonical_root = fs::canonicalize(&container_root)?;
    if canonical_root.parent() != Some(canonical_parent.as_path()) {
        bail!("managed container volume root escaped its boundary")
    }
    ensure_btrfs_subvolume(&canonical_root)?;
    Ok(canonical_root)
}

/// Apply requested numeric ownership only to a freshly created managed volume. Existing
/// application data is never recursively chowned as a side effect of starting a container.
fn apply_managed_volume_owner(path: &Path, volume: &ContainerVolume, created: bool) -> Result<()> {
    let directory = OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_DIRECTORY | libc::O_NOFOLLOW | libc::O_CLOEXEC)
        .open(path)
        .context("open managed volume without following symlinks")?;
    let metadata = directory.metadata()?;
    if !metadata.is_dir() {
        bail!("managed container volume is not a real directory")
    }
    let Some((uid, gid)) = requested_managed_volume_owner(
        created,
        (metadata.uid(), metadata.gid()),
        volume.owner_uid.zip(volume.owner_gid),
    )?
    else {
        return Ok(());
    };

    // SAFETY: `directory` owns a live descriptor opened as a directory with O_NOFOLLOW; fchown
    // applies only to that verified inode even if the pathname changes after open.
    let result = unsafe {
        libc::fchown(
            directory.as_raw_fd(),
            uid as libc::uid_t,
            gid as libc::gid_t,
        )
    };
    if result != 0 {
        return Err(std::io::Error::last_os_error()).context("set managed volume owner");
    }
    let updated = directory.metadata()?;
    if updated.uid() != uid || updated.gid() != gid {
        bail!("managed volume owner could not be verified")
    }
    Ok(())
}

/// Decide whether to apply ownership without ever changing a retained volume implicitly.
/// Kept separate from filesystem calls so the refusal path can be fixture-tested without disk
/// mutation.
fn requested_managed_volume_owner(
    created: bool,
    current: (u32, u32),
    requested: Option<(u32, u32)>,
) -> Result<Option<(u32, u32)>> {
    let Some(requested) = requested else {
        return Ok(None);
    };
    if created {
        return Ok(Some(requested));
    }
    if current == requested {
        return Ok(None);
    }
    bail!("retained managed volume ownership differs from its declared owner")
}

fn container_volume_compression_name(
    compression: &ContainerVolumeBtrfsCompression,
) -> &'static str {
    match compression {
        ContainerVolumeBtrfsCompression::Zstd => "zstd",
        ContainerVolumeBtrfsCompression::Lzo => "lzo",
        ContainerVolumeBtrfsCompression::Zlib => "zlib",
    }
}

fn managed_volume_compression_create_action<'a>(
    created: bool,
    requested: Option<&'a str>,
    current_property: Option<&str>,
) -> Result<Option<&'a str>> {
    let Some(requested) = requested else {
        return Ok(None);
    };
    if created {
        return Ok(Some(requested));
    }
    let current_property = current_property
        .context("retained managed-volume compression policy could not be verified")?;
    verify_btrfs_compression(current_property, requested).context(
        "retained volume has a different compression policy; use set_managed_volume_compression",
    )?;
    Ok(None)
}

fn ensure_managed_volume_unmounted(
    path: &Path,
    check_mounts: impl FnOnce(&Path) -> Result<bool>,
) -> Result<()> {
    if check_mounts(path)? {
        bail!("remove every Docker and Podman consumer before changing this managed volume")
    }
    Ok(())
}

/// Apply a Btrfs compression policy only to a retained immediate child volume. Unlike creation,
/// this never creates a path: a typo must not manufacture storage outside the workload lifecycle.
fn set_managed_volume_compression(container: &str, volume: &ContainerVolume) -> Result<()> {
    let root = managed_volume_root(volume.storage_root.as_deref())?;
    if !filesystem_is_btrfs(&root)? {
        bail!("Btrfs compression is unavailable because the managed volume root is not Btrfs")
    }
    let container_root =
        existing_managed_volume_container_root(&root, container, volume.shared_scope.as_deref())?;
    let path = container_root.join(&volume.name);
    let metadata = fs::symlink_metadata(&path).context("inspect retained managed volume")?;
    if metadata.file_type().is_symlink() || !metadata.is_dir() {
        bail!("managed container volume is not a real directory")
    }
    let path = fs::canonicalize(path)?;
    if path.parent() != Some(container_root.as_path()) {
        bail!("managed container volume escaped its boundary")
    }
    validate_existing_managed_subvolume(&path, &container_root)?;
    ensure_no_nested_btrfs_subvolumes(&path)?;
    ensure_managed_volume_unmounted(&path, managed_volume_is_mounted)?;
    let algorithm = match volume.btrfs_compression.as_ref() {
        Some(ContainerVolumeBtrfsCompression::Zstd) => "zstd",
        Some(ContainerVolumeBtrfsCompression::Lzo) => "lzo",
        Some(ContainerVolumeBtrfsCompression::Zlib) => "zlib",
        None => "",
    };
    set_btrfs_compression(path.to_str().context("managed volume path")?, algorithm)
}

/// Recompress existing extents of one stopped managed Btrfs volume. Setting a subvolume's
/// compression property alone only affects newly written data; recursive defragmentation is an
/// explicit, separately confirmed operation because Btrfs may break reflink/shared-extent links.
fn recompress_managed_volume(container: &str, volume: &ContainerVolume) -> Result<()> {
    let root = managed_volume_root(volume.storage_root.as_deref())?;
    if !filesystem_is_btrfs(&root)? {
        bail!("managed volume recompression requires a Btrfs storage root")
    }
    let container_root =
        existing_managed_volume_container_root(&root, container, volume.shared_scope.as_deref())?;
    let path = container_root.join(&volume.name);
    let metadata = fs::symlink_metadata(&path).context("inspect retained managed volume")?;
    if metadata.file_type().is_symlink() || !metadata.is_dir() {
        bail!("managed container volume is not a real directory")
    }
    let path = fs::canonicalize(path)?;
    if path.parent() != Some(container_root.as_path()) {
        bail!("managed container volume escaped its boundary")
    }
    validate_existing_managed_subvolume(&path, &container_root)?;
    ensure_no_nested_btrfs_subvolumes(&path)?;
    ensure_managed_volume_unmounted(&path, managed_volume_is_mounted)?;

    let compression = volume
        .btrfs_compression
        .as_ref()
        .expect("validated compression request");
    let algorithm = match compression {
        ContainerVolumeBtrfsCompression::Zstd => "zstd",
        ContainerVolumeBtrfsCompression::Lzo => "lzo",
        ContainerVolumeBtrfsCompression::Zlib => "zlib",
    };
    set_btrfs_compression(path.to_str().context("managed volume path")?, algorithm)?;

    let arguments = managed_volume_recompression_arguments(&path, algorithm)?;
    run_managed_volume_recompression(arguments)
}

fn run_managed_volume_recompression(arguments: Vec<OsString>) -> Result<()> {
    let mut child = system_command("/usr/bin/btrfs")
        .args(arguments)
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .spawn()
        .context("start Btrfs managed-volume recompression")?;
    let status = wait_for_child_with_timeout(
        &mut child,
        Duration::from_secs(homekhelper_privileged::MANAGED_VOLUME_RECOMPRESS_TIMEOUT_SECS),
        "managed volume recompression",
    )?;
    if !status.success() {
        bail!(
            "Btrfs recompression did not complete; retrying is safe and the new-write policy remains active"
        )
    }
    Ok(())
}

/// An explicit compression choice during migration applies to received data as well as future
/// writes. The subvolume property alone affects only new extents, so recompress the staged copy
/// before publishing it. The source remains untouched and can be retained as a rollback copy.
fn managed_volume_copy_recompression_arguments(
    path: &Path,
    compression: Option<&ContainerVolumeBtrfsCompression>,
) -> Result<Option<Vec<OsString>>> {
    let Some(compression) = compression else {
        return Ok(None);
    };
    let algorithm = match compression {
        ContainerVolumeBtrfsCompression::Zstd => "zstd",
        ContainerVolumeBtrfsCompression::Lzo => "lzo",
        ContainerVolumeBtrfsCompression::Zlib => "zlib",
    };
    managed_volume_recompression_arguments(path, algorithm).map(Some)
}

fn managed_volume_recompression_arguments(path: &Path, algorithm: &str) -> Result<Vec<OsString>> {
    if !matches!(algorithm, "zstd" | "lzo" | "zlib") || !path.is_absolute() {
        bail!("managed volume recompression arguments are invalid")
    }
    Ok(vec![
        "filesystem".into(),
        "defragment".into(),
        "-r".into(),
        format!("-c{algorithm}").into(),
        path.as_os_str().to_owned(),
    ])
}

/// Resolve a managed container root by an opaque key. The registry itself is root-owned and the
/// daemon never controls paths in it, so a compromised API cannot turn a named volume into an
/// arbitrary host bind mount.
fn managed_volume_root(requested_root: Option<&str>) -> Result<PathBuf> {
    let root_id = requested_root.unwrap_or("default");
    if !valid_container_component(root_id) {
        bail!("managed container storage root identifier is invalid")
    }
    let mut roots = configured_managed_volume_roots()?;
    let root = roots
        .remove(root_id)
        .ok_or_else(|| anyhow::anyhow!("managed container storage root is not registered"))?;
    if root_id == "default" {
        validate_privileged_state_parent(&root, true)?;
    }
    let registered_mount_path = registered_managed_root_mount_path(root_id, &root)?;
    if let Some(mount_path) = &registered_mount_path {
        // A removable or otherwise external Btrfs root may disappear after registration. Check
        // the exact live mount before inspecting or creating anything below its former path;
        // otherwise an ordinary directory left underneath the mount could receive app data.
        validate_live_btrfs_mountpoint(mount_path)?;
        validate_secure_managed_directory(&mount_path.join(".homekhelper"))?;
    }
    let metadata = fs::symlink_metadata(&root)
        .context("inspect managed container volume root; rerun the HomeKhelper installer")?;
    if metadata.file_type().is_symlink() || !metadata.is_dir() || metadata.uid() != 0 {
        bail!("managed container volume root is not securely owned")
    }
    validate_secure_managed_directory(&root)
        .context("validate managed container volume root permissions")?;
    let canonical_root =
        fs::canonicalize(&root).context("canonicalize managed container volume root")?;
    let mountinfo = fs::read_to_string("/proc/self/mountinfo")
        .context("read mount inventory for managed volume root")?;
    validate_managed_volume_root_mount_layout(
        &canonical_root,
        registered_mount_path.as_deref(),
        &parse_mountinfo_mounts(&mountinfo),
    )?;
    Ok(canonical_root)
}

/// The managed root is a directory inside its registered filesystem, not another mount target.
/// A nested mount can otherwise hide the registered `.homekhelper/containers` tree or redirect
/// one app-volume path onto an unrelated filesystem while the parent mount still appears healthy.
fn validate_managed_volume_root_mount_layout(
    root: &Path,
    expected_mount_path: Option<&Path>,
    mounts: &[LiveMount],
) -> Result<()> {
    let visible_mount = mounts
        .iter()
        .filter(|mount| root.starts_with(&mount.mount_path))
        .max_by_key(|mount| mount.mount_path.components().count())
        .context("managed container volume root is not on a mounted filesystem")?;
    if let Some(expected_mount_path) = expected_mount_path
        && (visible_mount.mount_path != expected_mount_path
            || visible_mount.filesystem_type != "btrfs"
            || visible_mount.read_only)
    {
        bail!("managed workload root is covered by an unexpected or unsafe mount")
    }
    if mounts.iter().any(|mount| {
        mount.mount_path != visible_mount.mount_path && mount.mount_path.starts_with(root)
    }) {
        bail!("managed container volume root contains a nested mount")
    }
    Ok(())
}

fn registered_managed_root_mount_path(root_id: &str, root: &Path) -> Result<Option<PathBuf>> {
    if root_id == "default" {
        return Ok(None);
    }
    let containers = root
        .parent()
        .context("registered managed volume root has no reserved parent")?;
    let mount_path = containers
        .parent()
        .context("registered managed volume root has no mountpoint")?;
    if containers.file_name() != Some(std::ffi::OsStr::new(".homekhelper"))
        || root.file_name() != Some(std::ffi::OsStr::new("containers"))
        || root != mount_path.join(".homekhelper/containers")
    {
        bail!("registered managed volume root is outside its fixed mount directory")
    }
    Ok(Some(mount_path.to_path_buf()))
}

fn configured_managed_volume_roots() -> Result<BTreeMap<String, PathBuf>> {
    let roots = BTreeMap::from([(
        "default".to_owned(),
        PathBuf::from(DEFAULT_CONTAINER_VOLUME_ROOT),
    )]);
    let registry_path = Path::new(CONTAINER_VOLUME_ROOTS_FILE);
    let metadata = match fs::symlink_metadata(registry_path) {
        Ok(metadata) => metadata,
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => return Ok(roots),
        Err(error) => return Err(error).context("inspect managed container storage root registry"),
    };
    if metadata.file_type().is_symlink()
        || !metadata.is_file()
        || metadata.uid() != 0
        || metadata.mode() & 0o077 != 0
    {
        bail!("managed container storage root registry is not securely owned")
    }
    let registry: ContainerVolumeRootRegistry = serde_json::from_slice(
        &fs::read(registry_path).context("read managed container storage root registry")?,
    )
    .context("parse managed container storage root registry")?;
    merge_configured_managed_volume_roots(roots, registry)
}

fn merge_configured_managed_volume_roots(
    mut roots: BTreeMap<String, PathBuf>,
    registry: ContainerVolumeRootRegistry,
) -> Result<BTreeMap<String, PathBuf>> {
    if registry.roots.len() > 64 {
        bail!("managed container storage root registry exceeds its limit")
    }
    for (id, path) in registry.roots {
        if id == "default"
            || !valid_container_component(&id)
            || !path.is_absolute()
            || path == Path::new("/")
        {
            bail!("managed container storage root registry entry is invalid")
        }
        if let Some(mount_path) = registered_managed_root_mount_path(&id, &path)? {
            validate_managed_volume_root_path_available(&mount_path, roots.values())
                .context("managed container storage mount overlaps an existing managed root")?;
        }
        // Root IDs are authorization resources (`storage:workload-root:<id>`). Aliased or
        // nested roots could expose the same data through different ACL resources, or allow a
        // newly registered mount to hide an existing root's managed-volume tree. Validate the
        // persisted registry again at every read boundary.
        validate_managed_volume_root_path_available(&path, roots.values())
            .context("managed container storage root registry contains overlapping paths")?;
        roots.insert(id, path);
    }
    Ok(roots)
}

fn list_managed_volume_roots() -> Result<Vec<ManagedVolumeRoot>> {
    #[cfg(target_os = "linux")]
    {
        // Keep the workload-root registry and storage-mount inventory stable together. An
        // unplugged external disk is a normal state, though: omit that root from the usable
        // workload choices while keeping the default root available.
        with_managed_storage_topology_lock(list_managed_volume_roots_locked)
    }
    #[cfg(not(target_os = "linux"))]
    {
        configured_managed_volume_roots()?
            .into_keys()
            .map(|id| {
                let directory = managed_volume_root(Some(&id))?;
                let mount_path = live_mount_containing(&directory)?
                    .map(|mount| mount.mount_path)
                    .ok_or_else(|| {
                        anyhow::anyhow!("managed volume root is not on a mounted filesystem")
                    })?;
                Ok(ManagedVolumeRoot {
                    id,
                    mount_path,
                    directory,
                })
            })
            .collect()
    }
}

#[cfg(target_os = "linux")]
fn list_managed_volume_roots_locked() -> Result<Vec<ManagedVolumeRoot>> {
    let roots = configured_managed_volume_roots()?;
    let mounts = read_storage_mount_registry()?;
    let mut available = Vec::with_capacity(roots.len());
    for (id, root) in roots {
        if let Some(expected_mount_path) = registered_managed_root_mount_path(&id, &root)? {
            let record = mounts
                .values()
                .find(|record| record.mount_path == expected_mount_path)
                .context("registered managed workload root has no storage mount record")?;
            let mounted = verify_homekhelper_storage_mount(record)?;
            let target_occupied = host_mount_at(&record.mount_path)?.is_some();
            if !managed_volume_root_should_be_listed(&id, mounted, target_occupied)? {
                continue;
            }
        }

        let directory = managed_volume_root(Some(&id))?;
        let mount_path = live_mount_containing(&directory)?
            .map(|mount| mount.mount_path)
            .ok_or_else(|| anyhow::anyhow!("managed volume root is not on a mounted filesystem"))?;
        available.push(ManagedVolumeRoot {
            id,
            mount_path,
            directory,
        });
    }
    Ok(available)
}

#[cfg(target_os = "linux")]
fn managed_volume_root_should_be_listed(
    root_id: &str,
    registered_mount_verified: bool,
    mount_target_occupied: bool,
) -> Result<bool> {
    if root_id == "default" {
        return Ok(true);
    }
    if registered_mount_verified {
        return Ok(true);
    }
    if mount_target_occupied {
        bail!("registered workload storage target is occupied by an unverified filesystem")
    }
    Ok(false)
}

fn register_managed_volume_root(id: &str, mount_path: &Path) -> Result<ManagedVolumeRoot> {
    homekhelper_privileged::validate_managed_volume_root_id(id)?;
    homekhelper_privileged::validate_managed_volume_mount_path(mount_path)?;
    with_container_volume_registry_lock(|| {
        validate_live_btrfs_mountpoint(mount_path)?;
        let directory = mount_path.join(".homekhelper/containers");
        let mut roots = configured_managed_volume_roots()?;
        if roots.contains_key(id) {
            bail!("managed workload storage root identifier is already registered")
        }
        if roots.values().any(|root| root == &directory) {
            bail!("managed workload storage mount is already registered")
        }
        validate_managed_volume_root_path_available(&directory, roots.values())?;
        validate_managed_volume_root_path_available(mount_path, roots.values())
            .context("managed workload storage mount overlaps an existing managed root")?;

        let reserved_parent = mount_path.join(".homekhelper");
        let created_parent = create_secure_managed_directory(&reserved_parent, true)?;
        let created_root = match create_secure_managed_directory(&directory, false) {
            Ok(created) => created,
            Err(error) => {
                if created_parent {
                    let _ = fs::remove_dir(&reserved_parent);
                }
                return Err(error);
            }
        };
        roots.insert(id.to_owned(), directory.clone());
        // The registry is the durable reference to this tree. Persist the containing directory
        // entries from the outside in before publishing that reference, so a sudden power loss
        // cannot leave a committed root ID whose Btrfs directory creation was never durable.
        if let Err(error) = commit_managed_volume_root_registration(
            mount_path,
            &reserved_parent,
            sync_directory,
            || write_container_volume_root_registry(&roots),
        ) {
            if created_root {
                let _ = fs::remove_dir(&directory);
            }
            if created_parent {
                let _ = fs::remove_dir(&reserved_parent);
            }
            return Err(error);
        }
        Ok(ManagedVolumeRoot {
            id: id.to_owned(),
            mount_path: mount_path.to_path_buf(),
            directory,
        })
    })
}

fn commit_managed_volume_root_registration(
    mount_path: &Path,
    reserved_parent: &Path,
    mut sync_directory: impl FnMut(&Path) -> Result<()>,
    publish_registry: impl FnOnce() -> Result<()>,
) -> Result<()> {
    sync_directory(mount_path).context("sync storage mount directory before registration")?;
    sync_directory(reserved_parent)
        .context("sync managed storage directory before registration")?;
    publish_registry().context("publish managed storage root registry")
}

fn validate_managed_volume_root_path_available<'a>(
    candidate: &Path,
    registered_roots: impl IntoIterator<Item = &'a PathBuf>,
) -> Result<()> {
    if registered_roots.into_iter().any(|registered| {
        candidate == registered
            || candidate.starts_with(registered)
            || registered.starts_with(candidate)
    }) {
        bail!("managed workload storage roots must not alias or overlap")
    }
    Ok(())
}

fn unregister_managed_volume_root(id: &str) -> Result<()> {
    homekhelper_privileged::validate_managed_volume_root_id(id)?;
    with_container_volume_registry_lock(|| {
        let mut roots = configured_managed_volume_roots()?;
        let directory = roots
            .remove(id)
            .ok_or_else(|| anyhow::anyhow!("managed workload storage root is not registered"))?;
        let suffix = Path::new(".homekhelper/containers");
        let mount_path = directory
            .parent()
            .and_then(Path::parent)
            .ok_or_else(|| anyhow::anyhow!("registered managed volume root has no mountpoint"))?;
        if directory != mount_path.join(suffix) {
            bail!("registered managed volume root is outside its fixed directory")
        }
        validate_live_btrfs_mountpoint(mount_path)?;
        validate_secure_managed_directory(&mount_path.join(".homekhelper"))?;
        validate_secure_managed_directory(&directory)?;
        let backup_leases = read_backup_snapshot_lease_registry()?;
        validate_managed_volume_root_backup_state(id, mount_path, &backup_leases)?;
        if fs::read_dir(&directory)?.next().is_some() {
            bail!("managed workload storage root is not empty; remove its workloads first")
        }

        // Hide the empty directory before publishing the registry update. If the update fails,
        // restore the original name. The helper never recursively removes a volume or file.
        let retired =
            directory.with_file_name(format!(".containers-remove-{}", uuid::Uuid::new_v4()));
        fs::rename(&directory, &retired).context("stage empty managed volume root removal")?;
        let parent = directory.parent().context("managed root has no parent")?;
        sync_directory(parent)?;
        if let Err(error) = write_container_volume_root_registry(&roots) {
            let _ = fs::rename(&retired, &directory);
            let _ = sync_directory(parent);
            return Err(error);
        }
        if let Err(error) = fs::remove_dir(&retired) {
            // The root is already unregistered but remains as an empty hidden directory. Do not
            // recurse or risk deleting data if a concurrent writer raced the empty check.
            return Err(error).context("remove retired empty managed volume root");
        }
        sync_directory(parent)?;
        Ok(())
    })
}

/// Prevent a storage root from being detached while a backup still holds an immutable snapshot
/// there. This runs under the shared volume registry lock, the same lock used when creating and
/// releasing leases, so a new lease cannot race between this check and root unregistration.
fn validate_managed_volume_root_backup_state(
    root_id: &str,
    mount_path: &Path,
    leases: &BTreeMap<String, BackupSnapshotLeaseRecord>,
) -> Result<()> {
    if leases
        .values()
        .any(|lease| lease.source.storage_root_id == root_id)
    {
        bail!("managed workload storage root still has backup snapshot leases")
    }

    // A helper crash can leave a snapshot before its lease is durably registered. Refuse to
    // unregister the filesystem while any untracked entry remains in the dedicated snapshot
    // directory rather than leaving orphan data behind on an inaccessible root.
    let snapshots = mount_path.join(".homekhelper/backup-snapshots");
    match fs::symlink_metadata(&snapshots) {
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => Ok(()),
        Err(error) => Err(error).context("inspect managed backup snapshots before root removal"),
        Ok(metadata) if metadata.file_type().is_symlink() || !metadata.is_dir() => {
            bail!("managed backup snapshot directory is not a real directory")
        }
        Ok(_) if fs::read_dir(&snapshots)?.next().is_some() => {
            bail!(
                "managed backup snapshot directory is not empty; release or recover its snapshots first"
            )
        }
        Ok(_) => Ok(()),
    }
}

fn create_secure_managed_directory(path: &Path, allow_existing: bool) -> Result<bool> {
    match fs::symlink_metadata(path) {
        Ok(_) => {
            validate_secure_managed_directory(path)?;
            if allow_existing {
                return Ok(false);
            }
            bail!("reserved managed volume directory already exists without a registry entry")
        }
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => {}
        Err(error) => return Err(error).context("inspect managed volume directory"),
    }
    fs::create_dir(path)
        .with_context(|| format!("create managed volume directory {}", path.display()))?;
    fs::set_permissions(path, fs::Permissions::from_mode(0o700))?;
    validate_secure_managed_directory(path)?;
    sync_directory(
        path.parent()
            .context("managed volume directory has no parent")?,
    )?;
    Ok(true)
}

fn sync_directory(path: &Path) -> Result<()> {
    fs::File::open(path)
        .with_context(|| format!("open directory {} for sync", path.display()))?
        .sync_all()
        .with_context(|| format!("sync directory {}", path.display()))
}

/// Flush all data and metadata on the managed volume's filesystem before publishing a migration
/// receipt. `sync_all` on the subvolume directory itself is insufficient for its descendant
/// files, while `syncfs` is scoped to the filesystem containing this verified directory.
#[cfg(target_os = "linux")]
fn sync_managed_filesystem(path: &Path) -> Result<()> {
    sync_managed_filesystem_with(path, |fd| {
        // SAFETY: `fd` is a live directory descriptor retained by the caller for this call.
        if unsafe { libc::syncfs(fd) } != 0 {
            return Err(std::io::Error::last_os_error());
        }
        Ok(())
    })
}

#[cfg(target_os = "linux")]
fn sync_managed_filesystem_with(
    path: &Path,
    sync: impl FnOnce(std::os::fd::RawFd) -> std::io::Result<()>,
) -> Result<()> {
    let directory = OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_DIRECTORY | libc::O_NOFOLLOW | libc::O_CLOEXEC)
        .open(path)
        .with_context(|| format!("open managed filesystem {} for sync", path.display()))?;
    let metadata = directory
        .metadata()
        .context("inspect managed filesystem sync descriptor")?;
    if !metadata.is_dir() {
        bail!("managed filesystem sync path is not a directory")
    }
    sync(directory.as_raw_fd()).context("flush managed Btrfs destination filesystem")
}

#[cfg(not(target_os = "linux"))]
fn sync_managed_filesystem(_: &Path) -> Result<()> {
    bail!("Btrfs managed-volume copy is available only on Linux")
}

fn validate_secure_managed_directory(path: &Path) -> Result<()> {
    let metadata = fs::symlink_metadata(path).context("inspect managed volume directory")?;
    if metadata.file_type().is_symlink() || !metadata.is_dir() || metadata.uid() != 0 {
        bail!("managed volume directory is not securely owned")
    }
    let permissions = metadata.mode() & 0o077;
    if permissions != 0 && !(permissions == 0o010 && has_only_homekhelper_traverse_acl(path)?) {
        bail!("managed volume directory is not securely owned")
    }
    Ok(())
}

/// The backup snapshot lease needs traversal through `.homekhelper` while keeping the directory
/// unlistable. POSIX ACLs expose their mask in the group mode bits, so permit that one exact
/// state only when `getfacl` confirms there are no additional named users/groups or permissions.
fn has_only_homekhelper_traverse_acl(path: &Path) -> Result<bool> {
    let uid = system_command("/usr/bin/id")
        .args(["-u", "homekhelper"])
        .output()
        .context("resolve HomeKhelper service UID for managed-directory ACL validation")?;
    if !uid.status.success() {
        return Ok(false);
    }
    let uid = std::str::from_utf8(&uid.stdout)
        .context("HomeKhelper service UID is not UTF-8")?
        .trim();
    if uid.is_empty() || !uid.bytes().all(|byte| byte.is_ascii_digit()) {
        return Ok(false);
    }

    let acl = system_command("/usr/bin/getfacl")
        .args(["-cpn", "--"])
        .arg(path)
        .output()
        .context("inspect HomeKhelper managed-directory ACL")?;
    if !acl.status.success() {
        return Ok(false);
    }
    let acl =
        std::str::from_utf8(&acl.stdout).context("managed-directory ACL output is not UTF-8")?;
    Ok(managed_directory_acl_is_only_homekhelper_traverse(acl, uid))
}

fn managed_directory_acl_is_only_homekhelper_traverse(acl: &str, uid: &str) -> bool {
    let entries: Vec<_> = acl
        .lines()
        .map(str::trim)
        .filter(|line| !line.is_empty())
        .collect();
    let expected = [
        "user::rwx".to_owned(),
        format!("user:{uid}:--x"),
        "group::---".to_owned(),
        "mask::--x".to_owned(),
        "other::---".to_owned(),
    ];
    entries
        .iter()
        .copied()
        .eq(expected.iter().map(String::as_str))
}

fn validate_live_btrfs_mountpoint(path: &Path) -> Result<()> {
    homekhelper_privileged::validate_managed_volume_mount_path(path)?;
    validate_no_symlink_path_components(path)?;
    if fs::canonicalize(path)? != path {
        bail!("managed workload mountpoint must not use a path alias")
    }
    let mount = live_mount_at(path)?;
    validate_btrfs_mount_snapshot(path, mount.as_ref(), filesystem_is_btrfs(path)?)
}

fn validate_btrfs_mount_snapshot(
    expected_path: &Path,
    mount: Option<&LiveMount>,
    filesystem_btrfs: bool,
) -> Result<()> {
    let mount = mount
        .filter(|mount| mount.mount_path == expected_path)
        .ok_or_else(|| anyhow::anyhow!("selected path is not an exact live mountpoint"))?;
    if mount.filesystem_type != "btrfs" || mount.read_only || !filesystem_btrfs {
        bail!("managed workload roots require an exact writable Btrfs mount")
    }
    Ok(())
}

fn validate_no_symlink_path_components(path: &Path) -> Result<()> {
    let mut current = PathBuf::from("/");
    for component in path.components().skip(1) {
        let std::path::Component::Normal(name) = component else {
            bail!("managed workload mountpoint is not normalized")
        };
        current.push(name);
        let metadata = fs::symlink_metadata(&current)
            .with_context(|| format!("inspect mountpoint component {}", current.display()))?;
        if metadata.file_type().is_symlink() || !metadata.is_dir() {
            bail!("managed workload mountpoint has a symlink or non-directory component")
        }
    }
    Ok(())
}

#[derive(Clone, Debug, PartialEq, Eq)]
struct LiveMount {
    mount_path: PathBuf,
    filesystem_type: String,
    read_only: bool,
}

fn parse_mountinfo_mounts(input: &str) -> Vec<LiveMount> {
    let mut mounts = Vec::new();
    for line in input.lines() {
        let Some((before, after)) = line.split_once(" - ") else {
            continue;
        };
        let before: Vec<_> = before.split_whitespace().collect();
        let after: Vec<_> = after.split_whitespace().collect();
        if before.len() < 6 || after.len() < 2 {
            continue;
        }
        mounts.push(LiveMount {
            mount_path: PathBuf::from(unescape_mount_field(before[4])),
            filesystem_type: after[0].to_owned(),
            read_only: before[5].split(',').any(|option| option == "ro"),
        });
    }
    mounts
}

fn unescape_mount_field(value: &str) -> String {
    value
        .replace(r"\040", " ")
        .replace(r"\011", "\t")
        .replace(r"\012", "\n")
        .replace(r"\134", r"\")
}

fn live_mount_at(path: &Path) -> Result<Option<LiveMount>> {
    let contents =
        fs::read_to_string("/proc/self/mountinfo").context("read live Linux mount inventory")?;
    // Mountinfo may contain overmounts. The last entry is the visible mount at that path.
    Ok(parse_mountinfo_mounts(&contents)
        .into_iter()
        .rfind(|mount| mount.mount_path == path))
}

fn live_mount_containing(path: &Path) -> Result<Option<LiveMount>> {
    let contents =
        fs::read_to_string("/proc/self/mountinfo").context("read live Linux mount inventory")?;
    Ok(parse_mountinfo_mounts(&contents)
        .into_iter()
        .filter(|mount| path.starts_with(&mount.mount_path))
        .max_by_key(|mount| mount.mount_path.components().count()))
}

fn with_container_volume_registry_lock<T>(operation: impl FnOnce() -> Result<T>) -> Result<T> {
    let parent = Path::new(CONTAINER_VOLUME_ROOTS_FILE)
        .parent()
        .context("managed volume registry has no parent directory")?;
    with_container_volume_registry_lock_at(parent, 0, operation)
}

fn with_container_volume_registry_lock_at<T>(
    parent: &Path,
    expected_owner: u32,
    operation: impl FnOnce() -> Result<T>,
) -> Result<T> {
    validate_registry_parent_owner(parent, expected_owner)?;
    let lock_path = parent.join(".container-volume-roots.lock");
    let lock = OpenOptions::new()
        .write(true)
        .create(true)
        .mode(0o600)
        .custom_flags(libc::O_NOFOLLOW)
        .open(&lock_path)
        .context("open managed volume registry lock")?;
    let metadata = fs::symlink_metadata(&lock_path)?;
    if metadata.file_type().is_symlink()
        || !metadata.is_file()
        || metadata.uid() != expected_owner
        || metadata.mode() & 0o077 != 0
    {
        bail!("managed volume registry lock is not securely owned")
    }
    // SAFETY: `lock` remains alive across both lock and unlock calls; flock does not retain the
    // descriptor after this function returns.
    if unsafe { libc::flock(lock.as_raw_fd(), libc::LOCK_EX) } != 0 {
        return Err(std::io::Error::last_os_error()).context("lock managed volume registry");
    }
    let result = operation();
    // SAFETY: the same live file descriptor is unlocked before drop.
    let unlock_result = unsafe { libc::flock(lock.as_raw_fd(), libc::LOCK_UN) };
    if unlock_result != 0 {
        return Err(std::io::Error::last_os_error()).context("unlock managed volume registry");
    }
    result
}

/// Serialize runtime lifecycle changes against operations on the matching managed data volume.
/// Without this lock a container could start after a migration's "stopped" check and keep
/// writing while Btrfs snapshots/copies or receipt-bound rollback are in progress. The lock is
/// keyed only by the validated container id so Docker and Podman cannot race over the same path.
fn managed_container_operation_lock(container: &str) -> Result<File> {
    let mut locks = managed_container_operation_locks(&[container])?;
    locks
        .pop()
        .context("managed container operation lock was not acquired")
}

/// Lock both one workload and, when applicable, its shared Compose volume namespace. A migration
/// operates on the whole shared subvolume, so serializing only the selected service would allow a
/// sibling service to start after the stopped-consumer check and write during `btrfs send` or
/// retirement.
fn managed_volume_operation_ids<'a>(
    container: &'a str,
    shared_scope: Option<&'a str>,
) -> Vec<&'a str> {
    let mut ids = vec![container];
    if let Some(scope) = shared_scope {
        ids.push(scope);
    }
    ids
}

fn managed_container_operation_locks(containers: &[&str]) -> Result<Vec<File>> {
    let parent = Path::new(CONTAINER_VOLUME_ROOTS_FILE)
        .parent()
        .context("managed volume registry has no parent directory")?;
    validate_root_owned_registry_parent(parent)?;
    managed_container_operation_locks_at(parent, containers)
}

fn managed_container_operation_locks_at(parent: &Path, containers: &[&str]) -> Result<Vec<File>> {
    let mut containers = containers.to_vec();
    containers.sort_unstable();
    containers.dedup();
    containers
        .into_iter()
        .map(|container| managed_container_operation_lock_at(parent, container))
        .collect()
}

fn managed_container_operation_lock_at(parent: &Path, container: &str) -> Result<File> {
    if container.is_empty()
        || container.len() > 128
        || !container
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'.' | b'_' | b'-'))
    {
        bail!("managed container operation lock id is invalid")
    }
    let parent_metadata = fs::symlink_metadata(parent)
        .context("inspect managed container operation lock directory")?;
    if parent_metadata.file_type().is_symlink()
        || !parent_metadata.is_dir()
        || parent_metadata.mode() & 0o022 != 0
    {
        bail!("managed container operation lock directory is not secure")
    }
    let lock_path = parent.join(format!(".container-volume-operation-{container}.lock"));
    let lock = OpenOptions::new()
        .write(true)
        .create(true)
        .mode(0o600)
        .custom_flags(libc::O_NOFOLLOW)
        .open(&lock_path)
        .context("open managed container operation lock")?;
    let metadata = fs::symlink_metadata(&lock_path)?;
    if metadata.file_type().is_symlink()
        || !metadata.is_file()
        || metadata.uid() != parent_metadata.uid()
        || metadata.mode() & 0o077 != 0
    {
        bail!("managed container operation lock is not securely owned")
    }
    // SAFETY: the returned File owns this descriptor and retains the exclusive flock until it is
    // dropped, including across the runtime/storage operation protected by the caller.
    if unsafe { libc::flock(lock.as_raw_fd(), libc::LOCK_EX) } != 0 {
        return Err(std::io::Error::last_os_error())
            .context("lock managed container volume operation");
    }
    Ok(lock)
}

fn validate_root_owned_registry_parent(parent: &Path) -> Result<()> {
    validate_registry_parent_owner(parent, 0)
}

fn validate_registry_parent_owner(parent: &Path, expected_owner: u32) -> Result<()> {
    let metadata =
        fs::symlink_metadata(parent).context("inspect managed volume registry parent")?;
    if metadata.file_type().is_symlink()
        || !metadata.is_dir()
        || metadata.uid() != expected_owner
        || metadata.mode() & 0o022 != 0
    {
        bail!("managed volume registry parent is not securely owned")
    }
    Ok(())
}

fn write_container_volume_root_registry(roots: &BTreeMap<String, PathBuf>) -> Result<()> {
    let parent = Path::new(CONTAINER_VOLUME_ROOTS_FILE)
        .parent()
        .context("managed volume registry has no parent directory")?;
    validate_root_owned_registry_parent(parent)?;
    let destination = Path::new(CONTAINER_VOLUME_ROOTS_FILE);
    if let Ok(metadata) = fs::symlink_metadata(destination)
        && (metadata.file_type().is_symlink()
            || !metadata.is_file()
            || metadata.uid() != 0
            || metadata.mode() & 0o077 != 0)
    {
        bail!("managed volume root registry is not securely owned")
    }
    let entries = roots
        .iter()
        .filter(|(id, _)| id.as_str() != "default")
        .map(|(id, path)| (id.as_str(), path.as_path()))
        .collect();
    let bytes = serde_json::to_vec(&ContainerVolumeRootRegistryWrite { roots: entries })?;
    let temporary = parent.join(format!(
        ".container-volume-roots.{}.tmp",
        uuid::Uuid::new_v4()
    ));
    let write_result = (|| -> Result<()> {
        let mut file = OpenOptions::new()
            .write(true)
            .create_new(true)
            .mode(0o600)
            .open(&temporary)?;
        file.write_all(&bytes)?;
        file.sync_all()?;
        fs::rename(&temporary, destination).context("publish managed volume root registry")?;
        fs::File::open(parent)?.sync_all()?;
        Ok(())
    })();
    if write_result.is_err() {
        let _ = fs::remove_file(&temporary);
    }
    write_result
}

/// Permanently delete data belonging to a *removed* workload. `remove` itself intentionally
/// retains data, so this is only reached after a separately-confirmed purge request.  On Btrfs
/// every immediate managed volume is a child subvolume; deleting children before the container
/// subvolume avoids recursive delete semantics and refuses unexpected layouts.
fn purge_managed_volume_request(
    ledger_path: &Path,
    runtime: &ContainerRuntime,
    request_id: uuid::Uuid,
    container: &str,
    volumes: &[ContainerVolume],
    confirmation: &str,
) -> Result<ManagedVolumePurgeReceipt> {
    homekhelper_privileged::validate_managed_volume_purge_request(
        request_id,
        container,
        volumes,
        confirmation,
    )?;

    with_container_volume_registry_lock(|| {
        let key = request_id.to_string();
        let mut ledger = read_managed_volume_purge_receipt_ledger_at(ledger_path)?;
        if let Some(existing) = ledger.receipts.get(&key) {
            if existing.runtime != *runtime
                || existing.container != container
                || existing.requested_volumes != volumes
            {
                bail!("managed-volume purge request ID was reused with different workload data")
            }
            if existing.receipt.complete {
                return Ok(existing.receipt.clone());
            }
        } else {
            make_room_for_managed_volume_purge_receipt(&mut ledger)?;
            // Both runtime inventories are checked because a shared host path may have a
            // consumer from the other runtime even when this request names only one runtime.
            if container_runtime_has_id(restore_runtime_binary(runtime), container)? {
                bail!("remove the workload before purging its managed volumes")
            }
            let targets = plan_managed_volume_purge(container, volumes)?;
            for target in &targets {
                ensure_managed_volume_unmounted(&target.path, managed_volume_is_mounted)
                    .context("refuse to purge a managed volume still used by Docker or Podman")?;
            }
            let mut entries = Vec::with_capacity(volumes.len());
            for volume in volumes {
                let root = managed_volume_root(volume.storage_root.as_deref())?;
                let (_, expected_parent) =
                    managed_volume_container_root(&root, container, volume.shared_scope.as_deref());
                let target = targets.iter().find(|target| {
                    target.container_parent == expected_parent
                        && target.path.file_name().and_then(|name| name.to_str())
                            == Some(volume.name.as_str())
                });
                let Some(target) = target else {
                    entries.push(ManagedVolumePurgeReceiptEntry {
                        name: volume.name.clone(),
                        mount_path: volume.mount_path.clone(),
                        shared_scope: volume.shared_scope.clone(),
                        storage_root: volume.storage_root.clone(),
                        subvolume_uuid: None,
                        device: 0,
                        inode: 0,
                        state: ManagedVolumePurgeState::AlreadyAbsent,
                    });
                    continue;
                };
                let metadata = fs::symlink_metadata(&target.path)?;
                let subvolume_uuid = if target.is_btrfs_subvolume {
                    Some(btrfs_subvolume_uuid(&target.path)?)
                } else {
                    None
                };
                entries.push(ManagedVolumePurgeReceiptEntry {
                    name: volume.name.clone(),
                    mount_path: volume.mount_path.clone(),
                    shared_scope: volume.shared_scope.clone(),
                    storage_root: volume.storage_root.clone(),
                    subvolume_uuid,
                    device: metadata.dev(),
                    inode: metadata.ino(),
                    state: ManagedVolumePurgeState::Pending,
                });
            }
            let receipt = ManagedVolumePurgeReceipt {
                request_id,
                receipt_id: uuid::Uuid::new_v4(),
                runtime: runtime.clone(),
                container: container.to_owned(),
                complete: false,
                volumes: entries,
            };
            ledger.receipts.insert(
                key.clone(),
                ManagedVolumePurgeReceiptRecord {
                    runtime: runtime.clone(),
                    request_id,
                    container: container.to_owned(),
                    requested_volumes: volumes.to_vec(),
                    receipt,
                    acknowledged: false,
                },
            );
            // Durable intent and identities must exist before the first irreversible delete.
            write_managed_volume_purge_receipt_ledger_at(ledger_path, &ledger)?;
        }

        let mut record = ledger
            .receipts
            .get(&key)
            .cloned()
            .context("managed-volume purge receipt disappeared")?;
        if container_runtime_has_id(restore_runtime_binary(runtime), container)? {
            bail!("workload identity changed before managed-volume purge")
        }
        for index in 0..record.receipt.volumes.len() {
            if record.receipt.volumes[index].state != ManagedVolumePurgeState::Pending {
                continue;
            }
            let expected = record.receipt.volumes[index].clone();
            let declaration = volumes
                .iter()
                .find(|volume| {
                    volume.name == expected.name
                        && volume.mount_path == expected.mount_path
                        && volume.shared_scope == expected.shared_scope
                        && volume.storage_root == expected.storage_root
                })
                .context("purge receipt no longer matches its declaration")?;
            let targets = plan_managed_volume_purge(container, std::slice::from_ref(declaration))?;
            let Some(target) = targets.first() else {
                // A prior attempt may have deleted the target and crashed before persisting its
                // completion. The original inode/subvolume identity proves this is that target.
                record.receipt.volumes[index].state = ManagedVolumePurgeState::Removed;
                ledger.receipts.insert(key.clone(), record.clone());
                write_managed_volume_purge_receipt_ledger_at(ledger_path, &ledger)?;
                continue;
            };
            let metadata = fs::symlink_metadata(&target.path)?;
            if metadata.dev() != expected.device || metadata.ino() != expected.inode {
                bail!("managed volume identity changed after purge was prepared")
            }
            if let Some(expected_uuid) = expected.subvolume_uuid.as_deref()
                && btrfs_subvolume_uuid(&target.path)? != expected_uuid
            {
                bail!("managed Btrfs subvolume identity changed after purge was prepared")
            }
            ensure_managed_volume_unmounted(&target.path, managed_volume_is_mounted)
                .context("refuse to purge a managed volume still used by Docker or Podman")?;
            execute_managed_volume_purge_targets(vec![ManagedVolumePurgeTarget {
                container_root: target.container_root.clone(),
                container_parent: target.container_parent.clone(),
                path: target.path.clone(),
                is_btrfs_subvolume: target.is_btrfs_subvolume,
            }])?;
            record.receipt.volumes[index].state = ManagedVolumePurgeState::Removed;
            ledger.receipts.insert(key.clone(), record.clone());
            write_managed_volume_purge_receipt_ledger_at(ledger_path, &ledger)?;
        }
        record.receipt.complete = true;
        ledger.receipts.insert(key, record.clone());
        write_managed_volume_purge_receipt_ledger_at(ledger_path, &ledger)?;
        Ok(record.receipt)
    })
}

fn acknowledge_managed_volume_purge_receipt(
    ledger_path: &Path,
    request_id: uuid::Uuid,
    receipt_id: uuid::Uuid,
) -> Result<()> {
    if request_id.is_nil() || receipt_id.is_nil() {
        bail!("managed-volume purge acknowledgement identifiers are invalid")
    }
    with_container_volume_registry_lock(|| {
        let mut ledger = read_managed_volume_purge_receipt_ledger_at(ledger_path)?;
        if mark_managed_volume_purge_acknowledged(&mut ledger, request_id, receipt_id)? {
            write_managed_volume_purge_receipt_ledger_at(ledger_path, &ledger)?;
        }
        Ok(())
    })
}

/// Returns whether the ledger changed. Missing and already-acknowledged entries are idempotent
/// no-ops; a present receipt with a different identity remains a hard rejection.
fn mark_managed_volume_purge_acknowledged(
    ledger: &mut ManagedVolumePurgeReceiptLedger,
    request_id: uuid::Uuid,
    receipt_id: uuid::Uuid,
) -> Result<bool> {
    let key = request_id.to_string();
    let Some(record) = ledger.receipts.get(&key) else {
        return Ok(false);
    };
    if !record.receipt.complete || record.receipt.receipt_id != receipt_id {
        bail!("managed-volume purge receipt is incomplete or does not match")
    }
    if record.acknowledged {
        return Ok(false);
    }
    ledger
        .receipts
        .get_mut(&key)
        .context("managed-volume purge receipt disappeared")?
        .acknowledged = true;
    Ok(true)
}

fn make_room_for_managed_volume_purge_receipt(
    ledger: &mut ManagedVolumePurgeReceiptLedger,
) -> Result<()> {
    if ledger.receipts.len() >= MAX_MANAGED_VOLUME_PURGE_RECEIPTS {
        ledger.receipts.retain(|_, record| !record.acknowledged);
    }
    if ledger.receipts.len() >= MAX_MANAGED_VOLUME_PURGE_RECEIPTS {
        bail!("managed-volume purge receipt ledger is full; reconcile pending receipts first")
    }
    Ok(())
}

fn purge_managed_container_volumes(container: &str, volumes: &[ContainerVolume]) -> Result<()> {
    if volumes.is_empty() {
        bail!("managed-volume purge requires explicit volume declarations")
    }

    // Validate every requested target before deleting any of them. A typo, symlink, unexpected
    // layout, or non-subvolume on Btrfs must not turn a multi-volume purge into a partial purge.
    // This cannot make device I/O failures transactional, but it catches all request/layout
    // failures before the first irreversible operation.
    with_container_volume_registry_lock(|| {
        let targets = plan_managed_volume_purge(container, volumes)?;
        for target in &targets {
            ensure_managed_volume_unmounted(&target.path, managed_volume_is_mounted)
                .context("refuse to purge a managed volume still used by Docker or Podman")?;
        }
        execute_managed_volume_purge_targets(targets)
    })
}

fn managed_volume_is_mounted(volume_path: &Path) -> Result<bool> {
    for binary in ["/usr/bin/docker", "/usr/bin/podman"] {
        if !Path::new(binary).exists() {
            continue;
        }
        let output = system_command(binary)
            .args(["ps", "--all", "--quiet", "--no-trunc"])
            .output()
            .with_context(|| format!("list {binary} containers before purging a shared volume"))?;
        if !output.status.success() {
            bail!("{binary} could not verify shared managed-volume use")
        }
        let ids = std::str::from_utf8(&output.stdout)
            .with_context(|| format!("{binary} returned invalid container IDs"))?;
        for id in ids.lines().filter(|id| !id.is_empty()) {
            if !valid_container_component(id) {
                bail!("{binary} returned an invalid container ID")
            }
            let mounts = container_runtime_inspect(binary, "{{json .Mounts}}", id)?;
            if container_runtime_mounts_overlap_source(&mounts, volume_path)? {
                return Ok(true);
            }
        }
    }
    Ok(false)
}

fn execute_managed_volume_purge_targets(targets: Vec<ManagedVolumePurgeTarget>) -> Result<()> {
    let mut container_roots = BTreeSet::new();
    for target in targets {
        let result = if target.is_btrfs_subvolume {
            run_btrfs([
                "subvolume",
                "delete",
                target.path.to_str().context("managed volume path")?,
            ])
        } else {
            fs::remove_dir_all(&target.path).context("remove managed container volume directory")
        };
        result?;
        container_roots.insert((target.container_root, target.container_parent));
    }
    for (container_root, container_parent) in container_roots {
        remove_empty_managed_container_root(&container_root, &container_parent)?;
    }
    Ok(())
}

struct ManagedVolumePurgeTarget {
    container_root: PathBuf,
    container_parent: PathBuf,
    path: PathBuf,
    is_btrfs_subvolume: bool,
}

fn plan_managed_volume_purge(
    container: &str,
    volumes: &[ContainerVolume],
) -> Result<Vec<ManagedVolumePurgeTarget>> {
    let mut roots = BTreeMap::<(PathBuf, Option<String>), Vec<&ContainerVolume>>::new();
    for volume in volumes {
        let root = managed_volume_root(volume.storage_root.as_deref())?;
        roots
            .entry((root, volume.shared_scope.clone()))
            .or_default()
            .push(volume);
    }

    let mut targets = Vec::new();
    for ((root, shared_scope), volumes) in roots {
        let is_btrfs = filesystem_is_btrfs(&root)?;
        targets.extend(plan_managed_volume_purge_at_root(
            container,
            &root,
            shared_scope.as_deref(),
            &volumes,
            is_btrfs,
        )?);
    }
    Ok(targets)
}

fn plan_managed_volume_purge_at_root(
    container: &str,
    root: &Path,
    shared_scope: Option<&str>,
    volumes: &[&ContainerVolume],
    is_btrfs: bool,
) -> Result<Vec<ManagedVolumePurgeTarget>> {
    let (container_root, container_parent) =
        managed_volume_container_root(root, container, shared_scope);
    if shared_scope.is_some() {
        let shared_parent = root.join(".homekhelper-shared");
        let metadata = match fs::symlink_metadata(&shared_parent) {
            Ok(metadata) => metadata,
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => return Ok(Vec::new()),
            Err(error) => return Err(error).context("inspect managed shared-volume root"),
        };
        if metadata.file_type().is_symlink() || !metadata.is_dir() {
            bail!("managed shared-volume root is not a real directory")
        }
    }
    let container_metadata = match fs::symlink_metadata(&container_root) {
        Ok(metadata) => metadata,
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => return Ok(Vec::new()),
        Err(error) => return Err(error).context("inspect managed container volume root"),
    };
    if container_metadata.file_type().is_symlink() || !container_metadata.is_dir() {
        bail!("managed container volume root is not a real directory")
    }
    let canonical_container_root = fs::canonicalize(&container_root)?;
    if canonical_container_root.parent() != Some(container_parent.as_path()) {
        bail!("managed container volume root escaped its boundary")
    }
    if is_btrfs {
        ensure_btrfs_subvolume(&canonical_container_root)?;
    }

    let mut targets = Vec::new();
    for volume in volumes {
        let path = canonical_container_root.join(&volume.name);
        let metadata = match fs::symlink_metadata(&path) {
            Ok(metadata) => metadata,
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => continue,
            Err(error) => return Err(error).context("inspect managed container volume"),
        };
        if metadata.file_type().is_symlink() || !metadata.is_dir() {
            bail!("managed container volume is not a real directory")
        }
        let canonical_path = fs::canonicalize(&path)?;
        if canonical_path.parent() != Some(canonical_container_root.as_path()) {
            bail!("managed container volume escaped its boundary")
        }
        if is_btrfs {
            ensure_btrfs_subvolume(&canonical_path)?;
            ensure_no_nested_btrfs_subvolumes(&canonical_path)?;
        }
        targets.push(ManagedVolumePurgeTarget {
            container_root: canonical_container_root.clone(),
            container_parent: container_parent.clone(),
            path: canonical_path,
            is_btrfs_subvolume: is_btrfs,
        });
    }
    Ok(targets)
}

fn ensure_btrfs_subvolume(path: &Path) -> Result<()> {
    let status = system_command("/usr/bin/btrfs")
        .args(["subvolume", "show"])
        .arg(path)
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .status()
        .context("verify managed Btrfs volume before purge")?;
    if !status.success() {
        bail!("managed Btrfs volume is not an eligible subvolume")
    }
    Ok(())
}

/// `btrfs send` does not include nested subvolumes. Treating a parent volume as a complete
/// managed-volume copy would therefore silently omit data. Purge preflight uses the same check
/// before deleting any selected volume, preventing a nested child from causing a partial purge.
fn ensure_no_nested_btrfs_subvolumes(path: &Path) -> Result<()> {
    let mut child = system_command("/usr/bin/btrfs")
        .args(["subvolume", "list", "-o"])
        .arg(path)
        .stdout(Stdio::piped())
        .stderr(Stdio::null())
        .spawn()
        .context("inspect nested Btrfs subvolumes")?;
    let stdout = child
        .stdout
        .take()
        .context("nested Btrfs subvolume listing stdout was not captured")?;
    let captured = std::thread::spawn(move || drain_bounded(stdout, 1024 * 1024));
    let status_result = wait_for_child_with_timeout(
        &mut child,
        Duration::from_secs(30),
        "inspect nested Btrfs subvolumes",
    );
    let captured_result = join_capture(captured, "nested Btrfs subvolume listing");
    let status = status_result?;
    let captured = captured_result?;
    if captured.exceeded {
        bail!("nested Btrfs subvolume listing exceeds its response limit")
    }
    if !status.success() {
        bail!("could not inspect nested Btrfs subvolumes")
    }
    let listing = std::str::from_utf8(&captured.bytes)
        .context("nested Btrfs subvolume listing is not UTF-8")?;
    if btrfs_subvolume_listing_has_children(listing)? {
        bail!(
            "managed Btrfs volume contains nested subvolumes, which this operation cannot safely snapshot, copy, or purge"
        )
    }
    Ok(())
}

fn btrfs_subvolume_listing_has_children(listing: &str) -> Result<bool> {
    let listing = listing.trim();
    if listing.is_empty() {
        return Ok(false);
    }
    for line in listing.lines() {
        let mut fields = line.split_whitespace();
        let valid = fields.next() == Some("ID")
            && fields
                .next()
                .is_some_and(|field| field.parse::<u64>().is_ok())
            && fields.next() == Some("gen")
            && fields
                .next()
                .is_some_and(|field| field.parse::<u64>().is_ok())
            && fields.next() == Some("top")
            && fields.next() == Some("level")
            && fields
                .next()
                .is_some_and(|field| field.parse::<u64>().is_ok())
            && fields.next() == Some("path")
            && fields.next().is_some();
        if !valid {
            bail!("Btrfs returned an invalid nested-subvolume listing")
        }
    }
    Ok(true)
}

fn remove_empty_managed_container_root(container_root: &Path, root: &Path) -> Result<()> {
    let is_btrfs = filesystem_is_btrfs(root)?;
    remove_empty_managed_container_root_for_filesystem(container_root, root, is_btrfs)
}

fn remove_empty_managed_container_root_for_filesystem(
    container_root: &Path,
    root: &Path,
    is_btrfs: bool,
) -> Result<()> {
    let metadata = match fs::symlink_metadata(container_root) {
        Ok(metadata) => metadata,
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => return Ok(()),
        Err(error) => return Err(error).context("inspect managed container root"),
    };
    if metadata.file_type().is_symlink() || !metadata.is_dir() {
        bail!("managed container root is not a real directory")
    }
    let canonical = fs::canonicalize(container_root)?;
    if canonical.parent() != Some(root) || fs::read_dir(&canonical)?.next().is_some() {
        return Ok(());
    }
    if is_btrfs {
        run_btrfs([
            "subvolume",
            "delete",
            canonical.to_str().context("managed container root path")?,
        ])
    } else {
        fs::remove_dir(canonical).context("remove empty managed container root")
    }
}

fn valid_container_component(value: &str) -> bool {
    !value.is_empty()
        && value.len() <= 128
        && value
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'.' | b'_' | b'-'))
}

/// Best-effort compensation for a failed container creation.  The paths were freshly created
/// by this request, live below a root-owned helper directory, and are deleted in reverse order
/// so a future nested layout remains safe.  We intentionally preserve the original runtime
/// error: a cleanup failure must not make the browser believe the workload was created.
fn rollback_newly_created_managed_volumes(volumes: &[NewlyCreatedManagedVolume]) -> Result<()> {
    rollback_newly_created_managed_volumes_with(volumes, |volume| {
        if volume.is_btrfs_subvolume {
            run_btrfs([
                "subvolume",
                "delete",
                volume.path.to_string_lossy().as_ref(),
            ])
        } else {
            fs::remove_dir(&volume.path).map_err(Into::into)
        }
    })
}

/// A failed runtime command only permits deleting newly allocated data after a fresh inventory
/// proves that the requested workload is absent. Runtime inspection errors are ambiguous and
/// must preserve the subvolumes.
fn container_absence_allows_volume_rollback(container_exists: Result<bool>) -> bool {
    matches!(container_exists, Ok(false))
}

fn rollback_newly_created_managed_volumes_with(
    volumes: &[NewlyCreatedManagedVolume],
    mut remove: impl FnMut(&NewlyCreatedManagedVolume) -> Result<()>,
) -> Result<()> {
    let mut failures = Vec::new();
    for volume in volumes.iter().rev() {
        if let Err(error) = remove(volume) {
            eprintln!(
                "homekhelper-privileged: could not roll back newly created managed volume {}: {error:#}",
                volume.path.display(),
            );
            failures.push(format!("{}: {error:#}", volume.path.display()));
        }
    }
    if failures.is_empty() {
        Ok(())
    } else {
        bail!(
            "could not remove newly created managed volumes: {}",
            failures.join("; ")
        )
    }
}

#[cfg(target_os = "linux")]
fn filesystem_is_btrfs(path: &Path) -> Result<bool> {
    let path = std::ffi::CString::new(path.as_os_str().as_encoded_bytes())
        .context("managed volume path contains a NUL byte")?;
    let mut stat = std::mem::MaybeUninit::<libc::statfs>::uninit();
    // SAFETY: `path` is NUL-terminated and `stat` supplies enough writable memory for libc to
    // initialize. Neither pointer escapes this call.
    let result = unsafe { libc::statfs(path.as_ptr(), stat.as_mut_ptr()) };
    if result != 0 {
        return Err(std::io::Error::last_os_error()).context("inspect managed volume filesystem");
    }
    // Linux's BTRFS_SUPER_MAGIC from <linux/magic.h>.
    const BTRFS_SUPER_MAGIC: libc::c_long = 0x9123_683e_u32 as libc::c_long;
    // SAFETY: `statfs` returned success above, so libc initialized the entire `stat` value.
    Ok(unsafe { stat.assume_init() }.f_type == BTRFS_SUPER_MAGIC)
}

/// Btrfs is a Linux-only managed-volume backend.  macOS uses the APFS SnapshotFS backend and
/// must report that a path is not Btrfs rather than depending on Linux `statfs` layout details.
#[cfg(not(target_os = "linux"))]
fn filesystem_is_btrfs(_: &Path) -> Result<bool> {
    Ok(false)
}

fn run_btrfs<const N: usize>(arguments: [&str; N]) -> Result<()> {
    // Keep the privileged helper's stdout reserved for its single structured response.  Some
    // Btrfs commands (notably subvolume delete) print successful progress messages to stdout;
    // inheriting that stream corrupts the helper protocol for clients expecting JSON.
    let output = system_command("/usr/bin/btrfs")
        .args(arguments)
        .output()
        .context("run Btrfs managed-volume operation")?;
    if !output.status.success() {
        let stderr = String::from_utf8_lossy(&output.stderr);
        let detail = stderr.trim();
        if detail.is_empty() {
            bail!(
                "Btrfs managed-volume operation failed with {}",
                output.status
            )
        }
        bail!("Btrfs managed-volume operation failed: {detail}")
    }
    Ok(())
}

fn set_btrfs_compression(path: &str, algorithm: &str) -> Result<()> {
    if !matches!(algorithm, "" | "zstd" | "lzo" | "zlib") {
        bail!("unsupported managed-volume compression policy")
    }
    run_btrfs(["property", "set", path, "compression", algorithm])?;
    let output = system_command("/usr/bin/btrfs")
        .args(["property", "get", path, "compression"])
        .output()
        .context("verify Btrfs managed-volume compression")?;
    if !output.status.success() {
        bail!("Btrfs managed-volume compression could not be verified")
    }
    let stdout = std::str::from_utf8(&output.stdout)
        .context("Btrfs compression property output is not UTF-8")?;
    verify_btrfs_compression(stdout, algorithm)
}

/// Check migration prerequisites before the app editor stops or renames its workload. This is
/// intentionally read-only and permits the current source container to still be running; the
/// copy operation repeats all relevant checks after the workload transition.
fn preflight_managed_volume_copy(copy: &ManagedVolumeCopy) -> Result<()> {
    homekhelper_privileged::validate_managed_volume_copy(copy)?;
    with_container_volume_registry_lock(|| {
        let target_root = managed_volume_root(Some(&copy.target_root))?;
        let receipt_key = managed_volume_copy_request_key(copy);
        let ledger = read_managed_volume_copy_receipts()?;
        if let Some(receipt) = ledger.receipts.get(&receipt_key) {
            if configured_managed_volume_roots()?.contains_key(&copy.source_root) {
                let source_root = managed_volume_root(Some(&copy.source_root))?;
                validate_distinct_managed_volume_roots(&source_root, &target_root)?;
            } else if !receipt.published {
                bail!("pending managed-volume copy source root is unavailable")
            }
            let action = inspect_managed_volume_copy_receipt(&target_root, &receipt_key, receipt)?;
            let target_container = managed_volume_migration_container_root(
                &target_root,
                &receipt.container,
                receipt.shared_scope.as_deref(),
                false,
            )?;
            let path = match action {
                ManagedVolumeCopyRetryAction::PublishStaged => {
                    target_container.join(format!("homekhelper-copy-{}", receipt.token))
                }
                ManagedVolumeCopyRetryAction::CommitPublished
                | ManagedVolumeCopyRetryAction::ReturnCommitted => {
                    target_container.join(&receipt.volume)
                }
            };
            verify_managed_volume_copy_compression(&path, copy.compression.as_ref())?;
            return Ok(());
        }
        let source_root = managed_volume_root(Some(&copy.source_root))?;
        validate_distinct_managed_volume_roots(&source_root, &target_root)?;
        if !filesystem_is_btrfs(&source_root)? || !filesystem_is_btrfs(&target_root)? {
            bail!("managed volume copies require Btrfs source and destination roots")
        }

        let source_container = managed_volume_migration_container_root(
            &source_root,
            &copy.container,
            copy.shared_scope.as_deref(),
            false,
        )?;
        let source = source_container.join(&copy.volume);
        validate_existing_managed_subvolume(&source, &source_container)?;
        ensure_no_nested_btrfs_subvolumes(&source)?;

        validate_managed_volume_copy_target_at_root(
            &target_root,
            &copy.container,
            copy.shared_scope.as_deref(),
            &copy.volume,
            ensure_btrfs_subvolume,
        )
    })
}

fn validate_managed_volume_copy_target_at_root(
    target_root: &Path,
    container: &str,
    shared_scope: Option<&str>,
    volume: &str,
    validate_container_subvolume: impl FnOnce(&Path) -> Result<()>,
) -> Result<()> {
    let target_container = match shared_scope {
        Some(scope) => {
            if scope != container || !valid_container_component(scope) {
                bail!("shared volume target scope does not match its stack identity")
            }
            target_root.join(".homekhelper-shared").join(scope)
        }
        None => target_root.join(container),
    };
    match fs::symlink_metadata(&target_container) {
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => return Ok(()),
        Err(error) => return Err(error).context("inspect managed volume destination root"),
        Ok(metadata) if metadata.file_type().is_symlink() || !metadata.is_dir() => {
            bail!("managed volume destination root is not a real directory")
        }
        Ok(_) => {}
    }
    let canonical = fs::canonicalize(&target_container)?;
    let expected_parent = if shared_scope.is_some() {
        fs::canonicalize(target_root.join(".homekhelper-shared"))?
    } else {
        target_root.to_path_buf()
    };
    if canonical.parent() != Some(expected_parent.as_path()) {
        bail!("managed volume destination root escaped its boundary")
    }
    validate_container_subvolume(&canonical)?;
    let target = canonical.join(volume);
    match fs::symlink_metadata(&target) {
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => Ok(()),
        Err(error) => Err(error).context("inspect managed volume destination"),
        Ok(_) => bail!("managed volume destination already exists"),
    }
}

/// Copy one stopped workload subvolume across registered Btrfs roots using a read-only snapshot
/// and the kernel-checked send/receive stream. The source is deliberately retained until an
/// administrator verifies the destination and separately chooses to retire the old copy.
fn copy_managed_volume(copy: &ManagedVolumeCopy) -> Result<String> {
    let mut operation_ids =
        managed_volume_operation_ids(&copy.container, copy.shared_scope.as_deref());
    if let Some(stopped_container) = &copy.stopped_container {
        operation_ids.push(stopped_container);
    }
    // The replacement's rollback container and its public app ID are locked together in a
    // stable order. A typed Start/Restart for either name cannot run while this copy checks
    // runtime state, snapshots the source, or publishes the received subvolume.
    let _operation_locks = managed_container_operation_locks(&operation_ids)?;
    let binary = match copy.runtime {
        ContainerRuntime::Docker => "/usr/bin/docker",
        ContainerRuntime::Podman => "/usr/bin/podman",
    };

    with_container_volume_registry_lock(|| {
        if copy.shared_scope.is_none() && container_runtime_has_id(binary, &copy.container)? {
            bail!("remove the workload before copying its managed volume")
        }
        if let Some(stopped_container) = &copy.stopped_container {
            if !container_runtime_has_id(binary, stopped_container)? {
                bail!("stopped rollback workload is unavailable for managed-volume copy")
            }
            if container_runtime_is_running(binary, stopped_container)? {
                bail!("stop the rollback workload before copying its managed volume")
            }
        }
        let source_root = managed_volume_root(Some(&copy.source_root))?;
        if copy.shared_scope.is_some() {
            let source_container = managed_volume_migration_container_root(
                &source_root,
                &copy.container,
                copy.shared_scope.as_deref(),
                false,
            )?;
            let source = source_container.join(&copy.volume);
            validate_existing_managed_subvolume(&source, &source_container)?;
            ensure_managed_volume_copy_source_quiescent(
                copy.shared_scope.as_deref(),
                &source,
                ensure_shared_volume_consumers_stopped,
            )?;
        }
        let receipt_key = managed_volume_copy_request_key(copy);
        let mut receipt_ledger = read_managed_volume_copy_receipts()?;
        if let Some(receipt) = receipt_ledger.receipts.get(&receipt_key) {
            let target_root = managed_volume_root(Some(&copy.target_root))?;
            return resume_managed_volume_copy_receipt(
                &target_root,
                &receipt_key,
                receipt,
                copy.compression.as_ref(),
            );
        }
        let target_root = managed_volume_root(Some(&copy.target_root))?;
        validate_distinct_managed_volume_roots(&source_root, &target_root)?;
        if !filesystem_is_btrfs(&source_root)? || !filesystem_is_btrfs(&target_root)? {
            bail!("managed volume copies require Btrfs source and destination roots")
        }

        let source_container = managed_volume_migration_container_root(
            &source_root,
            &copy.container,
            copy.shared_scope.as_deref(),
            false,
        )?;
        let source = source_container.join(&copy.volume);
        validate_existing_managed_subvolume(&source, &source_container)?;
        ensure_no_nested_btrfs_subvolumes(&source)?;
        if let Some(stopped_container) = &copy.stopped_container
            && !container_runtime_has_managed_source_mount(binary, stopped_container, &source)?
        {
            bail!("stopped rollback workload does not mount the selected source volume")
        }

        let target_container_path = match copy.shared_scope.as_deref() {
            Some(scope) => target_root.join(".homekhelper-shared").join(scope),
            None => target_root.join(&copy.container),
        };
        let target_container_parent = match copy.shared_scope.as_deref() {
            Some(_) => target_root.join(".homekhelper-shared"),
            None => target_root.clone(),
        };
        let target_container_preexisting = match fs::symlink_metadata(&target_container_path) {
            Ok(_) => true,
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => false,
            Err(error) => return Err(error).context("inspect managed volume destination root"),
        };
        let target_container = managed_volume_migration_container_root(
            &target_root,
            &copy.container,
            copy.shared_scope.as_deref(),
            true,
        )?;
        let target = target_container.join(&copy.volume);
        match fs::symlink_metadata(&target) {
            Ok(_) => bail!("managed volume destination already exists"),
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => {}
            Err(error) => return Err(error).context("inspect managed volume destination"),
        }

        let snapshot_name = format!("homekhelper-copy-{}", uuid::Uuid::new_v4());
        let source_snapshot = source_container.join(&snapshot_name);
        let received_snapshot = target_container.join(&snapshot_name);
        run_btrfs([
            "subvolume",
            "snapshot",
            "-r",
            source.to_str().context("managed source volume path")?,
            source_snapshot
                .to_str()
                .context("managed source snapshot path")?,
        ])?;

        let transfer_result = receive_managed_volume_snapshot(&source_snapshot, &target_container);
        if let Err(error) = transfer_result {
            return Err(with_copy_cleanup(
                error,
                &source_snapshot,
                &received_snapshot,
                (!target_container_preexisting)
                    .then_some((&target_container, &target_container_parent)),
                true,
            ));
        }

        let staged_result = (|| -> Result<String> {
            validate_existing_managed_subvolume(&received_snapshot, &target_container)?;
            set_btrfs_readonly(&received_snapshot, false)?;
            let compression = match copy.compression.as_ref() {
                Some(ContainerVolumeBtrfsCompression::Zstd) => "zstd",
                Some(ContainerVolumeBtrfsCompression::Lzo) => "lzo",
                Some(ContainerVolumeBtrfsCompression::Zlib) => "zlib",
                None => "",
            };
            let received_path = received_snapshot
                .to_str()
                .context("managed destination volume path")?;
            set_btrfs_compression(received_path, compression)?;
            if let Some(arguments) = managed_volume_copy_recompression_arguments(
                &received_snapshot,
                copy.compression.as_ref(),
            )? {
                run_managed_volume_recompression(arguments)?;
            }
            let target_subvolume_uuid = btrfs_subvolume_uuid(&received_snapshot)?;
            // Do not publish a migration receipt until the destination data and subvolume
            // metadata have reached stable storage. A directory fsync after rename only persists
            // the name; it does not flush the files received by `btrfs receive`.
            sync_managed_filesystem(&target_container)?;
            Ok(target_subvolume_uuid)
        })();
        let target_subvolume_uuid = match staged_result {
            Ok(uuid) => uuid,
            Err(error) => {
                return Err(with_copy_cleanup(
                    error,
                    &source_snapshot,
                    &received_snapshot,
                    (!target_container_preexisting)
                        .then_some((&target_container, &target_container_parent)),
                    true,
                ));
            }
        };
        let token = snapshot_name
            .strip_prefix("homekhelper-copy-")
            .context("managed-volume copy snapshot token is missing")?
            .to_owned();
        let receipt = ManagedVolumeCopyReceipt {
            source_root: copy.source_root.clone(),
            target_root: copy.target_root.clone(),
            container: copy.container.clone(),
            shared_scope: copy.shared_scope.clone(),
            volume: copy.volume.clone(),
            token,
            target_subvolume_uuid,
            published: false,
        };
        validate_managed_volume_copy_receipt(&receipt)?;
        receipt_ledger
            .receipts
            .insert(receipt_key.clone(), receipt.clone());
        if let Err(error) = write_managed_volume_copy_receipts(&receipt_ledger) {
            return Err(with_copy_cleanup(
                error.context("persist pending managed-volume copy receipt"),
                &source_snapshot,
                &received_snapshot,
                (!target_container_preexisting)
                    .then_some((&target_container, &target_container_parent)),
                true,
            ));
        }

        // Once this intent is durable, failures deliberately leave the token-bound stage or
        // destination in place. Repeating the same request can finish publication and recover
        // the exact UUID instead of mistaking the published destination for unrelated data.
        resume_managed_volume_copy_receipt(
            &target_root,
            &receipt_key,
            &receipt,
            copy.compression.as_ref(),
        )
    })
}

fn btrfs_subvolume_uuid(path: &Path) -> Result<String> {
    let output = system_command("/usr/bin/btrfs")
        .arg("subvolume")
        .arg("show")
        .arg(path)
        .output()
        .context("read Btrfs managed-volume copy receipt")?;
    if !output.status.success() {
        bail!("Btrfs managed-volume copy receipt could not be read")
    }
    let stdout = std::str::from_utf8(&output.stdout)
        .context("Btrfs managed-volume copy receipt is not UTF-8")?;
    parse_btrfs_subvolume_uuid(stdout)
}

fn managed_volume_copy_receipt_key(
    source_root: &str,
    target_root: &str,
    container: &str,
    shared_scope: Option<&str>,
    volume: &str,
) -> String {
    // All fields have already passed the ASCII identifier validator, so the unit separator
    // cannot occur in any field and this key is unambiguous without a new hashing dependency.
    match shared_scope {
        Some(scope) => {
            [source_root, target_root, container, "shared", scope, volume].join("\u{1f}")
        }
        None => [source_root, target_root, container, volume].join("\u{1f}"),
    }
}

fn validate_managed_volume_copy_receipt(receipt: &ManagedVolumeCopyReceipt) -> Result<()> {
    for value in [
        receipt.source_root.as_str(),
        receipt.target_root.as_str(),
        receipt.container.as_str(),
        receipt.volume.as_str(),
    ] {
        if !valid_container_component(value) {
            bail!("managed-volume copy receipt contains an invalid identifier")
        }
    }
    if receipt.source_root == receipt.target_root {
        bail!("managed-volume copy receipt roots must differ")
    }
    if receipt
        .shared_scope
        .as_deref()
        .is_some_and(|scope| scope != receipt.container || !valid_container_component(scope))
    {
        bail!("managed-volume copy receipt shared scope is invalid")
    }
    let token = uuid::Uuid::parse_str(&receipt.token)
        .context("managed-volume copy receipt token is invalid")?;
    if token.is_nil() || token.to_string() != receipt.token {
        bail!("managed-volume copy receipt token is not canonical")
    }
    let target_uuid = uuid::Uuid::parse_str(&receipt.target_subvolume_uuid)
        .context("managed-volume copy receipt target UUID is invalid")?;
    if target_uuid.is_nil() || target_uuid.to_string() != receipt.target_subvolume_uuid {
        bail!("managed-volume copy receipt target UUID is not canonical")
    }
    Ok(())
}

fn read_managed_volume_copy_receipt_ledger_at(
    path: &Path,
) -> Result<ManagedVolumeCopyReceiptLedger> {
    let Some(mut file) = open_checked_state_file(path, true)? else {
        return Ok(ManagedVolumeCopyReceiptLedger::default());
    };
    let length = file.metadata()?.len();
    if length > homekhelper_privileged::MAX_REQUEST_BYTES {
        bail!("managed-volume copy receipt ledger exceeds its size limit")
    }
    let mut bytes = Vec::with_capacity(length as usize);
    file.read_to_end(&mut bytes)
        .context("read managed-volume copy receipt ledger")?;
    let ledger: ManagedVolumeCopyReceiptLedger =
        serde_json::from_slice(&bytes).context("decode managed-volume copy receipt ledger")?;
    if ledger.version != 1 || ledger.receipts.len() > MAX_MANAGED_VOLUME_COPY_RECEIPTS {
        bail!("managed-volume copy receipt ledger version or size is invalid")
    }
    for (key, receipt) in &ledger.receipts {
        validate_managed_volume_copy_receipt(receipt)?;
        if key
            != &managed_volume_copy_receipt_key(
                &receipt.source_root,
                &receipt.target_root,
                &receipt.container,
                receipt.shared_scope.as_deref(),
                &receipt.volume,
            )
        {
            bail!("managed-volume copy receipt ledger key does not match its record")
        }
    }
    Ok(ledger)
}

fn read_managed_volume_purge_receipt_ledger_at(
    path: &Path,
) -> Result<ManagedVolumePurgeReceiptLedger> {
    let Some(mut file) = open_checked_state_file(path, true)? else {
        return Ok(ManagedVolumePurgeReceiptLedger::default());
    };
    let length = file.metadata()?.len();
    if length > homekhelper_privileged::MAX_REQUEST_BYTES {
        bail!("managed-volume purge receipt ledger exceeds its size limit")
    }
    let mut bytes = Vec::with_capacity(length as usize);
    file.read_to_end(&mut bytes)
        .context("read managed-volume purge receipt ledger")?;
    let ledger: ManagedVolumePurgeReceiptLedger =
        serde_json::from_slice(&bytes).context("decode managed-volume purge receipt ledger")?;
    if ledger.version != 1 || ledger.receipts.len() > MAX_MANAGED_VOLUME_PURGE_RECEIPTS {
        bail!("managed-volume purge receipt ledger version or size is invalid")
    }
    for (key, record) in &ledger.receipts {
        let receipt = &record.receipt;
        if key != &record.request_id.to_string()
            || record.request_id != receipt.request_id
            || record.runtime != receipt.runtime
            || record.container != receipt.container
            || receipt.receipt_id.is_nil()
            || receipt.volumes.len() != record.requested_volumes.len()
            || receipt
                .volumes
                .iter()
                .zip(&record.requested_volumes)
                .any(|(evidence, requested)| {
                    evidence.name != requested.name
                        || evidence.mount_path != requested.mount_path
                        || evidence.shared_scope != requested.shared_scope
                        || evidence.storage_root != requested.storage_root
                })
        {
            bail!("managed-volume purge receipt ledger record is inconsistent")
        }
        homekhelper_privileged::validate_managed_volume_purge_request(
            record.request_id,
            &record.container,
            &record.requested_volumes,
            &format!("PURGE MANAGED VOLUMES {}", record.container),
        )?;
    }
    Ok(ledger)
}

fn write_managed_volume_purge_receipt_ledger_at(
    path: &Path,
    ledger: &ManagedVolumePurgeReceiptLedger,
) -> Result<()> {
    if ledger.version != 1 || ledger.receipts.len() > MAX_MANAGED_VOLUME_PURGE_RECEIPTS {
        bail!("managed-volume purge receipt ledger version or size is invalid")
    }
    let bytes = serde_json::to_vec(ledger)?;
    if bytes.len() > homekhelper_privileged::MAX_REQUEST_BYTES as usize {
        bail!("managed-volume purge receipt ledger exceeds its size limit")
    }
    publish_privileged_state(path, &bytes, true)
}

fn write_managed_volume_copy_receipt_ledger_at(
    path: &Path,
    ledger: &ManagedVolumeCopyReceiptLedger,
) -> Result<()> {
    if ledger.version != 1 || ledger.receipts.len() > MAX_MANAGED_VOLUME_COPY_RECEIPTS {
        bail!("managed-volume copy receipt ledger version or size is invalid")
    }
    for (key, receipt) in &ledger.receipts {
        validate_managed_volume_copy_receipt(receipt)?;
        if key
            != &managed_volume_copy_receipt_key(
                &receipt.source_root,
                &receipt.target_root,
                &receipt.container,
                receipt.shared_scope.as_deref(),
                &receipt.volume,
            )
        {
            bail!("managed-volume copy receipt ledger key does not match its record")
        }
    }
    let bytes = serde_json::to_vec(ledger)?;
    if bytes.len() > homekhelper_privileged::MAX_REQUEST_BYTES as usize {
        bail!("managed-volume copy receipt ledger exceeds its size limit")
    }
    publish_privileged_state(path, &bytes, true)
}

fn read_managed_volume_copy_receipts() -> Result<ManagedVolumeCopyReceiptLedger> {
    read_managed_volume_copy_receipt_ledger_at(Path::new(MANAGED_VOLUME_COPY_RECEIPTS_FILE))
}

fn list_managed_volume_copies(container: &str) -> Result<Vec<ManagedVolumeCopyReceiptSummary>> {
    homekhelper_privileged::validate_managed_volume_copy_list_container(container)?;
    with_container_volume_registry_lock(|| {
        let ledger = read_managed_volume_copy_receipts()?;
        let mut copies = Vec::new();
        for receipt in ledger
            .receipts
            .values()
            .filter(|receipt| receipt.container == container && receipt.published)
        {
            validate_managed_volume_copy_receipt(receipt)?;
            let target_root = managed_volume_root(Some(&receipt.target_root))?;
            if !filesystem_is_btrfs(&target_root)? {
                continue;
            }
            let target_container = managed_volume_migration_container_root(
                &target_root,
                container,
                receipt.shared_scope.as_deref(),
                false,
            )?;
            let target = target_container.join(&receipt.volume);
            let destination_matches =
                validate_existing_managed_subvolume(&target, &target_container)
                    .and_then(|()| ensure_no_nested_btrfs_subvolumes(&target))
                    .and_then(|()| btrfs_subvolume_uuid(&target))
                    .is_ok_and(|uuid| uuid == receipt.target_subvolume_uuid);
            if !destination_matches {
                // A stale or replaced destination is never offered as a usable receipt. The
                // destructive operation independently repeats this UUID check at commit time.
                continue;
            }

            let source_present = (|| -> Result<bool> {
                let source_root = managed_volume_root(Some(&receipt.source_root))?;
                let Some(source_container) = managed_volume_migration_container_root_if_present(
                    &source_root,
                    container,
                    receipt.shared_scope.as_deref(),
                )?
                else {
                    return Ok(false);
                };
                let source = source_container.join(&receipt.volume);
                match fs::symlink_metadata(&source) {
                    Err(error) if error.kind() == std::io::ErrorKind::NotFound => Ok(false),
                    Err(error) => Err(error.into()),
                    Ok(_) => {
                        Ok(validate_existing_managed_subvolume(&source, &source_container).is_ok())
                    }
                }
            })()
            .unwrap_or(false);

            copies.push(ManagedVolumeCopyReceiptSummary {
                container: receipt.container.clone(),
                shared_scope: receipt.shared_scope.clone(),
                volume: receipt.volume.clone(),
                source_root: receipt.source_root.clone(),
                target_root: receipt.target_root.clone(),
                target_subvolume_uuid: receipt.target_subvolume_uuid.clone(),
                destination_verified: true,
                source_present,
            });
        }
        copies.sort_by(|left, right| {
            left.volume
                .cmp(&right.volume)
                .then(left.source_root.cmp(&right.source_root))
                .then(left.target_root.cmp(&right.target_root))
        });
        Ok(copies)
    })
}

fn write_managed_volume_copy_receipts(ledger: &ManagedVolumeCopyReceiptLedger) -> Result<()> {
    write_managed_volume_copy_receipt_ledger_at(
        Path::new(MANAGED_VOLUME_COPY_RECEIPTS_FILE),
        ledger,
    )
}

fn managed_volume_copy_request_key(copy: &ManagedVolumeCopy) -> String {
    managed_volume_copy_receipt_key(
        &copy.source_root,
        &copy.target_root,
        &copy.container,
        copy.shared_scope.as_deref(),
        &copy.volume,
    )
}

fn managed_volume_copy_receipt_matches_recovery(
    receipt: &ManagedVolumeCopyReceipt,
    source_root: &str,
    target_root: &str,
    container: &str,
    shared_scope: Option<&str>,
) -> bool {
    receipt.source_root == source_root
        && receipt.target_root == target_root
        && receipt.container == container
        && receipt.shared_scope.as_deref() == shared_scope
}

fn remove_managed_volume_copy_receipt(
    source_root: &str,
    target_root: &str,
    container: &str,
    shared_scope: Option<&str>,
    volume: &str,
    expected_target_uuid: &str,
) -> Result<()> {
    let key =
        managed_volume_copy_receipt_key(source_root, target_root, container, shared_scope, volume);
    let mut ledger = read_managed_volume_copy_receipts()?;
    if ledger
        .receipts
        .get(&key)
        .is_some_and(|receipt| receipt.target_subvolume_uuid == expected_target_uuid)
    {
        ledger.receipts.remove(&key);
        write_managed_volume_copy_receipts(&ledger)?;
    }
    Ok(())
}

fn require_published_managed_volume_copy_receipt(
    ledger: &ManagedVolumeCopyReceiptLedger,
    source_root: &str,
    target_root: &str,
    container: &str,
    shared_scope: Option<&str>,
    volume: &str,
    expected_target_uuid: &str,
) -> Result<()> {
    let key =
        managed_volume_copy_receipt_key(source_root, target_root, container, shared_scope, volume);
    let receipt = ledger
        .receipts
        .get(&key)
        .context("managed-volume destructive action has no matching copy receipt")?;
    validate_managed_volume_copy_receipt(receipt)?;
    if !receipt.published || receipt.target_subvolume_uuid != expected_target_uuid {
        bail!("managed-volume destructive action does not match a published copy receipt")
    }
    Ok(())
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum ManagedVolumeCopyRetryAction {
    PublishStaged,
    CommitPublished,
    ReturnCommitted,
}

fn managed_volume_copy_retry_action(
    receipt: &ManagedVolumeCopyReceipt,
    target_uuid: Option<&str>,
    staged_uuid: Option<&str>,
) -> Result<ManagedVolumeCopyRetryAction> {
    validate_managed_volume_copy_receipt(receipt)?;
    match (target_uuid, staged_uuid, receipt.published) {
        (Some(target), None, true) if target == receipt.target_subvolume_uuid => {
            Ok(ManagedVolumeCopyRetryAction::ReturnCommitted)
        }
        (Some(target), None, false) if target == receipt.target_subvolume_uuid => {
            Ok(ManagedVolumeCopyRetryAction::CommitPublished)
        }
        (None, Some(staged), false) if staged == receipt.target_subvolume_uuid => {
            Ok(ManagedVolumeCopyRetryAction::PublishStaged)
        }
        (None, None, _) => {
            bail!(
                "managed-volume copy receipt has no published or staged destination; preserve it for recovery"
            )
        }
        (Some(_), Some(_), _) => {
            bail!("managed-volume copy receipt has conflicting staged and published destinations")
        }
        (Some(_), None, _) => {
            bail!("managed-volume copy receipt does not match the published destination UUID")
        }
        (None, Some(_), _) => {
            bail!("managed-volume copy receipt does not match the staged destination UUID")
        }
    }
}

fn inspect_managed_volume_copy_receipt(
    target_root: &Path,
    receipt_key: &str,
    receipt: &ManagedVolumeCopyReceipt,
) -> Result<ManagedVolumeCopyRetryAction> {
    validate_managed_volume_copy_receipt(receipt)?;
    if receipt_key
        != managed_volume_copy_receipt_key(
            &receipt.source_root,
            &receipt.target_root,
            &receipt.container,
            receipt.shared_scope.as_deref(),
            &receipt.volume,
        )
    {
        bail!("managed-volume copy receipt does not belong to this request")
    }
    let target_container = managed_volume_migration_container_root(
        target_root,
        &receipt.container,
        receipt.shared_scope.as_deref(),
        false,
    )?;
    let target = target_container.join(&receipt.volume);
    let staged = target_container.join(format!("homekhelper-copy-{}", receipt.token));
    let target_uuid = managed_subvolume_uuid_if_present(&target, &target_container)?;
    let staged_uuid = managed_subvolume_uuid_if_present(&staged, &target_container)?;
    managed_volume_copy_retry_action(receipt, target_uuid.as_deref(), staged_uuid.as_deref())
}

fn managed_subvolume_uuid_if_present(path: &Path, parent: &Path) -> Result<Option<String>> {
    match fs::symlink_metadata(path) {
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => Ok(None),
        Err(error) => Err(error).context("inspect managed-volume copy receipt path"),
        Ok(_) => {
            validate_existing_managed_subvolume(path, parent)?;
            ensure_no_nested_btrfs_subvolumes(path)?;
            btrfs_subvolume_uuid(path).map(Some)
        }
    }
}

fn resume_managed_volume_copy_receipt(
    target_root: &Path,
    receipt_key: &str,
    receipt: &ManagedVolumeCopyReceipt,
    requested_compression: Option<&ContainerVolumeBtrfsCompression>,
) -> Result<String> {
    validate_managed_volume_copy_receipt(receipt)?;
    if receipt_key
        != managed_volume_copy_receipt_key(
            &receipt.source_root,
            &receipt.target_root,
            &receipt.container,
            receipt.shared_scope.as_deref(),
            &receipt.volume,
        )
    {
        bail!("managed-volume copy receipt does not belong to this request")
    }
    let target_container = managed_volume_migration_container_root(
        target_root,
        &receipt.container,
        receipt.shared_scope.as_deref(),
        false,
    )?;
    let target = target_container.join(&receipt.volume);
    let staged = target_container.join(format!("homekhelper-copy-{}", receipt.token));
    let action = inspect_managed_volume_copy_receipt(target_root, receipt_key, receipt)?;
    let compression_path = match action {
        ManagedVolumeCopyRetryAction::PublishStaged => &staged,
        ManagedVolumeCopyRetryAction::CommitPublished
        | ManagedVolumeCopyRetryAction::ReturnCommitted => &target,
    };
    verify_managed_volume_copy_compression(compression_path, requested_compression)?;

    let mut committed_receipt = receipt.clone();
    match action {
        ManagedVolumeCopyRetryAction::PublishStaged => {
            // The pending intent was durably written only after the staged Btrfs filesystem was
            // flushed. Reflush on retry before the atomic name change as an additional guard.
            sync_managed_filesystem(&target_container)?;
            fs::rename(&staged, &target)
                .context("resume publication of the staged managed-volume copy")?;
            sync_directory(&target_container)
                .context("sync resumed managed-volume copy publication")?;
            mark_managed_volume_copy_published(receipt_key, receipt)?;
            committed_receipt.published = true;
        }
        ManagedVolumeCopyRetryAction::CommitPublished => {
            // A previous invocation renamed the destination but lost power or its response
            // before the committed bit reached the durable ledger.
            sync_directory(&target_container)
                .context("sync previously published managed-volume copy")?;
            mark_managed_volume_copy_published(receipt_key, receipt)?;
            committed_receipt.published = true;
        }
        ManagedVolumeCopyRetryAction::ReturnCommitted => {
            committed_receipt.published = true;
        }
    }

    // The original source is never removed here. Only the helper-created read-only snapshot is
    // disposable, and its generated token is part of the root-owned receipt. Retry this cleanup
    // even for an already-published receipt: the prior call may have committed the destination
    // and then failed while deleting the temporary source snapshot.
    let source_root_registered =
        configured_managed_volume_roots()?.contains_key(&receipt.source_root);
    if managed_volume_copy_source_snapshot_cleanup_required(
        committed_receipt.published,
        source_root_registered,
    )? {
        let source_root = managed_volume_root(Some(&receipt.source_root))?;
        let source_snapshot = managed_volume_migration_container_root(
            &source_root,
            &receipt.container,
            receipt.shared_scope.as_deref(),
            false,
        )?
        .join(format!("homekhelper-copy-{}", receipt.token));
        delete_managed_subvolume(&source_snapshot)
            .context("remove temporary source snapshot after durable copy receipt")?;
    }

    Ok(receipt.target_subvolume_uuid.clone())
}

fn managed_volume_copy_source_snapshot_cleanup_required(
    receipt_published: bool,
    source_root_registered: bool,
) -> Result<bool> {
    if source_root_registered {
        return Ok(true);
    }
    if receipt_published {
        return Ok(false);
    }
    bail!(
        "pending managed-volume copy source root is unavailable; preserve the receipt for recovery"
    )
}

fn mark_managed_volume_copy_published(
    receipt_key: &str,
    receipt: &ManagedVolumeCopyReceipt,
) -> Result<()> {
    let mut ledger = read_managed_volume_copy_receipts()?;
    let stored = ledger
        .receipts
        .get_mut(receipt_key)
        .context("managed-volume copy pending receipt disappeared")?;
    if stored != receipt {
        bail!("managed-volume copy pending receipt changed during publication")
    }
    stored.published = true;
    write_managed_volume_copy_receipts(&ledger)
}

fn validate_distinct_managed_volume_roots(source: &Path, target: &Path) -> Result<()> {
    if source == target || source.starts_with(target) || target.starts_with(source) {
        bail!("managed volume source and destination roots must be distinct and non-overlapping")
    }
    Ok(())
}

fn parse_btrfs_subvolume_uuid(output: &str) -> Result<String> {
    let value = output
        .lines()
        .find_map(|line| line.trim().strip_prefix("UUID:").map(str::trim))
        .context("Btrfs subvolume information has no UUID")?;
    let uuid = uuid::Uuid::parse_str(value).context("Btrfs subvolume UUID is invalid")?;
    if uuid.is_nil() || uuid.to_string() != value {
        bail!("Btrfs subvolume UUID is not canonical")
    }
    Ok(value.to_owned())
}

fn rollback_managed_volume_copy(rollback: &ManagedVolumeCopyRollback) -> Result<bool> {
    homekhelper_privileged::validate_managed_volume_copy_rollback(rollback)?;
    let operation_ids =
        managed_volume_operation_ids(&rollback.container, rollback.shared_scope.as_deref());
    let _operation_locks = managed_container_operation_locks(&operation_ids)?;
    let binary = match rollback.runtime {
        ContainerRuntime::Docker => "/usr/bin/docker",
        ContainerRuntime::Podman => "/usr/bin/podman",
    };
    if rollback.shared_scope.is_none() && container_runtime_has_id(binary, &rollback.container)? {
        bail!("remove the workload before rolling back its managed volume copy")
    }

    with_container_volume_registry_lock(|| {
        let source_root = managed_volume_root(Some(&rollback.source_root))?;
        let target_root = managed_volume_root(Some(&rollback.target_root))?;
        validate_distinct_managed_volume_roots(&source_root, &target_root)?;
        if !filesystem_is_btrfs(&source_root)? || !filesystem_is_btrfs(&target_root)? {
            bail!("managed volume copy rollback requires Btrfs source and target roots")
        }
        let source_container = managed_volume_migration_container_root(
            &source_root,
            &rollback.container,
            rollback.shared_scope.as_deref(),
            false,
        )?;
        let source = source_container.join(&rollback.volume);
        validate_existing_managed_subvolume(&source, &source_container)?;

        let target_container_path = match rollback.shared_scope.as_deref() {
            Some(scope) => target_root.join(".homekhelper-shared").join(scope),
            None => target_root.join(&rollback.container),
        };
        let target_container = match fs::symlink_metadata(&target_container_path) {
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => {
                remove_managed_volume_copy_receipt(
                    &rollback.source_root,
                    &rollback.target_root,
                    &rollback.container,
                    rollback.shared_scope.as_deref(),
                    &rollback.volume,
                    &rollback.target_subvolume_uuid,
                )?;
                return Ok(true);
            }
            Err(error) => {
                return Err(error).context("inspect copied managed-volume container root");
            }
            Ok(metadata) if metadata.file_type().is_symlink() || !metadata.is_dir() => {
                bail!("managed container root is not a real directory")
            }
            Ok(_) => managed_volume_migration_container_root(
                &target_root,
                &rollback.container,
                rollback.shared_scope.as_deref(),
                false,
            )?,
        };
        let target = target_container.join(&rollback.volume);
        match fs::symlink_metadata(&target) {
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => {
                finish_idempotent_managed_volume_copy_rollback(&target_container, &target_root)?;
                remove_managed_volume_copy_receipt(
                    &rollback.source_root,
                    &rollback.target_root,
                    &rollback.container,
                    rollback.shared_scope.as_deref(),
                    &rollback.volume,
                    &rollback.target_subvolume_uuid,
                )?;
                return Ok(true);
            }
            Err(error) => return Err(error).context("inspect copied managed-volume target"),
            Ok(_) => {}
        }
        validate_existing_managed_subvolume(&target, &target_container)?;
        ensure_no_nested_btrfs_subvolumes(&target)?;
        if rollback.shared_scope.is_some() {
            ensure_shared_volume_consumers_stopped(&target)?;
        }
        let actual_uuid = btrfs_subvolume_uuid(&target)?;
        let receipt_ledger = read_managed_volume_copy_receipts()?;
        remove_copy_destination_after_receipt(
            CopyDestinationRollbackRequest {
                ledger: &receipt_ledger,
                source_root: &rollback.source_root,
                target_root: &rollback.target_root,
                container: &rollback.container,
                shared_scope: rollback.shared_scope.as_deref(),
                volume: &rollback.volume,
                source: &source,
                target: &target,
                expected_uuid: &rollback.target_subvolume_uuid,
                actual_uuid: &actual_uuid,
            },
            delete_managed_subvolume,
        )
        .context("remove only the destination identified by the copy receipt")?;
        let target_parent = if rollback.shared_scope.is_some() {
            target_root.join(".homekhelper-shared")
        } else {
            target_root.clone()
        };
        remove_empty_managed_container_root(&target_container, &target_parent)?;
        sync_directory(&target_parent)?;
        remove_managed_volume_copy_receipt(
            &rollback.source_root,
            &rollback.target_root,
            &rollback.container,
            rollback.shared_scope.as_deref(),
            &rollback.volume,
            &rollback.target_subvolume_uuid,
        )?;
        Ok(false)
    })
}

fn finish_idempotent_managed_volume_copy_rollback(
    target_container: &Path,
    target_root: &Path,
) -> Result<()> {
    remove_empty_managed_container_root(target_container, target_root)?;
    sync_directory(target_root)
}

struct CopyDestinationRollbackRequest<'a> {
    ledger: &'a ManagedVolumeCopyReceiptLedger,
    source_root: &'a str,
    target_root: &'a str,
    container: &'a str,
    shared_scope: Option<&'a str>,
    volume: &'a str,
    source: &'a Path,
    target: &'a Path,
    expected_uuid: &'a str,
    actual_uuid: &'a str,
}

fn remove_copy_destination_after_receipt(
    request: CopyDestinationRollbackRequest<'_>,
    remove_target: impl FnOnce(&Path) -> Result<()>,
) -> Result<()> {
    require_published_managed_volume_copy_receipt(
        request.ledger,
        request.source_root,
        request.target_root,
        request.container,
        request.shared_scope,
        request.volume,
        request.expected_uuid,
    )?;
    let source_metadata = fs::symlink_metadata(request.source)?;
    let target_metadata = fs::symlink_metadata(request.target)?;
    if source_metadata.file_type().is_symlink()
        || !source_metadata.is_dir()
        || target_metadata.file_type().is_symlink()
        || !target_metadata.is_dir()
    {
        bail!("managed-volume rollback source and destination must be real directories")
    }
    let source = fs::canonicalize(request.source)?;
    let target = fs::canonicalize(request.target)?;
    if source == target || source.starts_with(&target) || target.starts_with(&source) {
        bail!("managed-volume rollback source and destination are not distinct volumes")
    }
    if request.expected_uuid != request.actual_uuid {
        bail!("managed volume rollback receipt does not match the current destination")
    }
    remove_target(&target)
}

/// Retire only one old source after an operator-confirmed migration. The target must already
/// exist as a valid Btrfs subvolume at the corresponding app/volume identity, and no runtime
/// workload may exist while the old path is removed.
fn retire_managed_volume(retirement: &ManagedVolumeRetirement) -> Result<()> {
    homekhelper_privileged::validate_managed_volume_retirement(retirement)?;
    let operation_ids =
        managed_volume_operation_ids(&retirement.container, retirement.shared_scope.as_deref());
    let _operation_locks = managed_container_operation_locks(&operation_ids)?;
    let binary = match retirement.runtime {
        ContainerRuntime::Docker => "/usr/bin/docker",
        ContainerRuntime::Podman => "/usr/bin/podman",
    };
    with_container_volume_registry_lock(|| {
        let source_root = managed_volume_root(Some(&retirement.source_root))?;
        let target_root = managed_volume_root(Some(&retirement.target_root))?;
        validate_distinct_managed_volume_roots(&source_root, &target_root)?;
        if !filesystem_is_btrfs(&source_root)? || !filesystem_is_btrfs(&target_root)? {
            bail!("managed volume retirement requires Btrfs source and target roots")
        }
        let source_container = managed_volume_migration_container_root_if_present(
            &source_root,
            &retirement.container,
            retirement.shared_scope.as_deref(),
        )?;
        let target_container = managed_volume_migration_container_root(
            &target_root,
            &retirement.container,
            retirement.shared_scope.as_deref(),
            false,
        )?;
        let target = target_container.join(&retirement.volume);
        validate_existing_managed_subvolume(&target, &target_container)?;
        ensure_no_nested_btrfs_subvolumes(&target)?;
        let target_subvolume_uuid = btrfs_subvolume_uuid(&target)?;

        let source = source_container
            .as_ref()
            .map(|container_root| container_root.join(&retirement.volume))
            .unwrap_or_else(|| {
                let parent = match retirement.shared_scope.as_deref() {
                    Some(scope) => source_root.join(".homekhelper-shared").join(scope),
                    None => source_root.join(&retirement.container),
                };
                parent.join(&retirement.volume)
            });
        match fs::symlink_metadata(&source) {
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => {
                // The source may already have been removed by a previous invocation that lost
                // its response after the Btrfs delete. The target UUID is the durable receipt;
                // verify it again and finish the directory sync rather than leaving an
                // unretryable half-success.
                complete_idempotent_managed_volume_retirement(
                    &source,
                    source_container.as_deref(),
                    &source_root,
                    &target,
                    &target_container,
                    &retirement.target_subvolume_uuid,
                    &target_subvolume_uuid,
                )?;
                remove_managed_volume_copy_receipt(
                    &retirement.source_root,
                    &retirement.target_root,
                    &retirement.container,
                    retirement.shared_scope.as_deref(),
                    &retirement.volume,
                    &retirement.target_subvolume_uuid,
                )?;
                return Ok(());
            }
            Err(error) => {
                return Err(error).context("inspect old managed volume before retirement");
            }
            Ok(_) => {}
        }
        let source_container = source_container
            .as_ref()
            .context("old managed volume exists without a managed container root")?;
        validate_existing_managed_subvolume(&source, source_container)?;
        ensure_no_nested_btrfs_subvolumes(&source)?;
        if retirement.shared_scope.is_some() {
            ensure_shared_volume_consumers_stopped(&source)?;
        }
        let receipt_ledger = read_managed_volume_copy_receipts()?;
        require_published_managed_volume_copy_receipt(
            &receipt_ledger,
            &retirement.source_root,
            &retirement.target_root,
            &retirement.container,
            retirement.shared_scope.as_deref(),
            &retirement.volume,
            &retirement.target_subvolume_uuid,
        )?;
        let runtime_present = retirement.shared_scope.is_none()
            && container_runtime_has_id(binary, &retirement.container)?;
        let runtime_mounts = runtime_present
            .then(|| container_runtime_inspect(binary, "{{json .Mounts}}", &retirement.container))
            .transpose()?;
        validate_managed_volume_retirement_mount_state(
            runtime_present,
            runtime_mounts.as_deref(),
            &source,
        )?;
        retire_verified_managed_volume_source(
            &source,
            &target,
            &retirement.target_subvolume_uuid,
            &target_subvolume_uuid,
            delete_managed_subvolume,
        )
        .context("retire old managed application volume after receipt-verified migration")?;
        let source_parent = if retirement.shared_scope.is_some() {
            source_root.join(".homekhelper-shared")
        } else {
            source_root.clone()
        };
        remove_empty_managed_container_root(source_container, &source_parent)?;
        sync_directory(&source_parent)?;
        remove_managed_volume_copy_receipt(
            &retirement.source_root,
            &retirement.target_root,
            &retirement.container,
            retirement.shared_scope.as_deref(),
            &retirement.volume,
            &retirement.target_subvolume_uuid,
        )?;
        Ok(())
    })
}

/// The app may continue running on the verified destination after a migration. Retiring the old
/// source is safe when the runtime no longer bind-mounts that exact subvolume; requiring the
/// entire container to be absent made the supported cleanup path unusable for live workloads.
fn validate_managed_volume_retirement_mount_state(
    workload_present: bool,
    mounts_output: Option<&str>,
    source: &Path,
) -> Result<()> {
    if !workload_present {
        return Ok(());
    }
    let mounts_output = mounts_output
        .context("managed-volume retirement could not inspect the running workload's mounts")?;
    if container_runtime_mounts_overlap_source(mounts_output, source)? {
        bail!("workload still mounts the old managed volume selected for retirement")
    }
    Ok(())
}

fn complete_idempotent_managed_volume_retirement(
    source: &Path,
    source_container: Option<&Path>,
    source_root: &Path,
    target: &Path,
    target_container: &Path,
    expected_target_uuid: &str,
    actual_target_uuid: &str,
) -> Result<()> {
    match fs::symlink_metadata(source) {
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => {}
        Err(error) => return Err(error).context("recheck retired managed volume source"),
        Ok(_) => bail!("managed volume source reappeared during idempotent retirement"),
    }
    let target_metadata = fs::symlink_metadata(target)
        .context("inspect retained target after managed-volume retirement")?;
    if target_metadata.file_type().is_symlink() || !target_metadata.is_dir() {
        bail!("retained managed-volume target is not a real directory")
    }
    let target = fs::canonicalize(target)?;
    let target_container = fs::canonicalize(target_container)?;
    if target.parent() != Some(target_container.as_path()) {
        bail!("retained managed-volume target escaped its container root")
    }
    if expected_target_uuid != actual_target_uuid {
        bail!("managed volume retirement receipt does not match the current destination")
    }
    if let Some(container_root) = source_container {
        remove_empty_managed_container_root(container_root, source_root)?;
    }
    sync_directory(source_root)
}

fn managed_container_root_if_present(root: &Path, container: &str) -> Result<Option<PathBuf>> {
    let path = root.join(container);
    let metadata = match fs::symlink_metadata(&path) {
        Ok(metadata) => metadata,
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => return Ok(None),
        Err(error) => return Err(error).context("inspect managed container root"),
    };
    if metadata.file_type().is_symlink() || !metadata.is_dir() {
        bail!("managed container root is not a real directory")
    }
    let canonical = fs::canonicalize(path)?;
    if canonical.parent() != Some(root) {
        bail!("managed container root escaped its boundary")
    }
    ensure_btrfs_subvolume(&canonical)?;
    Ok(Some(canonical))
}

fn retire_verified_managed_volume_source(
    source: &Path,
    target: &Path,
    expected_target_uuid: &str,
    actual_target_uuid: &str,
    retire_source: impl FnOnce(&Path) -> Result<()>,
) -> Result<()> {
    let source_metadata = fs::symlink_metadata(source)
        .context("inspect old managed volume selected for retirement")?;
    let target_metadata =
        fs::symlink_metadata(target).context("inspect retained migrated managed volume")?;
    if source_metadata.file_type().is_symlink()
        || !source_metadata.is_dir()
        || target_metadata.file_type().is_symlink()
        || !target_metadata.is_dir()
    {
        bail!("managed volume retirement source and target must be real directories")
    }
    let source = fs::canonicalize(source)?;
    let target = fs::canonicalize(target)?;
    if source == target || source.starts_with(&target) || target.starts_with(&source) {
        bail!("managed volume retirement source and target are not distinct subvolumes")
    }
    if expected_target_uuid != actual_target_uuid {
        bail!("managed volume retirement receipt does not match the current destination")
    }
    retire_source(&source)
}

fn recover_managed_volume_copies(recovery: &ManagedVolumeCopyRecovery) -> Result<usize> {
    let operation_ids =
        managed_volume_operation_ids(&recovery.container, recovery.shared_scope.as_deref());
    let _operation_locks = managed_container_operation_locks(&operation_ids)?;
    let binary = match recovery.runtime {
        ContainerRuntime::Docker => "/usr/bin/docker",
        ContainerRuntime::Podman => "/usr/bin/podman",
    };
    if recovery.shared_scope.is_none() && container_runtime_has_id(binary, &recovery.container)? {
        bail!("remove the workload before recovering interrupted managed-volume copies")
    }

    with_container_volume_registry_lock(|| {
        let source_root = managed_volume_root(Some(&recovery.source_root))?;
        let target_root = managed_volume_root(Some(&recovery.target_root))?;
        validate_distinct_managed_volume_roots(&source_root, &target_root)?;
        if !filesystem_is_btrfs(&source_root)? || !filesystem_is_btrfs(&target_root)? {
            bail!("managed volume recovery requires Btrfs source and destination roots")
        }
        let mut stale = interrupted_copy_subvolumes(
            &source_root,
            &recovery.container,
            recovery.shared_scope.as_deref(),
        )?;
        stale.extend(interrupted_copy_subvolumes(
            &target_root,
            &recovery.container,
            recovery.shared_scope.as_deref(),
        )?);

        // A prepared copy receipt owns its token-named staging directories. Keep them available
        // so a retry of the same typed copy request can finish publication and return the UUID.
        let receipts = read_managed_volume_copy_receipts()?;
        let protected_tokens: BTreeSet<_> = receipts
            .receipts
            .values()
            .filter(|receipt| {
                !receipt.published
                    && managed_volume_copy_receipt_matches_recovery(
                        receipt,
                        &recovery.source_root,
                        &recovery.target_root,
                        &recovery.container,
                        recovery.shared_scope.as_deref(),
                    )
            })
            .map(|receipt| format!("homekhelper-copy-{}", receipt.token))
            .collect();
        stale.retain(|path| {
            !path
                .file_name()
                .and_then(std::ffi::OsStr::to_str)
                .is_some_and(|name| protected_tokens.contains(name))
        });

        for path in &stale {
            delete_managed_subvolume(path).with_context(|| {
                format!("remove interrupted managed-volume copy {}", path.display())
            })?;
        }
        let source_container = managed_volume_migration_container_root_if_present(
            &source_root,
            &recovery.container,
            recovery.shared_scope.as_deref(),
        )?;
        let target_container = managed_volume_migration_container_root_if_present(
            &target_root,
            &recovery.container,
            recovery.shared_scope.as_deref(),
        )?;
        let source_parent = if recovery.shared_scope.is_some() {
            source_root.join(".homekhelper-shared")
        } else {
            source_root.clone()
        };
        let target_parent = if recovery.shared_scope.is_some() {
            target_root.join(".homekhelper-shared")
        } else {
            target_root.clone()
        };
        if let Some(container) = source_container {
            remove_empty_managed_container_root(&container, &source_parent)?;
        }
        if let Some(container) = target_container {
            remove_empty_managed_container_root(&container, &target_parent)?;
        }
        Ok(stale.len())
    })
}

#[cfg(target_os = "linux")]
#[derive(Deserialize)]
struct RestoreRuntimeMount {
    #[serde(rename = "Type")]
    mount_type: String,
    #[serde(rename = "Source")]
    source: String,
}

#[cfg(target_os = "linux")]
#[derive(Deserialize)]
struct RestoreRuntimeInspect {
    id: String,
    name: String,
    running: bool,
    mounts: Vec<RestoreRuntimeMount>,
}

#[cfg(target_os = "linux")]
fn restore_runtime_binary(runtime: &ContainerRuntime) -> &'static str {
    match runtime {
        ContainerRuntime::Docker => "/usr/bin/docker",
        ContainerRuntime::Podman => "/usr/bin/podman",
    }
}

#[cfg(target_os = "linux")]
fn restore_runtime_inspect_template(runtime: &ContainerRuntime) -> &'static str {
    match runtime {
        ContainerRuntime::Docker => {
            r#"{"id":{{json .Id}},"name":{{json .Name}},"running":{{.State.Running}},"mounts":{{json .Mounts}}}"#
        }
        ContainerRuntime::Podman => {
            r#"{"id":{{json .ID}},"name":{{json .Name}},"running":{{.State.Running}},"mounts":{{json .Mounts}}}"#
        }
    }
}

#[cfg(target_os = "linux")]
fn restore_runtime_inspect(
    runtime: &ContainerRuntime,
    container_id: &str,
) -> Result<RestoreRuntimeInspect> {
    let binary = restore_runtime_binary(runtime);
    let raw = container_runtime_inspect(
        binary,
        restore_runtime_inspect_template(runtime),
        container_id,
    )?;
    let mut inspect: RestoreRuntimeInspect =
        serde_json::from_str(raw.trim()).context("parse exact container restore identity")?;
    inspect.name = inspect.name.trim_start_matches('/').to_owned();
    if !restore_runtime_id_is_valid(&inspect.id)
        || inspect.id != container_id
        || !valid_restore_container_name(&inspect.name)
    {
        bail!("container runtime returned an invalid or changed restore identity")
    }
    Ok(inspect)
}

#[cfg(target_os = "linux")]
fn restore_runtime_id_is_valid(value: &str) -> bool {
    (12..=64).contains(&value.len()) && value.bytes().all(|byte| byte.is_ascii_hexdigit())
}

#[cfg(target_os = "linux")]
fn valid_restore_container_name(value: &str) -> bool {
    !value.is_empty()
        && value.len() <= 128
        && value
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'.' | b'_' | b'-'))
}

#[cfg(target_os = "linux")]
fn list_restore_runtime_ids(runtime: &ContainerRuntime) -> Result<Vec<String>> {
    let binary = restore_runtime_binary(runtime);
    if !Path::new(binary).is_file() {
        return Ok(Vec::new());
    }
    let mut child = system_command(binary)
        .args(["ps", "--all", "--no-trunc", "--format", "{{.ID}}"])
        .stdout(Stdio::piped())
        .stderr(Stdio::null())
        .spawn()
        .context("list containers for shared-volume restore")?;
    let stdout = child
        .stdout
        .take()
        .context("container restore inventory stdout was not captured")?;
    let capture = std::thread::spawn(move || drain_bounded(stdout, 256 * 1024));
    let status = wait_for_child_with_timeout(
        &mut child,
        Duration::from_secs(30),
        "list containers for shared-volume restore",
    )?;
    let capture = join_capture(capture, "container restore inventory")?;
    if !status.success() || capture.exceeded {
        bail!("container runtime could not provide a bounded restore inventory")
    }
    let text =
        std::str::from_utf8(&capture.bytes).context("container restore inventory is not UTF-8")?;
    let ids = text.lines().map(str::trim).filter(|id| !id.is_empty());
    let mut result = Vec::new();
    for id in ids {
        if !restore_runtime_id_is_valid(id) || result.len() >= 4096 {
            bail!("container restore inventory contains an invalid or excessive identity")
        }
        result.push(id.to_owned());
    }
    Ok(result)
}

#[cfg(target_os = "linux")]
fn discover_shared_volume_consumers(
    target: &ManagedBackupVolumeRestore,
    volume_path: &Path,
) -> Result<Vec<ManagedBackupVolumeRestoreConsumerRecord>> {
    if target.shared_scope.is_none() {
        return Ok(Vec::new());
    }
    let canonical_volume = match fs::canonicalize(volume_path) {
        Ok(path) => path,
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => {
            let parent = volume_path
                .parent()
                .context("shared-volume restore target has no parent")?;
            fs::canonicalize(parent)
                .context("resolve shared-volume parent during restore recovery")?
                .join(
                    volume_path
                        .file_name()
                        .context("shared-volume restore target has no name")?,
                )
        }
        Err(error) => return Err(error).context("resolve shared-volume restore target"),
    };
    let mut consumers = Vec::new();
    for runtime in [ContainerRuntime::Docker, ContainerRuntime::Podman] {
        for id in list_restore_runtime_ids(&runtime)? {
            let inspect = restore_runtime_inspect(&runtime, &id)?;
            let mut consumes = false;
            for mount in &inspect.mounts {
                if mount.mount_type != "bind" {
                    continue;
                }
                let source = PathBuf::from(&mount.source);
                if !source.is_absolute() {
                    bail!("container runtime returned a relative bind mount")
                }
                if source.starts_with(&canonical_volume) {
                    let source = match fs::canonicalize(&source) {
                        Ok(canonical) => canonical,
                        Err(error) if error.kind() == std::io::ErrorKind::NotFound => source,
                        Err(error) => {
                            return Err(error)
                                .context("resolve a possible shared-volume consumer mount");
                        }
                    };
                    if source.starts_with(&canonical_volume) {
                        consumes = true;
                        break;
                    }
                }
            }
            if consumes {
                if consumers.len() >= 1024 {
                    bail!("shared-volume consumer inventory exceeds its safety limit")
                }
                consumers.push(ManagedBackupVolumeRestoreConsumerRecord {
                    runtime: runtime.clone(),
                    container_id: inspect.id,
                    container_name: inspect.name,
                    was_running: inspect.running,
                    state: if inspect.running {
                        ManagedBackupVolumeRestoreConsumerState::PendingStop
                    } else {
                        ManagedBackupVolumeRestoreConsumerState::UnchangedStopped
                    },
                });
            }
        }
    }
    consumers.sort_by(|left, right| {
        let runtime_order = |runtime: &ContainerRuntime| match runtime {
            ContainerRuntime::Docker => 0,
            ContainerRuntime::Podman => 1,
        };
        (runtime_order(&left.runtime), &left.container_id)
            .cmp(&(runtime_order(&right.runtime), &right.container_id))
    });
    Ok(consumers)
}

#[cfg(target_os = "linux")]
fn prepare_managed_backup_volume_restore(
    target: &ManagedBackupVolumeRestore,
    restore_id: &str,
) -> Result<ManagedBackupVolumeRestoreLease> {
    homekhelper_privileged::validate_managed_backup_snapshot_lease_id(restore_id)?;
    homekhelper_privileged::validate_managed_backup_volume_restore_target(target)?;
    let operation_scope = target.shared_scope.as_deref().unwrap_or(&target.container);
    let _operation_locks = managed_container_operation_locks(&[operation_scope])?;
    with_container_volume_registry_lock(|| {
        let root = managed_volume_root(Some(&target.storage_root_id))?;
        if !filesystem_is_btrfs(&root)? {
            bail!("direct app-volume restore requires a registered Btrfs root")
        }
        let source = restore_source_identity(target);
        if target.shared_scope.is_none() {
            let possible_shared = root
                .join(".homekhelper-shared")
                .join(&target.container)
                .join(&target.volume);
            match fs::symlink_metadata(&possible_shared) {
                Ok(_) => bail!(
                    "restore target also exists in the Compose shared-volume namespace; shared-volume restore requires a shared-scoped destination"
                ),
                Err(error) if error.kind() == std::io::ErrorKind::NotFound => {}
                Err(error) => {
                    return Err(error)
                        .context("inspect possible Compose shared-volume restore target");
                }
            }
        }
        let container_root = managed_backup_source_container_root(&root, &source)?;
        let volume_path = container_root.join(&target.volume);
        validate_existing_managed_subvolume(&volume_path, &container_root)?;
        ensure_no_nested_btrfs_subvolumes(&volume_path)?;
        let restore_root = managed_backup_snapshot_root(&target.storage_root_id, &root)?;
        ensure_backup_snapshot_root(&restore_root)?;
        let stage = restore_root.join(format!("restore-{restore_id}"));
        let mut ledger = read_managed_backup_volume_restore_ledger()?;
        if let Some(existing) = ledger.restores.get(restore_id) {
            if existing.target != *target {
                bail!("restore lease is already bound to a different volume target")
            }
            if existing.state != ManagedBackupVolumeRestoreState::Prepared {
                bail!("restore lease is already being published; resume or recover it first")
            }
            let current_target_uuid = btrfs_subvolume_uuid(&volume_path)?;
            if current_target_uuid != existing.original_uuid {
                bail!("restore target changed after staging was prepared")
            }
            let current_stage_uuid = btrfs_subvolume_uuid(&stage)?;
            if current_stage_uuid != existing.staging_uuid {
                bail!("restore staging subvolume no longer matches its durable lease")
            }
            return Ok(ManagedBackupVolumeRestoreLease {
                restore_id: restore_id.to_owned(),
                staging_path: stage,
            });
        }
        match fs::symlink_metadata(&stage) {
            Ok(_) => bail!("restore staging path exists without a matching durable lease"),
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => {}
            Err(error) => return Err(error).context("inspect app-volume restore staging path"),
        }
        run_btrfs([
            "subvolume",
            "create",
            stage.to_str().context("restore staging path")?,
        ])?;
        let finalized = (|| -> Result<ManagedBackupVolumeRestoreLease> {
            validate_existing_managed_subvolume(&stage, &restore_root)?;
            grant_backup_restore_write_access(&stage)?;
            let consumers = discover_shared_volume_consumers(target, &volume_path)?;
            let record = ManagedBackupVolumeRestoreRecord {
                target: target.clone(),
                staging_uuid: btrfs_subvolume_uuid(&stage)?,
                original_uuid: btrfs_subvolume_uuid(&volume_path)?,
                state: ManagedBackupVolumeRestoreState::Prepared,
                was_running: false,
                consumers,
            };
            ledger.restores.insert(restore_id.to_owned(), record);
            write_managed_backup_volume_restore_ledger(&ledger)?;
            Ok(ManagedBackupVolumeRestoreLease {
                restore_id: restore_id.to_owned(),
                staging_path: stage.clone(),
            })
        })();
        if finalized.is_err() {
            let _ = delete_managed_subvolume(&stage);
        }
        finalized
    })
}

fn commit_managed_backup_volume_restore(
    target: &ManagedBackupVolumeRestore,
    restore_id: &str,
    job_id: &str,
    version: &str,
    confirmation: &str,
) -> Result<()> {
    homekhelper_privileged::validate_managed_backup_snapshot_lease_id(restore_id)?;
    homekhelper_privileged::validate_managed_backup_volume_restore_target(target)?;
    homekhelper_privileged::validate_managed_backup_volume_restore_confirmation(
        target,
        job_id,
        version,
        confirmation,
    )?;
    if target.shared_scope.is_some() {
        return advance_shared_backup_volume_restore(target, restore_id);
    }
    let _operation_lock = managed_container_operation_locks(&[target.container.as_str()])?;
    with_container_volume_registry_lock(|| {
        let mut ledger = read_managed_backup_volume_restore_ledger()?;
        let record = ledger
            .restores
            .get(restore_id)
            .cloned()
            .context("managed app-volume restore lease does not exist")?;
        if record.target != *target {
            bail!("restore lease is bound to a different volume target")
        }
        let root = managed_volume_root(Some(&target.storage_root_id))?;
        let restore_root = managed_backup_snapshot_root(&target.storage_root_id, &root)?;
        validate_backup_snapshot_root(&restore_root)?;
        let stage = restore_root.join(format!("restore-{restore_id}"));
        let previous = restore_root.join(format!("restore-{restore_id}.previous"));
        let container_root =
            managed_backup_source_container_root(&root, &restore_source_identity(target))?;
        let volume_path = container_root.join(&target.volume);
        if record.state == ManagedBackupVolumeRestoreState::Committed {
            if btrfs_subvolume_uuid(&volume_path)? != record.staging_uuid {
                bail!("committed restore target no longer matches its recorded subvolume UUID")
            }
            match fs::symlink_metadata(&previous) {
                Ok(_) => {
                    if btrfs_subvolume_uuid(&previous)? != record.original_uuid {
                        bail!("preserved app-volume UUID changed; refusing cleanup")
                    }
                    delete_managed_subvolume(&previous)?;
                }
                Err(error) if error.kind() == std::io::ErrorKind::NotFound => {}
                Err(error) => {
                    return Err(error).context("inspect preserved app-volume before cleanup");
                }
            }
            return Ok(());
        }
        validate_existing_managed_subvolume(
            &container_root,
            container_root.parent().unwrap_or(&root),
        )?;
        let control = LinuxSnapshotContainerControl {
            runtime: target.runtime.clone(),
            container: &target.container,
            expected_runtime_id: None,
        };
        with_container_gracefully_stopped(&control, || {
            if control.is_running()? {
                bail!("runtime restarted the workload during volume restore publication")
            }
            let owner_metadata = match fs::symlink_metadata(&volume_path) {
                Ok(metadata) => metadata,
                Err(error) if error.kind() == std::io::ErrorKind::NotFound => {
                    fs::symlink_metadata(&previous)
                        .context("inspect preserved app-volume owner before restore publication")?
                }
                Err(error) => {
                    return Err(error)
                        .context("inspect app-volume owner before restore publication");
                }
            };
            if owner_metadata.file_type().is_symlink() || !owner_metadata.is_dir() {
                bail!("app-volume owner source is not a real directory")
            }
            let owner_uid = owner_metadata.uid();
            let owner_gid = owner_metadata.gid();
            match fs::symlink_metadata(&stage) {
                Ok(metadata) => {
                    if metadata.file_type().is_symlink() || !metadata.is_dir() {
                        bail!("app-volume restore staging path is not a real directory")
                    }
                    ensure_no_nested_btrfs_subvolumes(&stage)?;
                    apply_restore_stage_owner(&stage, owner_uid, owner_gid)?;
                    revoke_backup_restore_write_access(&stage)?;
                }
                Err(error) if error.kind() == std::io::ErrorKind::NotFound => {
                    ensure_no_nested_btrfs_subvolumes(&volume_path)?;
                }
                Err(error) => {
                    return Err(error).context("inspect app-volume restore staging before publish");
                }
            }
            publish_managed_backup_volume_restore(
                &mut ledger,
                target,
                restore_id,
                &volume_path,
                &stage,
                &previous,
                &record,
            )
        })?;
        let final_uuid = btrfs_subvolume_uuid(&volume_path)?;
        if final_uuid != record.staging_uuid {
            bail!("published app-volume UUID does not match verified restore staging")
        }
        Ok(())
    })
}

#[cfg(target_os = "linux")]
fn advance_shared_backup_volume_restore(
    target: &ManagedBackupVolumeRestore,
    restore_id: &str,
) -> Result<()> {
    let scope = target
        .shared_scope
        .as_deref()
        .context("shared-volume restore has no stack scope")?;
    let _operation_locks = managed_container_operation_locks(&[scope])?;
    with_container_volume_registry_lock(|| {
        let mut ledger = read_managed_backup_volume_restore_ledger()?;
        let record = ledger
            .restores
            .get(restore_id)
            .cloned()
            .context("shared-volume restore transaction does not exist")?;
        if record.target != *target {
            bail!("shared-volume restore ID is bound to a different target")
        }
        let root = managed_volume_root(Some(&target.storage_root_id))?;
        let restore_root = managed_backup_snapshot_root(&target.storage_root_id, &root)?;
        validate_backup_snapshot_root(&restore_root)?;
        let source = restore_source_identity(target);
        let container_root = managed_backup_source_container_root(&root, &source)?;
        let volume_path = container_root.join(&target.volume);
        let stage = restore_root.join(format!("restore-{restore_id}"));
        let previous = restore_root.join(format!("restore-{restore_id}.previous"));
        let current_uuid = managed_subvolume_uuid_if_present(&volume_path, &container_root)?;
        let previous_uuid = managed_subvolume_uuid_if_present(&previous, &restore_root)?;
        let stage_uuid = managed_subvolume_uuid_if_present(&stage, &restore_root)?;
        if current_uuid.is_some() {
            validate_existing_managed_subvolume(&volume_path, &container_root)?;
            ensure_no_nested_btrfs_subvolumes(&volume_path)?;
        } else if record.state != ManagedBackupVolumeRestoreState::Swapping
            || previous_uuid.as_deref() != Some(record.original_uuid.as_str())
        {
            bail!("shared-volume restore target is absent without a recoverable swap journal")
        }
        if stage_uuid
            .as_deref()
            .is_some_and(|uuid| uuid != record.staging_uuid)
        {
            bail!("shared-volume restore stage no longer matches its durable journal")
        }

        if record.state == ManagedBackupVolumeRestoreState::Committed {
            if btrfs_subvolume_uuid(&volume_path)? != record.staging_uuid {
                bail!("completed shared-volume restore target changed after finalization")
            }
            return Ok(());
        }
        if current_uuid.is_some() {
            verify_shared_restore_consumer_set(target, &volume_path, &record.consumers)?;
        }

        let mut volume_published = matches!(
            record.state,
            ManagedBackupVolumeRestoreState::RestartIncomplete
                | ManagedBackupVolumeRestoreState::Published
        ) || (record.state == ManagedBackupVolumeRestoreState::Swapping
            && current_uuid.as_deref() == Some(record.staging_uuid.as_str())
            && previous_uuid.as_deref() == Some(record.original_uuid.as_str()));
        if volume_published && record.state == ManagedBackupVolumeRestoreState::Swapping {
            if let Some(saved) = ledger.restores.get_mut(restore_id) {
                saved.state = ManagedBackupVolumeRestoreState::RestartIncomplete;
            }
            write_managed_backup_volume_restore_ledger(&ledger)?;
            volume_published = true;
        }
        if volume_published {
            if btrfs_subvolume_uuid(&volume_path)? != record.staging_uuid
                || btrfs_subvolume_uuid(&previous)? != record.original_uuid
            {
                bail!("published shared-volume restore no longer matches its durable subvolumes")
            }
        } else {
            if record.state == ManagedBackupVolumeRestoreState::Prepared {
                if let Some(saved) = ledger.restores.get_mut(restore_id) {
                    saved.state = ManagedBackupVolumeRestoreState::Quiescing;
                }
                write_managed_backup_volume_restore_ledger(&ledger)?;
            }

            for index in 0..record.consumers.len() {
                let consumer = ledger
                    .restores
                    .get(restore_id)
                    .and_then(|restore| restore.consumers.get(index))
                    .cloned()
                    .context("shared-volume restore consumer disappeared from its journal")?;
                if !consumer.was_running {
                    let live = restore_runtime_inspect(&consumer.runtime, &consumer.container_id)?;
                    verify_restore_consumer_identity(&consumer, &live)?;
                    if live.running {
                        bail!(
                            "a container originally stopped is now running; refusing shared-volume restore"
                        )
                    }
                    continue;
                }
                if consumer.state == ManagedBackupVolumeRestoreConsumerState::Stopped {
                    let live = restore_runtime_inspect(&consumer.runtime, &consumer.container_id)?;
                    verify_restore_consumer_identity(&consumer, &live)?;
                    if live.running {
                        bail!("a shared-volume consumer restarted during the restore transaction")
                    }
                    continue;
                }
                if consumer.state == ManagedBackupVolumeRestoreConsumerState::Started {
                    bail!(
                        "shared-volume restore already restarted a consumer; resume the pending restart"
                    )
                }
                if let Some(saved) = ledger
                    .restores
                    .get_mut(restore_id)
                    .and_then(|restore| restore.consumers.get_mut(index))
                {
                    saved.state = ManagedBackupVolumeRestoreConsumerState::StopIntent;
                }
                write_managed_backup_volume_restore_ledger(&ledger)?;
                set_restore_consumer_running(&consumer, false)?;
                if let Some(saved) = ledger
                    .restores
                    .get_mut(restore_id)
                    .and_then(|restore| restore.consumers.get_mut(index))
                {
                    saved.state = ManagedBackupVolumeRestoreConsumerState::Stopped;
                }
                write_managed_backup_volume_restore_ledger(&ledger)?;
            }

            verify_shared_restore_consumer_set(target, &volume_path, &record.consumers)?;
            for consumer in &record.consumers {
                let live = restore_runtime_inspect(&consumer.runtime, &consumer.container_id)?;
                verify_restore_consumer_identity(consumer, &live)?;
                if live.running {
                    bail!("a shared-volume consumer is still running before publication")
                }
            }

            let owner_path = if current_uuid.as_deref() == Some(record.original_uuid.as_str()) {
                &volume_path
            } else if previous_uuid.as_deref() == Some(record.original_uuid.as_str()) {
                &previous
            } else {
                bail!("shared-volume owner cannot be identified before restore publication")
            };
            let owner_metadata = fs::symlink_metadata(owner_path)
                .context("inspect shared-volume owner before restore publication")?;
            if owner_metadata.file_type().is_symlink() || !owner_metadata.is_dir() {
                bail!("shared app-volume owner source is not a real directory")
            }
            apply_restore_stage_owner(&stage, owner_metadata.uid(), owner_metadata.gid())?;
            revoke_backup_restore_write_access(&stage)?;
            if let Some(saved) = ledger.restores.get_mut(restore_id) {
                saved.state = ManagedBackupVolumeRestoreState::Swapping;
            }
            write_managed_backup_volume_restore_ledger(&ledger)?;
            publish_managed_backup_volume_restore(
                &mut ledger,
                target,
                restore_id,
                &volume_path,
                &stage,
                &previous,
                &record,
            )?;
            if let Some(saved) = ledger.restores.get_mut(restore_id) {
                saved.state = ManagedBackupVolumeRestoreState::RestartIncomplete;
            }
            write_managed_backup_volume_restore_ledger(&ledger)?;
        }

        for index in 0..record.consumers.len() {
            let consumer = ledger
                .restores
                .get(restore_id)
                .and_then(|restore| restore.consumers.get(index))
                .cloned()
                .context("shared-volume restore consumer disappeared from its journal")?;
            if !consumer.was_running {
                continue;
            }
            let live = restore_runtime_inspect(&consumer.runtime, &consumer.container_id)?;
            verify_restore_consumer_identity(&consumer, &live)?;
            if live.running {
                if let Some(saved) = ledger
                    .restores
                    .get_mut(restore_id)
                    .and_then(|restore| restore.consumers.get_mut(index))
                {
                    saved.state = ManagedBackupVolumeRestoreConsumerState::Started;
                }
                write_managed_backup_volume_restore_ledger(&ledger)?;
                continue;
            }
            if let Some(saved) = ledger
                .restores
                .get_mut(restore_id)
                .and_then(|restore| restore.consumers.get_mut(index))
            {
                saved.state = ManagedBackupVolumeRestoreConsumerState::StartIntent;
            }
            write_managed_backup_volume_restore_ledger(&ledger)?;
            if let Err(error) = set_restore_consumer_running(&consumer, true) {
                if let Some(saved) = ledger.restores.get_mut(restore_id) {
                    saved.state = ManagedBackupVolumeRestoreState::RestartIncomplete;
                }
                write_managed_backup_volume_restore_ledger(&ledger)?;
                return Err(error).context(format!(
                    "shared volume is published and its original is retained; resume restore {restore_id} to retry remaining consumers"
                ));
            }
            if let Some(saved) = ledger
                .restores
                .get_mut(restore_id)
                .and_then(|restore| restore.consumers.get_mut(index))
            {
                saved.state = ManagedBackupVolumeRestoreConsumerState::Started;
            }
            write_managed_backup_volume_restore_ledger(&ledger)?;
        }

        if let Some(saved) = ledger.restores.get_mut(restore_id) {
            saved.state = ManagedBackupVolumeRestoreState::Published;
        }
        write_managed_backup_volume_restore_ledger(&ledger)
    })
}

#[cfg(target_os = "linux")]
fn verify_restore_consumer_identity(
    expected: &ManagedBackupVolumeRestoreConsumerRecord,
    live: &RestoreRuntimeInspect,
) -> Result<()> {
    if live.id != expected.container_id || live.name != expected.container_name {
        bail!("shared-volume consumer identity changed; refusing to operate on a replacement")
    }
    Ok(())
}

#[cfg(target_os = "linux")]
fn verify_shared_restore_consumer_set(
    target: &ManagedBackupVolumeRestore,
    volume_path: &Path,
    expected: &[ManagedBackupVolumeRestoreConsumerRecord],
) -> Result<()> {
    let current = discover_shared_volume_consumers(target, volume_path)?;
    let key = |consumer: &ManagedBackupVolumeRestoreConsumerRecord| {
        (
            match &consumer.runtime {
                ContainerRuntime::Docker => 0,
                ContainerRuntime::Podman => 1,
            },
            consumer.container_id.clone(),
            consumer.container_name.clone(),
        )
    };
    let mut expected_keys = expected.iter().map(key).collect::<Vec<_>>();
    let mut current_keys = current.iter().map(key).collect::<Vec<_>>();
    expected_keys.sort_unstable();
    current_keys.sort_unstable();
    if expected_keys != current_keys {
        bail!("shared-volume consumer set changed during restore; refusing publication")
    }
    Ok(())
}

#[cfg(target_os = "linux")]
fn set_restore_consumer_running(
    consumer: &ManagedBackupVolumeRestoreConsumerRecord,
    running: bool,
) -> Result<()> {
    let before = restore_runtime_inspect(&consumer.runtime, &consumer.container_id)?;
    verify_restore_consumer_identity(consumer, &before)?;
    if before.running == running {
        return Ok(());
    }
    let unit = container_supervision::unit_name(&consumer.container_name)?;
    let unit_loaded = container_supervision_unit_is_loaded(&unit)?;
    if unit_loaded {
        if running {
            systemd_container_action("start", &unit)?;
        } else {
            if !systemd_container_unit_is_active(&unit)? {
                bail!("shared-volume consumer is running while its supervisor unit is inactive")
            }
            systemd_container_action("stop", &unit)?;
        }
    } else {
        let binary = restore_runtime_binary(&consumer.runtime);
        let mut command = system_command(binary);
        if running {
            command.args(["start", &consumer.container_id]);
        } else {
            command.args(["stop", "--time", "120", &consumer.container_id]);
        }
        run_bounded_status(command, Duration::from_secs(if running { 45 } else { 130 }))
            .context("change shared-volume consumer runtime state")?;
    }
    let after = restore_runtime_inspect(&consumer.runtime, &consumer.container_id)?;
    verify_restore_consumer_identity(consumer, &after)?;
    if after.running != running {
        bail!("container runtime did not reach the requested shared-volume restore state")
    }
    Ok(())
}

#[cfg(target_os = "linux")]
fn container_supervision_unit_is_loaded(unit: &str) -> Result<bool> {
    let output = system_command("/usr/bin/systemctl")
        .args(["show", "--property=LoadState", "--value", unit])
        .output()
        .context("inspect HomeKhelper supervisor unit")?;
    if !output.status.success() {
        bail!("could not inspect HomeKhelper supervisor unit")
    }
    match std::str::from_utf8(&output.stdout)
        .context("systemd returned non-UTF-8 supervisor state")?
        .trim()
    {
        "loaded" => Ok(true),
        "not-found" => Ok(false),
        state => bail!("HomeKhelper supervisor has unexpected load state {state:?}"),
    }
}

#[cfg(target_os = "linux")]
fn run_bounded_status(mut command: Command, timeout: Duration) -> Result<()> {
    command.stdout(Stdio::piped()).stderr(Stdio::piped());
    let mut child = command
        .spawn()
        .context("start container restore lifecycle command")?;
    let stdout = child
        .stdout
        .take()
        .context("capture runtime command stdout")?;
    let stderr = child
        .stderr
        .take()
        .context("capture runtime command stderr")?;
    let out_capture = std::thread::spawn(move || drain_bounded(stdout, 4096));
    let err_capture = std::thread::spawn(move || drain_bounded(stderr, 4096));
    let status =
        wait_for_child_with_timeout(&mut child, timeout, "container restore lifecycle command")?;
    let out_capture = join_capture(out_capture, "container restore stdout")?;
    let err_capture = join_capture(err_capture, "container restore stderr")?;
    if out_capture.exceeded || err_capture.exceeded {
        bail!("container restore lifecycle command exceeded its output limit")
    }
    if !status.success() {
        let detail = String::from_utf8_lossy(&err_capture.bytes);
        bail!(
            "container restore lifecycle command failed: {}",
            detail.trim()
        )
    }
    Ok(())
}

#[cfg(target_os = "linux")]
fn resume_managed_backup_volume_restore(
    target: &ManagedBackupVolumeRestore,
    restore_id: &str,
) -> Result<()> {
    if target.shared_scope.is_none() {
        bail!("only a coordinated shared-volume restore can be resumed")
    }
    if read_managed_backup_volume_restore_ledger()?
        .restores
        .get(restore_id)
        .is_some_and(|record| record.state == ManagedBackupVolumeRestoreState::Finalizing)
    {
        return finalize_managed_backup_volume_restore(target, restore_id);
    }
    advance_shared_backup_volume_restore(target, restore_id)
}

#[cfg(target_os = "linux")]
fn list_managed_backup_volume_restores() -> Result<Vec<ManagedBackupVolumeRestoreSummary>> {
    let ledger = read_managed_backup_volume_restore_ledger()?;
    Ok(summarize_managed_backup_volume_restores(ledger))
}

#[cfg(target_os = "linux")]
fn summarize_managed_backup_volume_restores(
    ledger: ManagedBackupVolumeRestoreLedger,
) -> Vec<ManagedBackupVolumeRestoreSummary> {
    ledger
        .restores
        .into_iter()
        .filter(|(_, record)| {
            record.target.shared_scope.is_some()
                && record.state != ManagedBackupVolumeRestoreState::Committed
        })
        .map(|(restore_id, record)| ManagedBackupVolumeRestoreSummary {
            restore_id,
            target: record.target,
            state: match record.state {
                ManagedBackupVolumeRestoreState::Prepared => "prepared",
                ManagedBackupVolumeRestoreState::Quiescing => "quiescing",
                ManagedBackupVolumeRestoreState::Swapping => "swapping",
                ManagedBackupVolumeRestoreState::Published => "published",
                ManagedBackupVolumeRestoreState::Finalizing => "finalizing",
                ManagedBackupVolumeRestoreState::RestartIncomplete => "restart_incomplete",
                ManagedBackupVolumeRestoreState::Committed => "committed",
            }
            .to_owned(),
            consumers: record
                .consumers
                .into_iter()
                .map(|consumer| ManagedBackupVolumeRestoreConsumer {
                    runtime: consumer.runtime,
                    container_id: consumer.container_id,
                    container_name: consumer.container_name,
                    was_running: consumer.was_running,
                    state: match consumer.state {
                        ManagedBackupVolumeRestoreConsumerState::PendingStop => "pending_stop",
                        ManagedBackupVolumeRestoreConsumerState::StopIntent => "stop_intent",
                        ManagedBackupVolumeRestoreConsumerState::Stopped => "stopped",
                        ManagedBackupVolumeRestoreConsumerState::StartIntent => "start_intent",
                        ManagedBackupVolumeRestoreConsumerState::Started => "started",
                        ManagedBackupVolumeRestoreConsumerState::UnchangedStopped => {
                            "unchanged_stopped"
                        }
                    }
                    .to_owned(),
                })
                .collect(),
        })
        .collect()
}

fn finalize_managed_backup_volume_restore(
    target: &ManagedBackupVolumeRestore,
    restore_id: &str,
) -> Result<()> {
    homekhelper_privileged::validate_managed_backup_snapshot_lease_id(restore_id)?;
    homekhelper_privileged::validate_managed_backup_volume_restore_target(target)?;
    let _operation_locks = target
        .shared_scope
        .as_deref()
        .map(managed_container_operation_lock)
        .transpose()?;
    with_container_volume_registry_lock(|| {
        let mut ledger = read_managed_backup_volume_restore_ledger()?;
        let record = ledger
            .restores
            .get(restore_id)
            .cloned()
            .context("managed app-volume restore lease does not exist")?;
        if record.target != *target {
            bail!("restore lease is bound to a different volume target")
        }
        let root = managed_volume_root(Some(&target.storage_root_id))?;
        let restore_root = managed_backup_snapshot_root(&target.storage_root_id, &root)?;
        let previous = restore_root.join(format!("restore-{restore_id}.previous"));
        let container_root =
            managed_backup_source_container_root(&root, &restore_source_identity(target))?;
        let volume_path = container_root.join(&target.volume);
        if btrfs_subvolume_uuid(&volume_path)? != record.staging_uuid {
            bail!("published app-volume no longer matches its durable restore lease")
        }
        if target.shared_scope.is_some()
            && record.state == ManagedBackupVolumeRestoreState::Finalizing
            && matches!(fs::symlink_metadata(&previous), Err(error) if error.kind() == std::io::ErrorKind::NotFound)
        {
            if let Some(committed) = ledger.restores.get_mut(restore_id) {
                committed.state = ManagedBackupVolumeRestoreState::Committed;
            }
            return write_managed_backup_volume_restore_ledger(&ledger)
                .context("complete restore journal after original volume was already removed");
        }
        if target.shared_scope.is_some() {
            if !matches!(
                record.state,
                ManagedBackupVolumeRestoreState::Published
                    | ManagedBackupVolumeRestoreState::Finalizing
                    | ManagedBackupVolumeRestoreState::Committed
            ) {
                bail!("shared-volume restore has not restarted every original consumer")
            }
            for consumer in &record.consumers {
                if consumer.was_running
                    && consumer.state != ManagedBackupVolumeRestoreConsumerState::Started
                {
                    bail!("shared-volume restore still has a consumer that needs recovery")
                }
            }
        }
        if record.state != ManagedBackupVolumeRestoreState::Committed {
            if btrfs_subvolume_uuid(&previous)? != record.original_uuid {
                bail!("preserved original app-volume no longer matches its restore lease")
            }
            if target.shared_scope.is_some() {
                with_shared_restore_consumers_running(
                    &record.consumers,
                    |consumer| restore_runtime_inspect(&consumer.runtime, &consumer.container_id),
                    || Ok(()),
                )?;
            }
            if let Some(committed) = ledger.restores.get_mut(restore_id) {
                committed.state = if target.shared_scope.is_some() {
                    ManagedBackupVolumeRestoreState::Finalizing
                } else {
                    ManagedBackupVolumeRestoreState::Committed
                };
            }
            write_managed_backup_volume_restore_ledger(&ledger).context(
                "record durable restore-finalization intent before deleting the original volume",
            )?;
        }
        match fs::symlink_metadata(&previous) {
            Ok(_) => {
                let delete_previous = || {
                    if btrfs_subvolume_uuid(&previous)? != record.original_uuid {
                        bail!("preserved original volume changed; refusing final cleanup")
                    }
                    delete_managed_subvolume(&previous)
                };
                if target.shared_scope.is_some() {
                    with_shared_restore_consumers_running(
                        &record.consumers,
                        |consumer| {
                            restore_runtime_inspect(&consumer.runtime, &consumer.container_id)
                        },
                        delete_previous,
                    )?;
                } else {
                    delete_previous()?;
                }
                if target.shared_scope.is_some() {
                    if let Some(committed) = ledger.restores.get_mut(restore_id) {
                        committed.state = ManagedBackupVolumeRestoreState::Committed;
                    }
                    write_managed_backup_volume_restore_ledger(&ledger)
                        .context("record completed shared-volume restore finalization")?;
                }
            }
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => {
                if target.shared_scope.is_some()
                    && record.state == ManagedBackupVolumeRestoreState::Finalizing
                {
                    if let Some(committed) = ledger.restores.get_mut(restore_id) {
                        committed.state = ManagedBackupVolumeRestoreState::Committed;
                    }
                    write_managed_backup_volume_restore_ledger(&ledger)
                        .context("complete restore journal after original volume was removed")?;
                }
            }
            Err(error) => {
                return Err(error).context("inspect preserved app-volume before final cleanup");
            }
        }
        Ok(())
    })
}

#[cfg(target_os = "linux")]
fn with_shared_restore_consumers_running<I, D>(
    consumers: &[ManagedBackupVolumeRestoreConsumerRecord],
    mut inspect: I,
    after_check: D,
) -> Result<()>
where
    I: FnMut(&ManagedBackupVolumeRestoreConsumerRecord) -> Result<RestoreRuntimeInspect>,
    D: FnOnce() -> Result<()>,
{
    for consumer in consumers.iter().filter(|consumer| consumer.was_running) {
        if consumer.state != ManagedBackupVolumeRestoreConsumerState::Started {
            bail!("shared-volume restore still has a consumer that needs recovery")
        }
        let live = inspect(consumer)?;
        verify_restore_consumer_identity(consumer, &live)?;
        if !live.running {
            bail!("a shared-volume consumer stopped before the original volume could be deleted")
        }
    }
    after_check()
}

fn publish_managed_backup_volume_restore(
    ledger: &mut ManagedBackupVolumeRestoreLedger,
    target: &ManagedBackupVolumeRestore,
    restore_id: &str,
    volume_path: &Path,
    stage: &Path,
    previous: &Path,
    record: &ManagedBackupVolumeRestoreRecord,
) -> Result<()> {
    let root = volume_path
        .parent()
        .context("managed app-volume has no parent")?;
    let current = managed_subvolume_uuid_if_present(volume_path, root)?;
    let previous_uuid =
        managed_subvolume_uuid_if_present(previous, previous.parent().unwrap_or(root))?;
    let stage_uuid = managed_subvolume_uuid_if_present(stage, stage.parent().unwrap_or(root))?;
    if current.as_deref() == Some(record.staging_uuid.as_str()) {
        if previous_uuid.as_deref() != Some(record.original_uuid.as_str()) {
            bail!("published restore has no matching preserved original subvolume")
        }
        if let Some(saved) = ledger.restores.get_mut(restore_id) {
            saved.state = ManagedBackupVolumeRestoreState::Published;
        }
        return write_managed_backup_volume_restore_ledger(ledger);
    }
    if stage_uuid.as_deref() != Some(record.staging_uuid.as_str()) {
        bail!("restore staging UUID does not match its durable lease")
    }
    match (current.as_deref(), previous_uuid.as_deref()) {
        (Some(current), None) if current == record.original_uuid => {}
        (None, Some(previous)) if previous == record.original_uuid => {}
        _ => bail!("restore target and rollback subvolume do not match the durable journal"),
    }
    if let Some(saved) = ledger.restores.get_mut(restore_id) {
        saved.state = ManagedBackupVolumeRestoreState::Swapping;
    }
    write_managed_backup_volume_restore_ledger(ledger)?;
    if current.as_deref() == Some(record.original_uuid.as_str()) {
        fs::rename(volume_path, previous).context("preserve original app-volume subvolume")?;
        sync_directory(volume_path.parent().context("app-volume has no parent")?)?;
        sync_directory(
            previous
                .parent()
                .context("restore transaction has no parent")?,
        )?;
    }
    let rename_new = fs::rename(stage, volume_path).context("publish verified app-volume restore");
    if let Err(error) = rename_new {
        let rollback = (|| -> Result<()> {
            fs::rename(previous, volume_path)
                .context("roll back original app-volume subvolume after publication failure")?;
            sync_directory(volume_path.parent().context("app-volume has no parent")?)?;
            sync_directory(
                previous
                    .parent()
                    .context("restore transaction has no parent")?,
            )?;
            Ok(())
        })();
        return match rollback {
            Ok(()) => Err(error),
            Err(rollback_error) => Err(error).context(format!(
                "original app-volume rollback also failed and needs recovery: {rollback_error:#}"
            )),
        };
    }
    sync_directory(volume_path.parent().context("app-volume has no parent")?)?;
    if btrfs_subvolume_uuid(volume_path)? != record.staging_uuid {
        bail!("published app-volume does not match the verified staging UUID")
    }
    if let Some(saved) = ledger.restores.get_mut(restore_id) {
        saved.state = ManagedBackupVolumeRestoreState::Published;
    }
    write_managed_backup_volume_restore_ledger(ledger)?;
    let _ = target;
    Ok(())
}

fn abort_managed_backup_volume_restore(
    target: &ManagedBackupVolumeRestore,
    restore_id: &str,
) -> Result<bool> {
    homekhelper_privileged::validate_managed_backup_snapshot_lease_id(restore_id)?;
    homekhelper_privileged::validate_managed_backup_volume_restore_target(target)?;
    let operation_ids =
        managed_volume_operation_ids(&target.container, target.shared_scope.as_deref());
    let _operation_locks = managed_container_operation_locks(&operation_ids)?;
    with_container_volume_registry_lock(|| {
        let mut ledger = read_managed_backup_volume_restore_ledger()?;
        let Some(record) = ledger.restores.get(restore_id).cloned() else {
            return Ok(true);
        };
        if record.target != *target {
            bail!("restore lease is bound to a different volume target")
        }
        if record.state == ManagedBackupVolumeRestoreState::Committed {
            bail!("committed app-volume restore cannot be aborted")
        }
        if target.shared_scope.is_some()
            && record.state != ManagedBackupVolumeRestoreState::Prepared
        {
            bail!(
                "shared-volume restore has started quiescing consumers; use resume recovery instead of abort"
            )
        }
        let root = managed_volume_root(Some(&target.storage_root_id))?;
        let restore_root = managed_backup_snapshot_root(&target.storage_root_id, &root)?;
        let stage = restore_root.join(format!("restore-{restore_id}"));
        let previous = restore_root.join(format!("restore-{restore_id}.previous"));
        let source = restore_source_identity(target);
        let container_root = managed_backup_source_container_root(&root, &source)?;
        let volume_path = container_root.join(&target.volume);
        let current = managed_subvolume_uuid_if_present(&volume_path, &container_root)?;
        let old = managed_subvolume_uuid_if_present(&previous, &restore_root)?;
        let staged = managed_subvolume_uuid_if_present(&stage, &restore_root)?;
        if current.as_deref() == Some(record.staging_uuid.as_str()) {
            if old.as_deref() != Some(record.original_uuid.as_str()) {
                bail!("published restore has no matching original subvolume to roll back")
            }
            let control = LinuxSnapshotContainerControl {
                runtime: target.runtime.clone(),
                container: &target.container,
                expected_runtime_id: None,
            };
            with_container_gracefully_stopped(&control, || {
                fs::rename(&volume_path, &stage).context("stage restored volume for rollback")?;
                fs::rename(&previous, &volume_path).context("restore original app-volume")?;
                sync_directory(container_root.as_path())?;
                sync_directory(restore_root.as_path())?;
                Ok(())
            })?;
        } else if current.as_deref() != Some(record.original_uuid.as_str()) && current.is_some() {
            bail!("app-volume changed during restore recovery; refusing rollback")
        }
        if old.as_deref() == Some(record.original_uuid.as_str()) && volume_path.exists() {
            bail!("original app-volume exists at both live and rollback paths")
        }
        if staged
            .as_deref()
            .is_some_and(|uuid| uuid != record.staging_uuid.as_str())
        {
            bail!("restore staging path no longer matches its durable lease")
        }
        if staged.is_some() {
            delete_managed_subvolume(&stage)?;
        }
        if old.as_deref() == Some(record.original_uuid.as_str()) {
            if !volume_path.exists() {
                fs::rename(&previous, &volume_path).context("recover original app-volume")?;
            } else {
                delete_managed_subvolume(&previous)?;
            }
        }
        ledger.restores.remove(restore_id);
        write_managed_backup_volume_restore_ledger(&ledger)?;
        Ok(false)
    })
}

fn restore_source_identity(target: &ManagedBackupVolumeRestore) -> ManagedBackupVolumeSource {
    ManagedBackupVolumeSource {
        storage_root_id: target.storage_root_id.clone(),
        shared_scope: target.shared_scope.clone(),
        app_id: target.container.clone(),
        volume_id: target.volume.clone(),
        quiesce_runtime: Some(target.runtime.clone()),
    }
}

fn apply_restore_stage_owner(stage: &Path, owner_uid: u32, owner_gid: u32) -> Result<()> {
    let metadata = fs::symlink_metadata(stage).context("inspect restore staging subvolume")?;
    if metadata.file_type().is_symlink() || !metadata.is_dir() {
        bail!("restore staging path is not a real directory")
    }
    ensure_restore_tree_has_no_links_or_special_files(stage)?;
    let owner = format!("{owner_uid}:{owner_gid}");
    let status = system_command("/usr/bin/chown")
        .args(["--recursive", "--no-dereference", "--", &owner])
        .arg(stage)
        .status()
        .context("assign restored files to the existing app-volume owner")?;
    if !status.success() {
        bail!("could not apply the existing app-volume owner to restored data")
    }
    let updated = fs::symlink_metadata(stage)?;
    if updated.uid() != owner_uid || updated.gid() != owner_gid {
        bail!("restored app-volume root owner could not be verified")
    }
    Ok(())
}

fn ensure_restore_tree_has_no_links_or_special_files(path: &Path) -> Result<()> {
    for entry in fs::read_dir(path).context("read staged app-volume restore")? {
        let entry = entry.context("read staged app-volume restore entry")?;
        let child = entry.path();
        let metadata =
            fs::symlink_metadata(&child).context("inspect staged app-volume restore entry")?;
        if metadata.file_type().is_symlink() {
            bail!("staged app-volume restore contains a symbolic link")
        }
        if metadata.is_dir() {
            ensure_restore_tree_has_no_links_or_special_files(&child)?;
        } else if !metadata.is_file() {
            bail!("staged app-volume restore contains a special file")
        }
    }
    Ok(())
}

fn read_managed_backup_volume_restore_ledger() -> Result<ManagedBackupVolumeRestoreLedger> {
    let path = Path::new(MANAGED_BACKUP_VOLUME_RESTORES_FILE);
    let mut file = match OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_NOFOLLOW | libc::O_CLOEXEC)
        .open(path)
    {
        Ok(file) => file,
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => {
            return Ok(ManagedBackupVolumeRestoreLedger {
                version: 1,
                restores: BTreeMap::new(),
            });
        }
        Err(error) => return Err(error).context("read managed backup volume restore ledger"),
    };
    let metadata = file
        .metadata()
        .context("inspect managed backup volume restore ledger")?;
    if !metadata.is_file() || metadata.uid() != 0 || metadata.mode() & 0o077 != 0 {
        bail!("managed backup volume restore ledger has unsafe ownership or permissions")
    }
    if metadata.len() > 1024 * 1024 {
        bail!("managed backup volume restore ledger exceeds its size limit")
    }
    let mut bytes = Vec::with_capacity(metadata.len() as usize);
    file.read_to_end(&mut bytes)
        .context("read managed backup volume restore ledger contents")?;
    let ledger: ManagedBackupVolumeRestoreLedger =
        serde_json::from_slice(&bytes).context("decode managed backup volume restore ledger")?;
    if ledger.version != 1 || ledger.restores.len() > 4096 {
        bail!("managed backup volume restore ledger version or size is invalid")
    }
    for (restore_id, record) in &ledger.restores {
        homekhelper_privileged::validate_managed_backup_snapshot_lease_id(restore_id)?;
        homekhelper_privileged::validate_managed_backup_volume_restore_target(&record.target)?;
        uuid::Uuid::parse_str(&record.staging_uuid).context("restore staging UUID is invalid")?;
        uuid::Uuid::parse_str(&record.original_uuid).context("restore original UUID is invalid")?;
        if record.consumers.len() > 1024
            || (record.target.shared_scope.is_none() && !record.consumers.is_empty())
        {
            bail!("managed backup volume restore consumer inventory is invalid")
        }
        let mut consumer_keys = BTreeSet::new();
        for consumer in &record.consumers {
            if !restore_runtime_id_is_valid(&consumer.container_id)
                || !valid_restore_container_name(&consumer.container_name)
                || (!consumer.was_running
                    && consumer.state != ManagedBackupVolumeRestoreConsumerState::UnchangedStopped)
                || (consumer.was_running
                    && consumer.state == ManagedBackupVolumeRestoreConsumerState::UnchangedStopped)
            {
                bail!("managed backup volume restore consumer identity or state is invalid")
            }
            let runtime = match &consumer.runtime {
                ContainerRuntime::Docker => "docker",
                ContainerRuntime::Podman => "podman",
            };
            if !consumer_keys.insert((runtime, consumer.container_id.as_str())) {
                bail!("managed backup volume restore ledger repeats a consumer identity")
            }
        }
    }
    Ok(ledger)
}

fn write_managed_backup_volume_restore_ledger(
    ledger: &ManagedBackupVolumeRestoreLedger,
) -> Result<()> {
    if ledger.version != 1 || ledger.restores.len() > 4096 {
        bail!("managed backup volume restore ledger version or size is invalid")
    }
    write_root_owned_atomic(
        Path::new(MANAGED_BACKUP_VOLUME_RESTORES_FILE),
        &serde_json::to_vec(ledger)?,
        0o600,
    )
}

#[cfg(target_os = "linux")]
fn grant_backup_restore_write_access(stage: &Path) -> Result<()> {
    let status = system_command("/usr/bin/setfacl")
        .args([
            "-R",
            "-m",
            "u:homekhelper:rwX",
            "-m",
            "d:u:homekhelper:rwX",
            "--",
        ])
        .arg(stage)
        .status()
        .context("grant daemon access to the exact managed restore staging subvolume")?;
    if !status.success() {
        bail!("could not grant daemon access to managed restore staging subvolume")
    }
    Ok(())
}

#[cfg(target_os = "linux")]
fn revoke_backup_restore_write_access(stage: &Path) -> Result<()> {
    let status = system_command("/usr/bin/setfacl")
        .args(["-R", "-b", "--"])
        .arg(stage)
        .status()
        .context("remove temporary daemon ACLs from app-volume restore staging")?;
    if !status.success() {
        bail!("could not remove temporary daemon ACLs from app-volume restore staging")
    }
    Ok(())
}

fn create_managed_backup_snapshot(
    source: &ManagedBackupVolumeSource,
    lease_id: &str,
) -> Result<ManagedBackupSnapshotLease> {
    if source.quiesce_runtime.is_some() {
        return with_container_snapshot_quiescence_lock(|| {
            recover_pending_container_snapshot_quiescence_locked()?;
            create_managed_backup_snapshot_inner(source, lease_id)
        });
    }
    create_managed_backup_snapshot_inner(source, lease_id)
}

fn create_managed_backup_snapshot_inner(
    source: &ManagedBackupVolumeSource,
    lease_id: &str,
) -> Result<ManagedBackupSnapshotLease> {
    homekhelper_privileged::validate_managed_backup_volume_source(source)?;
    homekhelper_privileged::validate_managed_backup_snapshot_lease_id(lease_id)?;
    // A graceful snapshot caller already holds the global quiescence lock. Acquire this workload
    // lock second and keep it through identity inspection, stop, snapshot and restart, matching
    // the global-then-workload order used by crash recovery and container lifecycle requests.
    let _operation_lock = managed_container_operation_lock(&source.app_id)?;
    // A repeated request may be a retry after the first response was lost. Its snapshot is
    // already immutable, so do not stop the workload a second time.
    let existing = with_container_volume_registry_lock(|| {
        if backup_snapshot_lease_is_registered(source, lease_id)? {
            return create_managed_backup_snapshot_locked(source, lease_id).map(Some);
        }
        if source.quiesce_runtime.is_some() {
            // Validate storage before interrupting the workload. The snapshot function repeats
            // these live checks after the stop signal at the mutation boundary.
            validate_managed_backup_snapshot_source(source)?;
        }
        Ok(None)
    })?;
    if let Some(lease) = existing {
        return Ok(lease);
    }
    if let Some(runtime) = source.quiesce_runtime.clone() {
        let runtime_id = container_runtime_full_id(
            binary_for_container_runtime(&runtime),
            &runtime,
            &source.app_id,
        )?;
        let initial_control = LinuxSnapshotContainerControl {
            runtime: runtime.clone(),
            container: &source.app_id,
            expected_runtime_id: Some(&runtime_id),
        };
        if !initial_control.is_running()? {
            return with_container_volume_registry_lock(|| {
                create_managed_backup_snapshot_locked(source, lease_id)
            });
        }
        let record = ContainerSnapshotQuiescenceRecord {
            runtime,
            container: source.app_id.clone(),
            runtime_id: runtime_id.clone(),
        };
        write_container_snapshot_quiescence_record(&record)?;
        let control = LinuxSnapshotContainerControl {
            runtime: initial_control.runtime,
            container: &source.app_id,
            expected_runtime_id: Some(&runtime_id),
        };
        let operation = with_container_gracefully_stopped(&control, || {
            control.verify_identity()?;
            if control.is_running()? {
                bail!("snapshot workload remained running after quiescing")
            }
            with_container_volume_registry_lock(|| {
                create_managed_backup_snapshot_locked(source, lease_id)
            })
        });
        let restored = control
            .verify_identity()
            .and_then(|()| control.is_running());
        match restored {
            Ok(true) => {
                clear_container_snapshot_quiescence_record()?;
                operation
            }
            Ok(false) => Err(operation.err().unwrap_or_else(|| {
                anyhow!("snapshot finished but the original workload remains stopped")
            })
            .context("durable snapshot quiescence record retained for exact-ID recovery")),
            Err(recovery_error) => match operation {
                Err(operation_error) => Err(operation_error.context(format!(
                    "could not verify or restore original snapshot workload {}; durable recovery record retained: {recovery_error:#}",
                    source.app_id
                ))),
                Ok(_) => Err(recovery_error.context(format!(
                    "snapshot completed but could not verify or restore original workload {}; durable recovery record retained",
                    source.app_id
                ))),
            },
        }
    } else {
        with_container_volume_registry_lock(|| {
            create_managed_backup_snapshot_locked(source, lease_id)
        })
    }
}

/// Snapshot the installer's fixed Btrfs state subvolume. Only `data/` or `files/` is made
/// readable by the daemon; database, credentials, and other state remain inaccessible.
fn create_managed_state_backup_snapshot(
    root: ManagedTreeBackupRoot,
    lease_id: &str,
) -> Result<ManagedBackupSnapshotLease> {
    homekhelper_privileged::validate_managed_backup_snapshot_lease_id(lease_id)?;
    with_container_volume_registry_lock(|| {
        let state_root = Path::new(MANAGED_STATE_BACKUP_ROOT);
        validate_managed_state_backup_source(state_root, root)?;
        if !filesystem_is_btrfs(state_root)? {
            bail!("tree-consistent managed data backups require the Btrfs state subvolume")
        }
        ensure_btrfs_subvolume(state_root)?;
        ensure_no_nested_btrfs_subvolumes(state_root)
            .context("tree-consistent state backups cannot omit nested Btrfs subvolumes")?;
        let mountinfo = fs::read_to_string("/proc/self/mountinfo")
            .context("read mount inventory for managed state snapshot")?;
        let canonical_state_root = fs::canonicalize(state_root)?;
        validate_managed_volume_root_mount_layout(
            &canonical_state_root,
            None,
            &parse_mountinfo_mounts(&mountinfo),
        )
        .context("tree-consistent state backups cannot cross nested mounts")?;

        let snapshot_root = Path::new(MANAGED_STATE_BACKUP_SNAPSHOT_ROOT);
        ensure_backup_snapshot_root(snapshot_root)?;
        if btrfs_filesystem_id(state_root)? != btrfs_filesystem_id(snapshot_root)? {
            bail!("managed state snapshot destination is not on the source Btrfs filesystem")
        }
        grant_daemon_traversal_to_privileged_state()?;

        let mut leases = read_managed_state_backup_lease_registry()?;
        let already_registered = if let Some(record) = leases.get(lease_id) {
            if record.root != root {
                bail!("managed state snapshot lease identifier is bound to another root")
            }
            let snapshot = snapshot_root.join(lease_id);
            match fs::symlink_metadata(&snapshot) {
                Ok(_) => {
                    validate_existing_managed_subvolume(&snapshot, snapshot_root)?;
                    // Reconcile interrupted or pre-hardening leases before returning a path to
                    // the daemon. The exported snapshot contains only the selected tree, and its
                    // subvolume root is root-owned so an owner ACL cannot override traversal-only.
                    set_btrfs_readonly(&snapshot, false)?;
                    retain_managed_state_backup_tree(&snapshot, root)?;
                    secure_managed_state_backup_root(&snapshot)?;
                    grant_managed_state_snapshot_read_access(&snapshot, root)?;
                    set_btrfs_readonly(&snapshot, true)?;
                    verify_backup_snapshot_readonly(&snapshot)?;
                    return Ok(ManagedBackupSnapshotLease {
                        lease_id: lease_id.to_owned(),
                        snapshot_path: managed_state_snapshot_source(&snapshot, root),
                    });
                }
                Err(error) if error.kind() == std::io::ErrorKind::NotFound => true,
                Err(error) => return Err(error).context("inspect managed state snapshot retry"),
            }
        } else {
            false
        };

        let snapshot = snapshot_root.join(lease_id);
        if !already_registered && fs::symlink_metadata(&snapshot).is_ok() {
            bail!("managed state snapshot path exists without a matching lease")
        }
        // Persist the intent before creating the snapshot. If the helper is killed after
        // `btrfs subvolume snapshot`, retrying the same lease ID can reconcile it safely.
        if !already_registered {
            leases.insert(
                lease_id.to_owned(),
                ManagedStateBackupLeaseRecord {
                    root,
                    created_at_unix_seconds: current_unix_seconds()?,
                },
            );
            write_managed_state_backup_lease_registry(&leases)?;
        }

        let creation = (|| -> Result<()> {
            run_btrfs([
                "subvolume",
                "snapshot",
                state_root
                    .to_str()
                    .context("managed state subvolume path")?,
                snapshot.to_str().context("managed state snapshot path")?,
            ])?;
            validate_existing_managed_subvolume(&snapshot, snapshot_root)?;
            retain_managed_state_backup_tree(&snapshot, root)?;
            secure_managed_state_backup_root(&snapshot)?;
            grant_managed_state_snapshot_read_access(&snapshot, root)?;
            set_btrfs_readonly(&snapshot, true)?;
            verify_backup_snapshot_readonly(&snapshot)?;
            sync_directory(snapshot_root)
        })();
        if let Err(error) = creation {
            // Retain the intent if cleanup fails; a retry or explicit release can reconcile it.
            if delete_managed_subvolume(&snapshot).is_ok() {
                leases.remove(lease_id);
                let _ = write_managed_state_backup_lease_registry(&leases);
            }
            return Err(error);
        }
        Ok(ManagedBackupSnapshotLease {
            lease_id: lease_id.to_owned(),
            snapshot_path: managed_state_snapshot_source(&snapshot, root),
        })
    })
}

/// Remove unrelated top-level state from the writable Btrfs snapshot before exposing it to the
/// daemon. A traversal-only ACL on the snapshot root alone is not a privacy boundary when that
/// root is owned by the daemon: owner ACL entries take precedence over named-user entries.
fn retain_managed_state_backup_tree(snapshot: &Path, root: ManagedTreeBackupRoot) -> Result<()> {
    let selected_name = match root {
        ManagedTreeBackupRoot::Data => "data",
        ManagedTreeBackupRoot::Files => "files",
    };
    let selected = snapshot.join(selected_name);
    for entry in fs::read_dir(snapshot).context("list writable managed state snapshot")? {
        let entry = entry?;
        if entry.file_name() == selected_name {
            continue;
        }
        let path = entry.path();
        let metadata = fs::symlink_metadata(&path)?;
        if metadata.is_dir() && !metadata.file_type().is_symlink() {
            fs::remove_dir_all(&path).with_context(|| {
                format!(
                    "remove unrelated state subtree from snapshot {}",
                    path.display()
                )
            })?;
        } else {
            fs::remove_file(&path).with_context(|| {
                format!(
                    "remove unrelated state entry from snapshot {}",
                    path.display()
                )
            })?;
        }
    }
    let metadata = fs::symlink_metadata(&selected)
        .context("inspect selected state tree in backup snapshot")?;
    if metadata.file_type().is_symlink() || !metadata.is_dir() {
        bail!("selected managed state backup tree is not a real directory")
    }
    if fs::canonicalize(&selected)?.parent() != Some(fs::canonicalize(snapshot)?.as_path()) {
        bail!("selected managed state backup tree escaped its snapshot")
    }
    Ok(())
}

/// The snapshot root is not itself part of the backup. Make it root-owned and searchable only so
/// the daemon can reach the selected child by its known name without enumerating state entries.
fn secure_managed_state_backup_root(snapshot: &Path) -> Result<()> {
    let metadata = fs::symlink_metadata(snapshot).context("inspect managed state snapshot root")?;
    if metadata.file_type().is_symlink() || !metadata.is_dir() {
        bail!("managed state snapshot root is not a real directory")
    }
    let status = system_command("/usr/bin/chown")
        .args(["root:root", "--"])
        .arg(snapshot)
        .status()
        .context("make managed state snapshot root root-owned")?;
    if !status.success() {
        bail!("could not make managed state snapshot root root-owned")
    }
    fs::set_permissions(snapshot, fs::Permissions::from_mode(0o700))?;
    Ok(())
}

fn release_managed_state_backup_snapshot(lease_id: &str) -> Result<bool> {
    homekhelper_privileged::validate_managed_backup_snapshot_lease_id(lease_id)?;
    with_container_volume_registry_lock(|| {
        let mut leases = read_managed_state_backup_lease_registry()?;
        let Some(_record) = leases.get(lease_id) else {
            return Ok(true);
        };
        let snapshot_root = Path::new(MANAGED_STATE_BACKUP_SNAPSHOT_ROOT);
        validate_backup_snapshot_root(snapshot_root)?;
        let snapshot = snapshot_root.join(lease_id);
        match fs::symlink_metadata(&snapshot) {
            Ok(metadata) => {
                if metadata.file_type().is_symlink() || !metadata.is_dir() {
                    bail!("managed state snapshot is not a real directory")
                }
                let canonical = fs::canonicalize(&snapshot)?;
                if canonical != snapshot || canonical.parent() != Some(snapshot_root) {
                    bail!("managed state snapshot escaped its dedicated root")
                }
                ensure_btrfs_subvolume(&canonical)?;
                delete_managed_subvolume(&canonical)?;
                sync_directory(snapshot_root)?;
            }
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => {}
            Err(error) => return Err(error).context("inspect managed state backup snapshot"),
        }
        leases.remove(lease_id);
        write_managed_state_backup_lease_registry(&leases)?;
        Ok(false)
    })
}

fn managed_state_snapshot_source(snapshot: &Path, root: ManagedTreeBackupRoot) -> PathBuf {
    snapshot.join(match root {
        ManagedTreeBackupRoot::Data => "data",
        ManagedTreeBackupRoot::Files => "files",
    })
}

fn validate_managed_state_backup_source(
    state_root: &Path,
    root: ManagedTreeBackupRoot,
) -> Result<()> {
    let metadata = fs::symlink_metadata(state_root).context("inspect managed state directory")?;
    if metadata.file_type().is_symlink() || !metadata.is_dir() {
        bail!("managed state root is not a real directory")
    }
    let path = state_root.join(match root {
        ManagedTreeBackupRoot::Data => "data",
        ManagedTreeBackupRoot::Files => "files",
    });
    let metadata = fs::symlink_metadata(&path)
        .with_context(|| format!("managed backup source {} is unavailable", path.display()))?;
    if metadata.file_type().is_symlink() || !metadata.is_dir() {
        bail!("managed backup source root is not a real directory")
    }
    let canonical_root = fs::canonicalize(state_root)?;
    if fs::canonicalize(&path)?.parent() != Some(canonical_root.as_path()) {
        bail!("managed backup source root escaped the HomeKhelper state directory")
    }
    Ok(())
}

/// Read the Btrfs filesystem UUID, which is stable across sibling subvolumes. `st_dev` is not
/// suitable here: Linux exposes a different device number for different Btrfs subvolume mounts
/// even when they belong to the same filesystem.
#[cfg(target_os = "linux")]
fn btrfs_filesystem_id(path: &Path) -> Result<uuid::Uuid> {
    #[repr(C)]
    struct BtrfsIoctlFsInfoArgs {
        max_id: u64,
        num_devices: u64,
        fsid: [u8; 16],
        nodesize: u32,
        sectorsize: u32,
        clone_alignment: u32,
        csum_type: u16,
        csum_size: u16,
        flags: u64,
        generation: u64,
        metadata_uuid: [u8; 16],
        reserved: [u8; 944],
    }

    // Linux UAPI: _IOR(BTRFS_IOCTL_MAGIC, 31, struct btrfs_ioctl_fs_info_args).
    // The request encodes the complete 1 KiB structure size, including its reserved padding.
    const BTRFS_IOCTL_FS_INFO: libc::c_ulong = 0x8400_941f;
    const _: () = assert!(std::mem::size_of::<BtrfsIoctlFsInfoArgs>() == 1024);

    let file = fs::File::open(path).with_context(|| {
        format!(
            "open Btrfs path {} to inspect filesystem identity",
            path.display()
        )
    })?;
    let mut info = std::mem::MaybeUninit::<BtrfsIoctlFsInfoArgs>::zeroed();
    // SAFETY: BTRFS_IOC_FS_INFO is the Linux Btrfs read-only ioctl. `file` is an open descriptor
    // for the selected directory, and `info` points to a correctly laid out, writable 1,024-byte
    // UAPI structure. The kernel initializes the structure before this call returns success.
    let result = unsafe { libc::ioctl(file.as_raw_fd(), BTRFS_IOCTL_FS_INFO, info.as_mut_ptr()) };
    if result != 0 {
        return Err(std::io::Error::last_os_error())
            .context("read Btrfs filesystem UUID from filesystem info ioctl");
    }
    // SAFETY: the successful ioctl above initialized the complete UAPI structure.
    let info = unsafe { info.assume_init() };
    let id = uuid::Uuid::from_bytes(info.fsid);
    if id.is_nil() {
        bail!("Btrfs filesystem returned a nil filesystem UUID")
    }
    Ok(id)
}

fn grant_managed_state_snapshot_read_access(
    snapshot: &Path,
    root: ManagedTreeBackupRoot,
) -> Result<()> {
    grant_backup_snapshot_directory_access(snapshot)?;
    let selected = managed_state_snapshot_source(snapshot, root);
    let selected_metadata =
        fs::symlink_metadata(&selected).context("inspect selected managed state snapshot tree")?;
    if selected_metadata.file_type().is_symlink() || !selected_metadata.is_dir() {
        bail!("selected managed state snapshot root is not a real directory")
    }
    let canonical_snapshot = fs::canonicalize(snapshot)?;
    if fs::canonicalize(&selected)?.parent() != Some(canonical_snapshot.as_path()) {
        bail!("selected managed state snapshot escaped its immutable snapshot")
    }
    let status = system_command("/usr/bin/setfacl")
        .args(["-R", "-m", "u:homekhelper:rX", "--"])
        .arg(&selected)
        .status()
        .context("grant daemon read access to selected managed state snapshot tree")?;
    if !status.success() {
        bail!("could not grant daemon read access to managed state snapshot tree")
    }
    Ok(())
}

fn read_managed_state_backup_lease_registry()
-> Result<BTreeMap<String, ManagedStateBackupLeaseRecord>> {
    let path = Path::new(MANAGED_STATE_BACKUP_LEASES_FILE);
    let metadata = match fs::symlink_metadata(path) {
        Ok(metadata) => metadata,
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => return Ok(BTreeMap::new()),
        Err(error) => return Err(error).context("inspect managed state backup lease registry"),
    };
    if metadata.file_type().is_symlink()
        || !metadata.is_file()
        || metadata.uid() != 0
        || metadata.mode() & 0o077 != 0
        || metadata.len() > 64 * 1024
    {
        bail!("managed state backup lease registry is not securely owned")
    }
    let registry: ManagedStateBackupLeaseRegistry = serde_json::from_slice(&fs::read(path)?)?;
    if registry.leases.len() > 4096 {
        bail!("managed state backup lease registry exceeds its entry limit")
    }
    for lease_id in registry.leases.keys() {
        homekhelper_privileged::validate_managed_backup_snapshot_lease_id(lease_id)?;
    }
    Ok(registry.leases)
}

fn write_managed_state_backup_lease_registry(
    leases: &BTreeMap<String, ManagedStateBackupLeaseRecord>,
) -> Result<()> {
    let borrowed = leases
        .iter()
        .map(|(id, lease)| (id.as_str(), lease))
        .collect();
    let bytes = serde_json::to_vec(&ManagedStateBackupLeaseRegistryWrite { leases: borrowed })?;
    if bytes.len() > 64 * 1024 {
        bail!("managed state backup lease registry exceeds its size limit")
    }
    publish_privileged_state(Path::new(MANAGED_STATE_BACKUP_LEASES_FILE), &bytes, true)
}

fn validate_managed_backup_snapshot_source(source: &ManagedBackupVolumeSource) -> Result<()> {
    let root = managed_volume_root(Some(&source.storage_root_id))?;
    if !filesystem_is_btrfs(&root)? {
        bail!("app-volume backup snapshots require a registered Btrfs root")
    }
    if source.storage_root_id == "default" {
        grant_daemon_traversal_to_privileged_state()?;
    }
    let app_root = managed_backup_source_container_root(&root, source)?;
    let volume_path = app_root.join(&source.volume_id);
    validate_existing_managed_subvolume(&volume_path, &app_root)?;
    ensure_no_nested_btrfs_subvolumes(&volume_path)
}

#[derive(Clone, Debug, Deserialize, Serialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
struct ContainerSnapshotQuiescenceRecord {
    runtime: ContainerRuntime,
    container: String,
    runtime_id: String,
}

#[derive(Clone, Debug, PartialEq, Eq)]
enum SnapshotQuiescenceRecoveryAction {
    ClearRecovered,
    StartExactRuntimeId(String),
}

fn snapshot_quiescence_recovery_action(
    record: &ContainerSnapshotQuiescenceRecord,
    observed_runtime_id: Option<&str>,
    is_running: bool,
) -> Result<SnapshotQuiescenceRecoveryAction> {
    let Some(observed_runtime_id) = observed_runtime_id else {
        bail!("recorded snapshot workload is absent or its identity cannot be inspected")
    };
    homekhelper_privileged::validate_expected_container_runtime_id(&record.runtime_id)?;
    homekhelper_privileged::validate_expected_container_runtime_id(observed_runtime_id)?;
    if !record.runtime_id.eq_ignore_ascii_case(observed_runtime_id) {
        bail!("snapshot recovery found a different runtime ID; no workload was started")
    }
    Ok(if is_running {
        SnapshotQuiescenceRecoveryAction::ClearRecovered
    } else {
        SnapshotQuiescenceRecoveryAction::StartExactRuntimeId(
            record.runtime_id.to_ascii_lowercase(),
        )
    })
}

fn validate_container_snapshot_quiescence_record(
    record: &ContainerSnapshotQuiescenceRecord,
) -> Result<()> {
    if !valid_container_component(&record.container) {
        bail!("snapshot quiescence journal has an invalid container identity")
    }
    homekhelper_privileged::validate_expected_container_runtime_id(&record.runtime_id)
}

fn read_container_snapshot_quiescence_record_at(
    path: &Path,
    require_root_owner: bool,
) -> Result<Option<ContainerSnapshotQuiescenceRecord>> {
    let Some(parent) = path.parent() else {
        bail!("snapshot quiescence journal has no parent directory")
    };
    match fs::symlink_metadata(parent) {
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => return Ok(None),
        Err(error) => return Err(error).context("inspect snapshot quiescence state directory"),
        Ok(_) => {}
    }
    let Some(file) = open_checked_state_file(path, require_root_owner)? else {
        return Ok(None);
    };
    let mut bytes = Vec::new();
    file.take(16 * 1024 + 1).read_to_end(&mut bytes)?;
    if bytes.len() > 16 * 1024 {
        bail!("snapshot quiescence journal exceeds its size limit")
    }
    let record: ContainerSnapshotQuiescenceRecord =
        serde_json::from_slice(&bytes).context("snapshot quiescence journal is malformed")?;
    validate_container_snapshot_quiescence_record(&record)?;
    Ok(Some(record))
}

fn write_container_snapshot_quiescence_record_at(
    path: &Path,
    record: &ContainerSnapshotQuiescenceRecord,
    require_root_owner: bool,
) -> Result<()> {
    validate_container_snapshot_quiescence_record(record)?;
    let bytes = serde_json::to_vec(record)?;
    if bytes.len() > 16 * 1024 {
        bail!("snapshot quiescence journal exceeds its size limit")
    }
    publish_privileged_state(path, &bytes, require_root_owner)
}

fn clear_container_snapshot_quiescence_record_at(
    path: &Path,
    require_root_owner: bool,
) -> Result<()> {
    if read_container_snapshot_quiescence_record_at(path, require_root_owner)?.is_none() {
        return Ok(());
    }
    fs::remove_file(path).context("remove completed snapshot quiescence journal")?;
    File::open(
        path.parent()
            .context("snapshot quiescence journal has no parent")?,
    )?
    .sync_all()
    .context("sync snapshot quiescence journal removal")
}

fn with_container_snapshot_quiescence_lock<T>(operation: impl FnOnce() -> Result<T>) -> Result<T> {
    let path = Path::new(CONTAINER_SNAPSHOT_QUIESCENCE_LOCK_FILE);
    let parent = path
        .parent()
        .context("snapshot quiescence lock has no parent directory")?;
    validate_root_owned_registry_parent(parent)?;
    let lock = OpenOptions::new()
        .write(true)
        .create(true)
        .mode(0o600)
        .custom_flags(libc::O_NOFOLLOW | libc::O_CLOEXEC)
        .open(path)
        .context("open snapshot quiescence lock")?;
    let metadata = fs::symlink_metadata(path)?;
    if metadata.file_type().is_symlink()
        || !metadata.is_file()
        || metadata.uid() != 0
        || metadata.mode() & 0o077 != 0
        || metadata.nlink() != 1
    {
        bail!("snapshot quiescence lock has unsafe ownership or permissions")
    }
    // SAFETY: the file remains open for the complete operation, and `flock` does not retain the
    // descriptor after it is explicitly unlocked below.
    if unsafe { libc::flock(lock.as_raw_fd(), libc::LOCK_EX) } != 0 {
        return Err(std::io::Error::last_os_error()).context("lock snapshot quiescence state");
    }
    let result = operation();
    // SAFETY: same live descriptor as the successful lock above.
    if unsafe { libc::flock(lock.as_raw_fd(), libc::LOCK_UN) } != 0 {
        return Err(std::io::Error::last_os_error()).context("unlock snapshot quiescence state");
    }
    result
}

fn recover_pending_container_snapshot_quiescence() -> Result<()> {
    let journal = Path::new(CONTAINER_SNAPSHOT_QUIESCENCE_FILE);
    let Some(parent) = journal.parent() else {
        bail!("snapshot quiescence journal has no parent directory")
    };
    if matches!(
        fs::symlink_metadata(parent),
        Err(ref error) if error.kind() == std::io::ErrorKind::NotFound
    ) {
        return Ok(());
    }
    with_container_snapshot_quiescence_lock(recover_pending_container_snapshot_quiescence_locked)
}

fn recover_pending_container_snapshot_quiescence_locked() -> Result<()> {
    let Some(record) = read_container_snapshot_quiescence_record_at(
        Path::new(CONTAINER_SNAPSHOT_QUIESCENCE_FILE),
        true,
    )?
    else {
        return Ok(());
    };
    let _operation_lock = managed_container_operation_lock(&record.container)?;
    let binary = binary_for_container_runtime(&record.runtime);
    let actual_runtime_id = container_runtime_full_id(binary, &record.runtime, &record.container)?;
    let running = container_runtime_is_running(binary, &record.runtime_id)?;
    match snapshot_quiescence_recovery_action(&record, Some(&actual_runtime_id), running)? {
        SnapshotQuiescenceRecoveryAction::ClearRecovered => {}
        SnapshotQuiescenceRecoveryAction::StartExactRuntimeId(expected_runtime_id) => {
            let control = LinuxSnapshotContainerControl {
                runtime: record.runtime.clone(),
                container: &record.container,
                expected_runtime_id: Some(&expected_runtime_id),
            };
            control.start()?;
            if !control.is_running()? {
                bail!("original snapshot workload did not resume; recovery journal retained")
            }
        }
    }
    clear_container_snapshot_quiescence_record_at(
        Path::new(CONTAINER_SNAPSHOT_QUIESCENCE_FILE),
        true,
    )
    .context("original snapshot workload is restored but its recovery journal remains")
}

fn write_container_snapshot_quiescence_record(
    record: &ContainerSnapshotQuiescenceRecord,
) -> Result<()> {
    write_container_snapshot_quiescence_record_at(
        Path::new(CONTAINER_SNAPSHOT_QUIESCENCE_FILE),
        record,
        true,
    )
}

fn clear_container_snapshot_quiescence_record() -> Result<()> {
    clear_container_snapshot_quiescence_record_at(
        Path::new(CONTAINER_SNAPSHOT_QUIESCENCE_FILE),
        true,
    )
}

trait SnapshotContainerControl {
    /// Verify the logical name still resolves to the exact runtime object being manipulated.
    fn verify_identity(&self) -> Result<()> {
        Ok(())
    }
    fn is_running(&self) -> Result<bool>;
    fn stop_gracefully(&self) -> Result<()>;
    fn last_exit_code(&self) -> Result<i32>;
    fn start(&self) -> Result<()>;
}

struct LinuxSnapshotContainerControl<'a> {
    runtime: ContainerRuntime,
    container: &'a str,
    expected_runtime_id: Option<&'a str>,
}

impl SnapshotContainerControl for LinuxSnapshotContainerControl<'_> {
    fn verify_identity(&self) -> Result<()> {
        if let Some(expected) = self.expected_runtime_id {
            let actual = container_runtime_full_id(
                binary_for_container_runtime(&self.runtime),
                &self.runtime,
                self.container,
            )?;
            verify_container_runtime_identity(expected, &actual)
                .context("snapshot workload identity changed; refusing to affect a replacement")?;
        }
        Ok(())
    }

    fn is_running(&self) -> Result<bool> {
        self.verify_identity()?;
        match self.inspect("{{.State.Running}}")?.as_str() {
            "true" => Ok(true),
            "false" => Ok(false),
            _ => bail!("container runtime returned an invalid running state"),
        }
    }

    fn stop_gracefully(&self) -> Result<()> {
        self.verify_identity()?;
        if let Some(unit) = self.supervisor_unit()? {
            self.validate_supervisor_runtime_id()?;
            if !systemd_container_unit_is_active(&unit)? {
                bail!(
                    "managed container is running while its HomeKhelper supervisor unit is inactive"
                )
            }
            systemd_container_action("stop", &unit)?;
        } else {
            let target = self.expected_runtime_id.unwrap_or(self.container);
            self.verify_identity()?;
            let _ = self.run(&["stop", "--time", "120", target], Duration::from_secs(130))?;
        }
        self.verify_identity()?;
        Ok(())
    }

    fn last_exit_code(&self) -> Result<i32> {
        self.verify_identity()?;
        self.inspect("{{.State.ExitCode}}")?
            .parse()
            .context("container runtime returned an invalid exit code")
    }

    fn start(&self) -> Result<()> {
        self.verify_identity()?;
        if let Some(unit) = self.supervisor_unit()? {
            self.validate_supervisor_runtime_id()?;
            systemd_container_action("start", &unit)?;
        } else {
            let target = self.expected_runtime_id.unwrap_or(self.container);
            let _ = self.run(&["start", target], Duration::from_secs(45))?;
        }
        self.verify_identity()?;
        Ok(())
    }
}

impl LinuxSnapshotContainerControl<'_> {
    fn validate_supervisor_runtime_id(&self) -> Result<()> {
        let Some(expected) = self.expected_runtime_id else {
            return Ok(());
        };
        let unit = container_supervision::unit_name(self.container)?;
        let path = Path::new(CONTAINER_SUPERVISION_UNIT_ROOT).join(&unit);
        let mut store = ContainerSupervisorFileStore;
        let content = container_supervision::FileStore::read(&mut store, &path)?
            .context("HomeKhelper supervisor unit disappeared during app-volume snapshot")?;
        validate_supervised_runtime_content(self.container, &self.runtime, expected, &content)?;
        let output = system_command("/usr/bin/systemctl")
            .args(["show", "--property=ExecStart", "--value", &unit])
            .output()
            .context("inspect loaded HomeKhelper container service command")?;
        if !output.status.success() {
            bail!("could not inspect loaded HomeKhelper container service command")
        }
        let output = std::str::from_utf8(&output.stdout)
            .context("systemd returned a non-UTF-8 container service command")?;
        validate_loaded_container_unit_target(output, &self.runtime, expected)
    }

    fn supervisor_unit(&self) -> Result<Option<String>> {
        let unit = container_supervision::unit_name(self.container)?;
        let output = system_command("/usr/bin/systemctl")
            .args(["show", "--property=LoadState", "--value", &unit])
            .output()
            .context("inspect HomeKhelper container supervisor unit")?;
        if !output.status.success() {
            bail!("could not inspect HomeKhelper container supervisor unit")
        }
        match std::str::from_utf8(&output.stdout)
            .context("systemd returned a non-UTF-8 container unit load state")?
            .trim()
        {
            "loaded" => Ok(Some(unit)),
            "not-found" => Ok(None),
            state => bail!("HomeKhelper container supervisor has unexpected load state {state:?}"),
        }
    }

    fn inspect(&self, format: &str) -> Result<String> {
        self.verify_identity()?;
        let target = self.expected_runtime_id.unwrap_or(self.container);
        self.run(
            &["inspect", "--format", format, target],
            Duration::from_secs(30),
        )
    }

    fn run(&self, arguments: &[&str], timeout: Duration) -> Result<String> {
        let binary = match self.runtime {
            ContainerRuntime::Docker => "/usr/bin/docker",
            ContainerRuntime::Podman => "/usr/bin/podman",
        };
        let mut child = system_command(binary)
            .args(arguments)
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()
            .context("start container snapshot lifecycle command")?;
        let stdout = child
            .stdout
            .take()
            .context("container snapshot command stdout was not captured")?;
        let stderr = child
            .stderr
            .take()
            .context("container snapshot command stderr was not captured")?;
        let stdout_capture = std::thread::spawn(move || drain_bounded(stdout, 4096));
        let stderr_capture = std::thread::spawn(move || drain_bounded(stderr, 1024));
        let deadline = std::time::Instant::now() + timeout;
        let status = loop {
            if let Some(status) = child
                .try_wait()
                .context("wait for container snapshot lifecycle command")?
            {
                break status;
            }
            if std::time::Instant::now() >= deadline {
                let _ = child.kill();
                let _ = child.wait();
                let _ = join_capture(stdout_capture, "container snapshot command stdout");
                let _ = join_capture(stderr_capture, "container snapshot command stderr");
                bail!("container snapshot lifecycle command timed out")
            }
            std::thread::sleep(Duration::from_millis(50));
        };
        let stdout = join_capture(stdout_capture, "container snapshot command stdout")?;
        let stderr = join_capture(stderr_capture, "container snapshot command stderr")?;
        if stdout.exceeded || stderr.exceeded {
            bail!("container snapshot lifecycle command output exceeded its limit")
        }
        if !status.success() {
            let detail = String::from_utf8_lossy(&stderr.bytes);
            let detail = detail.trim();
            if detail.is_empty() {
                bail!("container snapshot lifecycle command failed")
            }
            bail!("container snapshot lifecycle command failed: {detail}")
        }
        let output = String::from_utf8(stdout.bytes)
            .context("container snapshot command output is not UTF-8")?;
        Ok(output.trim().to_owned())
    }
}

/// Stop a runtime workload before creating a Btrfs snapshot, then restore its previous running
/// state regardless of snapshot success. A force-killed workload is rejected: returning a
/// crash-consistent snapshot under the app-consistent source form would be misleading.
fn with_container_gracefully_stopped<T>(
    control: &impl SnapshotContainerControl,
    snapshot: impl FnOnce() -> Result<T>,
) -> Result<T> {
    if !control.is_running()? {
        return snapshot();
    }

    if let Err(stop_error) = control.stop_gracefully() {
        return restore_container_after_snapshot_error(control, stop_error);
    }
    let stopped = match control.is_running() {
        Ok(running) => !running,
        Err(error) => {
            return restore_container_after_snapshot_error(
                control,
                error.context("verify workload state after graceful stop"),
            );
        }
    };
    if !stopped {
        return Err(anyhow::anyhow!(
            "container remained running after its graceful stop request"
        ));
    }
    let exit_code = match control.last_exit_code() {
        Ok(exit_code) => exit_code,
        Err(error) => {
            return restore_container_after_snapshot_error(
                control,
                error.context("verify the graceful workload exit code"),
            );
        }
    };
    if exit_code == 137 {
        return restore_container_after_snapshot_error(
            control,
            anyhow::anyhow!("container required a force kill; refusing a graceful-stop snapshot"),
        );
    }

    let snapshot_result = snapshot().and_then(|value| {
        if control.is_running()? {
            bail!("container restarted while its app-consistent snapshot was being created")
        }
        Ok(value)
    });
    let restart_result = restart_container_if_stopped(control);
    match (snapshot_result, restart_result) {
        (Ok(value), Ok(())) => Ok(value),
        (Err(snapshot_error), Ok(())) => Err(snapshot_error),
        (Ok(_), Err(restart_error)) => Err(restart_error)
            .context("snapshot was created but workload restart failed; lease cleanup is required"),
        (Err(snapshot_error), Err(restart_error)) => Err(snapshot_error).context(format!(
            "workload restart also failed and must be repaired: {restart_error:#}"
        )),
    }
}

fn restore_container_after_snapshot_error<T>(
    control: &impl SnapshotContainerControl,
    primary: anyhow::Error,
) -> Result<T> {
    match control.is_running() {
        Ok(true) => Err(primary),
        Ok(false) => match restart_container_if_stopped(control) {
            Ok(()) => Err(primary),
            Err(restart) => Err(primary).context(format!(
                "workload restart also failed and must be repaired: {restart:#}"
            )),
        },
        Err(state_error) => Err(primary).context(format!(
            "cannot determine workload state after stop failure; inspect it manually: {state_error:#}"
        )),
    }
}

fn restart_container_if_stopped(control: &impl SnapshotContainerControl) -> Result<()> {
    if !control.is_running()? {
        control.start()?;
    }
    if control.is_running()? {
        Ok(())
    } else {
        bail!("container did not return to its prior running state")
    }
}

fn backup_snapshot_lease_is_registered(
    source: &ManagedBackupVolumeSource,
    lease_id: &str,
) -> Result<bool> {
    let leases = read_backup_snapshot_lease_registry()?;
    match leases.get(lease_id) {
        Some(existing) if existing.source == *source => Ok(true),
        Some(_) => bail!("backup snapshot lease identifier is already bound to another source"),
        None => Ok(false),
    }
}

fn create_managed_backup_snapshot_locked(
    source: &ManagedBackupVolumeSource,
    lease_id: &str,
) -> Result<ManagedBackupSnapshotLease> {
    let root = managed_volume_root(Some(&source.storage_root_id))?;
    if !filesystem_is_btrfs(&root)? {
        bail!("app-volume backup snapshots require a registered Btrfs root")
    }
    let app_root = managed_backup_source_container_root(&root, source)?;
    let volume_path = app_root.join(&source.volume_id);
    validate_existing_managed_subvolume(&volume_path, &app_root)?;
    ensure_no_nested_btrfs_subvolumes(&volume_path)?;

    let snapshot_root = managed_backup_snapshot_root(&source.storage_root_id, &root)?;
    ensure_backup_snapshot_root(&snapshot_root)?;
    let snapshot_path = snapshot_root.join(lease_id);
    let mut leases = read_backup_snapshot_lease_registry()?;
    if let Some(existing) = leases.get(lease_id) {
        if existing.source != *source {
            bail!("backup snapshot lease identifier is already bound to another source")
        }
        validate_backup_snapshot_root(&snapshot_root)?;
        validate_existing_managed_subvolume(&snapshot_path, &snapshot_root)?;
        verify_backup_snapshot_readonly(&snapshot_path)?;
        return Ok(ManagedBackupSnapshotLease {
            lease_id: lease_id.to_owned(),
            snapshot_path,
        });
    }
    if fs::symlink_metadata(&snapshot_path).is_ok() {
        bail!("backup snapshot path exists without a matching registered lease")
    }
    let record = BackupSnapshotLeaseRecord {
        source: source.clone(),
        created_at_unix_seconds: current_unix_seconds()?,
    };
    run_btrfs([
        "subvolume",
        "snapshot",
        volume_path.to_str().context("managed app-volume path")?,
        snapshot_path
            .to_str()
            .context("managed backup snapshot path")?,
    ])?;

    let finalize = (|| -> Result<()> {
        validate_existing_managed_subvolume(&snapshot_path, &snapshot_root)?;
        grant_backup_snapshot_read_access(&snapshot_path, &snapshot_root)?;
        set_btrfs_readonly(&snapshot_path, true)?;
        verify_backup_snapshot_readonly(&snapshot_path)?;
        leases.insert(lease_id.to_owned(), record);
        write_backup_snapshot_lease_registry(&leases)?;
        Ok(())
    })();
    if let Err(error) = finalize {
        let cleanup = delete_managed_subvolume(&snapshot_path);
        return match cleanup {
            Ok(()) => Err(error),
            Err(cleanup) => Err(error).context(format!(
                "backup snapshot creation failed and temporary snapshot {} needs cleanup: {cleanup:#}",
                snapshot_path.display()
            )),
        };
    }
    Ok(ManagedBackupSnapshotLease {
        lease_id: lease_id.to_owned(),
        snapshot_path,
    })
}

fn release_managed_backup_snapshot(lease_id: &str) -> Result<bool> {
    homekhelper_privileged::validate_managed_backup_snapshot_lease_id(lease_id)?;
    with_container_volume_registry_lock(|| release_managed_backup_snapshot_locked(lease_id))
}

fn release_managed_backup_snapshot_locked(lease_id: &str) -> Result<bool> {
    let mut leases = read_backup_snapshot_lease_registry()?;
    let Some(record) = leases.get(lease_id).cloned() else {
        return Ok(true);
    };
    let root = managed_volume_root(Some(&record.source.storage_root_id))?;
    if !filesystem_is_btrfs(&root)? {
        bail!("backup snapshot root is no longer a registered Btrfs filesystem")
    }
    let snapshot_root = managed_backup_snapshot_root(&record.source.storage_root_id, &root)?;
    validate_backup_snapshot_root(&snapshot_root)?;
    let snapshot_path = snapshot_root.join(lease_id);
    match fs::symlink_metadata(&snapshot_path) {
        Ok(metadata) => {
            if metadata.file_type().is_symlink() || !metadata.is_dir() {
                bail!("leased backup snapshot is not a real directory")
            }
            let canonical = fs::canonicalize(&snapshot_path)?;
            if canonical != snapshot_path || canonical.parent() != Some(snapshot_root.as_path()) {
                bail!("leased backup snapshot escaped its dedicated root")
            }
            ensure_btrfs_subvolume(&canonical)?;
            verify_backup_snapshot_readonly(&canonical)?;
            delete_managed_subvolume(&canonical)?;
        }
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => {}
        Err(error) => return Err(error).context("inspect leased backup snapshot"),
    }
    leases.remove(lease_id);
    write_backup_snapshot_lease_registry(&leases)?;
    Ok(false)
}

/// Return lease identifiers and app-volume identities only. Host paths remain helper-owned.
fn list_managed_backup_snapshots() -> Result<Vec<ManagedBackupSnapshotLeaseSummary>> {
    with_container_volume_registry_lock(|| {
        let leases = read_backup_snapshot_lease_registry()?;
        Ok(leases
            .into_iter()
            .map(|(lease_id, record)| ManagedBackupSnapshotLeaseSummary {
                lease_id,
                source: record.source,
                created_at_unix_seconds: record.created_at_unix_seconds,
            })
            .collect())
    })
}

fn list_untracked_managed_backup_snapshots() -> Result<Vec<ManagedBackupSnapshotOrphanSummary>> {
    use std::os::unix::fs::MetadataExt;

    with_container_volume_registry_lock(|| {
        let leases = read_backup_snapshot_lease_registry()?;
        let root_ids = configured_managed_volume_roots()?.into_keys();
        let mut snapshots = Vec::new();
        let mut entries_examined = 0;
        for root_id in root_ids {
            let root = managed_volume_root(Some(&root_id)).with_context(|| {
                format!(
                    "inspect registered managed root {root_id} while listing untracked backup snapshots"
                )
            })?;
            if !filesystem_is_btrfs(&root).with_context(|| {
                format!(
                    "inspect filesystem for registered root {root_id} while listing untracked backup snapshots"
                )
            })? {
                continue;
            }
            let snapshot_root = managed_backup_snapshot_root(&root_id, &root)?;
            match fs::symlink_metadata(&snapshot_root) {
                Err(error) if error.kind() == std::io::ErrorKind::NotFound => continue,
                Err(error) => return Err(error).context("inspect managed backup snapshot root"),
                Ok(_) => validate_backup_snapshot_root(&snapshot_root).with_context(|| {
                    format!("validate backup snapshot directory for registered root {root_id}")
                })?,
            }
            for entry in fs::read_dir(&snapshot_root)
                .with_context(|| format!("list backup snapshots for registered root {root_id}"))?
            {
                entries_examined += 1;
                if entries_examined > MAX_UNTRACKED_BACKUP_SNAPSHOT_ENTRIES {
                    bail!("untracked managed backup snapshot inventory exceeds its scan limit")
                }
                let entry = entry?;
                let Some(lease_id) = entry.file_name().to_str().map(str::to_owned) else {
                    continue;
                };
                if homekhelper_privileged::validate_managed_backup_snapshot_lease_id(&lease_id)
                    .is_err()
                    || leases.contains_key(&lease_id)
                {
                    continue;
                }
                let snapshot_path = entry.path();
                let metadata = fs::symlink_metadata(&snapshot_path)?;
                if metadata.file_type().is_symlink() || !metadata.is_dir() {
                    bail!("untracked backup snapshot entry is not a real directory")
                }
                let canonical = fs::canonicalize(&snapshot_path)?;
                if canonical != snapshot_path || canonical.parent() != Some(snapshot_root.as_path())
                {
                    bail!("untracked backup snapshot escaped its dedicated root")
                }
                ensure_btrfs_subvolume(&canonical)?;
                ensure_no_nested_btrfs_subvolumes(&canonical)?;
                verify_backup_snapshot_readonly(&canonical)?;
                let changed_at_unix_seconds = u64::try_from(metadata.ctime())
                    .context("untracked backup snapshot has an invalid change time")?;
                snapshots.push(ManagedBackupSnapshotOrphanSummary {
                    lease_id,
                    storage_root_id: root_id.clone(),
                    changed_at_unix_seconds,
                });
                if snapshots.len() > MAX_UNTRACKED_BACKUP_SNAPSHOT_ENTRIES {
                    bail!("untracked managed backup snapshot inventory exceeds its limit")
                }
            }
        }
        snapshots.sort_by(|left, right| {
            left.storage_root_id
                .cmp(&right.storage_root_id)
                .then_with(|| left.lease_id.cmp(&right.lease_id))
        });
        Ok(snapshots)
    })
}

/// Cleanup is deliberately separate from normal backup release. An operator must attest that
/// the backup job is no longer active, and the helper independently refuses leases younger than
/// one day to reduce the chance of racing a slow backup.
fn cleanup_managed_backup_snapshot(cleanup: &ManagedBackupSnapshotCleanup) -> Result<bool> {
    homekhelper_privileged::validate_managed_backup_snapshot_cleanup(cleanup)?;
    with_container_volume_registry_lock(|| {
        let leases = read_backup_snapshot_lease_registry()?;
        let Some(record) = leases.get(&cleanup.lease_id) else {
            let Some(root_id) = cleanup.storage_root_id.as_deref() else {
                // Preserve the original idempotent release behavior for callers that do not
                // explicitly identify a root while recovering an interrupted snapshot create.
                return Ok(true);
            };
            return cleanup_untracked_backup_snapshot(root_id, &cleanup.lease_id);
        };
        if cleanup
            .storage_root_id
            .as_deref()
            .is_some_and(|root_id| root_id != record.source.storage_root_id)
        {
            bail!("backup snapshot lease belongs to a different storage root")
        }
        if !backup_snapshot_cleanup_age_allowed(
            record.created_at_unix_seconds,
            current_unix_seconds()?,
        ) {
            bail!("backup snapshot lease is less than 24 hours old and cannot be recovered yet")
        }
        release_managed_backup_snapshot_locked(&cleanup.lease_id)
    })
}

/// Recover a Btrfs snapshot created immediately before a crash prevented its lease record from
/// being committed. The administrator must provide both its canonical lease UUID and root ID;
/// the helper accepts only an old, read-only subvolume at that exact reserved path.
fn cleanup_untracked_backup_snapshot(root_id: &str, lease_id: &str) -> Result<bool> {
    use std::os::unix::fs::MetadataExt;

    let root = managed_volume_root(Some(root_id))?;
    if !filesystem_is_btrfs(&root)? {
        bail!("untracked backup snapshot recovery requires a registered Btrfs root")
    }
    let snapshot_root = managed_backup_snapshot_root(root_id, &root)?;
    let snapshot_path = snapshot_root.join(lease_id);
    match fs::symlink_metadata(&snapshot_path) {
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => return Ok(true),
        Err(error) => return Err(error).context("inspect untracked backup snapshot"),
        Ok(metadata) if metadata.file_type().is_symlink() || !metadata.is_dir() => {
            bail!("untracked backup snapshot is not a real directory")
        }
        Ok(_) => {}
    }
    validate_backup_snapshot_root(&snapshot_root)?;
    let canonical = fs::canonicalize(&snapshot_path)?;
    if canonical != snapshot_path || canonical.parent() != Some(snapshot_root.as_path()) {
        bail!("untracked backup snapshot escaped its dedicated root")
    }
    ensure_btrfs_subvolume(&canonical)?;
    ensure_no_nested_btrfs_subvolumes(&canonical)?;
    verify_backup_snapshot_readonly(&canonical)?;
    let metadata = fs::symlink_metadata(&canonical)?;
    if !backup_snapshot_orphan_cleanup_age_allowed(metadata.ctime(), current_unix_seconds()?) {
        bail!("untracked backup snapshot is less than 24 hours old and cannot be recovered yet")
    }
    delete_managed_subvolume(&canonical)?;
    sync_directory(&snapshot_root)?;
    Ok(false)
}

/// Keep snapshot subvolumes on the same Btrfs filesystem as their source. The default managed
/// root is itself a mountpoint, so its parent lives on the host filesystem; registered roots keep
/// the internal snapshot directory beside their `.homekhelper/containers` tree.
fn managed_backup_snapshot_root(root_id: &str, root: &Path) -> Result<PathBuf> {
    if root_id == "default" {
        Ok(root.join(".homekhelper-backup-snapshots"))
    } else {
        Ok(root
            .parent()
            .context("managed app-volume root has no snapshot parent")?
            .join("backup-snapshots"))
    }
}

fn backup_snapshot_parent_needs_privileged_state_traversal(parent: &Path) -> bool {
    parent == Path::new(DEFAULT_CONTAINER_VOLUME_ROOT)
}

#[cfg(test)]
#[test]
fn backup_snapshot_root_stays_on_the_btrfs_volume() {
    let default_root = Path::new("/mnt/homekhelper/containers");
    assert_eq!(
        managed_backup_snapshot_root("default", default_root).unwrap(),
        default_root.join(".homekhelper-backup-snapshots")
    );

    let registered_root = Path::new("/mnt/archive/.homekhelper/containers");
    assert_eq!(
        managed_backup_snapshot_root("archive", registered_root).unwrap(),
        Path::new("/mnt/archive/.homekhelper/backup-snapshots")
    );
}

#[cfg(test)]
#[test]
fn backup_snapshot_traversal_is_limited_to_the_default_container_root() {
    assert!(backup_snapshot_parent_needs_privileged_state_traversal(
        Path::new(DEFAULT_CONTAINER_VOLUME_ROOT)
    ));
    assert!(!backup_snapshot_parent_needs_privileged_state_traversal(
        Path::new("/mnt/archive/.homekhelper/containers")
    ));
}

#[cfg(test)]
#[test]
fn managed_state_snapshot_selector_never_accepts_a_caller_path() {
    let snapshot = Path::new(
        "/var/lib/homekhelper-privileged/state-backup-snapshots/123e4567-e89b-42d3-a456-426614174000",
    );
    assert_eq!(
        managed_state_snapshot_source(snapshot, ManagedTreeBackupRoot::Data),
        snapshot.join("data")
    );
    assert_eq!(
        managed_state_snapshot_source(snapshot, ManagedTreeBackupRoot::Files),
        snapshot.join("files")
    );
    let encoded = serde_json::to_string(&ManagedTreeBackupRoot::Files).unwrap();
    assert_eq!(encoded, "\"files\"");
    assert!(serde_json::from_str::<ManagedTreeBackupRoot>("\"/etc\"").is_err());
}

#[cfg(test)]
#[test]
fn managed_state_snapshot_source_rejects_symlinked_roots() {
    let temp = std::env::temp_dir().join(format!(
        "homekhelper-state-snapshot-source-{}-{}",
        std::process::id(),
        SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_nanos()
    ));
    let state = temp.join("state");
    let outside = temp.join("outside");
    fs::create_dir_all(state.join("data")).unwrap();
    fs::create_dir_all(&outside).unwrap();
    validate_managed_state_backup_source(&state, ManagedTreeBackupRoot::Data).unwrap();
    fs::remove_dir(state.join("data")).unwrap();
    std::os::unix::fs::symlink(&outside, state.join("data")).unwrap();
    assert!(validate_managed_state_backup_source(&state, ManagedTreeBackupRoot::Data).is_err());
    fs::remove_dir_all(temp).unwrap();
}

fn backup_snapshot_cleanup_age_allowed(created_at: u64, now: u64) -> bool {
    now.saturating_sub(created_at) >= 24 * 60 * 60
}

fn backup_snapshot_orphan_cleanup_age_allowed(changed_at: i64, now: u64) -> bool {
    u64::try_from(changed_at)
        .is_ok_and(|changed_at| backup_snapshot_cleanup_age_allowed(changed_at, now))
}

fn current_unix_seconds() -> Result<u64> {
    Ok(SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .context("system clock is before the Unix epoch")?
        .as_secs())
}

fn ensure_backup_snapshot_root(path: &Path) -> Result<()> {
    let parent = path
        .parent()
        .context("backup snapshot root has no parent")?;
    let parent_metadata = fs::symlink_metadata(parent)?;
    if parent_metadata.file_type().is_symlink() || !parent_metadata.is_dir() {
        bail!("backup snapshot parent is not a real directory")
    }
    match fs::symlink_metadata(path) {
        Ok(_) => validate_backup_snapshot_root(path)?,
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => {
            let mut builder = fs::DirBuilder::new();
            builder.mode(0o700);
            builder.create(path)?;
        }
        Err(error) => return Err(error).context("inspect backup snapshot root"),
    }
    // The default volume root is nested below the private privileged-state directory. Grant
    // only execute permission on that ancestor so the daemon can reach a leased snapshot without
    // listing or reading helper state. Registered storage roots use their own provider ACLs.
    if backup_snapshot_parent_needs_privileged_state_traversal(parent) {
        grant_daemon_traversal_to_privileged_state()?;
    }
    // Reconcile these ACLs on existing roots too: upgrades may encounter a snapshot root created
    // by an older helper that granted access only during initial creation.
    grant_backup_snapshot_parent_traverse(parent)?;
    grant_backup_snapshot_directory_access(path)
}

fn validate_backup_snapshot_root(path: &Path) -> Result<()> {
    let parent = path
        .parent()
        .context("backup snapshot root has no parent")?;
    let parent_metadata = fs::symlink_metadata(parent)?;
    let metadata = fs::symlink_metadata(path)?;
    if parent_metadata.file_type().is_symlink()
        || !parent_metadata.is_dir()
        || metadata.file_type().is_symlink()
        || !metadata.is_dir()
        || metadata.uid() != 0
        || metadata.mode() & 0o022 != 0
    {
        bail!("backup snapshot root is not securely owned")
    }
    Ok(())
}

fn grant_backup_snapshot_parent_traverse(path: &Path) -> Result<()> {
    let status = system_command("/usr/bin/setfacl")
        .args(["-m", "u:homekhelper:--x", "--"])
        .arg(path)
        .status()
        .context("grant daemon traversal to managed backup snapshot parent")?;
    if !status.success() {
        bail!("could not grant daemon traversal to managed backup snapshot parent")
    }
    Ok(())
}

fn grant_backup_snapshot_directory_access(path: &Path) -> Result<()> {
    let status = system_command("/usr/bin/setfacl")
        .args(["-m", "u:homekhelper:--x", "--"])
        .arg(path)
        .status()
        .context("grant daemon access to managed backup snapshot root")?;
    if !status.success() {
        bail!("could not grant daemon access to managed backup snapshot root")
    }
    Ok(())
}

fn grant_backup_snapshot_read_access(snapshot: &Path, root: &Path) -> Result<()> {
    // The dedicated lease root grants traversal only, so the daemon cannot enumerate other
    // leases. The exact snapshot tree gets read/traverse ACLs and disappears on release. The
    // managed `containers` directory remains inaccessible to the daemon.
    let parent = root
        .parent()
        .context("backup snapshot root has no parent")?;
    grant_backup_snapshot_parent_traverse(parent)?;
    let status = system_command("/usr/bin/setfacl")
        .args(["-R", "-m", "u:homekhelper:rX", "--"])
        .arg(snapshot)
        .status()
        .context("grant daemon read access to the leased backup snapshot")?;
    if !status.success() {
        bail!("could not grant daemon read access to the leased backup snapshot")
    }
    Ok(())
}

fn verify_backup_snapshot_readonly(path: &Path) -> Result<()> {
    if !backup_snapshot_is_readonly(path)? {
        bail!("managed backup snapshot is not verified read-only")
    }
    Ok(())
}

fn backup_snapshot_is_readonly(path: &Path) -> Result<bool> {
    let output = system_command("/usr/bin/btrfs")
        .args(["property", "get"])
        .arg(path)
        .arg("ro")
        .output()
        .context("inspect leased Btrfs backup snapshot read-only state")?;
    if !output.status.success() {
        bail!("managed backup snapshot read-only state could not be queried")
    }
    let output =
        std::str::from_utf8(&output.stdout).context("Btrfs read-only state is not UTF-8")?;
    match output
        .lines()
        .map(str::trim)
        .filter(|line| !line.is_empty())
        .collect::<Vec<_>>()
        .as_slice()
    {
        ["ro=true"] => Ok(true),
        ["ro=false"] => Ok(false),
        _ => bail!("managed backup snapshot read-only state is invalid"),
    }
}

fn read_backup_snapshot_lease_registry() -> Result<BTreeMap<String, BackupSnapshotLeaseRecord>> {
    let path = Path::new(BACKUP_SNAPSHOT_LEASES_FILE);
    let metadata = match fs::symlink_metadata(path) {
        Ok(metadata) => metadata,
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => return Ok(BTreeMap::new()),
        Err(error) => return Err(error).context("inspect backup snapshot lease registry"),
    };
    if metadata.file_type().is_symlink()
        || !metadata.is_file()
        || metadata.uid() != 0
        || metadata.mode() & 0o077 != 0
        || metadata.len() > 64 * 1024
    {
        bail!("backup snapshot lease registry is not securely owned")
    }
    let contents = fs::read(path).context("read backup snapshot lease registry")?;
    let registry: BackupSnapshotLeaseRegistry =
        serde_json::from_slice(&contents).context("parse backup snapshot lease registry")?;
    if registry.leases.len() > 4096 {
        bail!("backup snapshot lease registry exceeds its entry limit")
    }
    for (lease_id, record) in &registry.leases {
        homekhelper_privileged::validate_managed_backup_snapshot_lease_id(lease_id)?;
        homekhelper_privileged::validate_managed_backup_volume_source(&record.source)?;
    }
    Ok(registry.leases)
}

fn write_backup_snapshot_lease_registry(
    leases: &BTreeMap<String, BackupSnapshotLeaseRecord>,
) -> Result<()> {
    let destination = Path::new(BACKUP_SNAPSHOT_LEASES_FILE);
    let parent = destination
        .parent()
        .context("backup snapshot lease registry has no parent")?;
    validate_root_owned_registry_parent(parent)?;
    if let Ok(metadata) = fs::symlink_metadata(destination)
        && (metadata.file_type().is_symlink()
            || !metadata.is_file()
            || metadata.uid() != 0
            || metadata.mode() & 0o077 != 0)
    {
        bail!("backup snapshot lease registry is not securely owned")
    }
    let borrowed = leases
        .iter()
        .map(|(id, record)| (id.as_str(), record))
        .collect();
    let bytes = serde_json::to_vec(&BackupSnapshotLeaseRegistryWrite { leases: borrowed })?;
    if bytes.len() > 64 * 1024 {
        bail!("backup snapshot lease registry exceeds its size limit")
    }
    let temporary = parent.join(format!(
        ".backup-snapshot-leases-{}.tmp",
        uuid::Uuid::new_v4()
    ));
    let mut file = OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(0o600)
        .custom_flags(libc::O_NOFOLLOW)
        .open(&temporary)
        .context("create temporary backup snapshot lease registry")?;
    let result = (|| -> Result<()> {
        file.write_all(&bytes)?;
        file.sync_all()?;
        fs::rename(&temporary, destination)?;
        sync_directory(parent)?;
        Ok(())
    })();
    if result.is_err() {
        let _ = fs::remove_file(&temporary);
    }
    result
}

fn interrupted_copy_subvolumes(
    root: &Path,
    container: &str,
    shared_scope: Option<&str>,
) -> Result<Vec<PathBuf>> {
    let container_path = match shared_scope {
        Some(scope) if scope == container && valid_container_component(scope) => {
            root.join(".homekhelper-shared").join(scope)
        }
        Some(_) => bail!("managed shared-volume recovery scope is invalid"),
        None => root.join(container),
    };
    let metadata = match fs::symlink_metadata(&container_path) {
        Ok(metadata) => metadata,
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => return Ok(Vec::new()),
        Err(error) => return Err(error).context("inspect container root during copy recovery"),
    };
    if metadata.file_type().is_symlink() || !metadata.is_dir() {
        bail!("managed container root is not a real directory")
    }
    let container_path = fs::canonicalize(container_path)?;
    let expected_parent = if shared_scope.is_some() {
        fs::canonicalize(root.join(".homekhelper-shared"))?
    } else {
        root.to_path_buf()
    };
    if container_path.parent() != Some(expected_parent.as_path()) {
        bail!("managed container root escaped its storage boundary")
    }

    let mut stale = Vec::new();
    for entry in fs::read_dir(&container_path)? {
        let entry = entry?;
        let Some(name) = entry.file_name().to_str().map(str::to_owned) else {
            continue;
        };
        let Some(suffix) = name.strip_prefix("homekhelper-copy-") else {
            continue;
        };
        let Ok(parsed) = uuid::Uuid::parse_str(suffix) else {
            continue;
        };
        if parsed.to_string() != suffix {
            continue;
        }
        let path = entry.path();
        let metadata = fs::symlink_metadata(&path)?;
        if metadata.file_type().is_symlink() || !metadata.is_dir() {
            bail!("interrupted managed-volume copy is not a real subvolume")
        }
        let canonical = fs::canonicalize(&path)?;
        if canonical.parent() != Some(container_path.as_path()) {
            bail!("interrupted managed-volume copy escaped its storage boundary")
        }
        ensure_btrfs_subvolume(&canonical)?;
        stale.push(canonical);
    }
    Ok(stale)
}

fn with_copy_cleanup(
    error: anyhow::Error,
    source_snapshot: &Path,
    received_snapshot: &Path,
    newly_created_container_root: Option<(&Path, &Path)>,
    container_root_is_btrfs: bool,
) -> anyhow::Error {
    with_copy_cleanup_using(
        error,
        source_snapshot,
        received_snapshot,
        newly_created_container_root,
        container_root_is_btrfs,
        delete_managed_subvolume,
    )
}

fn with_copy_cleanup_using(
    error: anyhow::Error,
    source_snapshot: &Path,
    received_snapshot: &Path,
    newly_created_container_root: Option<(&Path, &Path)>,
    container_root_is_btrfs: bool,
    mut delete_subvolume: impl FnMut(&Path) -> Result<()>,
) -> anyhow::Error {
    let mut cleanup_errors = Vec::new();
    for path in [source_snapshot, received_snapshot] {
        if let Err(cleanup_error) = delete_subvolume(path) {
            cleanup_errors.push(format!("{}: {cleanup_error}", path.display()));
        }
    }
    if cleanup_errors.is_empty()
        && let Some((container_root, storage_root)) = newly_created_container_root
        && let Err(cleanup_error) = remove_empty_managed_container_root_for_filesystem(
            container_root,
            storage_root,
            container_root_is_btrfs,
        )
    {
        cleanup_errors.push(format!("{}: {cleanup_error}", container_root.display()));
    }
    if cleanup_errors.is_empty() {
        error
    } else {
        error.context(format!(
            "temporary Btrfs migration state needs recovery: {}",
            cleanup_errors.join("; ")
        ))
    }
}

#[cfg(test)]
fn rollback_failed_copy_publication(
    sync_error: anyhow::Error,
    published_target: &Path,
    source_snapshot: &Path,
    received_snapshot: &Path,
    newly_created_container_root: Option<(&Path, &Path)>,
    container_root_is_btrfs: bool,
    delete_subvolume: impl FnMut(&Path) -> Result<()>,
) -> anyhow::Error {
    match fs::rename(published_target, received_snapshot) {
        Ok(()) => with_copy_cleanup_using(
            sync_error.context("sync published managed volume directory"),
            source_snapshot,
            received_snapshot,
            newly_created_container_root,
            container_root_is_btrfs,
            delete_subvolume,
        ),
        Err(rollback_error) => anyhow::anyhow!(
            "managed volume was published at {} but could not be synced or staged for cleanup (sync: {sync_error}; rollback: {rollback_error}); the original source remains intact",
            published_target.display()
        ),
    }
}

fn managed_container_root(root: &Path, container: &str, create: bool) -> Result<PathBuf> {
    let path = root.join(container);
    match fs::symlink_metadata(&path) {
        Ok(metadata) if metadata.file_type().is_symlink() || !metadata.is_dir() => {
            bail!("managed container root is not a real directory")
        }
        Ok(_) => {}
        Err(error) if error.kind() == std::io::ErrorKind::NotFound && create => {
            run_btrfs([
                "subvolume",
                "create",
                path.to_str().context("managed container root path")?,
            ])?;
        }
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => {
            return Err(error).context("managed source container root does not exist");
        }
        Err(error) => return Err(error).context("inspect managed container root"),
    }
    let canonical = fs::canonicalize(&path)?;
    if canonical.parent() != Some(root) {
        bail!("managed container root escaped its storage boundary")
    }
    ensure_btrfs_subvolume(&canonical)?;
    Ok(canonical)
}

fn managed_volume_migration_container_root(
    root: &Path,
    container: &str,
    shared_scope: Option<&str>,
    create: bool,
) -> Result<PathBuf> {
    let Some(scope) = shared_scope else {
        return managed_container_root(root, container, create);
    };
    if scope != container || !valid_container_component(scope) {
        bail!("shared volume migration scope does not match its stack identity")
    }
    let shared_parent = root.join(".homekhelper-shared");
    match fs::symlink_metadata(&shared_parent) {
        Ok(metadata) if metadata.file_type().is_symlink() || !metadata.is_dir() => {
            bail!("managed shared-volume root is not a real directory")
        }
        Ok(_) => {}
        Err(error) if error.kind() == std::io::ErrorKind::NotFound && create => {
            fs::create_dir(&shared_parent).context("create managed shared-volume root")?;
            sync_directory(root)?;
        }
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => {
            return Err(error).context("inspect managed shared-volume root");
        }
        Err(error) => return Err(error).context("inspect managed shared-volume root"),
    }
    let canonical_parent = fs::canonicalize(&shared_parent)?;
    if canonical_parent.parent() != Some(root) {
        bail!("managed shared-volume root escaped its registered storage root")
    }
    let stack_root = canonical_parent.join(scope);
    match fs::symlink_metadata(&stack_root) {
        Ok(metadata) if metadata.file_type().is_symlink() || !metadata.is_dir() => {
            bail!("managed shared stack root is not a real directory")
        }
        Ok(_) => {}
        Err(error) if error.kind() == std::io::ErrorKind::NotFound && create => {
            run_btrfs([
                "subvolume",
                "create",
                stack_root
                    .to_str()
                    .context("managed shared stack root path")?,
            ])?;
        }
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => {
            return Err(error).context("managed shared stack root does not exist");
        }
        Err(error) => return Err(error).context("inspect managed shared stack root"),
    }
    let canonical_stack_root = fs::canonicalize(&stack_root)?;
    if canonical_stack_root.parent() != Some(canonical_parent.as_path()) {
        bail!("managed shared stack root escaped its namespace")
    }
    ensure_btrfs_subvolume(&canonical_stack_root)?;
    Ok(canonical_stack_root)
}

fn managed_volume_migration_container_root_if_present(
    root: &Path,
    container: &str,
    shared_scope: Option<&str>,
) -> Result<Option<PathBuf>> {
    if shared_scope.is_none() {
        return managed_container_root_if_present(root, container);
    }
    let path = match shared_scope {
        Some(scope) => {
            if scope != container || !valid_container_component(scope) {
                bail!("shared volume migration scope does not match its stack identity")
            }
            root.join(".homekhelper-shared").join(scope)
        }
        None => root.join(container),
    };
    match fs::symlink_metadata(&path) {
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => Ok(None),
        Err(error) => Err(error).context("inspect managed volume migration root"),
        Ok(metadata) if metadata.file_type().is_symlink() || !metadata.is_dir() => {
            bail!("managed volume migration root is not a real directory")
        }
        Ok(_) => {
            managed_volume_migration_container_root(root, container, shared_scope, false).map(Some)
        }
    }
}

fn managed_backup_source_container_root(
    root: &Path,
    source: &ManagedBackupVolumeSource,
) -> Result<PathBuf> {
    let Some(scope) = source.shared_scope.as_deref() else {
        return managed_container_root(root, &source.app_id, false);
    };
    if scope != source.app_id {
        bail!("shared backup scope does not match its stack identity")
    }
    let parent = root.join(".homekhelper-shared");
    let metadata =
        fs::symlink_metadata(&parent).context("inspect managed shared-volume root for backup")?;
    if metadata.file_type().is_symlink() || !metadata.is_dir() {
        bail!("managed shared-volume root is not a real directory")
    }
    let canonical_parent = fs::canonicalize(&parent)?;
    if canonical_parent.parent() != Some(root) {
        bail!("managed shared-volume root escaped its registered storage root")
    }
    let stack_root = canonical_parent.join(scope);
    let stack_metadata =
        fs::symlink_metadata(&stack_root).context("inspect shared stack volume root for backup")?;
    if stack_metadata.file_type().is_symlink() || !stack_metadata.is_dir() {
        bail!("shared stack volume root is not a real directory")
    }
    let canonical_stack_root = fs::canonicalize(&stack_root)?;
    if canonical_stack_root.parent() != Some(canonical_parent.as_path()) {
        bail!("shared stack volume root escaped its registered storage root")
    }
    ensure_btrfs_subvolume(&canonical_stack_root)?;
    Ok(canonical_stack_root)
}

fn validate_existing_managed_subvolume(path: &Path, parent: &Path) -> Result<()> {
    let metadata = fs::symlink_metadata(path).context("inspect managed Btrfs volume")?;
    if metadata.file_type().is_symlink() || !metadata.is_dir() {
        bail!("managed Btrfs volume is not a real directory")
    }
    let canonical = fs::canonicalize(path)?;
    if canonical.parent() != Some(parent) {
        bail!("managed Btrfs volume escaped its storage boundary")
    }
    ensure_btrfs_subvolume(&canonical)
}

fn receive_managed_volume_snapshot(source_snapshot: &Path, target_container: &Path) -> Result<()> {
    let mut sender = system_command("/usr/bin/btrfs")
        .args(["send"])
        .arg(source_snapshot)
        .stdout(Stdio::piped())
        .stderr(Stdio::null())
        .spawn()
        .context("start Btrfs managed-volume sender")?;
    let sender_stdout = sender
        .stdout
        .take()
        .context("Btrfs sender output was not captured")?;
    let mut receiver = match system_command("/usr/bin/btrfs")
        .args(["receive"])
        .arg(target_container)
        .stdin(Stdio::piped())
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .spawn()
    {
        Ok(receiver) => receiver,
        Err(error) => {
            let _ = sender.kill();
            let _ = sender.wait();
            return Err(error).context("start Btrfs managed-volume receiver");
        }
    };
    let receiver_stdin = receiver
        .stdin
        .take()
        .context("Btrfs receiver input was not captured")?;
    let mut receiver_stdin = receiver_stdin;
    let transfer = std::io::copy(
        &mut std::io::BufReader::new(sender_stdout),
        &mut receiver_stdin,
    );
    drop(receiver_stdin);
    if transfer.is_err() {
        let _ = sender.kill();
        let _ = receiver.kill();
    }
    let sender_status = sender.wait().context("wait for Btrfs sender")?;
    let receiver_status = receiver.wait().context("wait for Btrfs receiver")?;
    transfer.context("stream Btrfs managed-volume snapshot")?;
    if !sender_status.success() || !receiver_status.success() {
        bail!("Btrfs managed-volume copy failed")
    }
    Ok(())
}

fn set_btrfs_readonly(path: &Path, readonly: bool) -> Result<()> {
    let value = if readonly { "true" } else { "false" };
    let path = path.to_str().context("managed Btrfs subvolume path")?;
    // `btrfs receive` marks the received subvolume with a receive UUID. The fixed `-f` is
    // required to detach that replication identity before making this independent app copy
    // writable; it does not touch the source subvolume.
    run_btrfs(["property", "set", "-f", path, "ro", value])?;
    let output = system_command("/usr/bin/btrfs")
        .args(["property", "get", path, "ro"])
        .output()
        .context("verify Btrfs subvolume read-only state")?;
    if !output.status.success() {
        bail!("Btrfs subvolume read-only state could not be verified")
    }
    let stdout = std::str::from_utf8(&output.stdout)
        .context("Btrfs read-only property output is not UTF-8")?;
    let expected = format!("ro={value}");
    let matches = stdout
        .lines()
        .filter(|line| line.trim() == expected)
        .count();
    if matches != 1
        || stdout
            .lines()
            .filter(|line| line.starts_with("ro="))
            .count()
            != 1
    {
        bail!("Btrfs subvolume read-only state did not match the requested value")
    }
    Ok(())
}

fn delete_managed_subvolume(path: &Path) -> Result<()> {
    match fs::symlink_metadata(path) {
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => Ok(()),
        Err(error) => Err(error).context("inspect temporary managed subvolume"),
        Ok(metadata) if metadata.file_type().is_symlink() || !metadata.is_dir() => {
            bail!("temporary managed subvolume is not a real directory")
        }
        Ok(_) => {
            ensure_btrfs_subvolume(path)?;
            run_btrfs([
                "subvolume",
                "delete",
                path.to_str().context("temporary managed subvolume path")?,
            ])
        }
    }
}

fn verify_btrfs_compression(output: &str, expected: &str) -> Result<()> {
    // `btrfs property set <subvolume> compression ""` clears the local property. On current
    // btrfs-progs, a successful `property get` then prints no line at all; an empty result is the
    // expected inherited/default policy, not a malformed response.
    if expected.is_empty() && output.trim().is_empty() {
        return Ok(());
    }
    let mut values = output
        .lines()
        .filter_map(|line| line.trim().strip_prefix("compression=").map(str::trim));
    let actual = values
        .next()
        .context("Btrfs compression property is missing")?;
    if values.next().is_some() || actual != expected {
        bail!("Btrfs did not apply the requested managed-volume compression policy")
    }
    Ok(())
}

fn requested_btrfs_compression_name(
    compression: Option<&ContainerVolumeBtrfsCompression>,
) -> &'static str {
    match compression {
        Some(ContainerVolumeBtrfsCompression::Zstd) => "zstd",
        Some(ContainerVolumeBtrfsCompression::Lzo) => "lzo",
        Some(ContainerVolumeBtrfsCompression::Zlib) => "zlib",
        None => "",
    }
}

/// Verify the stored policy on a receipt's staged or published subvolume before returning a
/// successful retry. The request key intentionally identifies the volume location; without this
/// check, a retry with a changed compression choice could receive success for an older policy.
fn verify_managed_volume_copy_compression(
    path: &Path,
    requested: Option<&ContainerVolumeBtrfsCompression>,
) -> Result<()> {
    let output = system_command("/usr/bin/btrfs")
        .args(["property", "get"])
        .arg(path)
        .arg("compression")
        .output()
        .context("read managed-volume copy compression policy")?;
    if !output.status.success() {
        bail!("managed-volume copy compression policy could not be read")
    }
    let stdout = std::str::from_utf8(&output.stdout)
        .context("managed-volume copy compression policy is not UTF-8")?;
    verify_btrfs_compression(stdout, requested_btrfs_compression_name(requested))
        .context("managed-volume copy compression does not match the retry request")
}

fn verified_device_path(path: &Path) -> Result<PathBuf> {
    let resolved = fs::canonicalize(path).context("resolve requested container device")?;
    if !resolved.starts_with("/dev/") {
        bail!("resolved container device escapes /dev")
    }
    let file_type = fs::metadata(&resolved)?.file_type();
    if !file_type.is_char_device() && !file_type.is_block_device() {
        bail!("requested container path is not a device")
    }
    Ok(resolved)
}

/// The privileged helper, not the daemon, decides whether the optional service should run. This
/// revalidates the typed file written by the helper and makes an empty configuration a stop
/// request, so a removed final share cannot leave a stale listener behind.
fn webdav_sidecar_should_run(configuration: &Path) -> Result<bool> {
    let metadata = fs::symlink_metadata(configuration)
        .with_context(|| format!("inspect WebDAV configuration {}", configuration.display()))?;
    if metadata.file_type().is_symlink() || !metadata.is_file() {
        bail!("WebDAV configuration must be a regular file")
    }
    let shares: Vec<ShareDefinition> = serde_json::from_slice(&fs::read(configuration)?)
        .context("WebDAV configuration is not typed share JSON")?;
    if shares
        .iter()
        .any(|share| share.provider != ShareProvider::Webdav)
    {
        bail!("WebDAV configuration contains a non-WebDAV share")
    }
    Ok(!shares.is_empty())
}

fn bind_socket(path: &Path, allowed_gid: libc::gid_t) -> Result<UnixListener> {
    let socket_path = path.to_path_buf();
    let parent = socket_path
        .parent()
        .context("privileged socket must have a parent directory")?;
    let metadata = fs::symlink_metadata(parent).context("inspect privileged socket directory")?;
    if metadata.file_type().is_symlink() || !metadata.is_dir() {
        bail!("privileged socket parent must be a real directory")
    }
    match fs::symlink_metadata(&socket_path) {
        Ok(existing) if existing.file_type().is_socket() => fs::remove_file(&socket_path)?,
        Ok(_) => bail!("refusing to replace a non-socket privileged socket path"),
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => {}
        Err(error) => return Err(error.into()),
    }
    let listener = UnixListener::bind(&socket_path).context("bind privileged Unix socket")?;
    // The helper remains root-owned; only the daemon account's primary group receives connect
    // permission. Peer credentials are independently verified for every request.
    let path = std::ffi::CString::new(socket_path.as_os_str().as_encoded_bytes())?;
    // SAFETY: `path` is NUL-terminated and remains alive for the complete libc call.
    if unsafe { libc::chown(path.as_ptr(), 0, allowed_gid) } != 0 {
        bail!(
            "set privileged socket ownership: {}",
            std::io::Error::last_os_error()
        )
    }
    fs::set_permissions(&socket_path, fs::Permissions::from_mode(0o660))
        .context("restrict privileged Unix socket permissions")?;
    Ok(listener)
}

#[cfg(any(target_os = "linux", target_os = "macos"))]
fn uid_for_user(name: &str) -> Result<libc::uid_t> {
    if name.is_empty() || name.len() > 256 || name.as_bytes().contains(&0) {
        bail!("allowed daemon account name is invalid")
    }
    let name = std::ffi::CString::new(name).context("allowed daemon account name contains NUL")?;
    // Safety: `name` is a NUL-terminated CString; getpwnam reads it during this call. The helper
    // resolves the account once at startup and never retains the returned libc-owned pointer.
    let entry = unsafe { libc::getpwnam(name.as_ptr()) };
    if entry.is_null() {
        bail!("allowed daemon account does not exist")
    }
    // Safety: getpwnam returned a non-null passwd structure valid until the next libc lookup.
    Ok(unsafe { (*entry).pw_uid })
}

#[cfg(any(target_os = "linux", target_os = "macos"))]
fn gid_for_user(name: &str) -> Result<libc::gid_t> {
    let name = std::ffi::CString::new(name).context("allowed daemon account name contains NUL")?;
    // SAFETY: `name` is a NUL-terminated CString used only for this libc lookup.
    let entry = unsafe { libc::getpwnam(name.as_ptr()) };
    if entry.is_null() {
        bail!("allowed daemon account does not exist")
    }
    // SAFETY: the passwd result is valid until the next libc account lookup.
    Ok(unsafe { (*entry).pw_gid })
}

#[cfg(target_os = "linux")]
fn peer_identity(stream: &UnixStream) -> Result<(libc::uid_t, libc::gid_t)> {
    // SAFETY: `libc::ucred` is a plain C credentials struct; zero is a valid initial buffer for
    // `getsockopt`, which fills every field before this value is observed.
    let mut credentials: libc::ucred = unsafe { std::mem::zeroed() };
    let mut length = std::mem::size_of::<libc::ucred>() as libc::socklen_t;
    // Safety: all pointers refer to writable local values of the supplied sizes; `stream` owns a
    // valid Unix socket file descriptor for the duration of this call.
    let status = unsafe {
        libc::getsockopt(
            stream.as_raw_fd(),
            libc::SOL_SOCKET,
            libc::SO_PEERCRED,
            &mut credentials as *mut libc::ucred as *mut libc::c_void,
            &mut length,
        )
    };
    if status != 0 || length != std::mem::size_of::<libc::ucred>() as libc::socklen_t {
        let error = std::io::Error::last_os_error();
        bail!(
            "could not read Unix socket peer credentials (status {status}, length {length}, error {error})"
        )
    }
    Ok((credentials.uid, credentials.gid))
}

#[cfg(target_os = "macos")]
fn peer_identity(stream: &UnixStream) -> Result<(libc::uid_t, libc::gid_t)> {
    let mut uid = 0;
    let mut gid = 0;
    // Safety: `stream` owns a valid Unix socket descriptor and both output pointers are valid
    // for the duration of `getpeereid`. macOS fills the effective credentials atomically.
    let status = unsafe { libc::getpeereid(stream.as_raw_fd(), &mut uid, &mut gid) };
    if status != 0 {
        bail!(
            "could not read Unix socket peer credentials: {}",
            std::io::Error::last_os_error()
        )
    }
    Ok((uid, gid))
}

fn authorize_peer_identity(
    peer_uid: libc::uid_t,
    peer_gid: libc::gid_t,
    allowed_uid: libc::uid_t,
    allowed_gid: libc::gid_t,
) -> Result<()> {
    if peer_uid != allowed_uid || peer_gid != allowed_gid {
        bail!("privileged helper caller is not the configured daemon identity")
    }
    Ok(())
}

#[cfg(not(any(target_os = "linux", target_os = "macos")))]
fn uid_for_user(_: &str) -> Result<u32> {
    bail!("peer credential checks require a supported Unix platform")
}

#[cfg(not(any(target_os = "linux", target_os = "macos")))]
fn peer_identity(_: &UnixStream) -> Result<(u32, u32)> {
    bail!("peer credential checks require a supported Unix platform")
}

#[cfg(target_os = "linux")]
fn platform_actions() -> Box<dyn SystemActions> {
    Box::new(LinuxActions::default())
}

#[cfg(target_os = "macos")]
fn platform_actions() -> Box<dyn SystemActions> {
    Box::new(MacosActions)
}

#[cfg(not(any(target_os = "linux", target_os = "macos")))]
fn platform_actions() -> Box<dyn SystemActions> {
    Box::new(UnsupportedActions)
}

fn serve_connection(
    stream: &mut UnixStream,
    allowed_uid: libc::uid_t,
    allowed_gid: libc::gid_t,
    paths: &HelperPaths,
    actions: &dyn SystemActions,
) {
    let request_started_at = Instant::now();
    let mut is_openvscode = false;
    let mut podman_runtime_change_prepared = false;
    let _ = stream.set_read_timeout(Some(Duration::from_secs(5)));
    let response = match peer_identity(stream) {
        Ok((uid, gid)) => match authorize_peer_identity(uid, gid, allowed_uid, allowed_gid) {
            Ok(()) => match request_from_reader(stream) {
                Ok(request) => {
                    is_openvscode = matches!(request, PrivilegedRequest::OpenVsCode { .. });
                    podman_runtime_change_prepared =
                        matches!(&request, PrivilegedRequest::SetPodmanRuntimeEnabled { .. });
                    let response = handle_request(&request, paths, actions);
                    if is_openvscode {
                        eprintln!(
                            "OpenVSCode helper response prepared outcome={} elapsed_ms={}",
                            if matches!(&response, PrivilegedResponse::Rejected { .. }) {
                                "rejected"
                            } else {
                                "ready"
                            },
                            request_started_at.elapsed().as_millis()
                        );
                        if let PrivilegedResponse::Rejected { message } = &response {
                            let detail = redact_openvscode_diagnostic(message);
                            eprintln!("OpenVSCode helper request rejected: {detail}");
                        }
                    }
                    response
                }
                Err(error) => PrivilegedResponse::Rejected {
                    message: error.to_string(),
                },
            },
            Err(error) => PrivilegedResponse::Rejected {
                message: error.to_string(),
            },
        },
        Err(_) => PrivilegedResponse::Rejected {
            message: "could not verify privileged helper caller".into(),
        },
    };
    let should_restart_after_reply =
        podman_runtime_change_prepared && matches!(&response, PrivilegedResponse::Applied);
    if should_restart_after_reply {
        let restart_result = write_reply_then_or_restart(stream, &response, || {
            // Let the daemon return from the helper RPC and flush its browser response before
            // systemd stops it. The browser still confirms the new state with a fresh query.
            std::thread::sleep(Duration::from_secs(2));
            if let Err(error) = actions.restart_homekhelper_after_podman_runtime_change() {
                eprintln!(
                    "HomeKhelper Podman runtime restart failed and was rolled back: {error:#}"
                );
            }
        });
        if let Err(error) = restart_result {
            eprintln!("Could not send Podman runtime helper response: {error:#}");
        }
        return;
    }
    if let Ok(response) = serde_json::to_vec(&response) {
        let write_started_at = Instant::now();
        let write_result = stream.write_all(&response);
        if is_openvscode {
            eprintln!(
                "OpenVSCode helper response write outcome={} bytes={} elapsed_ms={}",
                if write_result.is_ok() {
                    "success"
                } else {
                    "error"
                },
                response.len(),
                write_started_at.elapsed().as_millis()
            );
        }
        if write_result.is_ok() && is_openvscode {
            let shutdown_result = stream.shutdown(std::net::Shutdown::Write);
            eprintln!(
                "OpenVSCode helper response EOF outcome={}",
                if shutdown_result.is_ok() {
                    "success"
                } else {
                    "error"
                }
            );
        }
    }
}

#[cfg(target_os = "linux")]
fn write_reply_then(
    stream: &mut UnixStream,
    response: &PrivilegedResponse,
    after_reply: impl FnOnce(),
) -> Result<()> {
    let response = serde_json::to_vec(response).context("serialize privileged helper response")?;
    stream
        .write_all(&response)
        .context("write privileged helper response")?;
    stream
        .shutdown(std::net::Shutdown::Write)
        .context("close privileged helper response")?;
    after_reply();
    Ok(())
}

#[cfg(target_os = "linux")]
fn write_reply_then_or_restart(
    stream: &mut UnixStream,
    response: &PrivilegedResponse,
    after_reply: impl FnOnce(),
) -> Result<()> {
    let mut after_reply = Some(after_reply);
    let result = write_reply_then(stream, response, || {
        after_reply
            .take()
            .expect("restart callback runs at most once")();
    });
    if result.is_err()
        && let Some(restart) = after_reply.take()
    {
        // A caller disconnect after the helper accepted the request must not strand a changed
        // drop-in in an uncommitted state. Complete the transaction; the UI reconciles by status.
        restart();
    }
    result
}

fn serve(socket: &Path, allowed_user: &str) -> Result<()> {
    let allowed_uid = uid_for_user(allowed_user)?;
    let allowed_gid = gid_for_user(allowed_user)?;
    #[cfg(target_os = "linux")]
    if let Err(error) = recover_pending_container_snapshot_quiescence() {
        eprintln!(
            "HomeKhelper container snapshot recovery remains pending; exact workload operations will fail closed: {error:#}"
        );
    }
    #[cfg(target_os = "macos")]
    prepare_macos_socket_directory(socket)?;
    let listener = bind_socket(socket, allowed_gid)?;
    let paths = HelperPaths {
        openvscode_uid: allowed_uid,
        openvscode_gid: allowed_gid,
        ..HelperPaths::default()
    };
    let actions = platform_actions();
    loop {
        let (mut stream, _) = listener
            .accept()
            .context("accept privileged socket request")?;
        serve_connection(
            &mut stream,
            allowed_uid,
            allowed_gid,
            &paths,
            actions.as_ref(),
        );
    }
}

/// Restore mounts registered by the storage provider during helper startup. A missing or
/// replaced device must not prevent the daemon/helper from starting; recovery itself verifies
/// the root-owned record and live block identity before asking systemd to mount anything.
#[cfg(target_os = "linux")]
fn reconcile_registered_storage_mounts(
    mounts: &BTreeMap<String, StorageMountRecord>,
    mount_root: &Path,
    mut recover: impl FnMut(
        &homekhelper_privileged::StorageMountRecoveryCommand,
    ) -> Result<(PathBuf, bool)>,
) -> Vec<(String, Result<(PathBuf, bool)>)> {
    mounts
        .iter()
        .map(|(id, record)| {
            let result = validate_storage_mount_record(id, record, mount_root).and_then(|()| {
                let command =
                    homekhelper_privileged::StorageMountRecoveryCommand { id: id.clone() };
                recover(&command)
            });
            (id.clone(), result)
        })
        .collect()
}

#[cfg(target_os = "linux")]
fn restore_registered_storage_mounts() {
    let mounts = match read_storage_mount_registry() {
        Ok(mounts) => mounts,
        Err(error) => {
            eprintln!("HomeKhelper storage auto-restore skipped: {error:#}");
            return;
        }
    };
    for (id, result) in reconcile_registered_storage_mounts(
        &mounts,
        Path::new(STORAGE_MOUNT_ROOT),
        recover_managed_storage_mount,
    ) {
        if let Err(error) = result {
            eprintln!("HomeKhelper storage auto-restore failed for {id}: {error:#}");
        }
    }
}

#[cfg(target_os = "linux")]
fn restore_registered_external_firewall() {
    let result = read_persisted_firewall_bindings(Path::new(EXTERNAL_FIREWALL_STATE_FILE), true)
        .and_then(|bindings| apply_external_firewall_live(&bindings));
    if let Err(error) = result {
        eprintln!("HomeKhelper external firewall restore skipped: {error:#}");
    }
    let nft_state = Path::new(EXTERNAL_NFTABLES_STATE_FILE);
    if nft_state.exists() {
        let result = read_persisted_firewall_bindings(nft_state, true)
            .and_then(|bindings| apply_external_nftables_live(&bindings));
        if let Err(error) = result {
            eprintln!("HomeKhelper nftables external firewall restore skipped: {error:#}");
        }
    }
}

#[cfg(not(target_os = "linux"))]
fn restore_registered_storage_mounts() {}

#[cfg(not(target_os = "linux"))]
fn restore_registered_external_firewall() {}

fn main() -> Result<()> {
    let actions = platform_actions();
    let command = Cli::parse().command;
    match command {
        CommandName::Plan => {
            let request = request_from_reader(&mut std::io::stdin())?;
            let plan = plan(&request, &HelperPaths::default())?;
            for file in plan.files {
                println!("{}", file.target.display());
            }
        }
        CommandName::Apply => {
            let request = request_from_reader(&mut std::io::stdin())?;
            let is_podman_runtime_change =
                matches!(&request, PrivilegedRequest::SetPodmanRuntimeEnabled { .. });
            let response = handle_request(&request, &HelperPaths::default(), actions.as_ref());
            if is_podman_runtime_change && matches!(&response, PrivilegedResponse::Applied) {
                actions.restart_homekhelper_after_podman_runtime_change()?;
            }
            match response {
                PrivilegedResponse::Applied => {}
                response @ PrivilegedResponse::SystemPackages { .. } => {
                    println!("{}", serde_json::to_string(&response)?);
                }
                response @ PrivilegedResponse::SystemPackageInventory { .. } => {
                    println!("{}", serde_json::to_string(&response)?);
                }
                PrivilegedResponse::Containers { output } => println!("{output}"),
                PrivilegedResponse::HostFilesystemEntries { entries } => {
                    println!("{}", serde_json::to_string(&entries)?);
                }
                PrivilegedResponse::HostFilesystemText { content, .. } => print!("{content}"),
                PrivilegedResponse::HostFilesystemWritten { bytes } => println!("{bytes}"),
                PrivilegedResponse::HostFilesystemArchiveCreated { entries, bytes } => {
                    println!("{} {}", entries, bytes);
                }
                PrivilegedResponse::StorageFormatted { device, filesystem } => {
                    println!(
                        "{} {}",
                        device.display(),
                        serde_json::to_string(&filesystem)?
                    );
                }
                response @ (PrivilegedResponse::StorageMounted { .. }
                | PrivilegedResponse::StorageUnmounted { .. }
                | PrivilegedResponse::StorageMountRecovered { .. }
                | PrivilegedResponse::StorageMounts { .. }
                | PrivilegedResponse::BtrfsMountDiagnostics { .. }
                | PrivilegedResponse::MdRaidCreated { .. }
                | PrivilegedResponse::MdRaidAssembled { .. }) => {
                    println!("{}", serde_json::to_string(&response)?);
                }
                response @ (PrivilegedResponse::LuksFormatted { .. }
                | PrivilegedResponse::LuksOpened { .. }
                | PrivilegedResponse::LuksMounted { .. }
                | PrivilegedResponse::LuksBootUnlockEnabled { .. }
                | PrivilegedResponse::LuksBootUnlockDisabled { .. }
                | PrivilegedResponse::LuksClosed { .. }
                | PrivilegedResponse::LuksStatus { .. }
                | PrivilegedResponse::LuksKeyRotated { .. }
                | PrivilegedResponse::LuksRecoveryKeyEnrolled { .. }
                | PrivilegedResponse::LuksRecoveryKeyRemoved { .. }
                | PrivilegedResponse::LuksRecoveryKeyRotated { .. }) => {
                    println!("{}", serde_json::to_string(&response)?);
                }
                response @ (PrivilegedResponse::ManagedBackupSnapshotCreated { .. }
                | PrivilegedResponse::ManagedBackupSnapshotReleased { .. }
                | PrivilegedResponse::ManagedStateBackupSnapshotCreated { .. }
                | PrivilegedResponse::ManagedStateBackupSnapshotReleased { .. }) => {
                    println!("{}", serde_json::to_string(&response)?);
                }
                PrivilegedResponse::PowerScheduled { action } => {
                    println!("{}", serde_json::to_string(&action)?);
                }
                response @ (PrivilegedResponse::LibvirtNodeFenced { .. }
                | PrivilegedResponse::LibvirtFenceVerified { .. }
                | PrivilegedResponse::LibvirtAuthorityValid { .. }) => {
                    println!("{}", serde_json::to_string(&response)?);
                }
                PrivilegedResponse::GenerationJobStarted { job_id } => println!("{job_id}"),
                response @ (PrivilegedResponse::CoreReleaseRefreshed { .. }
                | PrivilegedResponse::CoreReleaseCandidatePrepared { .. }) => {
                    println!("{}", serde_json::to_string(&response)?);
                }
                PrivilegedResponse::ApfsVolumeManaged { volume } => {
                    println!("{}", serde_json::to_string(&volume)?);
                }
                PrivilegedResponse::ManagedVolumeRoots { roots } => {
                    println!("{}", serde_json::to_string(&roots)?);
                }
                response @ PrivilegedResponse::ManagedVolumeCopies { .. } => {
                    println!("{}", serde_json::to_string(&response)?);
                }
                response @ (PrivilegedResponse::ManagedVolumesPurged { .. }
                | PrivilegedResponse::ManagedVolumePurgeAcknowledged { .. }
                | PrivilegedResponse::ManagedVolumeCopyPreflight { .. }
                | PrivilegedResponse::ManagedVolumeCopied { .. }) => {
                    println!("{}", serde_json::to_string(&response)?);
                }
                response @ PrivilegedResponse::ManagedVolumeCopiesRecovered { .. } => {
                    println!("{}", serde_json::to_string(&response)?);
                }
                response @ PrivilegedResponse::ManagedVolumeCopyRolledBack { .. } => {
                    println!("{}", serde_json::to_string(&response)?);
                }
                response @ PrivilegedResponse::ManagedVolumeRetired { .. } => {
                    println!("{}", serde_json::to_string(&response)?);
                }
                response @ (PrivilegedResponse::ManagedBackupSnapshots { .. }
                | PrivilegedResponse::ManagedBackupSnapshotOrphans { .. }
                | PrivilegedResponse::ManagedBackupSnapshotCleaned { .. }
                | PrivilegedResponse::ManagedBackupVolumeRestorePrepared { .. }
                | PrivilegedResponse::ManagedBackupVolumeRestoreCommitted { .. }
                | PrivilegedResponse::ManagedBackupVolumeRestoreFinalized { .. }
                | PrivilegedResponse::ManagedBackupVolumeRestoreAborted { .. }
                | PrivilegedResponse::ManagedBackupVolumeRestoreResumed { .. }
                | PrivilegedResponse::ManagedBackupVolumeRestores { .. }) => {
                    println!("{}", serde_json::to_string(&response)?);
                }
                PrivilegedResponse::TpmCredential { .. } => {
                    bail!("TPM credential payloads are available only on the authenticated socket")
                }
                PrivilegedResponse::Rejected { message } => bail!(message),
            }
        }
        CommandName::Serve {
            socket,
            allowed_user,
        } => serve(&socket, &allowed_user)?,
        CommandName::RestoreStorageMounts => restore_registered_storage_mounts(),
        CommandName::LuksBootUnlock { id } => {
            #[cfg(target_os = "linux")]
            run_luks_boot_unlock(&id)?;
            #[cfg(not(target_os = "linux"))]
            {
                let _ = id;
                bail!("LUKS systemd boot unlock is Linux-only")
            }
        }
        CommandName::RestoreStartupState => {
            #[cfg(target_os = "linux")]
            migrate_legacy_privileged_state()
                .context("privileged state migration failed; preserve all legacy files and follow the recovery instructions")?;
            restore_registered_storage_mounts();
            restore_registered_external_firewall();
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn managed_volume_purge_ledger_prunes_only_acknowledged_receipts_at_capacity() {
        let mut ledger = ManagedVolumePurgeReceiptLedger::default();
        for index in 0..MAX_MANAGED_VOLUME_PURGE_RECEIPTS {
            let request_id = uuid::Uuid::new_v4();
            let receipt_id = uuid::Uuid::new_v4();
            ledger.receipts.insert(
                request_id.to_string(),
                ManagedVolumePurgeReceiptRecord {
                    runtime: ContainerRuntime::Docker,
                    request_id,
                    container: format!("app-{index}"),
                    requested_volumes: Vec::new(),
                    receipt: ManagedVolumePurgeReceipt {
                        request_id,
                        receipt_id,
                        runtime: ContainerRuntime::Docker,
                        container: format!("app-{index}"),
                        complete: true,
                        volumes: Vec::new(),
                    },
                    acknowledged: index != 0,
                },
            );
        }
        make_room_for_managed_volume_purge_receipt(&mut ledger).unwrap();
        assert_eq!(ledger.receipts.len(), 1);
        assert!(!ledger.receipts.values().next().unwrap().acknowledged);
        make_room_for_managed_volume_purge_receipt(&mut ledger).unwrap();
        assert_eq!(ledger.receipts.len(), 1);
    }

    #[test]
    fn managed_volume_purge_acknowledgement_is_idempotent_before_and_after_pruning() {
        let mut ledger = ManagedVolumePurgeReceiptLedger::default();
        let request_id = uuid::Uuid::new_v4();
        let receipt_id = uuid::Uuid::new_v4();
        ledger.receipts.insert(
            request_id.to_string(),
            ManagedVolumePurgeReceiptRecord {
                runtime: ContainerRuntime::Docker,
                request_id,
                container: "app".into(),
                requested_volumes: Vec::new(),
                receipt: ManagedVolumePurgeReceipt {
                    request_id,
                    receipt_id,
                    runtime: ContainerRuntime::Docker,
                    container: "app".into(),
                    complete: true,
                    volumes: Vec::new(),
                },
                acknowledged: false,
            },
        );
        assert!(
            mark_managed_volume_purge_acknowledged(&mut ledger, request_id, receipt_id).unwrap()
        );
        assert!(
            !mark_managed_volume_purge_acknowledged(&mut ledger, request_id, receipt_id).unwrap()
        );

        for index in 0..MAX_MANAGED_VOLUME_PURGE_RECEIPTS {
            let id = uuid::Uuid::new_v4();
            ledger.receipts.entry(id.to_string()).or_insert_with(|| {
                ManagedVolumePurgeReceiptRecord {
                    runtime: ContainerRuntime::Docker,
                    request_id: id,
                    container: "pending".into(),
                    requested_volumes: Vec::new(),
                    receipt: ManagedVolumePurgeReceipt {
                        request_id: id,
                        receipt_id: uuid::Uuid::new_v4(),
                        runtime: ContainerRuntime::Docker,
                        container: "pending".into(),
                        complete: false,
                        volumes: Vec::new(),
                    },
                    acknowledged: index == 0,
                }
            });
        }
        make_room_for_managed_volume_purge_receipt(&mut ledger).unwrap();
        assert!(!ledger.receipts.contains_key(&request_id.to_string()));
        assert!(
            !mark_managed_volume_purge_acknowledged(&mut ledger, request_id, receipt_id).unwrap()
        );
    }

    #[test]
    fn managed_state_backup_export_keeps_only_the_selected_tree() {
        let root = std::env::temp_dir().join(format!(
            "homekhelper-managed-state-export-{}",
            uuid::Uuid::new_v4()
        ));
        let snapshot = root.join("snapshot");
        fs::create_dir_all(snapshot.join("data")).unwrap();
        fs::create_dir_all(snapshot.join("files")).unwrap();
        fs::write(snapshot.join("homekhelper.db"), b"state must stay private").unwrap();
        fs::write(snapshot.join("data/document.txt"), b"selected data").unwrap();

        retain_managed_state_backup_tree(&snapshot, ManagedTreeBackupRoot::Data).unwrap();

        assert_eq!(
            fs::read_dir(&snapshot)
                .unwrap()
                .map(|entry| entry.unwrap().file_name())
                .collect::<Vec<_>>(),
            vec![std::ffi::OsString::from("data")]
        );
        assert_eq!(
            fs::read(snapshot.join("data/document.txt")).unwrap(),
            b"selected data"
        );
        assert!(!snapshot.join("homekhelper.db").exists());
        fs::remove_dir_all(root).unwrap();
    }

    #[cfg(unix)]
    #[test]
    fn immutable_image_pull_dispatches_exact_local_probe_and_skips_cached_pull() {
        use std::os::unix::fs::PermissionsExt;

        let image = format!("registry.example/media@sha256:{}", "a".repeat(64));
        for runtime in [ContainerRuntime::Docker, ContainerRuntime::Podman] {
            let probe = match runtime {
                ContainerRuntime::Docker => "image inspect",
                ContainerRuntime::Podman => "image exists",
            };
            for cache_hit in [true, false] {
                let directory = std::env::temp_dir().join(format!(
                    "homekhelper-image-cache-{}-{}-{}",
                    std::process::id(),
                    SystemTime::now()
                        .duration_since(UNIX_EPOCH)
                        .unwrap()
                        .as_nanos(),
                    if cache_hit { "hit" } else { "miss" }
                ));
                fs::create_dir(&directory).unwrap();
                let binary = directory.join("runtime");
                let calls = directory.join("calls");
                let calls_path = calls.display().to_string();
                assert!(!calls_path.contains('\''));
                let script = format!(
                    "#!/bin/sh\nprintf '%s\\n' \"$*\" >> '{calls_path}'\n\
                     if [ \"$1 $2\" = '{probe}' ]; then exit {}; fi\n\
                     if [ \"$1 $2\" = 'image pull' ]; then printf 'pulled\\n'; exit 0; fi\n\
                     exit 90\n",
                    if cache_hit { 0 } else { 1 }
                );
                fs::write(&binary, script).unwrap();
                fs::set_permissions(&binary, fs::Permissions::from_mode(0o700)).unwrap();

                let display_name = match runtime {
                    ContainerRuntime::Docker => "Docker",
                    ContainerRuntime::Podman => "Podman",
                };
                let output = pull_container_image_if_missing(
                    binary.to_str().unwrap(),
                    &runtime,
                    display_name,
                    &image,
                )
                .unwrap();
                let expected_calls = if cache_hit {
                    format!("{probe} {image}\n")
                } else {
                    format!("{probe} {image}\nimage pull {image}\n")
                };
                assert_eq!(fs::read_to_string(&calls).unwrap(), expected_calls);
                if cache_hit {
                    assert!(output.contains("already present locally"));
                } else {
                    assert_eq!(output, "pulled\n");
                }
                fs::remove_dir_all(directory).unwrap();
            }
        }
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn restore_inspect_template_uses_the_runtime_specific_id_field() {
        assert_eq!(
            restore_runtime_inspect_template(&ContainerRuntime::Docker),
            r#"{"id":{{json .Id}},"name":{{json .Name}},"running":{{.State.Running}},"mounts":{{json .Mounts}}}"#
        );
        assert_eq!(
            restore_runtime_inspect_template(&ContainerRuntime::Podman),
            r#"{"id":{{json .ID}},"name":{{json .Name}},"running":{{.State.Running}},"mounts":{{json .Mounts}}}"#
        );
    }

    #[cfg(unix)]
    #[test]
    fn compose_runtime_id_lookup_uses_each_runtimes_inspect_template() {
        use std::os::unix::fs::PermissionsExt;

        let runtime_id = "a".repeat(64);
        for (runtime, template) in [
            (ContainerRuntime::Docker, "{{.Id}}"),
            (ContainerRuntime::Podman, "{{.ID}}"),
        ] {
            let directory = std::env::temp_dir().join(format!(
                "homekhelper-runtime-id-template-{}-{}",
                std::process::id(),
                SystemTime::now()
                    .duration_since(UNIX_EPOCH)
                    .unwrap()
                    .as_nanos()
            ));
            fs::create_dir(&directory).unwrap();
            let binary = directory.join("runtime");
            let calls = directory.join("calls");
            let calls_path = calls.display().to_string();
            assert!(!calls_path.contains('\''));
            fs::write(
                &binary,
                format!(
                    "#!/bin/sh\nprintf '%s\\n' \"$*\" >> '{calls_path}'\n\
                     case \"$3\" in\n\
                       '{template}') printf '%s\\n' '{runtime_id}' ;;\n\
                       '{{{{.State.Running}}}}') printf 'true\\n' ;;\n\
                       *) exit 90 ;;\n\
                     esac\n"
                ),
            )
            .unwrap();
            fs::set_permissions(&binary, fs::Permissions::from_mode(0o700)).unwrap();

            verify_expected_container_state(
                binary.to_str().unwrap(),
                &runtime,
                "media-app",
                &runtime_id,
                &ContainerRuntimeState::Running,
            )
            .unwrap();
            assert_eq!(
                fs::read_to_string(&calls).unwrap(),
                format!(
                    "inspect --format {template} media-app\ninspect --format {{{{.State.Running}}}} {runtime_id}\n"
                )
            );
            fs::remove_dir_all(directory).unwrap();
        }
    }

    #[test]
    fn shared_volume_identity_is_stack_scoped_and_not_a_workload_path() {
        let root = Path::new("/srv/apps/containers");
        let (stack_root, shared_parent) =
            managed_volume_container_root(root, "media-web", Some("media"));
        assert_eq!(shared_parent, root.join(".homekhelper-shared"));
        assert_eq!(stack_root, root.join(".homekhelper-shared/media"));
        assert_eq!(
            stack_root.join("database"),
            root.join(".homekhelper-shared/media/database")
        );
        let (app_root, app_parent) = managed_volume_container_root(root, "media-web", None);
        assert_eq!(app_root, root.join("media-web"));
        assert_eq!(app_parent, root);
        assert_ne!(app_root.join("database"), stack_root.join("database"));
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn restore_recovery_listing_includes_only_pending_shared_transactions() {
        let target = |shared_scope: Option<&str>| ManagedBackupVolumeRestore {
            runtime: ContainerRuntime::Docker,
            storage_root_id: "fast-btrfs".to_owned(),
            container: "media-stack".to_owned(),
            volume: "database".to_owned(),
            shared_scope: shared_scope.map(str::to_owned),
        };
        let consumer = ManagedBackupVolumeRestoreConsumerRecord {
            runtime: ContainerRuntime::Podman,
            container_id: "a".repeat(64),
            container_name: "media-stack-db".to_owned(),
            was_running: true,
            state: ManagedBackupVolumeRestoreConsumerState::StartIntent,
        };
        let record = |target, state, consumers| ManagedBackupVolumeRestoreRecord {
            target,
            staging_uuid: "11111111-1111-4111-8111-111111111111".to_owned(),
            original_uuid: "22222222-2222-4222-8222-222222222222".to_owned(),
            state,
            was_running: true,
            consumers,
        };
        let ledger = ManagedBackupVolumeRestoreLedger {
            version: 1,
            restores: BTreeMap::from([
                (
                    "private-restore".to_owned(),
                    record(
                        target(None),
                        ManagedBackupVolumeRestoreState::Prepared,
                        Vec::new(),
                    ),
                ),
                (
                    "pending-shared".to_owned(),
                    record(
                        target(Some("media-stack")),
                        ManagedBackupVolumeRestoreState::RestartIncomplete,
                        vec![consumer],
                    ),
                ),
                (
                    "finalizing-shared".to_owned(),
                    record(
                        target(Some("media-stack")),
                        ManagedBackupVolumeRestoreState::Finalizing,
                        Vec::new(),
                    ),
                ),
                (
                    "complete-shared".to_owned(),
                    record(
                        target(Some("media-stack")),
                        ManagedBackupVolumeRestoreState::Committed,
                        Vec::new(),
                    ),
                ),
            ]),
        };

        let summaries = summarize_managed_backup_volume_restores(ledger);
        assert_eq!(summaries.len(), 2);
        let pending = summaries
            .iter()
            .find(|summary| summary.restore_id == "pending-shared")
            .unwrap();
        assert_eq!(pending.state, "restart_incomplete");
        assert_eq!(pending.consumers.len(), 1);
        assert_eq!(pending.consumers[0].state, "start_intent");
        let finalizing = summaries
            .iter()
            .find(|summary| summary.restore_id == "finalizing-shared")
            .unwrap();
        assert_eq!(finalizing.state, "finalizing");
        let serialized = serde_json::to_string(pending).unwrap();
        assert!(!serialized.contains("/srv/"));
        assert!(!serialized.contains("/var/"));
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn shared_restore_finalization_never_deletes_original_for_stopped_or_replaced_consumer() {
        let expected_id = "a".repeat(64);
        let consumer = ManagedBackupVolumeRestoreConsumerRecord {
            runtime: ContainerRuntime::Docker,
            container_id: expected_id.clone(),
            container_name: "media-stack-db".to_owned(),
            was_running: true,
            state: ManagedBackupVolumeRestoreConsumerState::Started,
        };

        for (actual_id, running) in [(expected_id.clone(), false), ("b".repeat(64), true)] {
            let deleted_original = Cell::new(false);
            let actual_id = actual_id.clone();
            let result = with_shared_restore_consumers_running(
                std::slice::from_ref(&consumer),
                |_| {
                    Ok(RestoreRuntimeInspect {
                        id: actual_id.clone(),
                        name: "media-stack-db".to_owned(),
                        running,
                        mounts: Vec::new(),
                    })
                },
                || {
                    deleted_original.set(true);
                    Ok(())
                },
            );
            assert!(result.is_err());
            assert!(!deleted_original.get());
        }
    }

    use std::cell::Cell;
    use std::time::{SystemTime, UNIX_EPOCH};

    #[cfg(target_os = "linux")]
    #[test]
    fn supervised_unit_validation_accepts_only_exact_legacy_or_pinned_identity() {
        let id = "media-app";
        let runtime_id = "a".repeat(64);
        let legacy = format!(
            "# Managed by HomeKhelper. Do not edit.\nExecStart=/usr/bin/docker start {id}\nExecStop=/usr/bin/docker stop --time 10 {id}\n"
        );
        assert!(
            validate_supervised_runtime_content(
                id,
                &ContainerRuntime::Docker,
                &runtime_id,
                legacy.as_bytes(),
            )
            .is_ok()
        );
        let pinned = format!(
            "# Managed by HomeKhelper. Do not edit.\nExecStart=/usr/bin/docker start {runtime_id}\nExecStop=/usr/bin/docker stop --time 10 {runtime_id}\n"
        );
        assert!(
            validate_supervised_runtime_content(
                id,
                &ContainerRuntime::Docker,
                &runtime_id,
                pinned.as_bytes(),
            )
            .is_ok()
        );
        let replacement = "b".repeat(64);
        let incompatible = format!(
            "# Managed by HomeKhelper. Do not edit.\nExecStart=/usr/bin/docker start {replacement}\nExecStop=/usr/bin/docker stop --time 10 {replacement}\n"
        );
        assert!(
            validate_supervised_runtime_content(
                id,
                &ContainerRuntime::Docker,
                &runtime_id,
                incompatible.as_bytes(),
            )
            .is_err()
        );

        assert!(!should_restore_supervisor_after_failed_start(
            id,
            &ContainerRuntime::Docker,
            &replacement,
            &replacement,
            Some(pinned.as_bytes()),
        ));
        assert!(should_restore_supervisor_after_failed_start(
            id,
            &ContainerRuntime::Docker,
            &replacement,
            &runtime_id,
            Some(pinned.as_bytes()),
        ));
        assert!(should_restore_supervisor_after_failed_start(
            id,
            &ContainerRuntime::Docker,
            &replacement,
            &replacement,
            Some(legacy.as_bytes()),
        ));
        assert!(!should_restore_supervisor_after_failed_start(
            id,
            &ContainerRuntime::Docker,
            &replacement,
            &replacement,
            None,
        ));

        assert_eq!(
            container_supervisor_mount_units_for_existing_unit(
                id,
                &ContainerRuntime::Docker,
                Some(pinned.as_bytes()),
            )
            .unwrap(),
            Some(BTreeSet::new()),
            "a valid preexisting unit must remain supervised when the replacement has no managed mounts",
        );
        assert_eq!(
            container_supervisor_mount_units_for_existing_unit(
                id,
                &ContainerRuntime::Docker,
                None,
            )
            .unwrap(),
            None,
            "a workload without managed mounts and without an existing unit can use the runtime directly",
        );
        assert!(
            container_supervisor_mount_units_for_existing_unit(
                id,
                &ContainerRuntime::Docker,
                Some(b"[Service]\\nExecStart=/usr/bin/docker start unsafe\\n"),
            )
            .is_err()
        );
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn loaded_systemd_unit_must_start_the_exact_expected_runtime_id() {
        let id = "a".repeat(64);
        let loaded = format!(
            "{{ path=/usr/bin/podman ; argv[]=/usr/bin/podman start {id} ; ignore_errors=no ; }}\n"
        );
        assert!(
            validate_loaded_container_unit_target(&loaded, &ContainerRuntime::Podman, &id).is_ok()
        );

        let replacement = "b".repeat(64);
        let wrong_identity = format!(
            "{{ path=/usr/bin/podman ; argv[]=/usr/bin/podman start {replacement} ; ignore_errors=no ; }}\n"
        );
        assert!(
            validate_loaded_container_unit_target(&wrong_identity, &ContainerRuntime::Podman, &id)
                .is_err()
        );
        assert!(
            validate_loaded_container_unit_target(&loaded, &ContainerRuntime::Docker, &id).is_err()
        );
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn failed_supervisor_action_rolls_back_to_pinned_legacy_unit_and_keeps_dropins() {
        let id = "media-app";
        let runtime_id = "a".repeat(64);
        let service_path =
            PathBuf::from("/etc/systemd/system/homekhelper-container-media-app.service");
        let dropin_path = PathBuf::from(
            "/etc/systemd/system/mnt-homekhelper-storage-fast.mount.d/homekhelper-media-app.conf",
        );
        let original = vec![
            container_supervision::FileChange {
                path: service_path,
                content: Some(
                    format!(
                        "# Managed by HomeKhelper. Do not edit.\n[Unit]\nBindsTo=mnt-homekhelper-storage-fast.mount\nAfter=mnt-homekhelper-storage-fast.mount\n[Service]\nExecStart=/usr/bin/podman start {id}\nExecStop=/usr/bin/podman stop --time 10 {id}\n"
                    )
                    .into_bytes(),
                ),
            },
            container_supervision::FileChange {
                path: dropin_path,
                content: Some(
                    b"# existing managed mount link\n[Unit]\nWants=homekhelper-container-media-app.service\n"
                        .to_vec(),
                ),
            },
        ];
        let rollback = canonicalized_container_supervisor_snapshot(
            id,
            &ContainerRuntime::Podman,
            &runtime_id,
            &original,
        )
        .unwrap();
        let service = std::str::from_utf8(rollback[0].content.as_deref().unwrap()).unwrap();
        assert!(service.contains(&format!("ExecStart=/usr/bin/podman start {runtime_id}\n")));
        assert!(service.contains(&format!(
            "ExecStop=/usr/bin/podman stop --time 10 {runtime_id}\n"
        )));
        assert!(!service.contains(&format!("ExecStop=/usr/bin/podman stop --time 10 {id}\n")));
        assert_eq!(
            rollback[1], original[1],
            "pre-existing Wants drop-in is retained"
        );
    }

    #[test]
    fn expected_runtime_identity_comparison_accepts_same_instance_and_rejects_replacement() {
        let expected = "a".repeat(64);
        assert!(
            verify_container_runtime_identity(&expected, &expected.to_ascii_uppercase()).is_ok()
        );
        assert!(verify_container_runtime_identity(&expected, &"b".repeat(64)).is_err());
    }

    #[test]
    fn runtime_name_alias_must_resolve_to_the_requested_stable_workload() {
        let labels = serde_json::json!({"io.homekhelper.workload-id":"media-app"});
        assert!(validate_container_runtime_workload_label(&labels, "media-app").is_ok());
        assert!(validate_container_runtime_workload_label(&labels, "other-app").is_err());
        assert!(
            validate_container_runtime_workload_label(&serde_json::json!({}), "media-app").is_err()
        );
    }

    #[test]
    fn expected_container_runtime_state_rejects_stale_compose_plan() {
        assert!(
            validate_expected_container_running_state(&ContainerRuntimeState::Running, true,)
                .is_ok()
        );
        assert!(
            validate_expected_container_running_state(&ContainerRuntimeState::Running, false,)
                .is_err()
        );
        assert!(
            validate_expected_container_running_state(&ContainerRuntimeState::Stopped, false,)
                .is_ok()
        );
        assert!(
            validate_expected_container_running_state(&ContainerRuntimeState::Stopped, true,)
                .is_err()
        );
    }

    #[test]
    fn stop_and_remove_presence_uses_full_identity_and_handles_absence() {
        let expected = "a".repeat(64);
        let present = target_presence_from_lookups(
            "media-app",
            Some(&expected),
            |_| panic!("a guarded mutation must not check presence by reusable name"),
            |runtime_id| runtime_id_list_contains(&expected, runtime_id),
        )
        .unwrap();
        assert!(present);
        let absent = target_presence_from_lookups(
            "media-app",
            Some(&expected),
            |_| panic!("a guarded mutation must not check presence by reusable name"),
            |_| runtime_id_list_contains(&"b".repeat(64), &expected),
        )
        .unwrap();
        assert!(!absent);
        let legacy_name_lookup = target_presence_from_lookups(
            "media-app",
            None,
            |name| Ok(name == "media-app"),
            |_| panic!("legacy lifecycle calls still use the logical name"),
        )
        .unwrap();
        assert!(legacy_name_lookup);
        assert!(runtime_id_list_contains("short-id", &expected).is_err());
    }

    #[test]
    fn runtime_name_lookup_detects_alias_collisions_independently_of_workload_id() {
        let runtime_names = "media-stack-web\npublic-web\n";
        assert!(runtime_name_list_contains(runtime_names, "public-web"));
        assert!(!runtime_name_list_contains(
            runtime_names,
            "media-stack-api"
        ));
        assert!(!runtime_name_list_contains(runtime_names, "web"));
        assert_eq!(
            homekhelper_workload_label("media-stack-web").unwrap(),
            "io.homekhelper.workload-id=media-stack-web"
        );
        assert!(homekhelper_workload_label("../media-stack-web").is_err());
    }

    #[test]
    fn network_lifecycle_targets_the_resolved_runtime_id_not_the_reusable_name() {
        let runtime_id = "a".repeat(64);
        assert_eq!(
            container_runtime_action_target("media-app", Some(&runtime_id)),
            runtime_id
        );
        assert_eq!(
            container_runtime_action_target("media-app", None),
            "media-app"
        );
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn podman_reply_eof_is_observed_before_restart_callback() {
        use std::io::Read;
        use std::sync::mpsc;

        let (mut helper, mut daemon) = UnixStream::pair().unwrap();
        let (reply_tx, reply_rx) = mpsc::channel();
        let reader = std::thread::spawn(move || {
            let mut reply = Vec::new();
            daemon.read_to_end(&mut reply).unwrap();
            reply_tx.send(reply).unwrap();
        });

        let restarted = Cell::new(false);
        write_reply_then(&mut helper, &PrivilegedResponse::Applied, || {
            // A peer can observe the complete response and EOF only after the write half has
            // been shut down. The restart callback must run after that boundary.
            let reply = reply_rx
                .recv_timeout(Duration::from_secs(1))
                .expect("helper reply EOF must precede restart");
            assert_eq!(reply, br#""applied""#);
            restarted.set(true);
        })
        .unwrap();

        reader.join().unwrap();
        assert!(restarted.get());
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn podman_request_disconnect_still_finishes_prepared_transaction() {
        let (mut helper, daemon) = UnixStream::pair().unwrap();
        drop(daemon);
        let restarted = Cell::new(false);

        assert!(
            write_reply_then_or_restart(&mut helper, &PrivilegedResponse::Applied, || {
                restarted.set(true);
            })
            .is_err()
        );
        assert!(restarted.get());
    }

    #[cfg(target_os = "linux")]
    fn test_hex(bytes: &[u8]) -> String {
        bytes.iter().map(|byte| format!("{byte:02x}")).collect()
    }

    #[cfg(target_os = "linux")]
    fn write_test_fence_trust(path: &Path, signing_key: &ed25519_dalek::SigningKey) {
        use std::os::unix::fs::PermissionsExt;

        let public_key = test_hex(signing_key.verifying_key().as_bytes());
        fs::write(
            path,
            format!("{{\"threshold\":1,\"keys\":{{\"trusted-a\":\"{public_key}\"}}}}"),
        )
        .unwrap();
        fs::set_permissions(path, fs::Permissions::from_mode(0o600)).unwrap();
    }

    #[cfg(target_os = "linux")]
    fn signed_test_fence_command(
        signing_key: &ed25519_dalek::SigningKey,
        node_id: &str,
        issued_at: u64,
        expires_at: u64,
    ) -> LibvirtFenceCommand {
        use ed25519_dalek::Signer;

        let claims = homekhelper_privileged::LibvirtFenceGrantClaims {
            version: 1,
            cluster_id: "cluster-a".into(),
            node_id: node_id.into(),
            authority_epoch: 2,
            operation_id: "transfer-2".into(),
            issued_at_unix_seconds: issued_at,
            expires_at_unix_seconds: expires_at,
        };
        let bytes = libvirt_grant_signing_bytes(&claims).unwrap();
        let signature = signing_key.sign(&bytes);
        LibvirtFenceCommand {
            cluster_id: claims.cluster_id.clone(),
            node_id: claims.node_id.clone(),
            authority_epoch: claims.authority_epoch,
            operation_id: claims.operation_id.clone(),
            grant: homekhelper_privileged::SignedLibvirtFenceGrant {
                claims,
                signatures: vec![homekhelper_privileged::LibvirtFenceGrantSignature {
                    key_id: "trusted-a".into(),
                    signature_hex: test_hex(&signature.to_bytes()),
                }],
            },
        }
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn libvirt_grants_require_trusted_unexpired_signatures_bound_to_request() {
        use std::os::unix::fs::PermissionsExt;

        let nonce = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_nanos();
        let root = std::env::temp_dir().join(format!("homekhelper-libvirt-grants-{nonce}"));
        fs::create_dir(&root).unwrap();
        fs::set_permissions(&root, fs::Permissions::from_mode(0o700)).unwrap();
        let trust = root.join("keys.json");
        let trusted_key = ed25519_dalek::SigningKey::from_bytes(&[21; 32]);
        let wrong_key = ed25519_dalek::SigningKey::from_bytes(&[22; 32]);
        write_test_fence_trust(&trust, &trusted_key);
        let owner_uid = fs::metadata(&root).unwrap().uid();

        let valid = signed_test_fence_command(&trusted_key, "node-old", 1_000, 1_200);
        assert!(verify_libvirt_fence_grant_at(&valid, &trust, owner_uid, 1_100).is_ok());

        let mut tampered = valid.clone();
        tampered.grant.claims.operation_id = "transfer-tampered".into();
        tampered.operation_id = "transfer-tampered".into();
        assert!(verify_libvirt_fence_grant_at(&tampered, &trust, owner_uid, 1_100).is_err());

        let wrong_signer = signed_test_fence_command(&wrong_key, "node-old", 1_000, 1_200);
        assert!(verify_libvirt_fence_grant_at(&wrong_signer, &trust, owner_uid, 1_100).is_err());

        let expired = signed_test_fence_command(&trusted_key, "node-old", 900, 1_000);
        assert!(verify_libvirt_fence_grant_at(&expired, &trust, owner_uid, 1_001).is_err());

        let stale = signed_test_fence_command(&trusted_key, "node-old", 100, 500);
        assert!(verify_libvirt_fence_grant_at(&stale, &trust, owner_uid, 1_100).is_err());

        use ed25519_dalek::Signer;
        let quorum_key = ed25519_dalek::SigningKey::from_bytes(&[23; 32]);
        let quorum_public = test_hex(quorum_key.verifying_key().as_bytes());
        let trusted_public = test_hex(trusted_key.verifying_key().as_bytes());
        fs::write(
            &trust,
            format!(
                "{{\"threshold\":2,\"keys\":{{\"trusted-a\":\"{trusted_public}\",\"trusted-b\":\"{quorum_public}\"}}}}"
            ),
        )
        .unwrap();
        fs::set_permissions(&trust, fs::Permissions::from_mode(0o600)).unwrap();
        let mut quorum_grant = valid.clone();
        let quorum_signature =
            quorum_key.sign(&libvirt_grant_signing_bytes(&valid.grant.claims).unwrap());
        quorum_grant
            .grant
            .signatures
            .push(homekhelper_privileged::LibvirtFenceGrantSignature {
                key_id: "trusted-b".into(),
                signature_hex: test_hex(&quorum_signature.to_bytes()),
            });
        assert!(verify_libvirt_fence_grant_at(&quorum_grant, &trust, owner_uid, 1_100).is_ok());
        quorum_grant.grant.signatures.pop();
        assert!(verify_libvirt_fence_grant_at(&quorum_grant, &trust, owner_uid, 1_100).is_err());
        fs::remove_dir_all(root).unwrap();
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn legacy_libvirt_fence_receipts_restore_as_completed() {
        let ledger: LibvirtFenceLedger = serde_json::from_str(
            r#"{"fences":{"cluster-a:node-old":{"cluster_id":"cluster-a","node_id":"node-old","domain_uuid":"12345678-abcd-90ef-1234-567890abcdef","authority_epoch":4,"operation_id":"transfer-4"}}}"#,
        )
        .unwrap();

        assert_eq!(
            ledger.fences["cluster-a:node-old"].state,
            LibvirtFenceRecordState::Fenced
        );
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn libvirt_fencing_recovers_pending_durable_intent_after_interrupted_stop() {
        use std::os::unix::fs::PermissionsExt;

        let nonce = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_nanos();
        let root = std::env::temp_dir().join(format!("homekhelper-libvirt-fence-{nonce}"));
        fs::create_dir(&root).unwrap();
        fs::set_permissions(&root, fs::Permissions::from_mode(0o700)).unwrap();
        let config = root.join("config.json");
        let ledger = root.join("ledger.json");
        let lock = root.join("fencing.lock");
        let trust = root.join("keys.json");
        let virsh = root.join("virsh");
        let state = root.join("domain-state");
        let autostart = root.join("autostart-state");
        let log = root.join("virsh.log");
        let fail_once = root.join("fail-once");
        let domain_uuid = "12345678-abcd-90ef-1234-567890abcdef";
        let node_config =
            format!("{{\"clusters\":{{\"cluster-a\":{{\"node-old\":\"{domain_uuid}\"}}}}}}");
        fs::write(&config, node_config).unwrap();
        fs::set_permissions(&config, fs::Permissions::from_mode(0o600)).unwrap();
        let signing_key = ed25519_dalek::SigningKey::from_bytes(&[7; 32]);
        write_test_fence_trust(&trust, &signing_key);
        fs::write(&state, "running\n").unwrap();
        fs::write(&autostart, "enable\n").unwrap();
        let script = format!(
            "#!/bin/sh\nset -eu\nprintf '%s\\n' \"$*\" >> '{}'\n[ \"$1\" = --connect ] && [ \"$2\" = qemu:///system ]\nshift 2\ncase \"$1\" in\n  autostart) [ \"$2\" = --disable ] && [ \"$3\" = '{domain_uuid}' ]; echo disable > '{}' ;;\n  domstate) [ \"$3\" = '{domain_uuid}' ]; if [ -e '{}' ]; then rm '{}'; exit 24; fi; cat '{}' ;;\n  destroy) [ \"$2\" = --domain ] && [ \"$3\" = '{domain_uuid}' ]; echo 'shut off' > '{}' ;;\n  dominfo) [ \"$2\" = --domain ] && [ \"$3\" = '{domain_uuid}' ]; printf 'Name: test\\nUUID: {domain_uuid}\\nAutostart: '; cat '{}' ;;\n  *) exit 23 ;;\nesac\n",
            log.display(),
            autostart.display(),
            fail_once.display(),
            fail_once.display(),
            state.display(),
            state.display(),
            autostart.display()
        );
        fs::write(&virsh, script).unwrap();
        fs::set_permissions(&virsh, fs::Permissions::from_mode(0o700)).unwrap();
        let owner_uid = fs::metadata(&root).unwrap().uid();
        let command = signed_test_fence_command(&signing_key, "node-old", 1_000, 1_200);
        let backend = LibvirtFenceBackend {
            config_path: &config,
            ledger_path: &ledger,
            lock_path: &lock,
            trust_path: &trust,
            virsh: &virsh,
            owner_uid,
            now_unix_seconds: 1_100,
        };

        let authority_check = LibvirtAuthorityCheckCommand {
            cluster_id: "cluster-a".into(),
            node_id: "node-old".into(),
            authority_epoch: 2,
        };
        check_libvirt_authority_with(&authority_check, &backend)
            .expect("running, autostart-enabled unfenced local VM may hold authority");
        fs::write(&fail_once, "fail next domstate query\n").unwrap();

        assert!(fence_libvirt_domain_with(&command, &backend).is_err());
        let pending_ledger: LibvirtFenceLedger =
            serde_json::from_slice(&fs::read(&ledger).unwrap()).unwrap();
        assert_eq!(
            pending_ledger
                .fences
                .get("cluster-a:node-old")
                .unwrap()
                .state,
            LibvirtFenceRecordState::Pending
        );
        assert!(verify_libvirt_fence_with(&command, &backend).is_err());
        assert!(check_libvirt_authority_with(&authority_check, &backend).is_err());

        // Retrying the exact signed operation completes the idempotent stop and advances the
        // already durable intent to a verified fence receipt.
        let receipt = fence_libvirt_domain_with(&command, &backend).unwrap();
        assert_eq!(receipt.domain_uuid, domain_uuid);
        assert_eq!(fs::read_to_string(&state).unwrap().trim(), "shut off");
        assert_eq!(fs::read_to_string(&autostart).unwrap().trim(), "disable");
        assert!(ledger.exists());
        let committed_ledger: LibvirtFenceLedger =
            serde_json::from_slice(&fs::read(&ledger).unwrap()).unwrap();
        assert_eq!(
            committed_ledger
                .fences
                .get("cluster-a:node-old")
                .unwrap()
                .state,
            LibvirtFenceRecordState::Fenced
        );
        assert_eq!(
            verify_libvirt_fence_with(&command, &backend).unwrap(),
            receipt
        );
        assert!(check_libvirt_authority_with(&authority_check, &backend).is_err());
        let calls = fs::read_to_string(&log).unwrap();
        assert!(calls.contains("--connect qemu:///system autostart --disable"));
        assert!(calls.contains("--connect qemu:///system destroy --domain"));
        assert!(calls.contains("--connect qemu:///system dominfo --domain"));
        fs::remove_dir_all(root).unwrap();
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn libvirt_fencing_fails_closed_on_stale_epochs_locked_state_and_unallowlisted_nodes() {
        use std::os::unix::fs::PermissionsExt;

        let nonce = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_nanos();
        let root = std::env::temp_dir().join(format!("homekhelper-libvirt-deny-{nonce}"));
        fs::create_dir(&root).unwrap();
        fs::set_permissions(&root, fs::Permissions::from_mode(0o700)).unwrap();
        let config = root.join("config.json");
        let ledger = root.join("ledger.json");
        let lock = root.join("fencing.lock");
        let trust = root.join("keys.json");
        let virsh = root.join("virsh");
        let domain_uuid = "12345678-abcd-90ef-1234-567890abcdef";
        fs::write(
            &config,
            format!("{{\"clusters\":{{\"cluster-a\":{{\"node-old\":\"{domain_uuid}\"}}}}}}"),
        )
        .unwrap();
        fs::set_permissions(&config, fs::Permissions::from_mode(0o600)).unwrap();
        let signing_key = ed25519_dalek::SigningKey::from_bytes(&[8; 32]);
        write_test_fence_trust(&trust, &signing_key);
        // The fake provider refuses every command. These cases must be rejected before it runs.
        fs::write(&virsh, "#!/bin/sh\nexit 99\n").unwrap();
        fs::set_permissions(&virsh, fs::Permissions::from_mode(0o700)).unwrap();
        let owner_uid = fs::metadata(&root).unwrap().uid();
        let command = signed_test_fence_command(&signing_key, "node-other", 1_000, 1_200);
        let backend = LibvirtFenceBackend {
            config_path: &config,
            ledger_path: &ledger,
            lock_path: &lock,
            trust_path: &trust,
            virsh: &virsh,
            owner_uid,
            now_unix_seconds: 1_100,
        };
        assert!(fence_libvirt_domain_with(&command, &backend).is_err());
        assert!(!ledger.exists());
        fs::write(&lock, "stale lock\n").unwrap();
        assert!(fence_libvirt_domain_with(&command, &backend).is_err());
        fs::remove_dir_all(root).unwrap();
    }

    #[test]
    fn named_tpm_credential_rejects_untrusted_names_before_spawning() {
        assert!(systemd_creds_tpm_named("encrypt", b"x", 4096, "../credential").is_err());
        assert!(systemd_creds_tpm_named("run", b"x", 4096, "homekhelper-luks-data").is_err());
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn boot_unlock_provision_command_validates_on_linux() {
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
        assert!(command.validate().is_ok());
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn md_raid_live_preflight_rejects_occupied_or_non_disk_members() {
        let safe = MdRaidDeviceFacts {
            device_type: "disk".into(),
            read_only: false,
            has_children: false,
            has_mounts: false,
            filesystem: None,
            partition_table: None,
            has_holders: false,
        };
        assert!(validate_md_raid_member_facts(&safe).is_ok());

        let mut invalid = safe.clone();
        invalid.device_type = "part".into();
        assert!(validate_md_raid_member_facts(&invalid).is_err());
        invalid = safe.clone();
        invalid.read_only = true;
        assert!(validate_md_raid_member_facts(&invalid).is_err());
        invalid = safe.clone();
        invalid.has_children = true;
        assert!(validate_md_raid_member_facts(&invalid).is_err());
        invalid = safe.clone();
        invalid.has_mounts = true;
        assert!(validate_md_raid_member_facts(&invalid).is_err());
        invalid = safe.clone();
        invalid.filesystem = Some("ext4".into());
        assert!(validate_md_raid_member_facts(&invalid).is_err());
        invalid = safe.clone();
        invalid.partition_table = Some("gpt".into());
        assert!(validate_md_raid_member_facts(&invalid).is_err());
        invalid = safe;
        invalid.has_holders = true;
        assert!(validate_md_raid_member_facts(&invalid).is_err());
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn md_raid_assembly_preflight_allows_only_unmounted_verified_members() {
        let raid_member = MdRaidDeviceFacts {
            device_type: "disk".into(),
            read_only: false,
            has_children: false,
            has_mounts: false,
            filesystem: Some("linux_raid_member".into()),
            partition_table: None,
            has_holders: false,
        };
        assert!(validate_md_raid_assembly_member_facts(&raid_member).is_ok());

        let mut invalid = raid_member.clone();
        invalid.filesystem = Some("ext4".into());
        assert!(validate_md_raid_assembly_member_facts(&invalid).is_err());
        invalid = raid_member.clone();
        invalid.has_mounts = true;
        assert!(validate_md_raid_assembly_member_facts(&invalid).is_err());
        invalid = raid_member.clone();
        invalid.has_holders = true;
        assert!(validate_md_raid_assembly_member_facts(&invalid).is_err());
        invalid = raid_member;
        invalid.has_children = true;
        assert!(validate_md_raid_assembly_member_facts(&invalid).is_err());
        assert!(validate_md_raid_target_inactive(false, false).is_ok());
        assert!(validate_md_raid_target_inactive(true, false).is_err());
        assert!(validate_md_raid_target_inactive(false, true).is_err());
    }

    #[test]
    fn retryable_container_lifecycle_actions_only_accept_their_converged_state() {
        assert!(container_action_already_satisfied(
            &ContainerAction::Start,
            true,
            true
        ));
        assert!(!container_action_already_satisfied(
            &ContainerAction::Start,
            true,
            false
        ));
        assert!(!container_action_already_satisfied(
            &ContainerAction::Start,
            false,
            false
        ));

        assert!(container_action_already_satisfied(
            &ContainerAction::Stop,
            false,
            false
        ));
        assert!(container_action_already_satisfied(
            &ContainerAction::Stop,
            true,
            false
        ));
        assert!(!container_action_already_satisfied(
            &ContainerAction::Stop,
            true,
            true
        ));

        assert!(container_action_already_satisfied(
            &ContainerAction::Remove,
            false,
            false
        ));
        assert!(!container_action_already_satisfied(
            &ContainerAction::Remove,
            true,
            false
        ));
        assert!(!container_action_already_satisfied(
            &ContainerAction::Create,
            true,
            true
        ));
        assert!(!container_action_already_satisfied(
            &ContainerAction::Rename,
            false,
            false
        ));
    }

    #[test]
    fn container_network_ownership_requires_the_homekhelper_label() {
        assert_eq!(
            homekhelper_network_create_arguments("media-private"),
            [
                "network",
                "create",
                "--label",
                "io.homekhelper.managed=true",
                "media-private"
            ]
        );
        assert!(
            parse_homekhelper_managed_network_labels(br#"{"io.homekhelper.managed":"true"}"#)
                .unwrap()
        );
        assert!(
            !parse_homekhelper_managed_network_labels(br#"{"io.homekhelper.managed":"false"}"#)
                .unwrap()
        );
        assert!(
            !parse_homekhelper_managed_network_labels(br#"{"com.example.owner":"homekhelper"}"#)
                .unwrap()
        );
        assert!(!parse_homekhelper_managed_network_labels(b"null").unwrap());
        assert!(parse_homekhelper_managed_network_labels(b"[]").is_err());
        assert!(parse_homekhelper_managed_network_labels(b"not-json").is_err());
    }

    #[test]
    fn managed_directory_traverse_acl_allows_only_the_service_user_execute_bit() {
        let valid = "user::rwx\nuser:991:--x\ngroup::---\nmask::--x\nother::---\n";
        assert!(managed_directory_acl_is_only_homekhelper_traverse(
            valid, "991"
        ));
        assert!(!managed_directory_acl_is_only_homekhelper_traverse(
            valid, "992"
        ));
        assert!(!managed_directory_acl_is_only_homekhelper_traverse(
            &valid.replace("user:991:--x", "user:991:r-x"),
            "991"
        ));
        assert!(!managed_directory_acl_is_only_homekhelper_traverse(
            &valid.replace("group::---", "group:1000:--x\ngroup::---"),
            "991"
        ));
    }

    #[test]
    fn openvscode_inspection_accepts_only_exact_docker_or_podman_names() {
        let expected = "hk-openvscode-12345678-1234-4234-8234-123456789abc";

        assert!(openvscode_inspected_name_matches(expected, expected));
        assert!(openvscode_inspected_name_matches(
            &format!("/{expected}"),
            expected
        ));
        assert!(!openvscode_inspected_name_matches(
            &format!("{expected}-attacker"),
            expected
        ));
        assert!(!openvscode_inspected_name_matches(
            &format!("{expected}/attacker"),
            expected
        ));
        assert!(!openvscode_inspected_name_matches(
            &format!("//{expected}"),
            expected
        ));
        assert!(!openvscode_inspected_name_matches(
            "hk-openvscode-other",
            expected
        ));
    }

    #[test]
    fn openvscode_runtime_error_diagnostics_are_bounded_and_redacted() {
        let input = format!(
            "denied password=hunter2 Authorization: Bearer supersecret api_key=abc \"private_key\":\"private-secret\" SSH_KEY=ssh-secret client_secret:client-secret {}",
            "x".repeat(2048)
        );
        let output = redact_openvscode_diagnostic(&input);

        assert!(output.contains("password=<redacted>"));
        assert!(output.contains("Authorization: Bearer <redacted>"));
        assert!(output.contains("api_key=<redacted>"));
        assert!(output.contains("\"private_key\":<redacted>"));
        assert!(output.contains("SSH_KEY=<redacted>"));
        assert!(output.contains("client_secret:<redacted>"));
        assert!(!output.contains("hunter2"));
        assert!(!output.contains("supersecret"));
        assert!(!output.contains("abc"));
        assert!(!output.contains("private-secret"));
        assert!(!output.contains("ssh-secret"));
        assert!(!output.contains("client-secret"));
        assert!(output.chars().count() <= 1024);
    }

    #[test]
    fn samba_removal_lookup_fails_closed_on_passdb_errors_and_truncation() {
        let listing = BoundedCapture {
            bytes: b"family:1000:Family\nfamily-friend:1001:Friend\n".to_vec(),
            exceeded: false,
        };

        assert!(samba_account_exists_in_listing(true, &listing, "family").unwrap());
        assert!(!samba_account_exists_in_listing(true, &listing, "famil").unwrap());
        assert!(!samba_account_exists_in_listing(true, &listing, "missing").unwrap());
        assert!(samba_account_exists_in_listing(false, &listing, "family").is_err());

        let truncated = BoundedCapture {
            bytes: listing.bytes.clone(),
            exceeded: true,
        };
        assert!(samba_account_exists_in_listing(true, &truncated, "family").is_err());
    }

    #[test]
    fn samba_account_batch_checks_every_unix_user_before_mutating_passdb() {
        let accounts = vec![
            SambaAccountApply {
                username: "family".into(),
                password: "one-secret".into(),
                previous_password: None,
                enabled: true,
                previous_enabled: None,
            },
            SambaAccountApply {
                username: "guest".into(),
                password: "another-secret".into(),
                previous_password: None,
                enabled: true,
                previous_enabled: None,
            },
        ];
        let mut checked = Vec::new();
        let mut applied = Vec::new();

        let result = apply_samba_accounts_transactionally(
            &accounts,
            |username| {
                checked.push(username.to_owned());
                Ok(username == "family")
            },
            |_| panic!("passdb must not be inspected after Unix preflight failed"),
            |account, _| {
                applied.push(account.username.clone());
                Ok(())
            },
            |_, _| Ok(()),
        );

        assert!(result.is_err());
        assert_eq!(checked, ["family", "guest"]);
        assert!(applied.is_empty());
    }

    #[test]
    fn samba_account_batch_applies_only_after_all_unix_users_are_present() {
        let accounts = vec![
            SambaAccountApply {
                username: "family".into(),
                password: "one-secret".into(),
                previous_password: None,
                enabled: true,
                previous_enabled: None,
            },
            SambaAccountApply {
                username: "guest".into(),
                password: "another-secret".into(),
                previous_password: None,
                enabled: true,
                previous_enabled: None,
            },
        ];
        let mut checked = Vec::new();
        let mut applied = Vec::new();

        apply_samba_accounts_transactionally(
            &accounts,
            |username| {
                checked.push(username.to_owned());
                Ok(true)
            },
            |_| Ok(false),
            |account, existed| {
                assert!(!existed);
                applied.push(account.username.clone());
                Ok(())
            },
            |_, _| Ok(()),
        )
        .unwrap();

        assert_eq!(checked, ["family", "guest"]);
        assert_eq!(applied, ["family", "guest"]);
    }

    #[test]
    fn samba_batch_restores_prior_new_accounts_when_a_later_apply_fails() {
        let accounts = vec![
            SambaAccountApply {
                username: "family".into(),
                password: "one-secret".into(),
                previous_password: None,
                enabled: true,
                previous_enabled: None,
            },
            SambaAccountApply {
                username: "guest".into(),
                password: "another-secret".into(),
                previous_password: None,
                enabled: true,
                previous_enabled: None,
            },
        ];
        let passdb = std::cell::RefCell::new(std::collections::BTreeMap::<String, String>::new());
        let mut rollback_order = Vec::new();

        let result = apply_samba_accounts_transactionally(
            &accounts,
            |_| Ok(true),
            |username| Ok(passdb.borrow().contains_key(username)),
            |account, existed| {
                assert!(!existed);
                if account.username == "guest" {
                    bail!("injected failure while applying second account")
                }
                passdb
                    .borrow_mut()
                    .insert(account.username.clone(), account.password.clone());
                Ok(())
            },
            |account, existed| {
                assert!(!existed);
                rollback_order.push(account.username.clone());
                passdb.borrow_mut().remove(&account.username);
                Ok(())
            },
        );

        assert!(result.is_err());
        assert_eq!(rollback_order, ["family"]);
        assert!(passdb.borrow().is_empty());
    }

    #[test]
    fn samba_batch_preflights_passdb_and_rolls_back_in_reverse_order() {
        let accounts = vec![
            SambaAccountApply {
                username: "first".into(),
                password: "next-first".into(),
                previous_password: Some("old-first".into()),
                enabled: true,
                previous_enabled: Some(true),
            },
            SambaAccountApply {
                username: "second".into(),
                password: "next-second".into(),
                previous_password: Some("old-second".into()),
                enabled: false,
                previous_enabled: Some(true),
            },
            SambaAccountApply {
                username: "third".into(),
                password: "next-third".into(),
                previous_password: None,
                enabled: true,
                previous_enabled: None,
            },
        ];
        let passdb = std::cell::RefCell::new(std::collections::BTreeMap::from([
            ("first".to_owned(), "old-first".to_owned()),
            ("second".to_owned(), "old-second".to_owned()),
        ]));
        let mut checked_users = Vec::new();
        let mut checked_passdb = Vec::new();
        let mut rollback_order = Vec::new();

        let result = apply_samba_accounts_transactionally(
            &accounts,
            |username| {
                checked_users.push(username.to_owned());
                Ok(true)
            },
            |username| {
                checked_passdb.push(username.to_owned());
                Ok(passdb.borrow().contains_key(username))
            },
            |account, existed| {
                assert_eq!(existed, account.previous_password.is_some());
                if account.username == "third" {
                    bail!("injected later apply failure")
                }
                passdb
                    .borrow_mut()
                    .insert(account.username.clone(), account.password.clone());
                Ok(())
            },
            |account, existed| {
                rollback_order.push(account.username.clone());
                if existed {
                    passdb.borrow_mut().insert(
                        account.username.clone(),
                        account.previous_password.clone().unwrap(),
                    );
                } else {
                    passdb.borrow_mut().remove(&account.username);
                }
                Ok(())
            },
        );

        assert!(result.is_err());
        assert_eq!(checked_users, ["first", "second", "third"]);
        assert_eq!(checked_passdb, ["first", "second", "third"]);
        assert_eq!(rollback_order, ["second", "first"]);
        assert_eq!(passdb.borrow()["first"], "old-first");
        assert_eq!(passdb.borrow()["second"], "old-second");
    }

    #[test]
    fn samba_batch_reports_rollback_failure_without_exposing_passwords() {
        let accounts = vec![
            SambaAccountApply {
                username: "first".into(),
                password: "new-secret-first".into(),
                previous_password: Some("old-secret-first".into()),
                enabled: true,
                previous_enabled: Some(true),
            },
            SambaAccountApply {
                username: "second".into(),
                password: "new-secret-second".into(),
                previous_password: None,
                enabled: true,
                previous_enabled: None,
            },
        ];

        let error = apply_samba_accounts_transactionally(
            &accounts,
            |_| Ok(true),
            |username| Ok(username == "first"),
            |account, _| {
                if account.username == "second" {
                    bail!("injected apply failure")
                }
                Ok(())
            },
            |_, _| bail!("injected restore failure"),
        )
        .unwrap_err()
        .to_string();

        assert!(error.contains("rollback also failed"));
        assert!(error.contains("first: injected restore failure"));
        assert!(!error.contains("new-secret"));
        assert!(!error.contains("old-secret"));
    }

    #[test]
    fn samba_new_account_is_removed_when_service_reload_fails() {
        let account = SambaAccountApply {
            username: "family".into(),
            password: "new-secret".into(),
            previous_password: None,
            enabled: true,
            previous_enabled: None,
        };
        let passdb = std::cell::RefCell::new(None::<String>);
        let reloads = Cell::new(0);
        let removes = Cell::new(0);

        let result = apply_samba_account_with_compensation(
            &account,
            false,
            |password, is_new| {
                assert!(is_new);
                *passdb.borrow_mut() = Some(password.to_owned());
                Ok(())
            },
            |_| Ok(()),
            || {
                let count = reloads.get() + 1;
                reloads.set(count);
                if count == 1 {
                    bail!("injected smbd reload failure")
                }
                Ok(())
            },
            || {
                remove_new_samba_account_if_present(
                    "family",
                    |_| Ok(passdb.borrow().is_some()),
                    |_| {
                        removes.set(removes.get() + 1);
                        *passdb.borrow_mut() = None;
                        Ok(())
                    },
                )
            },
        );

        assert!(result.is_err());
        assert_eq!(*passdb.borrow(), None);
        assert_eq!(removes.get(), 1);
        assert_eq!(reloads.get(), 2);
    }

    #[test]
    fn samba_password_failure_before_passdb_creation_skips_removal_and_reload() {
        let account = SambaAccountApply {
            username: "family".into(),
            password: "new-secret".into(),
            previous_password: None,
            enabled: true,
            previous_enabled: None,
        };
        let removals = Cell::new(0);
        let reloads = Cell::new(0);

        let result = apply_samba_account_with_compensation(
            &account,
            false,
            |_, is_new| {
                assert!(is_new);
                bail!("injected smbpasswd failure before passdb creation")
            },
            |_| panic!("account enable should not run after password creation failed"),
            || {
                reloads.set(reloads.get() + 1);
                Ok(())
            },
            || {
                remove_new_samba_account_if_present(
                    "family",
                    |_| Ok(false),
                    |_| {
                        removals.set(removals.get() + 1);
                        Ok(())
                    },
                )
            },
        );

        let error = format!("{:#}", result.unwrap_err());
        assert!(error.contains("injected smbpasswd failure before passdb creation"));
        assert_eq!(removals.get(), 0);
        assert_eq!(reloads.get(), 0);
    }

    #[test]
    fn samba_rotation_restores_prior_secret_and_enabled_state_after_reload_failure() {
        let account = SambaAccountApply {
            username: "family".into(),
            password: "new-secret".into(),
            previous_password: Some("old-secret".into()),
            enabled: false,
            previous_enabled: Some(true),
        };
        let passdb = std::cell::RefCell::new("old-secret".to_owned());
        let enabled = Cell::new(true);
        let reloads = Cell::new(0);

        let result = apply_samba_account_with_compensation(
            &account,
            true,
            |password, is_new| {
                assert!(!is_new);
                *passdb.borrow_mut() = password.to_owned();
                Ok(())
            },
            |state| {
                enabled.set(state);
                Ok(())
            },
            || {
                let count = reloads.get() + 1;
                reloads.set(count);
                if count == 1 {
                    bail!("injected smbd reload failure")
                }
                Ok(())
            },
            || unreachable!("existing identities are restored, not removed"),
        );

        assert!(result.is_err());
        assert_eq!(*passdb.borrow(), "old-secret");
        assert!(enabled.get());
        assert_eq!(reloads.get(), 2);
    }

    #[test]
    fn samba_disable_compensates_after_service_reload_failure() {
        let enabled = Cell::new(true);
        let reloads = Cell::new(0);
        let result = set_samba_account_enabled_with_compensation(
            true,
            false,
            |state| {
                enabled.set(state);
                Ok(())
            },
            || {
                let count = reloads.get() + 1;
                reloads.set(count);
                if count == 1 {
                    bail!("injected smbd reload failure")
                }
                Ok(())
            },
        );
        assert!(result.is_err());
        assert!(enabled.get());
        assert_eq!(reloads.get(), 2);
    }

    #[test]
    fn container_runtime_child_is_killed_and_reaped_after_timeout() {
        let mut child = Command::new("/bin/sleep")
            .arg("30")
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()
            .unwrap();
        let started = Instant::now();

        let error = wait_for_child_with_timeout(
            &mut child,
            Duration::from_millis(50),
            "test container runtime command",
        )
        .unwrap_err();

        assert!(format!("{error:#}").contains("timed out after 0.050 seconds"));
        assert!(started.elapsed() < Duration::from_secs(2));
        assert!(
            child.try_wait().unwrap().is_some(),
            "timed-out child was not reaped"
        );
    }

    #[test]
    fn stalled_samba_account_command_is_killed_before_the_client_deadline() {
        let mut child = system_command("/bin/sleep")
            .arg("30")
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .spawn()
            .unwrap();
        let started = Instant::now();

        let error = wait_for_child_with_timeout(
            &mut child,
            SAMBA_ACCOUNT_COMMAND_TIMEOUT,
            "Samba account command",
        )
        .unwrap_err();

        assert!(format!("{error:#}").contains("Samba account command timed out"));
        assert!(started.elapsed() < Duration::from_secs(5));
        assert!(
            child.try_wait().unwrap().is_some(),
            "timed-out Samba command was not reaped"
        );
    }

    #[test]
    fn stalled_samba_service_command_is_bounded() {
        let mut command = system_command("/bin/sleep");
        command.arg("30");
        let started = Instant::now();

        let error = run_samba_command(&mut command, "Samba reload").unwrap_err();

        assert!(format!("{error:#}").contains("Samba reload timed out"));
        assert!(started.elapsed() < Duration::from_secs(5));
    }

    #[test]
    fn container_action_timeouts_allow_image_pulls_longer_than_local_queries() {
        assert!(
            homekhelper_privileged::container_action_timeout(&ContainerAction::PullImage)
                > homekhelper_privileged::container_action_timeout(&ContainerAction::List)
        );
        assert_eq!(
            homekhelper_privileged::container_action_timeout(&ContainerAction::List),
            Duration::from_secs(30)
        );
    }

    #[test]
    fn managed_container_operation_lock_serializes_same_id_without_blocking_other_ids() {
        let parent = std::env::temp_dir().join(format!(
            "homekhelper-volume-lock-{}",
            SystemTime::now()
                .duration_since(UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ));
        fs::create_dir(&parent).unwrap();

        let held = managed_container_operation_lock_at(&parent, "media-app").unwrap();
        let unrelated = managed_container_operation_lock_at(&parent, "other-app").unwrap();
        drop(unrelated);

        let worker_parent = parent.clone();
        let (waiting_tx, waiting_rx) = std::sync::mpsc::channel();
        let (acquired_tx, acquired_rx) = std::sync::mpsc::channel();
        let worker = std::thread::spawn(move || {
            waiting_tx.send(()).unwrap();
            let lock = managed_container_operation_lock_at(&worker_parent, "media-app").unwrap();
            acquired_tx.send(()).unwrap();
            drop(lock);
        });
        waiting_rx.recv_timeout(Duration::from_secs(1)).unwrap();
        assert!(acquired_rx.recv_timeout(Duration::from_millis(50)).is_err());
        drop(held);
        acquired_rx.recv_timeout(Duration::from_secs(2)).unwrap();
        worker.join().unwrap();

        assert!(managed_container_operation_lock_at(&parent, "../outside").is_err());
        fs::remove_dir_all(parent).unwrap();
    }

    #[test]
    fn storage_topology_changes_serialize_with_workload_root_registration() {
        let parent = std::env::temp_dir().join(format!(
            "homekhelper-volume-root-lock-{}",
            SystemTime::now()
                .duration_since(UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ));
        fs::create_dir(&parent).unwrap();
        // Test through the same lock helper used by mount/unmount while matching the current
        // test runner's directory owner; production supplies UID 0 for the root-owned registry.
        let owner = fs::symlink_metadata(&parent).unwrap().uid();

        let (started_tx, started_rx) = std::sync::mpsc::channel();
        let (created_tx, created_rx) = std::sync::mpsc::channel();
        let worker = with_managed_storage_topology_lock_at(&parent, owner, || {
            let worker_parent = parent.clone();
            let worker = std::thread::spawn(move || {
                started_tx.send(()).unwrap();
                with_container_volume_registry_lock_at(&worker_parent, owner, || {
                    created_tx.send(()).unwrap();
                    Ok(())
                })
                .unwrap();
            });
            started_rx.recv_timeout(Duration::from_secs(1)).unwrap();
            assert!(created_rx.recv_timeout(Duration::from_millis(50)).is_err());
            Ok(worker)
        })
        .unwrap();

        worker.join().unwrap();
        created_rx.recv_timeout(Duration::from_secs(2)).unwrap();
        fs::remove_dir_all(parent).unwrap();
    }

    #[test]
    fn stopped_rollback_container_start_cannot_mutate_source_during_copy() {
        let root = std::env::temp_dir().join(format!(
            "homekhelper-volume-copy-lock-{}",
            SystemTime::now()
                .duration_since(UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ));
        let lock_root = root.join("locks");
        fs::create_dir_all(&lock_root).unwrap();
        let source = root.join("source");
        let destination = root.join("destination");
        fs::write(&source, "stable source snapshot").unwrap();

        let copy_locks = managed_container_operation_locks_at(
            &lock_root,
            &["media-app", "hk-rb-0123456789abcdef01234567"],
        )
        .unwrap();
        let worker_lock_root = lock_root.clone();
        let worker_source = source.clone();
        let (ready_tx, ready_rx) = std::sync::mpsc::channel();
        let (started_tx, started_rx) = std::sync::mpsc::channel();
        let start_worker = std::thread::spawn(move || {
            ready_tx.send(()).unwrap();
            let _start_lock = managed_container_operation_locks_at(
                &worker_lock_root,
                &["hk-rb-0123456789abcdef01234567"],
            )
            .unwrap();
            fs::write(worker_source, "late concurrent write").unwrap();
            started_tx.send(()).unwrap();
        });
        ready_rx.recv_timeout(Duration::from_secs(1)).unwrap();
        assert!(started_rx.recv_timeout(Duration::from_millis(50)).is_err());
        fs::write(&destination, fs::read(&source).unwrap()).unwrap();
        assert_eq!(
            fs::read_to_string(&source).unwrap(),
            "stable source snapshot"
        );
        assert_eq!(
            fs::read_to_string(&destination).unwrap(),
            "stable source snapshot"
        );
        drop(copy_locks);
        started_rx.recv_timeout(Duration::from_secs(2)).unwrap();
        start_worker.join().unwrap();
        assert_eq!(
            fs::read_to_string(&source).unwrap(),
            "late concurrent write"
        );
        assert_eq!(
            fs::read_to_string(&destination).unwrap(),
            "stable source snapshot",
            "the simulated concurrent start cannot alter the copied source snapshot"
        );
        fs::remove_dir_all(root).unwrap();
    }

    #[test]
    fn shared_volume_copy_holds_stack_lock_against_sibling_start() {
        let root = std::env::temp_dir().join(format!(
            "homekhelper-shared-volume-copy-lock-{}-{}",
            std::process::id(),
            SystemTime::now()
                .duration_since(UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ));
        let lock_root = root.join("locks");
        fs::create_dir_all(&lock_root).unwrap();
        let source = root.join("shared-volume");
        let destination = root.join("copied-volume");
        fs::write(&source, "stable shared source").unwrap();

        let copy_ids = managed_volume_operation_ids("media-web", Some("media-stack"));
        let copy_locks = managed_container_operation_locks_at(&lock_root, &copy_ids).unwrap();
        let worker_lock_root = lock_root.clone();
        let worker_source = source.clone();
        let (ready_tx, ready_rx) = std::sync::mpsc::channel();
        let (started_tx, started_rx) = std::sync::mpsc::channel();
        let sibling_start = std::thread::spawn(move || {
            ready_tx.send(()).unwrap();
            let _scope_lock =
                managed_container_operation_locks_at(&worker_lock_root, &["media-stack"]).unwrap();
            fs::write(worker_source, "late sibling write").unwrap();
            started_tx.send(()).unwrap();
        });
        ready_rx.recv_timeout(Duration::from_secs(1)).unwrap();
        assert!(started_rx.recv_timeout(Duration::from_millis(50)).is_err());

        fs::write(&destination, fs::read(&source).unwrap()).unwrap();
        assert_eq!(
            fs::read_to_string(&destination).unwrap(),
            "stable shared source"
        );
        drop(copy_locks);
        started_rx.recv_timeout(Duration::from_secs(2)).unwrap();
        sibling_start.join().unwrap();
        assert_eq!(fs::read_to_string(&source).unwrap(), "late sibling write");
        assert_eq!(
            fs::read_to_string(&destination).unwrap(),
            "stable shared source"
        );
        fs::remove_dir_all(root).unwrap();
    }

    #[test]
    fn shared_volume_copy_retry_requires_a_fresh_consumer_quiescence_check() {
        let source = Path::new("/managed/.homekhelper-shared/media-stack/database");
        let mut inspected_source = None;
        let result =
            ensure_managed_volume_copy_source_quiescent(Some("media-stack"), source, |path| {
                inspected_source = Some(path.to_path_buf());
                bail!("a running container still uses this shared Compose volume")
            });
        assert!(result.is_err());
        assert_eq!(inspected_source.as_deref(), Some(source));

        let mut inspected_private_source = false;
        ensure_managed_volume_copy_source_quiescent(None, source, |_| {
            inspected_private_source = true;
            Ok(())
        })
        .unwrap();
        assert!(!inspected_private_source);
    }

    #[test]
    fn managed_volume_source_mount_and_runtime_state_detect_nested_bind_mounts() {
        let root = std::env::temp_dir().join(format!(
            "homekhelper-volume-mount-check-{}",
            SystemTime::now()
                .duration_since(UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ));
        fs::create_dir_all(&root).unwrap();
        let expected = root.join("app").join("config");
        fs::create_dir_all(&expected).unwrap();
        let other = root.join("other");
        fs::create_dir_all(&other).unwrap();

        let matching_mount = serde_json::json!([{"Source": expected.to_string_lossy()}]);
        let other_mount = serde_json::json!([{"Source": other.to_string_lossy()}]);
        let parent_mount = serde_json::json!([{"Source": root.join("app").to_string_lossy()}]);
        let child_mount =
            serde_json::json!([{"Source": expected.join("nested").to_string_lossy()}]);
        assert!(
            container_runtime_mounts_include_source(&matching_mount.to_string(), &expected)
                .unwrap()
        );
        assert!(
            container_runtime_mounts_include_source(&parent_mount.to_string(), &expected).unwrap(),
            "a parent bind mount can still write into the managed volume"
        );
        assert!(
            container_runtime_mounts_include_source(&child_mount.to_string(), &expected).unwrap(),
            "a child bind mount can still write into part of the managed volume"
        );
        assert!(
            !container_runtime_mounts_include_source(&other_mount.to_string(), &expected).unwrap()
        );
        assert!(!container_runtime_mounts_include_source("null", &expected).unwrap());
        assert!(container_runtime_mounts_include_source("not-json", &expected).is_err());

        assert!(parse_container_runtime_running_state("true\n").unwrap());
        assert!(!parse_container_runtime_running_state("false\n").unwrap());
        assert!(parse_container_runtime_running_state("unknown").is_err());
        fs::remove_dir_all(root).unwrap();
    }

    #[test]
    fn managed_volume_mount_inventory_detects_parent_and_child_bind_mounts() {
        let root = std::env::temp_dir().join(format!(
            "homekhelper-volume-mount-overlap-{}-{}",
            std::process::id(),
            SystemTime::now()
                .duration_since(UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ));
        let volume = root.join("app-a").join("config");
        fs::create_dir_all(&volume).unwrap();
        let nested_path = volume.join("future-subdirectory").join("data");
        let nested_mount = serde_json::json!([{
            "Source": nested_path.to_string_lossy()
        }]);
        let parent_mount = serde_json::json!([{
            "Source": root.to_string_lossy()
        }]);
        let sibling_mount = serde_json::json!([{
            "Source": root.join("other-app").join("config").to_string_lossy()
        }]);

        assert!(
            container_runtime_mounts_overlap_source(&nested_mount.to_string(), &volume).unwrap(),
            "a bind mount below the volume still uses data in the volume"
        );
        assert!(
            container_runtime_mounts_overlap_source(&parent_mount.to_string(), &volume).unwrap(),
            "a bind mount of a parent exposes the managed volume"
        );
        assert!(
            !container_runtime_mounts_overlap_source(&sibling_mount.to_string(), &volume).unwrap()
        );
        assert!(container_runtime_mounts_overlap_source("not-json", &volume).is_err());

        fs::remove_dir_all(root).unwrap();
    }

    #[test]
    fn managed_volume_mount_inventory_normalizes_missing_dotdot_suffix() {
        let root = std::env::temp_dir().join(format!(
            "homekhelper-volume-mount-dotdot-{}-{}",
            std::process::id(),
            SystemTime::now()
                .duration_since(UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ));
        let expected = root.join("managed/app/config");
        fs::create_dir_all(&expected).unwrap();

        // A stopped runtime can retain a bind source whose directory was removed. The path is
        // syntactically `.../missing/../managed/...`, so appending a missing suffix without
        // normalization makes it appear unrelated even though recreating it resolves into the
        // selected managed volume.
        let stale_source = root.join("missing/../managed/app/config/recreated");
        assert!(
            container_runtime_mounts_overlap_source(
                &serde_json::json!([{"Source": stale_source.to_string_lossy()}]).to_string(),
                &expected,
            )
            .unwrap(),
            "a missing runtime source that normalizes into the managed volume must block purge"
        );

        let unrelated = root.join("unrelated");
        assert!(
            !container_runtime_mounts_overlap_source(
                &serde_json::json!([{"Source": unrelated.to_string_lossy()}]).to_string(),
                &expected,
            )
            .unwrap(),
            "normalizing a missing bind source must not claim an unrelated path"
        );

        fs::remove_dir_all(root).unwrap();
    }

    #[test]
    fn managed_volume_retirement_allows_a_live_workload_only_after_it_leaves_the_source() {
        let root = std::env::temp_dir().join(format!(
            "homekhelper-volume-retirement-mount-check-{}",
            SystemTime::now()
                .duration_since(UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ));
        let source = root.join("old-root/app/config");
        let target = root.join("new-root/app/config");
        fs::create_dir_all(&source).unwrap();
        fs::create_dir_all(&target).unwrap();

        let target_only = serde_json::json!([{"Source":target.to_string_lossy()}]).to_string();
        assert!(
            validate_managed_volume_retirement_mount_state(true, Some(&target_only), &source,)
                .is_ok()
        );

        let still_on_source = serde_json::json!([{"Source":source.to_string_lossy()}]).to_string();
        let error =
            validate_managed_volume_retirement_mount_state(true, Some(&still_on_source), &source)
                .unwrap_err();
        assert!(
            error
                .to_string()
                .contains("still mounts the old managed volume")
        );

        assert!(validate_managed_volume_retirement_mount_state(false, None, &source).is_ok());
        assert!(validate_managed_volume_retirement_mount_state(true, None, &source).is_err());
        fs::remove_dir_all(root).unwrap();
    }

    #[test]
    fn workload_start_revalidates_only_managed_bind_mounts() {
        let default_root = PathBuf::from(DEFAULT_CONTAINER_VOLUME_ROOT);
        let removable_root = PathBuf::from("/mnt/archive/.homekhelper/containers");
        let roots = BTreeMap::from([
            ("default".to_owned(), default_root.clone()),
            ("archive".to_owned(), removable_root.clone()),
        ]);
        let output = serde_json::json!([
            {
                "Type": "bind",
                "Source": removable_root.join("media").join("library").to_string_lossy()
            },
            {
                "Type": "bind",
                "Source": "/srv/shared/config"
            },
            {
                "Type": "volume",
                "Source": "/var/lib/docker/volumes/anonymous/_data"
            }
        ]);
        let mut checked = Vec::new();
        let used_roots = managed_container_mount_paths_for_start(
            &output.to_string(),
            &roots,
            |root_id, source| {
                let root = roots.get(root_id).expect("registered managed root");
                checked.push((
                    root_id.to_owned(),
                    managed_volume_mount_identity(root, source)?,
                ));
                Ok(())
            },
        )
        .unwrap();
        assert_eq!(used_roots, BTreeSet::from(["archive".to_owned()]));
        assert_eq!(
            checked,
            [("archive".to_owned(), ("media".into(), "library".into()))]
        );

        let invalid = serde_json::json!([{
            "Type": "bind",
            "Source": removable_root.join("media").to_string_lossy()
        }]);
        assert!(
            managed_container_mount_paths_for_start(
                &invalid.to_string(),
                &roots,
                |root_id, source| managed_volume_mount_identity(
                    roots.get(root_id).unwrap(),
                    source
                )
                .map(|_| ())
            )
            .is_err()
        );

        let default_mount = serde_json::json!([{
            "Type": "bind",
            "Source": default_root.join("media").join("config").to_string_lossy()
        }]);
        assert_eq!(
            managed_container_mount_paths_for_start(
                &default_mount.to_string(),
                &roots,
                |root_id, source| {
                    managed_volume_mount_identity(roots.get(root_id).unwrap(), source).map(|_| ())
                }
            )
            .unwrap(),
            BTreeSet::from(["default".to_owned()])
        );

        let unknown_mount_type = serde_json::json!([{
            "Source": default_root.join("media").join("config").to_string_lossy()
        }]);
        assert!(
            managed_container_mount_paths_for_start(
                &unknown_mount_type.to_string(),
                &roots,
                |_, _| Ok(())
            )
            .is_err()
        );
        assert!(
            managed_container_mount_paths_for_start("not-json", &roots, |_, _| Ok(())).is_err()
        );
    }

    struct FakeSnapshotContainer {
        running: std::cell::Cell<bool>,
        exit_code: i32,
        calls: std::cell::RefCell<Vec<&'static str>>,
    }

    impl SnapshotContainerControl for FakeSnapshotContainer {
        fn is_running(&self) -> Result<bool> {
            self.calls.borrow_mut().push("inspect");
            Ok(self.running.get())
        }

        fn stop_gracefully(&self) -> Result<()> {
            self.calls.borrow_mut().push("stop");
            self.running.set(false);
            Ok(())
        }

        fn last_exit_code(&self) -> Result<i32> {
            self.calls.borrow_mut().push("exit_code");
            Ok(self.exit_code)
        }

        fn start(&self) -> Result<()> {
            self.calls.borrow_mut().push("start");
            self.running.set(true);
            Ok(())
        }
    }

    fn fake_snapshot_container(running: bool, exit_code: i32) -> FakeSnapshotContainer {
        FakeSnapshotContainer {
            running: std::cell::Cell::new(running),
            exit_code,
            calls: std::cell::RefCell::new(Vec::new()),
        }
    }

    #[test]
    fn snapshot_quiescence_journal_round_trips_and_clears_only_after_recovery() {
        let root = std::env::temp_dir().join(format!(
            "homekhelper-snapshot-quiescence-{}",
            uuid::Uuid::new_v4()
        ));
        fs::create_dir_all(&root).unwrap();
        let journal = root.join("quiescence.json");
        let record = ContainerSnapshotQuiescenceRecord {
            runtime: ContainerRuntime::Podman,
            container: "media-web".into(),
            runtime_id: "a".repeat(64),
        };

        write_container_snapshot_quiescence_record_at(&journal, &record, false).unwrap();
        assert_eq!(
            read_container_snapshot_quiescence_record_at(&journal, false).unwrap(),
            Some(record.clone())
        );
        clear_container_snapshot_quiescence_record_at(&journal, false).unwrap();
        assert_eq!(
            read_container_snapshot_quiescence_record_at(&journal, false).unwrap(),
            None
        );
        fs::remove_dir_all(root).unwrap();
    }

    #[test]
    fn interrupted_snapshot_recovery_never_targets_a_different_or_unknown_runtime_identity() {
        let record = ContainerSnapshotQuiescenceRecord {
            runtime: ContainerRuntime::Docker,
            container: "media-web".into(),
            runtime_id: "a".repeat(64),
        };
        assert_eq!(
            snapshot_quiescence_recovery_action(&record, Some(&record.runtime_id), true).unwrap(),
            SnapshotQuiescenceRecoveryAction::ClearRecovered
        );
        assert_eq!(
            snapshot_quiescence_recovery_action(&record, Some(&record.runtime_id), false).unwrap(),
            SnapshotQuiescenceRecoveryAction::StartExactRuntimeId(record.runtime_id.clone())
        );
        assert!(snapshot_quiescence_recovery_action(&record, None, false).is_err());
        assert!(
            snapshot_quiescence_recovery_action(&record, Some(&"b".repeat(64)), false).is_err()
        );
    }

    #[test]
    fn malformed_snapshot_quiescence_journal_fails_closed() {
        let root = std::env::temp_dir().join(format!(
            "homekhelper-invalid-snapshot-quiescence-{}",
            uuid::Uuid::new_v4()
        ));
        fs::create_dir_all(&root).unwrap();
        let journal = root.join("quiescence.json");
        fs::write(&journal, br#"{"runtime":"podman","container":"media-web"}"#).unwrap();
        fs::set_permissions(&journal, fs::Permissions::from_mode(0o600)).unwrap();
        assert!(read_container_snapshot_quiescence_record_at(&journal, false).is_err());
        fs::remove_dir_all(root).unwrap();
    }

    #[test]
    fn app_consistent_snapshot_restores_a_running_workload_after_success_or_failure() {
        let running = fake_snapshot_container(true, 0);
        let snapshot = with_container_gracefully_stopped(&running, || {
            assert!(!running.running.get());
            Ok("snapshot-lease")
        })
        .unwrap();
        assert_eq!(snapshot, "snapshot-lease");
        assert!(running.running.get());
        assert!(running.calls.borrow().contains(&"stop"));
        assert!(running.calls.borrow().contains(&"start"));

        let failed_snapshot = fake_snapshot_container(true, 0);
        assert!(
            with_container_gracefully_stopped(&failed_snapshot, || -> Result<()> {
                bail!("injected snapshot failure")
            })
            .is_err()
        );
        assert!(failed_snapshot.running.get());
        assert!(failed_snapshot.calls.borrow().contains(&"start"));
    }

    #[test]
    fn app_consistent_snapshot_rejects_a_workload_restarted_during_snapshot_creation() {
        let restarted = fake_snapshot_container(true, 0);
        let error = with_container_gracefully_stopped(&restarted, || {
            assert!(!restarted.running.get());
            restarted.running.set(true);
            Ok("snapshot-lease")
        })
        .unwrap_err();

        assert!(format!("{error:#}").contains("restarted while its app-consistent snapshot"));
        assert!(restarted.running.get());
        assert!(!restarted.calls.borrow().contains(&"start"));
    }

    #[test]
    fn app_consistent_snapshot_leaves_stopped_workloads_stopped_and_rejects_force_kill() {
        let stopped = fake_snapshot_container(false, 0);
        with_container_gracefully_stopped(&stopped, || Ok(())).unwrap();
        assert!(!stopped.calls.borrow().contains(&"stop"));
        assert!(!stopped.calls.borrow().contains(&"start"));

        let force_killed = fake_snapshot_container(true, 137);
        let error = with_container_gracefully_stopped(&force_killed, || Ok(())).unwrap_err();
        assert!(format!("{error:#}").contains("force kill"));
        assert!(force_killed.running.get());
    }

    #[test]
    fn privileged_state_validation_rejects_symlink_parents_and_loose_files() {
        let root = std::env::temp_dir().join(format!(
            "homekhelper-priv-state-validation-{}-{}",
            std::process::id(),
            SystemTime::now()
                .duration_since(UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ));
        let secure = root.join("secure");
        fs::create_dir_all(&secure).unwrap();
        let path = secure.join("wireguard");
        fs::write(&path, "wg-home\n").unwrap();
        fs::set_permissions(&path, fs::Permissions::from_mode(0o600)).unwrap();
        assert_eq!(
            read_owned_wireguard_interfaces_at(&path, false).unwrap(),
            BTreeSet::from(["wg-home".to_owned()])
        );
        fs::set_permissions(&path, fs::Permissions::from_mode(0o644)).unwrap();
        assert!(read_owned_wireguard_interfaces_at(&path, false).is_err());
        fs::remove_file(&path).unwrap();
        std::os::unix::fs::symlink(root.join("target"), &path).unwrap();
        assert!(open_checked_state_file(&path, false).is_err());

        let parent_link = root.join("linked-parent");
        std::os::unix::fs::symlink(&secure, &parent_link).unwrap();
        assert!(validate_privileged_state_parent(&parent_link.join("state"), false).is_err());
        fs::remove_dir_all(root).unwrap();
    }

    #[test]
    fn legacy_privileged_state_migration_validates_intent_and_never_reimports() {
        let root = std::env::temp_dir().join(format!(
            "homekhelper-priv-state-migration-{}-{}",
            std::process::id(),
            SystemTime::now()
                .duration_since(UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ));
        let legacy_dir = root.join("legacy");
        let protected = root.join("protected");
        fs::create_dir_all(&legacy_dir).unwrap();
        fs::create_dir_all(&protected).unwrap();
        let legacy_firewall = legacy_dir.join("firewall.json");
        let firewall = protected.join("firewall.json");
        let firewall_backup = protected.join("legacy-firewall.json");
        let legacy_wireguard = legacy_dir.join("wireguard");
        let wireguard = protected.join("wireguard");
        let wireguard_backup = protected.join("legacy-wireguard");
        let receipt = protected.join("migration-complete");
        let bindings = vec![ExternalFirewallBinding {
            exposure_id: "photos".into(),
            address: "192.168.1.10".parse().unwrap(),
            port: 443,
        }];
        fs::write(&legacy_firewall, serde_json::to_vec(&bindings).unwrap()).unwrap();
        fs::write(&legacy_wireguard, "wg-home\n").unwrap();
        fs::set_permissions(&legacy_firewall, fs::Permissions::from_mode(0o600)).unwrap();
        fs::set_permissions(&legacy_wireguard, fs::Permissions::from_mode(0o600)).unwrap();

        let paths = LegacyPrivilegedStatePaths {
            legacy_firewall: &legacy_firewall,
            firewall: &firewall,
            firewall_backup: &firewall_backup,
            legacy_wireguard: &legacy_wireguard,
            wireguard: &wireguard,
            wireguard_backup: &wireguard_backup,
            completion_receipt: &receipt,
        };
        migrate_legacy_privileged_state_at(&paths, false).unwrap();
        assert_eq!(
            read_persisted_firewall_bindings(&firewall, false).unwrap(),
            bindings
        );
        assert_eq!(
            read_owned_wireguard_interfaces_at(&wireguard, false).unwrap(),
            BTreeSet::from(["wg-home".to_owned()])
        );
        assert_eq!(
            fs::read(&firewall_backup).unwrap(),
            fs::read(&legacy_firewall).unwrap()
        );
        assert!(legacy_firewall.exists() && legacy_wireguard.exists());

        fs::remove_file(&firewall).unwrap();
        fs::write(&legacy_firewall, b"invalid untrusted replacement").unwrap();
        assert!(migrate_legacy_privileged_state_at(&paths, false).is_ok());
        assert!(
            !firewall.exists(),
            "completion receipt must prevent reimport from the legacy parent"
        );

        fs::remove_file(&receipt).unwrap();
        fs::set_permissions(&legacy_firewall, fs::Permissions::from_mode(0o644)).unwrap();
        assert!(migrate_legacy_privileged_state_at(&paths, false).is_err());
        assert!(!firewall.exists());
        fs::remove_dir_all(root).unwrap();
    }

    #[test]
    fn legacy_privileged_state_migration_accepts_absent_legacy_parent() {
        let root = std::env::temp_dir().join(format!(
            "homekhelper-priv-state-no-legacy-{}-{}",
            std::process::id(),
            SystemTime::now()
                .duration_since(UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ));
        let protected = root.join("protected");
        fs::create_dir_all(&protected).unwrap();
        let absent_legacy = root.join("not-installed").join("var/lib/homekhelper");
        let firewall = protected.join("firewall.json");
        let wireguard = protected.join("wireguard");
        let paths = LegacyPrivilegedStatePaths {
            legacy_firewall: &absent_legacy.join("privileged-external-firewall.json"),
            firewall: &firewall,
            firewall_backup: &protected.join("legacy-firewall.json"),
            legacy_wireguard: &absent_legacy.join("privileged-wireguard-interfaces"),
            wireguard: &wireguard,
            wireguard_backup: &protected.join("legacy-wireguard"),
            completion_receipt: &protected.join("migration-complete"),
        };

        migrate_legacy_privileged_state_at(&paths, false).unwrap();

        assert!(!firewall.exists());
        assert!(!wireguard.exists());
        assert!(paths.completion_receipt.exists());
        fs::remove_dir_all(root).unwrap();
    }

    #[test]
    fn external_firewall_reconcile_restores_managed_rules_when_apply_fails() {
        let previous = ExternalFirewallBinding {
            exposure_id: "photos".into(),
            address: "192.168.1.10".parse().unwrap(),
            port: 443,
        };
        let requested = ExternalFirewallBinding {
            exposure_id: "photos".into(),
            address: "192.168.1.11".parse().unwrap(),
            port: 443,
        };
        let live = std::cell::RefCell::new(vec![previous.clone()]);
        let result = reconcile_firewall_rules(
            std::slice::from_ref(&previous),
            std::slice::from_ref(&requested),
            |rule| {
                let mut live = live.borrow_mut();
                let before = live.len();
                live.retain(|entry| entry != rule);
                if before == live.len() {
                    bail!("rule is not installed")
                }
                Ok(())
            },
            |rule| {
                if rule == &requested {
                    bail!("injected firewall apply failure")
                }
                live.borrow_mut().push(rule.clone());
                Ok(())
            },
        );
        assert!(result.is_err());
        assert_eq!(*live.borrow(), [previous]);
    }

    #[test]
    fn external_firewall_parser_only_accepts_exact_owned_rules() {
        let foreign_rule = "-A INPUT -p tcp --dport 443 -j ACCEPT";
        let owned_rule = "-A INPUT -d 192.168.1.10/32 -p tcp -m tcp --dport 443 -m comment --comment \"homekhelper-managed-exposure:photos\" -m conntrack --ctstate NEW,ESTABLISHED -j ACCEPT";
        let parsed = parse_owned_firewall_rules(
            "/usr/sbin/iptables",
            &format!("{foreign_rule}\n{owned_rule}\n"),
        )
        .unwrap();
        assert_eq!(
            parsed,
            [ExternalFirewallBinding {
                exposure_id: "photos".into(),
                address: "192.168.1.10".parse().unwrap(),
                port: 443,
            }]
        );
        assert!(
            parse_owned_firewall_rules("/usr/sbin/ip6tables", &format!("{owned_rule}\n"),).is_err()
        );
        let malformed_owned_rule = owned_rule.replace("NEW,ESTABLISHED", "NEW");
        assert!(
            parse_owned_firewall_rules("/usr/sbin/iptables", &format!("{malformed_owned_rule}\n"),)
                .is_err()
        );
    }

    #[test]
    fn external_firewall_ipv6_requires_an_exact_stable_local_global_address() {
        let inventory = serde_json::json!([
            {
                "ifname": "eth-test",
                "addr_info": [
                    {"family":"inet6","scope":"global","local":"2606:4700::20","flags":[]},
                    {"family":"inet6","scope":"global","local":"2001:db8::20","flags":[]},
                    {"family":"inet6","scope":"global","local":"2606:4700::21","flags":["temporary"]},
                    {"family":"inet6","scope":"global","local":"2606:4700::22","flags":["dynamic"]},
                    {"family":"inet6","scope":"link","local":"fe80::1","flags":[]}
                ]
            }
        ]);
        let local = parse_local_global_ipv6_addresses(&inventory).unwrap();
        let stable: std::net::Ipv6Addr = "2606:4700::20".parse().unwrap();
        assert_eq!(local, BTreeSet::from([stable]));

        validate_global_ipv6_destinations(&BTreeSet::from([stable]), &local).unwrap();
        let not_local: std::net::Ipv6Addr = "2606:4700::22".parse().unwrap();
        assert!(validate_global_ipv6_destinations(&BTreeSet::from([not_local]), &local).is_err());

        let binding = ExternalFirewallBinding {
            exposure_id: "v6-site".into(),
            address: stable.into(),
            port: 443,
        };
        assert!(homekhelper_privileged::validate_external_firewall_bindings(&[binding]).is_ok());
        assert!(is_global_unicast_ipv6("2606:4700::20".parse().unwrap()));
        for special_purpose in ["2001:db8::20", "3fff::1", "2002::1", "5f00::1"] {
            assert!(
                !is_global_unicast_ipv6(special_purpose.parse().unwrap()),
                "accepted non-global special-purpose IPv6 address {special_purpose}"
            );
        }
        assert!(!is_global_unicast_ipv6("fd00::20".parse().unwrap()));
        assert!(!is_global_unicast_ipv6("fe80::20".parse().unwrap()));
    }

    #[test]
    fn nftables_parser_and_atomic_plan_accept_only_exact_owned_rules() {
        let binding = ExternalFirewallBinding {
            exposure_id: "photos".into(),
            address: "192.168.1.10".parse().unwrap(),
            port: 443,
        };
        let listing = format!(
            "table inet filter {{\n chain input {{\n  type filter hook input priority filter; policy accept;\n  tcp dport 22 accept # handle 8\n  {} # handle 12\n }}\n}}\n",
            nft_rule_listing(&binding)
        );
        let current = parse_owned_nft_rules(&listing).unwrap();
        assert_eq!(current, [(binding.clone(), 12)]);
        assert_eq!(
            render_nftables_reconcile_script(&current, std::slice::from_ref(&binding)).unwrap(),
            format!(
                "delete rule inet filter input handle 12\ninsert rule inet filter input {}\n",
                nft_rule_command(&binding)
            )
        );
        assert!(parse_owned_nft_rules(&listing.replace("tcp dport 443", "tcp dport 80")).is_err());
        assert!(parse_owned_nft_rules(&listing.replace("# handle 12", "# handle nope")).is_err());
        assert!(
            render_nftables_reconcile_script(
                &[],
                &[ExternalFirewallBinding {
                    address: "8.8.8.8".parse().unwrap(),
                    ..binding
                }]
            )
            .is_err()
        );
        let ipv6 = ExternalFirewallBinding {
            exposure_id: "photos-v6".into(),
            address: "2606:4700::20".parse().unwrap(),
            port: 443,
        };
        assert!(
            homekhelper_privileged::validate_external_firewall_bindings(std::slice::from_ref(
                &ipv6,
            ))
            .is_ok()
        );
        assert!(nft_rule_command(&ipv6).starts_with("ip6 daddr 2606:4700::20 tcp dport 443"));
    }

    #[test]
    fn nftables_persisted_apply_failure_restores_previous_typed_state() {
        let root = std::env::temp_dir().join(format!(
            "homekhelper-nftables-rollback-{}-{}",
            std::process::id(),
            SystemTime::now()
                .duration_since(UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ));
        fs::create_dir(&root).unwrap();
        let state_path = root.join("nftables.json");
        let previous = ExternalFirewallBinding {
            exposure_id: "photos".into(),
            address: "192.168.1.10".parse().unwrap(),
            port: 443,
        };
        let desired = ExternalFirewallBinding {
            exposure_id: "music".into(),
            address: "192.168.1.11".parse().unwrap(),
            port: 443,
        };
        let live = std::cell::RefCell::new(Vec::new());
        reconcile_persisted_firewall_bindings(
            &state_path,
            std::slice::from_ref(&previous),
            false,
            |bindings| {
                *live.borrow_mut() = bindings.to_vec();
                Ok(())
            },
        )
        .unwrap();
        let result = reconcile_persisted_firewall_bindings(
            &state_path,
            std::slice::from_ref(&desired),
            false,
            |bindings| {
                *live.borrow_mut() = bindings.to_vec();
                if bindings == std::slice::from_ref(&desired) {
                    bail!("fake nftables transaction failed")
                }
                Ok(())
            },
        );
        assert!(result.is_err());
        assert_eq!(live.borrow().as_slice(), std::slice::from_ref(&previous));
        assert_eq!(
            read_persisted_firewall_bindings(&state_path, false).unwrap(),
            [previous]
        );
        fs::remove_dir_all(root).unwrap();
    }

    #[test]
    fn external_firewall_lost_apply_reply_restores_prior_persisted_and_live_state() {
        let root = std::env::temp_dir().join(format!(
            "homekhelper-firewall-state-test-{}-{}",
            std::process::id(),
            SystemTime::now()
                .duration_since(UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ));
        fs::create_dir(&root).unwrap();
        let state_path = root.join("managed.json");
        let first = ExternalFirewallBinding {
            exposure_id: "photos".into(),
            address: "192.168.1.10".parse().unwrap(),
            port: 443,
        };
        let second = ExternalFirewallBinding {
            exposure_id: "music".into(),
            address: "192.168.1.11".parse().unwrap(),
            port: 443,
        };
        let live = std::cell::RefCell::new(Vec::new());

        reconcile_persisted_firewall_bindings(
            &state_path,
            std::slice::from_ref(&first),
            false,
            |desired| {
                *live.borrow_mut() = desired.to_vec();
                Ok(())
            },
        )
        .unwrap();
        assert_eq!(
            read_persisted_firewall_bindings(&state_path, false)
                .unwrap()
                .as_slice(),
            std::slice::from_ref(&first)
        );

        // This is the same typed replay used by the systemd startup command.
        let restored = read_persisted_firewall_bindings(&state_path, false).unwrap();
        *live.borrow_mut() = restored;
        assert_eq!(live.borrow().as_slice(), std::slice::from_ref(&first));

        fs::write(
            &state_path,
            serde_json::json!([{
                "exposure_id":"photos",
                "address":"192.168.1.10",
                "port":443,
                "unexpected":"must fail closed"
            }])
            .to_string(),
        )
        .unwrap();
        let command_called = std::cell::Cell::new(false);
        assert!(
            reconcile_persisted_firewall_bindings(&state_path, &[], false, |_| {
                command_called.set(true);
                Ok(())
            },)
            .is_err()
        );
        assert!(!command_called.get());
        write_persisted_firewall_bindings(&state_path, std::slice::from_ref(&first), false)
            .unwrap();

        let result = reconcile_persisted_firewall_bindings(
            &state_path,
            std::slice::from_ref(&second),
            false,
            |desired| {
                if desired == std::slice::from_ref(&second) {
                    // Model iptables having committed the full update while the caller loses
                    // its acknowledgement. The helper's durable transaction must still restore
                    // the prior rule set before reporting failure.
                    *live.borrow_mut() = desired.to_vec();
                    bail!("simulated firewall acknowledgement lost after applying rules")
                }
                *live.borrow_mut() = desired.to_vec();
                Ok(())
            },
        );
        assert!(result.is_err());
        assert_eq!(
            read_persisted_firewall_bindings(&state_path, false)
                .unwrap()
                .as_slice(),
            std::slice::from_ref(&first)
        );
        assert_eq!(live.borrow().as_slice(), std::slice::from_ref(&first));

        reconcile_persisted_firewall_bindings(&state_path, &[], false, |desired| {
            *live.borrow_mut() = desired.to_vec();
            Ok(())
        })
        .unwrap();
        assert!(
            read_persisted_firewall_bindings(&state_path, false)
                .unwrap()
                .is_empty()
        );
        assert!(live.borrow().is_empty());
        fs::remove_dir_all(root).unwrap();
    }

    #[test]
    fn luks_keyslot_verification_distinguishes_removed_slots_from_failures() {
        assert!(classify_luks_keyslot_test(Some(0), b"").unwrap());
        assert!(!classify_luks_keyslot_test(Some(2), b"").unwrap());
        assert!(
            !classify_luks_keyslot_test(Some(1), b"No usable keyslot is available.\n").unwrap()
        );
        assert!(classify_luks_keyslot_test(Some(1), b"I/O error\n").is_err());
        assert!(classify_luks_keyslot_test(Some(3), b"").is_err());
        assert!(classify_luks_keyslot_test(None, b"").is_err());
    }

    #[test]
    fn mountinfo_parser_preserves_live_btrfs_mount_state() {
        let mounts = parse_mountinfo_mounts(
            "36 25 0:32 / /mnt/fast\\040disk rw,nosuid,nodev shared:4 - btrfs /dev/vdb rw,compress=zstd:3\n37 25 0:33 / /mnt/readonly ro,nosuid - btrfs /dev/vdc ro\n38 25 0:34 / /mnt/ext4 rw - ext4 /dev/vdd rw\n",
        );
        assert_eq!(mounts.len(), 3);
        assert_eq!(mounts[0].mount_path, Path::new("/mnt/fast disk"));
        assert_eq!(mounts[0].filesystem_type, "btrfs");
        assert!(!mounts[0].read_only);
        assert!(mounts[1].read_only);
        assert_eq!(mounts[2].filesystem_type, "ext4");
    }

    #[test]
    fn managed_volume_root_rejects_nested_or_replaced_mounts() {
        let root = Path::new("/mnt/archive/.homekhelper/containers");
        let expected = Path::new("/mnt/archive");
        let safe = parse_mountinfo_mounts(
            "36 25 0:32 / /mnt/archive rw,nosuid,nodev - btrfs /dev/vdb rw\n",
        );
        assert!(validate_managed_volume_root_mount_layout(root, Some(expected), &safe).is_ok());

        let root_overmount = parse_mountinfo_mounts(
            "36 25 0:32 / /mnt/archive rw,nosuid,nodev - btrfs /dev/vdb rw\n\
             37 36 0:33 / /mnt/archive/.homekhelper/containers rw,nosuid,nodev - ext4 /dev/vdc rw\n",
        );
        assert!(
            validate_managed_volume_root_mount_layout(root, Some(expected), &root_overmount)
                .is_err()
        );

        let child_overmount = parse_mountinfo_mounts(
            "36 25 0:32 / /mnt/archive rw,nosuid,nodev - btrfs /dev/vdb rw\n\
             37 36 0:33 / /mnt/archive/.homekhelper/containers/media/config rw - ext4 /dev/vdc rw\n",
        );
        assert!(
            validate_managed_volume_root_mount_layout(root, Some(expected), &child_overmount)
                .is_err()
        );

        let replaced_parent = parse_mountinfo_mounts(
            "36 25 0:32 / /mnt/archive rw,nosuid,nodev - ext4 /dev/vdb rw\n",
        );
        assert!(
            validate_managed_volume_root_mount_layout(root, Some(expected), &replaced_parent)
                .is_err()
        );
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn workload_root_inventory_omits_offline_roots_but_rejects_replaced_mounts() {
        assert!(managed_volume_root_should_be_listed("default", false, false).unwrap());
        assert!(managed_volume_root_should_be_listed("archive", true, true).unwrap());
        assert!(!managed_volume_root_should_be_listed("archive", false, false).unwrap());
        assert!(managed_volume_root_should_be_listed("archive", false, true).is_err());
    }

    #[test]
    fn host_mountinfo_parser_tracks_exact_path_device_and_filesystem() {
        let mounts = parse_host_mountinfo(
            "71 33 8:17 / /mnt/homekhelper/storage/media\\040disk rw,nosuid - ext4 /dev/sdb1 rw\n\
             72 33 8:18 / /mnt/homekhelper/storage/media-disk/child rw - btrfs /dev/sdc1 rw\n\
             malformed mountinfo line\n",
        );
        assert_eq!(mounts.len(), 2);
        assert_eq!(mounts[0].mount_major_minor, "8:17");
        assert_eq!(
            mounts[0].mount_path,
            Path::new("/mnt/homekhelper/storage/media disk")
        );
        assert_eq!(mounts[0].filesystem_type, "ext4");
        assert_eq!(mounts[1].mount_major_minor, "8:18");
        assert_eq!(mounts[1].filesystem_type, "btrfs");
    }

    #[test]
    fn storage_mount_options_are_compared_as_fixed_sets() {
        assert_eq!(
            normalized_mount_options("rw,nosuid,nodev,noexec"),
            normalized_mount_options("noexec,nodev,rw,nosuid")
        );
        assert_ne!(
            normalized_mount_options("rw,nosuid,nodev,noexec"),
            normalized_mount_options("rw,exec,nodev,nosuid")
        );
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn startup_mount_reconciliation_is_typed_and_locked_devices_stay_closed() {
        let root = std::env::temp_dir().join(format!(
            "homekhelper-storage-reconcile-{}",
            SystemTime::now()
                .duration_since(UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ));
        fs::create_dir_all(&root).unwrap();

        let mut healthy = storage_mount_test_record();
        healthy.id = "healthy".into();
        healthy.mount_path = root.join("healthy");
        healthy.description = storage_mount_description("healthy");

        let mut locked = storage_mount_test_record();
        locked.id = "encrypted-closed".into();
        locked.filesystem_uuid = "aaaaaaaa-bbbb-cccc-dddd-eeeeeeeeeeee".into();
        locked.device_source = PathBuf::from("/dev/mapper/hk-locked");
        locked.block_device_major_minor = Some("253:2".into());
        locked.mount_path = root.join("encrypted-closed");
        locked.description = storage_mount_description("encrypted-closed");

        let mut changed_target = healthy.clone();
        changed_target.id = "changed-target".into();
        changed_target.mount_path = root.join("some-other-target");
        changed_target.description = storage_mount_description("changed-target");

        let mounts = BTreeMap::from([
            (healthy.id.clone(), healthy.clone()),
            (locked.id.clone(), locked),
            (changed_target.id.clone(), changed_target),
        ]);
        let mut seen = Vec::new();
        let outcomes = reconcile_registered_storage_mounts(&mounts, &root, |command| {
            let value = serde_json::to_value(command)?;
            assert_eq!(value.as_object().unwrap().len(), 1);
            assert!(value.get("filesystem_uuid").is_none());
            assert!(value.get("device").is_none());
            assert!(value.get("mount_path").is_none());
            assert!(value.get("options").is_none());
            assert!(value.get("key").is_none());
            seen.push(command.id.clone());
            match command.id.as_str() {
                "healthy" => Ok((root.join("healthy"), false)),
                "encrypted-closed" => Err(anyhow::anyhow!(
                    "filesystem UUID is unavailable while LUKS is closed"
                )),
                _ => panic!("invalid registry entry reached the recovery backend"),
            }
        });

        assert_eq!(seen, ["encrypted-closed", "healthy"]);
        assert_eq!(outcomes.len(), 3);
        assert!(outcomes[0].1.is_err());
        assert!(outcomes[1].1.is_err());
        assert_eq!(outcomes[2].1.as_ref().unwrap().0, root.join("healthy"));
        fs::remove_dir_all(root).unwrap();
    }

    fn storage_mount_test_record() -> StorageMountRecord {
        StorageMountRecord {
            id: "test-disk".into(),
            filesystem_uuid: "12345678-abcd-90ef-1234-567890abcdef".into(),
            filesystem: ManagedStorageFilesystem::Ext4,
            mount_path: PathBuf::from("/mnt/homekhelper/storage/test-disk"),
            device_source: PathBuf::from("/dev/loop0"),
            description: storage_mount_description("test-disk"),
            legacy_mount_major_minor: None,
            block_device_major_minor: Some("7:0".into()),
        }
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn storage_mount_registry_cannot_alias_one_filesystem_under_multiple_ids() {
        let record = storage_mount_test_record();
        let mounts = BTreeMap::from([(record.id.clone(), record.clone())]);

        assert!(
            ensure_storage_uuid_is_unique(
                &mounts,
                "another-id",
                "12345678-ABCD-90EF-1234-567890ABCDEF"
            )
            .is_err()
        );
        assert!(
            ensure_storage_uuid_is_unique(&mounts, "test-disk", &record.filesystem_uuid).is_ok()
        );
        assert!(
            ensure_storage_uuid_is_unique(
                &mounts,
                "another-id",
                "aaaaaaaa-abcd-90ef-1234-567890abcdef"
            )
            .is_ok()
        );
    }

    #[test]
    fn storage_recovery_checks_uuid_filesystem_source_and_major_minor() {
        let record = storage_mount_test_record();
        let valid = serde_json::json!({"blockdevices":[{
            "name":"/dev/loop0",
            "maj:min":"7:0",
            "fstype":"ext4",
            "uuid":"12345678-abcd-90ef-1234-567890abcdef"
        }]});
        let identity = parse_storage_block_identity(&serde_json::to_vec(&valid).unwrap()).unwrap();
        validate_storage_block_identity(&identity, &record).unwrap();

        for (field, value) in [
            ("uuid", "aaaaaaaa-abcd-90ef-1234-567890abcdef"),
            ("fstype", "btrfs"),
            ("maj:min", "7:1"),
            ("name", "/dev/loop1"),
        ] {
            let mut changed = valid.clone();
            changed["blockdevices"][0][field] = serde_json::json!(value);
            let changed_identity =
                parse_storage_block_identity(&serde_json::to_vec(&changed).unwrap());
            assert!(
                changed_identity
                    .and_then(|identity| validate_storage_block_identity(&identity, &record))
                    .is_err(),
                "changed {field} must reject recovery"
            );
        }
        assert!(parse_storage_block_identity(b"{\"blockdevices\":[]}").is_err());
        assert!(parse_storage_block_identity(b"not-json").is_err());
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn storage_mount_and_block_device_numbers_are_kept_in_separate_spaces() {
        let mut btrfs_record = storage_mount_test_record();
        btrfs_record.filesystem = ManagedStorageFilesystem::Btrfs;
        btrfs_record.block_device_major_minor = Some("7:0".into());

        let btrfs_mount = parse_host_mountinfo(
            "71 33 0:55 / /mnt/homekhelper/storage/test-disk rw,nosuid,nodev,noexec - btrfs /dev/loop0 rw\n",
        );
        assert_eq!(btrfs_mount.len(), 1);
        assert_eq!(btrfs_mount[0].mount_major_minor, "0:55");
        assert_eq!(btrfs_mount[0].source, "/dev/loop0");
        assert!(host_mount_matches_storage_record(
            &btrfs_mount[0],
            &btrfs_record
        ));

        let btrfs_block = serde_json::json!({"blockdevices":[{
            "name":"/dev/loop0",
            "maj:min":"7:0",
            "fstype":"btrfs",
            "uuid":"12345678-abcd-90ef-1234-567890abcdef"
        }]});
        let block_identity =
            parse_storage_block_identity(&serde_json::to_vec(&btrfs_block).unwrap()).unwrap();
        validate_storage_block_identity(&block_identity, &btrfs_record).unwrap();
        assert_ne!(
            btrfs_mount[0].mount_major_minor, block_identity.major_minor,
            "Btrfs mountinfo and block-device ids belong to distinct identity spaces"
        );
        let remounted_btrfs = parse_host_mountinfo(
            "71 33 0:73 / /mnt/homekhelper/storage/test-disk rw,nosuid,nodev,noexec - btrfs /dev/loop0 rw\n",
        );
        assert_eq!(remounted_btrfs.len(), 1);
        assert!(host_mount_matches_storage_record(
            &remounted_btrfs[0],
            &btrfs_record
        ));
        validate_storage_block_identity(&block_identity, &btrfs_record).unwrap();

        let mut ext4_record = storage_mount_test_record();
        ext4_record.block_device_major_minor = Some("8:17".into());
        let ext4_block = serde_json::json!({"blockdevices":[{
            "name":"/dev/loop0",
            "maj:min":"8:17",
            "fstype":"ext4",
            "uuid":"12345678-abcd-90ef-1234-567890abcdef"
        }]});
        let block_identity =
            parse_storage_block_identity(&serde_json::to_vec(&ext4_block).unwrap()).unwrap();
        validate_storage_block_identity(&block_identity, &ext4_record).unwrap();
        let ext4_mount = parse_host_mountinfo(
            "71 33 8:17 / /mnt/homekhelper/storage/test-disk rw,nosuid,nodev,noexec - ext4 /dev/loop0 rw\n",
        );
        assert_eq!(ext4_mount.len(), 1);
        assert_eq!(ext4_mount[0].mount_major_minor, block_identity.major_minor);
        assert!(host_mount_matches_storage_record(
            &ext4_mount[0],
            &ext4_record
        ));
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn legacy_storage_mount_registry_records_remain_readable_but_fail_closed_for_recovery() {
        let mut legacy = serde_json::to_value(storage_mount_test_record()).unwrap();
        let object = legacy.as_object_mut().unwrap();
        object.remove("legacy_mount_major_minor");
        object.remove("block_device_major_minor");
        object.insert("device_major_minor".into(), serde_json::json!("0:55"));

        let record: StorageMountRecord = serde_json::from_value(legacy).unwrap();
        assert_eq!(record.legacy_mount_major_minor.as_deref(), Some("0:55"));
        assert_eq!(record.block_device_major_minor, None);
        validate_storage_mount_record(&record.id, &record, Path::new("/mnt/homekhelper/storage"))
            .unwrap();
        let identity = StorageBlockIdentity {
            source: PathBuf::from("/dev/loop0"),
            major_minor: "7:0".into(),
            filesystem_type: "ext4".into(),
            filesystem_uuid: record.filesystem_uuid.clone(),
        };
        let error = validate_storage_block_identity(&identity, &record).unwrap_err();
        assert!(format!("{error:#}").contains("unmount and remount"));

        let current = serde_json::to_value(storage_mount_test_record()).unwrap();
        assert!(current.get("block_device_major_minor").is_some());
        assert!(current.get("legacy_mount_major_minor").is_none());
        assert!(current.get("device_major_minor").is_none());
    }

    #[test]
    fn storage_recovery_requires_the_recorded_inactive_transient_unit_and_safe_options() {
        let record = storage_mount_test_record();
        let expected = BTreeMap::from([
            ("LoadState".into(), "loaded".into()),
            ("ActiveState".into(), "inactive".into()),
            ("Where".into(), record.mount_path.display().to_string()),
            ("What".into(), record.device_source.display().to_string()),
            ("Type".into(), "ext4".into()),
            ("Options".into(), "rw,nosuid,nodev,noexec".into()),
            ("Description".into(), record.description.clone()),
            (
                "FragmentPath".into(),
                "/run/systemd/transient/mnt-homekhelper-storage-test-disk.mount".into(),
            ),
        ]);
        validate_inactive_storage_mount_unit(&record, &expected).unwrap();
        validate_inactive_storage_mount_unit(
            &record,
            &BTreeMap::from([
                ("LoadState".into(), "not-found".into()),
                ("ActiveState".into(), "inactive".into()),
                (
                    "Description".into(),
                    "mnt-homekhelper-storage-test.mount".into(),
                ),
            ]),
        )
        .unwrap();

        for (key, value) in [
            ("Where", "/mnt/other"),
            ("What", "/dev/loop1"),
            ("Type", "btrfs"),
            ("Options", "rw,nosuid,nodev,noexec,bind"),
            ("Options", "ro,nosuid,nodev,noexec"),
            ("Description", "foreign mount"),
            ("FragmentPath", "/etc/systemd/system/fake.mount"),
        ] {
            let mut changed = expected.clone();
            changed.insert(key.into(), value.into());
            assert!(
                validate_inactive_storage_mount_unit(&record, &changed).is_err(),
                "changed {key} must reject recovery"
            );
        }
        let active = BTreeMap::from([
            ("LoadState".into(), "loaded".into()),
            ("ActiveState".into(), "active".into()),
        ]);
        assert!(validate_inactive_storage_mount_unit(&record, &active).is_err());
        let inconsistent_missing = BTreeMap::from([
            ("LoadState".into(), "not-found".into()),
            ("ActiveState".into(), "inactive".into()),
            ("What".into(), "/dev/loop0".into()),
        ]);
        assert!(validate_inactive_storage_mount_unit(&record, &inconsistent_missing).is_err());
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn supervised_mount_parser_accepts_systemd_escaped_path_units() {
        let content = concat!(
            "# Managed by HomeKhelper. Do not edit.\n",
            "[Unit]\n",
            r"BindsTo=mnt-homekhelper-storage-test\x2ddisk.mount",
            "\n",
            r"After=mnt-homekhelper-storage-test\x2ddisk.mount",
            "\n",
        );
        let units = supervised_mount_units_from_content(content.as_bytes()).unwrap();
        assert_eq!(
            units,
            BTreeSet::from([r"mnt-homekhelper-storage-test\x2ddisk.mount".to_owned()])
        );

        for dependency in [
            r"mnt-homekhelper\q2dstorage.mount",
            "mnt-homekhelper\\xzzstorage.mount",
            "mnt-homekhelper\\\\x2dstorage.mount",
        ] {
            let invalid = format!("[Unit]\nBindsTo={dependency}\n");
            assert!(
                supervised_mount_units_from_content(invalid.as_bytes()).is_err(),
                "invalid systemd escape must be rejected: {dependency:?}"
            );
        }
    }

    #[test]
    fn storage_recovery_refuses_an_occupied_target() {
        let target = PathBuf::from("/mnt/homekhelper/storage/test-disk");
        assert!(ensure_storage_recovery_target_unoccupied(&target, None).is_ok());
        let occupied = HostMountInfo {
            mount_major_minor: "7:0".into(),
            mount_path: target.clone(),
            filesystem_type: "ext4".into(),
            source: "/dev/loop0".into(),
        };
        assert!(ensure_storage_recovery_target_unoccupied(&target, Some(&occupied)).is_err());
        let child = HostMountInfo {
            mount_path: target.join("child"),
            ..occupied
        };
        assert!(ensure_storage_recovery_target_unoccupied(&target, Some(&child)).is_ok());
    }

    #[test]
    fn storage_mount_verifier_accepts_only_safe_filesystem_specific_defaults() {
        let btrfs = normalized_mount_options(
            "rw,nosuid,nodev,noexec,relatime,discard=async,space_cache=v2,subvolid=5,subvol=/",
        );
        assert!(storage_mount_options_are_safe(
            &ManagedStorageFilesystem::Btrfs,
            &btrfs
        ));
        assert!(!storage_mount_options_are_safe(
            &ManagedStorageFilesystem::Ext4,
            &btrfs
        ));
        assert!(!valid_btrfs_subvolume_option("/subvol/../outside"));
        assert!(!valid_btrfs_subvolume_option("/subvol,exec"));

        let ntfs3 =
            normalized_mount_options("rw,nosuid,nodev,noexec,relatime,uid=0,gid=0,iocharset=utf8");
        assert!(storage_mount_options_are_safe(
            &ManagedStorageFilesystem::Ntfs3,
            &ntfs3
        ));
        assert!(!storage_mount_options_are_safe(
            &ManagedStorageFilesystem::Ntfs3,
            &normalized_mount_options("rw,nosuid,nodev,exec,uid=0")
        ));
        assert!(!storage_mount_options_are_safe(
            &ManagedStorageFilesystem::Ntfs3,
            &normalized_mount_options("rw,nosuid,nodev,noexec,uid=../../etc")
        ));
    }

    #[test]
    fn registered_managed_roots_derive_only_the_fixed_external_mountpoint() {
        let mount_path = Path::new("/srv/apps");
        let managed_root = mount_path.join(".homekhelper/containers");
        assert_eq!(
            registered_managed_root_mount_path("fast", &managed_root).unwrap(),
            Some(mount_path.to_path_buf())
        );
        assert!(
            registered_managed_root_mount_path("fast", Path::new("/srv/apps/other/containers"))
                .is_err()
        );
        assert!(
            registered_managed_root_mount_path(
                "fast",
                Path::new("/srv/apps/.homekhelper/not-containers")
            )
            .is_err()
        );
        assert_eq!(
            registered_managed_root_mount_path("default", Path::new(DEFAULT_CONTAINER_VOLUME_ROOT))
                .unwrap(),
            None
        );
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn workload_start_mount_discovery_selects_only_registered_external_roots() {
        let roots = BTreeMap::from([
            (
                "default".to_owned(),
                PathBuf::from(DEFAULT_CONTAINER_VOLUME_ROOT),
            ),
            (
                "fast".to_owned(),
                PathBuf::from("/srv/apps/.homekhelper/containers"),
            ),
        ]);
        let used_roots = BTreeSet::from(["default".to_owned(), "fast".to_owned()]);

        assert_eq!(
            managed_container_root_mount_paths(&used_roots, &roots).unwrap(),
            vec![("fast".to_owned(), PathBuf::from("/srv/apps"))]
        );
    }

    #[test]
    fn external_managed_root_requires_an_exact_writable_btrfs_mount() {
        let unique = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_nanos();
        let mount_path = std::env::temp_dir().join(format!(
            "homekhelper-offline-root-{}-{unique}",
            std::process::id()
        ));
        let fallback_root = mount_path.join(".homekhelper/containers");
        fs::create_dir_all(&fallback_root).unwrap();
        let sentinel = fallback_root.join("must-survive");
        fs::write(&sentinel, "underlying filesystem data").unwrap();

        let absent = validate_btrfs_mount_snapshot(&mount_path, None, false);
        assert!(absent.is_err());
        assert_eq!(
            fs::read_to_string(&sentinel).unwrap(),
            "underlying filesystem data"
        );

        let mount = LiveMount {
            mount_path: mount_path.clone(),
            filesystem_type: "btrfs".into(),
            read_only: false,
        };
        assert!(validate_btrfs_mount_snapshot(&mount_path, Some(&mount), true).is_ok());
        assert!(
            validate_btrfs_mount_snapshot(
                &mount_path,
                Some(&LiveMount {
                    mount_path: mount_path.join("nested"),
                    ..mount.clone()
                }),
                true,
            )
            .is_err()
        );
        assert!(
            validate_btrfs_mount_snapshot(
                &mount_path,
                Some(&LiveMount {
                    filesystem_type: "ext4".into(),
                    ..mount.clone()
                }),
                false,
            )
            .is_err()
        );
        assert!(
            validate_btrfs_mount_snapshot(
                &mount_path,
                Some(&LiveMount {
                    read_only: true,
                    ..mount
                }),
                true,
            )
            .is_err()
        );

        fs::remove_dir_all(mount_path).unwrap();
    }

    #[test]
    fn btrfs_compression_verification_requires_one_exact_reported_policy() {
        for algorithm in ["zstd", "lzo", "zlib"] {
            assert!(
                verify_btrfs_compression(&format!("compression={algorithm}\n"), algorithm).is_ok()
            );
        }
        assert!(verify_btrfs_compression("compression=zstd\n", "lzo").is_err());
        assert!(verify_btrfs_compression("compression=\n", "").is_ok());
        assert!(verify_btrfs_compression("", "").is_ok());
        assert!(verify_btrfs_compression(" \n", "").is_ok());
        assert!(verify_btrfs_compression("compression=zstd\ncompression=lzo\n", "zstd").is_err());
        assert!(verify_btrfs_compression("compression=\n", "zstd").is_err());
        assert!(verify_btrfs_compression("compression property unavailable\n", "zstd").is_err());
    }

    #[test]
    fn managed_volume_creation_preserves_retained_compression_policy() {
        assert_eq!(
            managed_volume_compression_create_action(true, Some("zstd"), None).unwrap(),
            Some("zstd")
        );
        assert_eq!(
            managed_volume_compression_create_action(
                false,
                Some("zstd"),
                Some("compression=zstd\n")
            )
            .unwrap(),
            None,
            "a matching declared policy must not be rewritten on an existing subvolume"
        );
        assert_eq!(
            managed_volume_compression_create_action(false, None, Some("compression=lzo\n"))
                .unwrap(),
            None,
            "an omitted policy must preserve the existing Btrfs property"
        );
        let mismatch = managed_volume_compression_create_action(
            false,
            Some("lzo"),
            Some("compression=zstd\n"),
        )
        .unwrap_err();
        assert!(format!("{mismatch:#}").contains("set_managed_volume_compression"));
        assert!(managed_volume_compression_create_action(false, Some("zstd"), None).is_err());
    }

    #[test]
    fn managed_volume_compression_requires_all_runtime_consumers_absent() {
        let path = Path::new("/managed/.homekhelper-shared/media-stack/database");
        let mut inspected = false;
        assert!(
            ensure_managed_volume_unmounted(path, |actual| {
                inspected = true;
                assert_eq!(actual, path);
                Ok(true)
            })
            .is_err()
        );
        assert!(
            inspected,
            "managed volumes must query the Docker and Podman inventories"
        );

        assert!(ensure_managed_volume_unmounted(path, |_| Ok(false)).is_ok());
        assert!(
            ensure_managed_volume_unmounted(path, |_| bail!("Podman inventory failed")).is_err(),
            "an unavailable runtime inventory must fail closed"
        );
    }

    #[test]
    fn managed_volume_purge_checks_all_runtime_consumers_for_private_and_shared_volumes() {
        let private_path = Path::new("/managed/app-a/config");
        let mut inspected = false;
        assert!(
            ensure_managed_volume_unmounted(private_path, |actual| {
                inspected = true;
                assert_eq!(actual, private_path);
                Ok(true)
            })
            .is_err()
        );
        assert!(
            inspected,
            "private volume purge must inspect Docker and Podman mounts"
        );

        assert!(ensure_managed_volume_unmounted(private_path, |_| Ok(false)).is_ok());
        assert!(
            ensure_managed_volume_unmounted(private_path, |_| bail!("Podman inventory failed"))
                .is_err(),
            "an unavailable runtime inventory must fail closed before purge"
        );
    }

    #[test]
    fn managed_volume_copy_retry_binds_compression_policy() {
        assert_eq!(requested_btrfs_compression_name(None), "");
        assert_eq!(
            requested_btrfs_compression_name(Some(&ContainerVolumeBtrfsCompression::Zstd)),
            "zstd"
        );
        assert_eq!(
            requested_btrfs_compression_name(Some(&ContainerVolumeBtrfsCompression::Lzo)),
            "lzo"
        );
        assert_eq!(
            requested_btrfs_compression_name(Some(&ContainerVolumeBtrfsCompression::Zlib)),
            "zlib"
        );

        assert!(verify_btrfs_compression("compression=zstd\n", "zstd").is_ok());
        assert!(verify_btrfs_compression("compression=zstd\n", "lzo").is_err());
        assert!(verify_btrfs_compression("", "").is_ok());
        assert!(verify_btrfs_compression("compression=zstd\n", "").is_err());
    }

    #[test]
    fn mountinfo_parser_uses_visible_last_overmount() {
        let mounts = parse_mountinfo_mounts(
            "36 25 0:32 / /mnt/data rw - btrfs /dev/vdb rw\n37 25 0:33 / /mnt/data ro - btrfs /dev/vdc ro\n",
        );
        let visible = mounts
            .into_iter()
            .rfind(|mount| mount.mount_path == Path::new("/mnt/data"))
            .unwrap();
        assert_eq!(visible.filesystem_type, "btrfs");
        assert!(visible.read_only);
    }

    #[test]
    fn system_commands_use_a_fixed_minimal_environment() {
        let command = system_command("testparm");
        let environment: Vec<_> = command
            .get_envs()
            .map(|(key, value)| {
                (
                    key.to_string_lossy().into_owned(),
                    value.map(|value| value.to_string_lossy().into_owned()),
                )
            })
            .collect();
        assert_eq!(
            environment,
            vec![
                ("LANG".into(), Some("C".into())),
                ("PATH".into(), Some("/usr/sbin:/usr/bin:/sbin:/bin".into())),
            ]
        );
    }

    #[test]
    fn openvscode_runtime_argv_enforces_the_fixed_isolation_profile() {
        let id = uuid::Uuid::new_v4();
        let workspace = PathBuf::from(format!(
            "/var/lib/homekhelper/files/openvscode/{id}/workspace"
        ));
        let argv = openvscode_create_argv(
            &openvscode_container_id(id),
            &openvscode_network_id(id),
            "registry.example/openvscode@sha256:aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",
            &workspace,
            1000,
            1000,
        )
        .into_iter()
        .map(|value| value.to_string_lossy().into_owned())
        .collect::<Vec<_>>();
        let joined = argv.join(" ");
        let network_argv = openvscode_network_create_argv(&openvscode_network_id(id))
            .into_iter()
            .map(|value| value.to_string_lossy().into_owned())
            .collect::<Vec<_>>()
            .join(" ");
        assert!(network_argv.contains("--driver bridge --internal"));
        assert!(network_argv.contains(&openvscode_network_id(id)));
        for required in [
            "--read-only",
            "--cap-drop ALL",
            "no-new-privileges:true",
            "--memory 2g",
            "--pids-limit 256",
            "--user 1000:1000",
            "HOME=/tmp/home",
            "/tmp:rw,nosuid,nodev,size=128m",
            "--network hk-openvscode-net-",
            "--mount type=bind,src=/var/lib/homekhelper/files/openvscode/",
            "dst=/workspace",
        ] {
            assert!(
                joined.contains(required),
                "missing {required} from {joined}"
            );
        }
        assert_eq!(
            argv.iter().filter(|arg| arg.as_str() == "--mount").count(),
            1
        );
        assert!(!joined.contains("/dev"));
        assert!(!joined.contains("0.0.0.0"));
        assert!(!joined.contains("--publish"));
        assert!(argv.last().unwrap().contains("@sha256:"));
    }

    #[test]
    fn openvscode_runtime_failure_preserves_bounded_stderr_diagnostics() {
        let error = run_openvscode_argv(
            "/bin/sh",
            vec!["-c".into(), "printf 'runtime failed\\n' >&2; exit 7".into()],
        )
        .unwrap_err();

        let message = format!("{error:#}");
        assert!(message.contains("OpenVSCode runtime command failed with exit status: 7"));
        // Diagnostics deliberately collapse whitespace before returning it to the daemon.
        assert!(message.contains("runtime failed"));
    }

    #[test]
    fn checked_openvscode_workspace_accepts_only_one_regular_file_under_root() {
        let root = std::env::temp_dir().join(format!(
            "homekhelper-editor-helper-{}",
            uuid::Uuid::new_v4()
        ));
        let id = uuid::Uuid::new_v4();
        fs::create_dir(&root).unwrap();
        fs::set_permissions(&root, fs::Permissions::from_mode(0o700)).unwrap();
        let session = root.join(id.to_string());
        fs::create_dir(&session).unwrap();
        fs::set_permissions(&session, fs::Permissions::from_mode(0o700)).unwrap();
        let workspace = session.join("workspace");
        fs::create_dir_all(&workspace).unwrap();
        fs::set_permissions(&workspace, fs::Permissions::from_mode(0o700)).unwrap();
        fs::write(workspace.join("readme.txt"), b"staged").unwrap();
        fs::set_permissions(
            workspace.join("readme.txt"),
            fs::Permissions::from_mode(0o600),
        )
        .unwrap();
        // SAFETY: geteuid/getegid read the current process credentials and take no pointers.
        let daemon_uid = unsafe { libc::geteuid() };
        // SAFETY: geteuid/getegid read the current process credentials and take no pointers.
        let daemon_gid = unsafe { libc::getegid() };
        assert_eq!(
            checked_openvscode_workspace(&root, id, daemon_uid, daemon_gid).unwrap(),
            workspace
        );
        assert_eq!(
            fs::metadata(&session).unwrap().permissions().mode() & 0o777,
            0o700
        );
        assert_eq!(
            fs::metadata(&workspace).unwrap().permissions().mode() & 0o777,
            0o700
        );
        fs::write(workspace.join("sibling.txt"), b"unexpected").unwrap();
        assert!(checked_openvscode_workspace(&root, id, daemon_uid, daemon_gid).is_err());
        fs::remove_file(workspace.join("sibling.txt")).unwrap();
        fs::set_permissions(&session, fs::Permissions::from_mode(0o755)).unwrap();
        assert!(checked_openvscode_workspace(&root, id, daemon_uid, daemon_gid).is_err());
        fs::remove_dir_all(root).unwrap();
    }

    #[test]
    fn openvpn_server_renders_cidr_as_network_and_netmask() {
        let directory = Path::new("/run/homekhelper/openvpn");
        let server = OpenVpnServerApply {
            id: "home".into(),
            bind_address: "127.0.0.1".parse().unwrap(),
            port: 1194,
            network: "10.24.0.0/24".into(),
            ca_certificate: "ca".into(),
            certificate: "certificate".into(),
            private_key: "private-key".into(),
        };
        let rendered = openvpn_server_config(&server, directory).unwrap();
        assert!(rendered.contains("server 10.24.0.0 255.255.255.0\n"));
        assert!(!rendered.contains("server 10.24.0.0/24\n"));
        assert!(rendered.contains("dev tun\n"));
        assert!(rendered.contains("dh none\n"));
    }

    #[test]
    fn openvpn_client_runtime_is_separate_from_server_runtime() {
        let directory = Path::new("/run/homekhelper/openvpn/clients");
        let client = OpenVpnClientApply {
            id: "home".into(),
            remote_host: "vpn.example.test".into(),
            remote_port: 1194,
            ca_certificate: "ca".into(),
            certificate: "certificate".into(),
            private_key: "private-key".into(),
        };
        let rendered = openvpn_client_config(&client, directory);
        let interface = openvpn_client_device_name(&client.id);
        assert!(rendered.contains(&format!("dev {interface}\n")));
        assert!(interface.starts_with("hk"));
        assert!(interface.len() <= 15);
        assert!(rendered.contains("/run/homekhelper/openvpn/clients/home/ca.crt"));
        assert!(!rendered.contains("/run/homekhelper/openvpn/home/ca.crt"));
    }

    #[test]
    fn openvpn_rollback_restores_backup_when_staged_activation_left_no_live_directory() {
        let runtime = std::env::temp_dir().join(format!(
            "homekhelper-openvpn-rollback-{}",
            SystemTime::now()
                .duration_since(UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ));
        let live = runtime.join("vpn");
        let backup = runtime.join(".vpn.old");
        let failed = runtime.join(".vpn.failed");
        fs::create_dir_all(&backup).unwrap();
        fs::write(backup.join("server.conf"), b"previous runtime").unwrap();

        let displaced = restore_openvpn_runtime_files(&live, &backup, &failed).unwrap();

        assert!(!displaced);
        assert_eq!(
            fs::read(live.join("server.conf")).unwrap(),
            b"previous runtime"
        );
        assert!(!backup.exists());
        fs::remove_dir_all(runtime).unwrap();
    }

    #[test]
    fn failed_openvpn_apply_restores_every_previous_runtime_file() {
        let runtime = std::env::temp_dir().join(format!(
            "homekhelper-openvpn-apply-rollback-{}",
            SystemTime::now()
                .duration_since(UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ));
        let live = runtime.join("shared");
        fs::create_dir_all(&live).unwrap();
        let previous = [
            ("ca.crt", b"previous CA".as_slice()),
            ("server.crt", b"previous certificate"),
            ("server.key", b"previous private key"),
            ("server.conf", b"previous configuration"),
        ];
        for (name, contents) in previous {
            fs::write(live.join(name), contents).unwrap();
        }

        let restart_calls = std::cell::Cell::new(0);
        let result = apply_openvpn_runtime_with(
            OpenVpnRuntimeApply {
                id: "shared",
                config: "new configuration".into(),
                ca_certificate: "new CA",
                certificate: "new certificate",
                private_key: "new private key",
                runtime: &runtime,
                unit: "homekhelper-openvpn@shared.service",
            },
            |_| {
                let call = restart_calls.get() + 1;
                restart_calls.set(call);
                if call == 1 {
                    bail!("injected service health failure")
                }
                Ok(())
            },
        );

        assert!(result.is_err());
        assert_eq!(restart_calls.get(), 2, "activation and restored service");
        for (name, contents) in previous {
            assert_eq!(fs::read(live.join(name)).unwrap(), contents);
        }
        assert_eq!(fs::read_dir(&runtime).unwrap().count(), 1);
        fs::remove_dir_all(runtime).unwrap();
    }

    #[test]
    fn stopping_openvpn_client_cannot_remove_same_id_server_runtime() {
        let runtime = std::env::temp_dir().join(format!(
            "homekhelper-openvpn-stop-isolation-{}",
            SystemTime::now()
                .duration_since(UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ));
        let server = runtime.join("shared");
        let client_root = runtime.join("clients");
        let client = client_root.join("shared");
        fs::create_dir_all(&server).unwrap();
        fs::create_dir_all(&client).unwrap();
        fs::write(server.join("server.conf"), b"server").unwrap();
        fs::write(client.join("server.conf"), b"client").unwrap();
        let stopped = std::cell::RefCell::new(Vec::new());

        remove_openvpn_runtime_with(
            &["shared".into()],
            &client_root,
            "homekhelper-openvpn-client",
            |unit| {
                stopped.borrow_mut().push(unit.to_owned());
                Ok(())
            },
        )
        .unwrap();

        assert_eq!(
            *stopped.borrow(),
            ["homekhelper-openvpn-client@shared.service"]
        );
        assert!(!client.exists());
        assert_eq!(fs::read(server.join("server.conf")).unwrap(), b"server");
        fs::remove_dir_all(runtime).unwrap();
    }

    #[test]
    fn failed_wireguard_apply_restores_exact_previous_owned_state() {
        #[derive(Clone)]
        struct OwnedState {
            configuration: Vec<u8>,
            addresses: Vec<String>,
            routes: Vec<String>,
            was_up: bool,
            dns: WireGuardDnsSnapshot,
        }

        let previous = OwnedState {
            configuration: b"[Interface]\nPrivateKey = prior-secret\n".to_vec(),
            addresses: vec!["10.7.0.1/24".into(), "fd42::1/64".into()],
            routes: vec!["10.7.0.0/24".into(), "fd42::/64".into()],
            was_up: true,
            dns: WireGuardDnsSnapshot {
                resolvers: vec!["100.64.0.53".parse().unwrap()],
                domains: vec!["home.example.test".into()],
            },
        };
        let live = std::cell::RefCell::new(previous.clone());
        let apply_result = apply_with_rollback(
            || {
                let mut live = live.borrow_mut();
                live.configuration = b"[Interface]\nPrivateKey = partially-applied\n".to_vec();
                live.addresses = vec!["192.0.2.7/24".into()];
                live.routes = vec!["0.0.0.0/0".into()];
                live.was_up = false;
                live.dns = WireGuardDnsSnapshot {
                    resolvers: vec!["192.0.2.53".parse().unwrap()],
                    domains: vec![".".into()],
                };
                bail!("injected WireGuard network apply failure")
            },
            || {
                *live.borrow_mut() = previous.clone();
                Ok(())
            },
            "WireGuard rollback also failed",
        );

        assert!(apply_result.is_err());
        let live = live.borrow();
        assert_eq!(live.configuration, previous.configuration);
        assert_eq!(live.addresses, previous.addresses);
        assert_eq!(live.routes, previous.routes);
        assert_eq!(live.was_up, previous.was_up);
        assert_eq!(live.dns, previous.dns);
    }

    #[test]
    fn wireguard_snapshot_routes_accept_only_concrete_cidrs() {
        assert!(valid_wireguard_cidr("10.44.0.2/32"));
        assert!(valid_wireguard_cidr("fd42::2/128"));
        assert!(!valid_wireguard_cidr("default"));
        assert!(!valid_wireguard_cidr("10.44.0.2/99"));
        assert!(!valid_wireguard_cidr("not-an-address/24"));
        assert_eq!(
            normalise_wireguard_route("10.44.0.2").as_deref(),
            Some("10.44.0.2/32")
        );
        assert_eq!(
            normalise_wireguard_route("fd42::2").as_deref(),
            Some("fd42::2/128")
        );
        assert!(normalise_wireguard_route("default").is_none());
    }

    #[derive(Default)]
    struct FakeWireGuardDnsApplier {
        links: std::sync::Mutex<BTreeMap<String, WireGuardDnsSnapshot>>,
        events: std::sync::Mutex<Vec<String>>,
        fail_next_apply: std::sync::Mutex<bool>,
    }

    impl WireGuardDnsApplier for FakeWireGuardDnsApplier {
        fn snapshot(&self, interface: &str) -> Result<Option<WireGuardDnsSnapshot>> {
            Ok(self.links.lock().unwrap().get(interface).cloned())
        }

        fn apply(&self, interface: &str, snapshot: &WireGuardDnsSnapshot) -> Result<()> {
            self.events
                .lock()
                .unwrap()
                .push(format!("apply:{interface}"));
            if std::mem::take(&mut *self.fail_next_apply.lock().unwrap()) {
                self.links.lock().unwrap().insert(
                    interface.into(),
                    WireGuardDnsSnapshot {
                        resolvers: vec!["203.0.113.53".parse().unwrap()],
                        domains: vec!["~partial.example.test".into()],
                    },
                );
                bail!("injected resolvectl apply failure")
            }
            self.links
                .lock()
                .unwrap()
                .insert(interface.into(), snapshot.clone());
            Ok(())
        }

        fn revert(&self, interface: &str) -> Result<()> {
            self.events
                .lock()
                .unwrap()
                .push(format!("revert:{interface}"));
            self.links.lock().unwrap().remove(interface);
            Ok(())
        }
    }

    #[test]
    fn tailnet_status_requires_running_self_identity_and_tailnet_ip() {
        let valid = br#"{"BackendState":"Running","Self":{"ID":"node-123","TailscaleIPs":["100.90.0.12","fd7a:115c:a1e0::12"],"HostName":"server"},"Peer":null}"#;
        let identity = parse_tailnet_identity(valid).unwrap();
        assert_eq!(identity.self_id, "node-123");
        assert!(identity.ips.contains(&"100.90.0.12".parse().unwrap()));

        let stopped = br#"{"BackendState":"Stopped","Self":{"ID":"node-123","TailscaleIPs":["100.90.0.12"]}}"#;
        assert!(parse_tailnet_identity(stopped).is_err());
        let absent = br#"{"BackendState":"Running","Self":null}"#;
        assert!(parse_tailnet_identity(absent).is_err());
        let non_tailnet_ip = br#"{"BackendState":"Running","Self":{"ID":"node-123","TailscaleIPs":["192.168.1.2"]}}"#;
        assert!(parse_tailnet_identity(non_tailnet_ip).is_err());

        let opaque_id = br#"{"BackendState":"Running","Self":{"ID":"node:opaque/123+v2","TailscaleIPs":["100.90.0.13"]}}"#;
        assert_eq!(
            parse_tailnet_identity(opaque_id).unwrap().self_id,
            "node:opaque/123+v2"
        );
        let whitespace_id =
            br#"{"BackendState":"Running","Self":{"ID":"node id","TailscaleIPs":["100.90.0.13"]}}"#;
        assert!(parse_tailnet_identity(whitespace_id).is_err());
        let control_id = br#"{"BackendState":"Running","Self":{"ID":"node\nid","TailscaleIPs":["100.90.0.13"]}}"#;
        assert!(parse_tailnet_identity(control_id).is_err());
    }

    #[test]
    fn tailnet_dns_apply_restores_exact_snapshot_and_refuses_external_drift() {
        let root = std::env::temp_dir().join(format!(
            "homekhelper-tailnet-dns-{}-{}",
            std::process::id(),
            SystemTime::now()
                .duration_since(UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ));
        fs::create_dir_all(&root).unwrap();
        fs::set_permissions(&root, fs::Permissions::from_mode(0o700)).unwrap();
        let path = root.join("tailnet-dns.json");
        let applier = FakeWireGuardDnsApplier::default();
        let previous = WireGuardDnsSnapshot {
            resolvers: vec!["192.0.2.53".parse().unwrap()],
            domains: vec!["~admin.example.test".into()],
        };
        let desired = TailnetDnsApply {
            resolvers: vec!["100.64.0.53".parse().unwrap()],
            domains: vec!["home.example.test".into()],
        };
        applier
            .links
            .lock()
            .unwrap()
            .insert("tailscale0".into(), previous.clone());

        *applier.fail_next_apply.lock().unwrap() = true;
        assert!(apply_tailnet_dns_at(&path, false, "node-123", &desired, &applier).is_err());
        assert_eq!(
            applier.snapshot("tailscale0").unwrap(),
            Some(previous.clone())
        );
        assert!(read_tailnet_dns_state_at(&path, false).unwrap().is_none());

        apply_tailnet_dns_at(&path, false, "node-123", &desired, &applier).unwrap();
        let managed = applier.snapshot("tailscale0").unwrap().unwrap();
        assert_eq!(managed.resolvers, desired.resolvers);
        assert_eq!(managed.domains, ["~home.example.test"]);
        let ownership = read_tailnet_dns_state_at(&path, false).unwrap().unwrap();
        assert_eq!(ownership.tailnet_self_id, "node-123");
        assert_eq!(ownership.previous, previous);

        applier.links.lock().unwrap().insert(
            "tailscale0".into(),
            WireGuardDnsSnapshot {
                resolvers: vec!["192.0.2.54".parse().unwrap()],
                domains: vec!["~external.example.test".into()],
            },
        );
        assert!(clear_tailnet_dns_at(&path, false, "node-123", &applier).is_err());
        assert!(read_tailnet_dns_state_at(&path, false).unwrap().is_some());

        applier
            .links
            .lock()
            .unwrap()
            .insert("tailscale0".into(), managed);
        clear_tailnet_dns_at(&path, false, "node-123", &applier).unwrap();
        assert_eq!(applier.snapshot("tailscale0").unwrap(), Some(previous));
        assert!(read_tailnet_dns_state_at(&path, false).unwrap().is_none());
        fs::remove_dir_all(root).unwrap();
    }

    #[test]
    fn wireguard_split_dns_write_rollback_and_remove_stay_on_the_owned_link() {
        let applier = FakeWireGuardDnsApplier::default();
        let previous = WireGuardDnsSnapshot {
            resolvers: vec!["192.0.2.53".parse().unwrap()],
            domains: vec!["old.example.test".into()],
        };
        let requested = WireGuardDnsSnapshot {
            resolvers: vec!["100.64.0.53".parse().unwrap()],
            domains: vec!["home.example.test".into()],
        };
        let unrelated = WireGuardDnsSnapshot {
            resolvers: vec!["192.0.2.54".parse().unwrap()],
            domains: vec!["other.example.test".into()],
        };
        applier
            .links
            .lock()
            .unwrap()
            .insert("wg-home".into(), previous.clone());
        applier
            .links
            .lock()
            .unwrap()
            .insert("wg-other".into(), unrelated.clone());

        let snapshot = applier.snapshot("wg-home").unwrap();
        apply_wireguard_dns(&applier, "wg-home", &requested).unwrap();
        assert_eq!(applier.snapshot("wg-home").unwrap(), Some(requested));
        restore_wireguard_dns(&applier, "wg-home", snapshot.as_ref()).unwrap();
        assert_eq!(applier.snapshot("wg-home").unwrap(), Some(previous));
        restore_wireguard_dns(&applier, "wg-home", None).unwrap();
        assert_eq!(applier.snapshot("wg-home").unwrap(), None);
        assert_eq!(applier.snapshot("wg-other").unwrap(), Some(unrelated));
        assert_eq!(
            *applier.events.lock().unwrap(),
            ["apply:wg-home", "apply:wg-home", "revert:wg-home"]
        );
    }

    #[test]
    fn wireguard_dns_is_restored_if_owned_interface_removal_fails() {
        let applier = FakeWireGuardDnsApplier::default();
        let previous = WireGuardDnsSnapshot {
            resolvers: vec!["100.64.0.53".parse().unwrap()],
            domains: vec!["home.example.test".into()],
        };
        applier
            .links
            .lock()
            .unwrap()
            .insert("wg-home".into(), previous.clone());

        let result = remove_wireguard_interface_with_dns("wg-home", &applier, |_| {
            bail!("injected interface deletion failure")
        });

        assert!(result.is_err());
        assert_eq!(applier.snapshot("wg-home").unwrap(), Some(previous));
        assert_eq!(
            *applier.events.lock().unwrap(),
            ["revert:wg-home", "apply:wg-home"]
        );
    }

    #[test]
    fn storage_format_preflight_detects_mounted_children() {
        let unmounted = serde_json::json!({
            "blockdevices": [{"path":"/dev/vdb", "mountpoints":[null], "children":[{"path":"/dev/vdb1", "mountpoints":[null]}]}]
        });
        let mounted_child = serde_json::json!({
            "blockdevices": [{"path":"/dev/vdb", "mountpoints":[null], "children":[{"path":"/dev/vdb1", "mountpoints":["/"]}]}]
        });
        assert!(!storage_mounts_present(&unmounted).unwrap());
        assert!(storage_mounts_present(&mounted_child).unwrap());
    }

    #[test]
    fn storage_format_preflight_rejects_unknown_mountpoint_shapes() {
        for mountpoints in [
            serde_json::json!(42),
            serde_json::json!({"path":"/"}),
            serde_json::json!([null, false]),
            serde_json::json!([{"path":"/"}]),
        ] {
            let inventory = serde_json::json!({
                "blockdevices": [{"path":"/dev/vdb", "mountpoints": mountpoints}]
            });
            assert!(storage_mounts_present(&inventory).is_err());
        }
    }

    #[test]
    fn storage_format_preflight_rejects_active_sysfs_holders_recursively() {
        let root = std::env::temp_dir().join(format!(
            "homekhelper-storage-holders-{}-{}",
            std::process::id(),
            SystemTime::now()
                .duration_since(UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ));
        let sysfs_devices = root.join("sys/dev/block");
        for device_number in ["252:16", "252:17"] {
            fs::create_dir_all(sysfs_devices.join(device_number).join("holders")).unwrap();
        }
        let inventory = serde_json::json!({
            "blockdevices": [{
                "path": "/dev/vdb",
                "maj:min": "252:16",
                "children": [{
                    "path": "/dev/vdb1",
                    "maj:min": "252:17",
                    "children": []
                }]
            }]
        });

        assert!(ensure_storage_inventory_has_no_active_holders(&inventory, &sysfs_devices).is_ok());
        fs::write(
            sysfs_devices.join("252:17/holders/dm-0"),
            "active mapper holder",
        )
        .unwrap();
        let error =
            ensure_storage_inventory_has_no_active_holders(&inventory, &sysfs_devices).unwrap_err();
        assert!(error.to_string().contains("active block-device holders"));

        fs::remove_dir_all(root).unwrap();
    }

    #[test]
    fn bounded_capture_drains_without_retaining_unbounded_runtime_output() {
        let output = drain_bounded(std::io::Cursor::new(vec![b'x'; 32]), 8).unwrap();
        assert!(output.exceeded);
        assert_eq!(output.bytes, vec![b'x'; 8]);

        let exact = drain_bounded(std::io::Cursor::new(vec![b'y'; 8]), 8).unwrap();
        assert!(!exact.exceeded);
        assert_eq!(exact.bytes, vec![b'y'; 8]);
    }

    #[test]
    fn tpm_credential_plaintext_capture_is_discarded_on_timeout() {
        let partial_plaintext = zeroize::Zeroizing::new(b"partial-decrypted-secret".to_vec());
        let result = finish_tpm_credential_output(
            Ok(partial_plaintext),
            Err(anyhow::anyhow!("controlled TPM timeout")),
            homekhelper_privileged::MAX_TPM_CREDENTIAL_BYTES,
        );
        assert!(result.is_err());
    }

    #[test]
    fn network_attachment_inspection_accepts_only_a_runtime_network_map() {
        assert!(network_map_contains(br#"{"private": {"NetworkID": "id"}}"#, "private").unwrap());
        assert!(!network_map_contains(br#"{"private": null}"#, "other").unwrap());
        assert!(network_map_contains(br#"[]"#, "private").is_ok());
        assert!(network_map_contains(b"not JSON", "private").is_err());
    }

    #[test]
    fn webdav_sidecar_runs_only_for_typed_webdav_shares() {
        let root = std::env::temp_dir().join(format!(
            "homekhelper-webdav-config-{}",
            SystemTime::now()
                .duration_since(UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ));
        fs::create_dir_all(&root).unwrap();
        let config = root.join("webdav.json");
        fs::write(&config, "[]").unwrap();
        assert!(!webdav_sidecar_should_run(&config).unwrap());
        let share = ShareDefinition {
            id: "family".into(),
            name: "Family".into(),
            path: PathBuf::from("/srv/homekhelper/shares/family"),
            provider: ShareProvider::Webdav,
            read_only: true,
            allowed_clients: vec![],
            allowed_users: vec![],
        };
        fs::write(&config, serde_json::to_vec(&vec![share]).unwrap()).unwrap();
        assert!(webdav_sidecar_should_run(&config).unwrap());
        fs::write(&config, "not JSON").unwrap();
        assert!(webdav_sidecar_should_run(&config).is_err());
        fs::remove_dir_all(root).unwrap();
    }

    #[test]
    fn binding_refuses_to_replace_a_regular_file() {
        let path = std::env::temp_dir().join(format!(
            "homekhelper-privileged-socket-{}",
            SystemTime::now()
                .duration_since(UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ));
        fs::write(&path, "not a socket").unwrap();
        assert!(bind_socket(&path, 0).is_err());
        fs::remove_file(path).unwrap();
    }

    #[test]
    fn failed_create_only_rolls_back_new_volume_when_runtime_confirms_absence() {
        assert!(container_absence_allows_volume_rollback(Ok(false)));
        assert!(!container_absence_allows_volume_rollback(Ok(true)));
        assert!(!container_absence_allows_volume_rollback(Err(
            anyhow::anyhow!("runtime inventory unavailable")
        )));
    }

    #[test]
    fn failed_container_cleanup_removes_only_new_directory_volumes() {
        let root = std::env::temp_dir().join(format!(
            "homekhelper-managed-volume-rollback-{}",
            SystemTime::now()
                .duration_since(UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ));
        let new_volume = root.join("new");
        let existing_volume = root.join("existing");
        fs::create_dir_all(&new_volume).unwrap();
        fs::create_dir_all(&existing_volume).unwrap();
        fs::write(existing_volume.join("keep"), "application data").unwrap();

        rollback_newly_created_managed_volumes(&[NewlyCreatedManagedVolume {
            path: new_volume.clone(),
            is_btrfs_subvolume: false,
        }])
        .unwrap();

        assert!(!new_volume.exists());
        assert_eq!(
            fs::read_to_string(existing_volume.join("keep")).unwrap(),
            "application data"
        );
        fs::remove_dir_all(root).unwrap();
    }

    #[test]
    fn failed_shared_volume_create_removes_only_its_new_empty_parent() {
        let root = std::env::temp_dir().join(format!(
            "homekhelper-shared-volume-rollback-{}",
            SystemTime::now()
                .duration_since(UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ));
        let shared_root = root.join(".homekhelper-shared");
        fs::create_dir_all(&shared_root).unwrap();
        let metadata = fs::symlink_metadata(&shared_root).unwrap();
        let identity = (metadata.dev(), metadata.ino());
        let owner_uid = metadata.uid();

        remove_created_empty_shared_volume_root(&shared_root, &root, identity, owner_uid).unwrap();
        assert!(!shared_root.exists());

        fs::create_dir(&shared_root).unwrap();
        let replacement = fs::symlink_metadata(&shared_root).unwrap();
        let replacement_identity = (replacement.dev(), replacement.ino());
        let stale_identity = (
            replacement_identity.0,
            replacement_identity.1.wrapping_add(1),
        );
        let error =
            remove_created_empty_shared_volume_root(&shared_root, &root, stale_identity, owner_uid)
                .unwrap_err();
        assert!(error.to_string().contains("no longer a real directory"));
        assert!(shared_root.is_dir());

        fs::write(shared_root.join("keep"), "retained shared volume").unwrap();
        remove_created_empty_shared_volume_root(
            &shared_root,
            &root,
            replacement_identity,
            owner_uid,
        )
        .unwrap();
        assert_eq!(
            fs::read_to_string(shared_root.join("keep")).unwrap(),
            "retained shared volume"
        );
        fs::remove_dir_all(root).unwrap();
    }

    #[test]
    fn failed_container_cleanup_reports_orphaned_paths_and_continues_in_reverse_order() {
        let paths =
            ["volume", "container"].map(|name| PathBuf::from(format!("/managed/app/{name}")));
        let volumes = paths
            .iter()
            .map(|path| NewlyCreatedManagedVolume {
                path: path.clone(),
                is_btrfs_subvolume: true,
            })
            .collect::<Vec<_>>();
        let mut attempted = Vec::new();

        let error = rollback_newly_created_managed_volumes_with(&volumes, |volume| {
            attempted.push(volume.path.clone());
            if volume.path == paths[0] {
                bail!("injected subvolume deletion failure")
            }
            Ok(())
        })
        .unwrap_err();

        assert_eq!(attempted, [paths[1].clone(), paths[0].clone()]);
        let message = format!("{error:#}");
        assert!(message.contains("/managed/app/volume"));
        assert!(message.contains("injected subvolume deletion failure"));
    }

    #[test]
    fn managed_volume_retirement_removes_only_verified_source() {
        let root = std::env::temp_dir().join(format!(
            "homekhelper-managed-volume-retirement-{}",
            SystemTime::now()
                .duration_since(UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ));
        let source = root.join("old-root/app/config");
        let target = root.join("new-root/app/config");
        fs::create_dir_all(&source).unwrap();
        fs::create_dir_all(&target).unwrap();
        fs::write(source.join("old"), "source data").unwrap();
        fs::write(target.join("new"), "verified destination data").unwrap();

        let receipt = "123e4567-e89b-42d3-a456-426614174000";
        let canonical_source = fs::canonicalize(&source).unwrap();
        let retired_path = std::cell::RefCell::new(None);
        retire_verified_managed_volume_source(&source, &target, receipt, receipt, |path| {
            *retired_path.borrow_mut() = Some(path.to_path_buf());
            fs::remove_dir_all(path)?;
            Ok(())
        })
        .unwrap();

        assert_eq!(retired_path.into_inner(), Some(canonical_source));
        assert!(!source.exists());
        assert_eq!(
            fs::read_to_string(target.join("new")).unwrap(),
            "verified destination data"
        );
        fs::remove_dir_all(root).unwrap();
    }

    #[test]
    fn managed_volume_retirement_retry_finishes_after_source_was_already_removed() {
        let root = std::env::temp_dir().join(format!(
            "homekhelper-managed-volume-retirement-retry-{}",
            SystemTime::now()
                .duration_since(UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ));
        let source_root = root.join("old-root");
        let target_container = root.join("new-root/app");
        let source = source_root.join("app/config");
        let target = target_container.join("config");
        fs::create_dir_all(&source_root).unwrap();
        fs::create_dir_all(&target).unwrap();
        fs::write(target.join("new"), "verified destination data").unwrap();

        let receipt = "123e4567-e89b-42d3-a456-426614174000";
        complete_idempotent_managed_volume_retirement(
            &source,
            None,
            &source_root,
            &target,
            &target_container,
            receipt,
            receipt,
        )
        .unwrap();
        assert_eq!(
            fs::read_to_string(target.join("new")).unwrap(),
            "verified destination data"
        );

        let error = complete_idempotent_managed_volume_retirement(
            &source,
            None,
            &source_root,
            &target,
            &target_container,
            "123e4567-e89b-42d3-a456-426614174001",
            receipt,
        )
        .unwrap_err();
        assert!(error.to_string().contains("receipt does not match"));
        fs::remove_dir_all(root).unwrap();
    }

    #[test]
    fn managed_volume_retirement_rejects_replaced_destination_receipt() {
        let root = std::env::temp_dir().join(format!(
            "homekhelper-managed-volume-retirement-receipt-{}",
            SystemTime::now()
                .duration_since(UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ));
        let source = root.join("old-root/app/config");
        let target = root.join("new-root/app/config");
        fs::create_dir_all(&source).unwrap();
        fs::create_dir_all(&target).unwrap();
        fs::write(source.join("keep"), "source must remain").unwrap();
        fs::write(target.join("new"), "replacement destination").unwrap();

        let mut delete_called = false;
        let error = retire_verified_managed_volume_source(
            &source,
            &target,
            "123e4567-e89b-42d3-a456-426614174000",
            "123e4567-e89b-42d3-a456-426614174001",
            |_| {
                delete_called = true;
                Ok(())
            },
        )
        .unwrap_err();

        assert!(error.to_string().contains("receipt does not match"));
        assert!(!delete_called);
        assert_eq!(
            fs::read_to_string(source.join("keep")).unwrap(),
            "source must remain"
        );
        assert_eq!(
            fs::read_to_string(target.join("new")).unwrap(),
            "replacement destination"
        );
        fs::remove_dir_all(root).unwrap();
    }

    #[test]
    fn retrying_copy_rollback_removes_only_an_empty_orphan_container_root() {
        let root = std::env::temp_dir().join(format!(
            "homekhelper-copy-rollback-retry-{}-{}",
            std::process::id(),
            SystemTime::now()
                .duration_since(UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ));
        fs::create_dir_all(&root).unwrap();
        let empty_container = root.join("media-app");
        fs::create_dir(&empty_container).unwrap();

        finish_idempotent_managed_volume_copy_rollback(&empty_container, &root).unwrap();
        assert!(!empty_container.exists());

        let retained_container = root.join("another-app");
        fs::create_dir(&retained_container).unwrap();
        fs::write(
            retained_container.join("other-volume"),
            "preserve sibling data",
        )
        .unwrap();
        finish_idempotent_managed_volume_copy_rollback(&retained_container, &root).unwrap();
        assert_eq!(
            fs::read_to_string(retained_container.join("other-volume")).unwrap(),
            "preserve sibling data"
        );

        fs::remove_dir_all(root).unwrap();
    }

    #[cfg(unix)]
    #[test]
    fn managed_volume_retirement_rejects_symlink_before_deleting() {
        let root = std::env::temp_dir().join(format!(
            "homekhelper-managed-volume-retirement-symlink-{}",
            SystemTime::now()
                .duration_since(UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ));
        let actual_source = root.join("actual-source");
        let source_alias = root.join("source-alias");
        let target = root.join("target");
        fs::create_dir_all(&actual_source).unwrap();
        fs::create_dir_all(&target).unwrap();
        fs::write(actual_source.join("keep"), "must remain").unwrap();
        std::os::unix::fs::symlink(&actual_source, &source_alias).unwrap();

        let mut delete_called = false;
        assert!(
            retire_verified_managed_volume_source(
                &source_alias,
                &target,
                "123e4567-e89b-42d3-a456-426614174000",
                "123e4567-e89b-42d3-a456-426614174000",
                |_| {
                    delete_called = true;
                    Ok(())
                },
            )
            .is_err()
        );

        assert!(!delete_called);
        assert_eq!(
            fs::read_to_string(actual_source.join("keep")).unwrap(),
            "must remain"
        );
        fs::remove_dir_all(root).unwrap();
    }

    #[test]
    fn backup_snapshot_recovery_waits_a_full_day_and_rejects_future_timestamps() {
        const DAY: u64 = 24 * 60 * 60;
        assert!(!backup_snapshot_cleanup_age_allowed(1_000, 1_000 + DAY - 1));
        assert!(backup_snapshot_cleanup_age_allowed(1_000, 1_000 + DAY));
        assert!(!backup_snapshot_cleanup_age_allowed(1_001, 1_000 + DAY));
        assert!(backup_snapshot_cleanup_age_allowed(0, DAY));
        assert!(!backup_snapshot_orphan_cleanup_age_allowed(
            1_000,
            1_000 + DAY - 1
        ));
        assert!(backup_snapshot_orphan_cleanup_age_allowed(
            1_000,
            1_000 + DAY
        ));
        assert!(!backup_snapshot_orphan_cleanup_age_allowed(-1, 1_000 + DAY));
    }

    #[test]
    fn managed_volume_root_unregistration_refuses_backup_leases_and_orphan_snapshots() {
        let root = std::env::temp_dir().join(format!(
            "homekhelper-root-unregister-backup-{}-{}",
            std::process::id(),
            SystemTime::now()
                .duration_since(UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ));
        let mount_path = root.join("external-volume");
        fs::create_dir_all(mount_path.join(".homekhelper")).unwrap();

        let mut leases = BTreeMap::new();
        assert!(validate_managed_volume_root_backup_state("archive", &mount_path, &leases).is_ok());

        leases.insert(
            "123e4567-e89b-42d3-a456-426614174000".into(),
            BackupSnapshotLeaseRecord {
                source: ManagedBackupVolumeSource {
                    storage_root_id: "archive".into(),
                    app_id: "media-app".into(),
                    volume_id: "config".into(),
                    shared_scope: None,
                    quiesce_runtime: None,
                },
                created_at_unix_seconds: 1,
            },
        );
        assert!(
            validate_managed_volume_root_backup_state("archive", &mount_path, &leases)
                .unwrap_err()
                .to_string()
                .contains("backup snapshot leases")
        );
        assert!(
            validate_managed_volume_root_backup_state("different-root", &mount_path, &leases)
                .is_ok(),
            "a lease on another storage root must not pin this volume"
        );

        leases.clear();
        let snapshots = mount_path.join(".homekhelper/backup-snapshots");
        fs::create_dir(&snapshots).unwrap();
        fs::write(snapshots.join("untracked-snapshot"), "orphan marker").unwrap();
        assert!(
            validate_managed_volume_root_backup_state("archive", &mount_path, &leases)
                .unwrap_err()
                .to_string()
                .contains("not empty")
        );

        fs::remove_dir_all(&root).unwrap();
    }

    #[test]
    fn managed_volume_root_registry_is_published_after_directory_syncs() {
        use std::cell::{Cell, RefCell};

        let mount_path = Path::new("/mnt/archive");
        let reserved_parent = mount_path.join(".homekhelper");
        let events = RefCell::new(Vec::new());
        commit_managed_volume_root_registration(
            mount_path,
            &reserved_parent,
            |path| {
                events.borrow_mut().push(format!("sync:{}", path.display()));
                Ok(())
            },
            || {
                events.borrow_mut().push("publish-registry".into());
                Ok(())
            },
        )
        .unwrap();
        assert_eq!(
            events.into_inner(),
            [
                "sync:/mnt/archive",
                "sync:/mnt/archive/.homekhelper",
                "publish-registry"
            ]
        );

        let published = Cell::new(false);
        let error = commit_managed_volume_root_registration(
            mount_path,
            &reserved_parent,
            |path| {
                if path == reserved_parent.as_path() {
                    bail!("injected directory sync failure")
                }
                Ok(())
            },
            || {
                published.set(true);
                Ok(())
            },
        )
        .unwrap_err();
        assert!(error.to_string().contains("sync managed storage directory"));
        assert!(
            !published.get(),
            "registry must not publish after a sync failure"
        );
    }

    #[test]
    fn btrfs_copy_receipt_requires_one_canonical_non_nil_uuid() {
        let uuid = "123e4567-e89b-42d3-a456-426614174000";
        assert_eq!(
            parse_btrfs_subvolume_uuid(&format!("Name: config\nUUID: {uuid}\nParent UUID: -\n"))
                .unwrap(),
            uuid
        );
        assert!(parse_btrfs_subvolume_uuid("Name: config\nUUID: not-a-uuid\n").is_err());
        assert!(
            parse_btrfs_subvolume_uuid(
                "Name: config\nUUID: 00000000-0000-0000-0000-000000000000\n"
            )
            .is_err()
        );
        assert!(parse_btrfs_subvolume_uuid("Name: config\n").is_err());
    }

    #[test]
    fn managed_copy_receipt_retry_is_idempotent_and_fails_closed_on_conflicts() {
        let receipt = ManagedVolumeCopyReceipt {
            source_root: "default".into(),
            target_root: "archive".into(),
            container: "media-app".into(),
            shared_scope: None,
            volume: "config".into(),
            token: "123e4567-e89b-42d3-a456-426614174000".into(),
            target_subvolume_uuid: "123e4567-e89b-42d3-a456-426614174001".into(),
            published: false,
        };

        assert_eq!(
            managed_volume_copy_retry_action(&receipt, None, Some(&receipt.target_subvolume_uuid),)
                .unwrap(),
            ManagedVolumeCopyRetryAction::PublishStaged,
        );
        assert_eq!(
            managed_volume_copy_retry_action(&receipt, Some(&receipt.target_subvolume_uuid), None,)
                .unwrap(),
            ManagedVolumeCopyRetryAction::CommitPublished,
        );

        let mut committed = receipt.clone();
        committed.published = true;
        assert_eq!(
            managed_volume_copy_retry_action(
                &committed,
                Some(&committed.target_subvolume_uuid),
                None,
            )
            .unwrap(),
            ManagedVolumeCopyRetryAction::ReturnCommitted,
        );
        assert!(managed_volume_copy_retry_action(&receipt, None, None).is_err());
        assert!(
            managed_volume_copy_retry_action(
                &receipt,
                Some("123e4567-e89b-42d3-a456-426614174002"),
                None,
            )
            .is_err()
        );
        assert!(
            managed_volume_copy_retry_action(
                &receipt,
                Some(&receipt.target_subvolume_uuid),
                Some(&receipt.target_subvolume_uuid),
            )
            .is_err()
        );
    }

    #[test]
    fn legacy_managed_volume_receipts_keep_the_original_key_and_decode_without_scope() {
        let legacy_json = r#"{"source_root":"default","target_root":"archive","container":"media-app","volume":"config","token":"123e4567-e89b-42d3-a456-426614174000","target_subvolume_uuid":"123e4567-e89b-42d3-a456-426614174001","published":true}"#;
        let receipt: ManagedVolumeCopyReceipt = serde_json::from_str(legacy_json).unwrap();
        assert_eq!(receipt.shared_scope, None);
        assert!(managed_volume_copy_receipt_matches_recovery(
            &receipt,
            "default",
            "archive",
            "media-app",
            None,
        ));
        assert!(!managed_volume_copy_receipt_matches_recovery(
            &receipt,
            "default",
            "archive",
            "media-app",
            Some("media-app"),
        ));
        assert_eq!(
            managed_volume_copy_receipt_key(
                &receipt.source_root,
                &receipt.target_root,
                &receipt.container,
                None,
                &receipt.volume,
            ),
            "default\u{1f}archive\u{1f}media-app\u{1f}config",
        );
        assert_ne!(
            managed_volume_copy_receipt_key("default", "archive", "media", None, "db"),
            managed_volume_copy_receipt_key("default", "archive", "media", Some("media"), "db"),
        );
    }

    #[test]
    fn managed_volume_copy_retry_retries_source_snapshot_cleanup_when_root_registered() {
        assert!(managed_volume_copy_source_snapshot_cleanup_required(true, true).unwrap());
        assert!(managed_volume_copy_source_snapshot_cleanup_required(false, true).unwrap());
        assert!(!managed_volume_copy_source_snapshot_cleanup_required(true, false).unwrap());
        assert!(managed_volume_copy_source_snapshot_cleanup_required(false, false).is_err());
    }

    #[test]
    fn destructive_volume_migration_requires_exact_published_receipt() {
        let mut receipt = ManagedVolumeCopyReceipt {
            source_root: "default".into(),
            target_root: "archive".into(),
            container: "media-app".into(),
            shared_scope: None,
            volume: "config".into(),
            token: "123e4567-e89b-42d3-a456-426614174000".into(),
            target_subvolume_uuid: "123e4567-e89b-42d3-a456-426614174001".into(),
            published: false,
        };
        let key = managed_volume_copy_receipt_key(
            &receipt.source_root,
            &receipt.target_root,
            &receipt.container,
            None,
            &receipt.volume,
        );
        let mut ledger = ManagedVolumeCopyReceiptLedger::default();

        assert!(
            require_published_managed_volume_copy_receipt(
                &ledger,
                "default",
                "archive",
                "media-app",
                None,
                "config",
                &receipt.target_subvolume_uuid,
            )
            .is_err()
        );

        ledger.receipts.insert(key.clone(), receipt.clone());
        assert!(
            require_published_managed_volume_copy_receipt(
                &ledger,
                "default",
                "archive",
                "media-app",
                None,
                "config",
                &receipt.target_subvolume_uuid,
            )
            .is_err()
        );

        receipt.published = true;
        ledger.receipts.insert(key, receipt.clone());
        assert!(
            require_published_managed_volume_copy_receipt(
                &ledger,
                "default",
                "archive",
                "media-app",
                None,
                "config",
                "123e4567-e89b-42d3-a456-426614174002",
            )
            .is_err()
        );
        assert!(
            require_published_managed_volume_copy_receipt(
                &ledger,
                "default",
                "archive",
                "media-app",
                None,
                "config",
                &receipt.target_subvolume_uuid,
            )
            .is_ok()
        );
        assert!(
            require_published_managed_volume_copy_receipt(
                &ledger,
                "default",
                "other-target",
                "media-app",
                None,
                "config",
                &receipt.target_subvolume_uuid,
            )
            .is_err()
        );
    }

    #[test]
    fn nested_btrfs_subvolume_inventory_is_empty_or_rejected_fail_closed() {
        assert!(!btrfs_subvolume_listing_has_children("\n  \n").unwrap());
        assert!(
            btrfs_subvolume_listing_has_children(
                "ID 257 gen 18 top level 5 path app/config/cache\n"
            )
            .unwrap()
        );
        assert!(btrfs_subvolume_listing_has_children(
            "ID 257 gen 18 top level 5 path app/config/cache with spaces\nID 258 gen 19 top level 5 path app/config/db\n"
        )
        .unwrap());
        assert!(btrfs_subvolume_listing_has_children("unexpected listing output\n").is_err());
        assert!(
            btrfs_subvolume_listing_has_children(
                "ID 257 gen 18 top level 5 path app/config/cache\ntruncated second row\n"
            )
            .is_err()
        );
    }

    #[test]
    fn managed_backup_snapshot_rejects_nested_volume_listing_before_mutation() {
        let nested_listing = "ID 257 gen 18 top level 5 path app/config/database\n";
        assert!(btrfs_subvolume_listing_has_children(nested_listing).unwrap());
        assert!(!btrfs_subvolume_listing_has_children("\n  \n").unwrap());
        assert!(btrfs_subvolume_listing_has_children("truncated listing\n").is_err());
    }

    #[test]
    fn managed_volume_copy_roots_must_not_alias_or_nest() {
        assert!(
            validate_distinct_managed_volume_roots(
                Path::new("/mnt/one/.homekhelper/containers"),
                Path::new("/mnt/two/.homekhelper/containers"),
            )
            .is_ok()
        );
        assert!(
            validate_distinct_managed_volume_roots(
                Path::new("/mnt/one/.homekhelper/containers"),
                Path::new("/mnt/one/.homekhelper/containers"),
            )
            .is_err()
        );
        assert!(
            validate_distinct_managed_volume_roots(
                Path::new("/mnt/one"),
                Path::new("/mnt/one/nested"),
            )
            .is_err()
        );
    }

    #[test]
    fn managed_volume_copy_preflight_rejects_existing_destination_without_mutation() {
        let root = std::env::temp_dir().join(format!(
            "homekhelper-copy-preflight-{}-{}",
            std::process::id(),
            SystemTime::now()
                .duration_since(UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ));
        fs::create_dir_all(&root).unwrap();
        assert!(
            validate_managed_volume_copy_target_at_root(&root, "media-app", None, "config", |_| {
                Ok(())
            })
            .is_ok(),
            "an absent container directory can be created later by the copy operation"
        );

        let target_volume = root.join("media-app/config");
        fs::create_dir_all(&target_volume).unwrap();
        let marker = target_volume.join("keep");
        fs::write(&marker, "pre-existing destination data").unwrap();
        let error =
            validate_managed_volume_copy_target_at_root(&root, "media-app", None, "config", |_| {
                Ok(())
            })
            .unwrap_err();
        assert!(error.to_string().contains("already exists"));
        assert_eq!(
            fs::read_to_string(&marker).unwrap(),
            "pre-existing destination data"
        );

        fs::remove_dir_all(root).unwrap();
    }

    #[test]
    fn failed_copy_cleanup_removes_only_a_new_empty_target_container_root() {
        let root = std::env::temp_dir().join(format!(
            "homekhelper-copy-cleanup-empty-root-{}",
            SystemTime::now()
                .duration_since(UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ));
        let storage_root = root.join("managed");
        let created_container = storage_root.join("new-container");
        fs::create_dir_all(&created_container).unwrap();

        let error = with_copy_cleanup(
            anyhow::anyhow!("injected migration failure"),
            &created_container.join("homekhelper-copy-source"),
            &created_container.join("homekhelper-copy-received"),
            Some((&created_container, &storage_root)),
            false,
        );
        assert!(format!("{error:#}").contains("injected migration failure"));
        assert!(!created_container.exists());

        let existing_container = storage_root.join("existing-container");
        fs::create_dir_all(&existing_container).unwrap();
        with_copy_cleanup(
            anyhow::anyhow!("injected migration failure"),
            &existing_container.join("homekhelper-copy-source"),
            &existing_container.join("homekhelper-copy-received"),
            None,
            false,
        );
        assert!(existing_container.is_dir());
        fs::remove_dir_all(root).unwrap();
    }

    #[test]
    fn failed_published_copy_sync_restores_source_and_removes_only_its_target() {
        let root = std::env::temp_dir().join(format!(
            "homekhelper-copy-publish-sync-failure-{}",
            SystemTime::now()
                .duration_since(UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ));
        let source = root.join("source/media-app/config");
        let target_container = root.join("target/media-app");
        let target = target_container.join("config");
        let received =
            target_container.join("homekhelper-copy-123e4567-e89b-42d3-a456-426614174000");
        let source_snapshot =
            root.join("source/media-app/homekhelper-copy-123e4567-e89b-42d3-a456-426614174000");
        fs::create_dir_all(&source).unwrap();
        fs::create_dir_all(&target).unwrap();
        fs::write(source.join("keep"), "original source data").unwrap();
        fs::write(target.join("copied"), "received destination data").unwrap();

        let error = rollback_failed_copy_publication(
            anyhow::anyhow!("injected directory sync failure"),
            &target,
            &source_snapshot,
            &received,
            None,
            true,
            |path| match fs::remove_dir_all(path) {
                Ok(()) => Ok(()),
                Err(error) if error.kind() == std::io::ErrorKind::NotFound => Ok(()),
                Err(error) => Err(error.into()),
            },
        );

        assert!(format!("{error:#}").contains("injected directory sync failure"));
        assert_eq!(
            fs::read_to_string(source.join("keep")).unwrap(),
            "original source data"
        );
        assert!(!target.exists());
        assert!(!received.exists());
        assert!(target_container.is_dir());
        fs::remove_dir_all(root).unwrap();
    }

    #[test]
    fn copy_rollback_receipt_removes_only_its_temp_destination() {
        let root = std::env::temp_dir().join(format!(
            "homekhelper-copy-rollback-receipt-{}",
            SystemTime::now()
                .duration_since(UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ));
        let source = root.join("source/app/config");
        let target = root.join("target/app/config");
        fs::create_dir_all(&source).unwrap();
        fs::create_dir_all(&target).unwrap();
        fs::write(source.join("keep"), "original volume").unwrap();
        fs::write(target.join("copied"), "copy from this transaction").unwrap();

        let receipt = ManagedVolumeCopyReceipt {
            source_root: "default".into(),
            target_root: "archive".into(),
            container: "app".into(),
            shared_scope: None,
            volume: "config".into(),
            token: "123e4567-e89b-42d3-a456-426614174000".into(),
            target_subvolume_uuid: "123e4567-e89b-42d3-a456-426614174001".into(),
            published: true,
        };
        let key = managed_volume_copy_receipt_key(
            &receipt.source_root,
            &receipt.target_root,
            &receipt.container,
            None,
            &receipt.volume,
        );
        let empty_ledger = ManagedVolumeCopyReceiptLedger::default();

        assert!(
            remove_copy_destination_after_receipt(
                CopyDestinationRollbackRequest {
                    ledger: &empty_ledger,
                    source_root: "default",
                    target_root: "archive",
                    container: "app",
                    shared_scope: None,
                    volume: "config",
                    source: &source,
                    target: &target,
                    expected_uuid: &receipt.target_subvolume_uuid,
                    actual_uuid: "123e4567-e89b-42d3-a456-426614174001",
                },
                |path| fs::remove_dir_all(path).map_err(Into::into),
            )
            .is_err()
        );
        assert!(target.exists());

        let mut ledger = ManagedVolumeCopyReceiptLedger::default();
        ledger.receipts.insert(key, receipt.clone());
        assert!(
            remove_copy_destination_after_receipt(
                CopyDestinationRollbackRequest {
                    ledger: &ledger,
                    source_root: "default",
                    target_root: "archive",
                    container: "app",
                    shared_scope: None,
                    volume: "config",
                    source: &source,
                    target: &target,
                    expected_uuid: &receipt.target_subvolume_uuid,
                    actual_uuid: "123e4567-e89b-42d3-a456-426614174000",
                },
                |path| fs::remove_dir_all(path).map_err(Into::into),
            )
            .is_err()
        );
        assert!(target.exists());

        remove_copy_destination_after_receipt(
            CopyDestinationRollbackRequest {
                ledger: &ledger,
                source_root: "default",
                target_root: "archive",
                container: "app",
                shared_scope: None,
                volume: "config",
                source: &source,
                target: &target,
                expected_uuid: &receipt.target_subvolume_uuid,
                actual_uuid: &receipt.target_subvolume_uuid,
            },
            |path| fs::remove_dir_all(path).map_err(Into::into),
        )
        .unwrap();
        assert!(!target.exists());
        assert_eq!(
            fs::read_to_string(source.join("keep")).unwrap(),
            "original volume"
        );
        fs::remove_dir_all(root).unwrap();
    }

    #[test]
    fn managed_volume_purge_preflights_all_paths_before_any_deletion() {
        let root = std::env::temp_dir().join(format!(
            "homekhelper-managed-volume-purge-plan-{}",
            SystemTime::now()
                .duration_since(UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ));
        let container_root = root.join("media");
        let valid_volume = container_root.join("config");
        let external = root.join("external");
        fs::create_dir_all(&valid_volume).unwrap();
        fs::create_dir_all(&external).unwrap();
        fs::write(valid_volume.join("keep"), "persistent application data").unwrap();
        fs::write(external.join("keep"), "outside the managed root").unwrap();
        std::os::unix::fs::symlink(&external, container_root.join("cache")).unwrap();

        let volumes = [
            ContainerVolume {
                name: "config".into(),
                mount_path: "/config".into(),
                read_only: false,
                storage_root: None,
                shared_scope: None,
                btrfs_compression: None,
                owner_uid: None,
                owner_gid: None,
            },
            ContainerVolume {
                name: "cache".into(),
                mount_path: "/cache".into(),
                read_only: false,
                storage_root: None,
                shared_scope: None,
                btrfs_compression: None,
                owner_uid: None,
                owner_gid: None,
            },
        ];
        let volume_refs = volumes.iter().collect::<Vec<_>>();

        assert!(
            plan_managed_volume_purge_at_root("media", &root, None, &volume_refs, false).is_err()
        );
        assert_eq!(
            fs::read_to_string(valid_volume.join("keep")).unwrap(),
            "persistent application data"
        );
        assert_eq!(
            fs::read_to_string(external.join("keep")).unwrap(),
            "outside the managed root"
        );

        fs::remove_file(container_root.join("cache")).unwrap();
        fs::remove_dir_all(root).unwrap();
    }

    #[test]
    fn managed_volume_owner_is_only_set_on_new_data_and_never_repaired_implicitly() {
        assert_eq!(
            requested_managed_volume_owner(true, (0, 0), Some((1000, 1000))).unwrap(),
            Some((1000, 1000))
        );
        assert_eq!(
            requested_managed_volume_owner(false, (1000, 1000), Some((1000, 1000))).unwrap(),
            None
        );
        assert!(
            requested_managed_volume_owner(false, (0, 0), Some((1000, 1000))).is_err(),
            "a changed owner must never chown retained application data implicitly"
        );
        assert_eq!(
            requested_managed_volume_owner(false, (0, 0), None).unwrap(),
            None
        );
    }

    #[test]
    fn managed_volume_purge_plan_ignores_missing_named_volume_without_touching_siblings() {
        let root = std::env::temp_dir().join(format!(
            "homekhelper-managed-volume-purge-missing-{}",
            SystemTime::now()
                .duration_since(UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ));
        let sibling = root.join("media/other");
        fs::create_dir_all(&sibling).unwrap();
        fs::write(sibling.join("keep"), "preserved").unwrap();
        let missing = ContainerVolume {
            name: "missing".into(),
            mount_path: "/missing".into(),
            read_only: false,
            storage_root: None,
            shared_scope: None,
            btrfs_compression: None,
            owner_uid: None,
            owner_gid: None,
        };

        let plan =
            plan_managed_volume_purge_at_root("media", &root, None, &[&missing], false).unwrap();
        assert!(plan.is_empty());
        assert_eq!(
            fs::read_to_string(sibling.join("keep")).unwrap(),
            "preserved"
        );
        fs::remove_dir_all(root).unwrap();
    }

    #[test]
    fn managed_volume_purge_removes_one_workload_and_preserves_all_other_volumes() {
        let root = std::env::temp_dir().join(format!(
            "homekhelper-managed-volume-purge-retention-{}",
            SystemTime::now()
                .duration_since(UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ));
        // Docker and Podman reach the same typed managed-volume purge implementation. The
        // runtime-specific live-container check happens before this shared filesystem path.
        for runtime in [ContainerRuntime::Docker, ContainerRuntime::Podman] {
            let runtime_root = root.join(format!("{runtime:?}").to_lowercase());
            let media_library = runtime_root.join("media/library");
            let media_cache = runtime_root.join("media/cache");
            let photos_uploads = runtime_root.join("photos/uploads");
            for volume in [&media_library, &media_cache, &photos_uploads] {
                fs::create_dir_all(volume).unwrap();
                fs::write(
                    volume.join("sentinel"),
                    volume.file_name().unwrap().to_string_lossy().as_bytes(),
                )
                .unwrap();
            }

            let (workload, volume_names) = match runtime {
                ContainerRuntime::Docker => ("media", ["library", "cache"]),
                ContainerRuntime::Podman => ("media", ["library", "cache"]),
            };
            let volumes = volume_names.map(|name| ContainerVolume {
                name: name.into(),
                mount_path: format!("/{name}"),
                read_only: false,
                storage_root: None,
                shared_scope: None,
                btrfs_compression: None,
                owner_uid: None,
                owner_gid: None,
            });
            let volume_refs = volumes.iter().collect::<Vec<_>>();
            let targets = plan_managed_volume_purge_at_root(
                workload,
                &runtime_root,
                None,
                &volume_refs,
                false,
            )
            .unwrap();
            execute_managed_volume_purge_targets(targets).unwrap();

            assert!(
                !media_library.exists(),
                "{runtime:?} purge removes its library"
            );
            assert!(!media_cache.exists(), "{runtime:?} purge removes its cache");
            assert!(photos_uploads.join("sentinel").exists());
            assert!(!runtime_root.join("media").exists());
            assert_eq!(
                fs::read_to_string(photos_uploads.join("sentinel")).unwrap(),
                "uploads"
            );
        }

        fs::remove_dir_all(root).unwrap();
    }

    #[test]
    fn managed_volume_purge_preserves_undeclared_volume_siblings() {
        let root = std::env::temp_dir().join(format!(
            "homekhelper-managed-volume-purge-declared-only-{}",
            SystemTime::now()
                .duration_since(UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ));
        let declared = root.join("media/config");
        let undeclared = root.join("media/cache");
        fs::create_dir_all(&declared).unwrap();
        fs::create_dir_all(&undeclared).unwrap();
        fs::write(declared.join("sentinel"), "declared").unwrap();
        fs::write(undeclared.join("sentinel"), "undeclared").unwrap();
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

        let targets =
            plan_managed_volume_purge_at_root("media", &root, None, &[&volume], false).unwrap();
        execute_managed_volume_purge_targets(targets).unwrap();

        assert!(
            !declared.exists(),
            "the explicitly declared volume is purged"
        );
        assert_eq!(
            fs::read_to_string(undeclared.join("sentinel")).unwrap(),
            "undeclared",
            "a sibling volume absent from the request remains untouched"
        );
        fs::remove_dir_all(root).unwrap();
    }

    #[test]
    fn managed_volume_recompression_uses_fixed_recursive_btrfs_arguments() {
        for algorithm in ["zstd", "lzo", "zlib"] {
            let arguments = managed_volume_recompression_arguments(
                Path::new("/srv/containers/.homekhelper/containers/jellyfin/config"),
                algorithm,
            )
            .unwrap();
            let arguments = arguments
                .iter()
                .map(|argument| argument.to_string_lossy().into_owned())
                .collect::<Vec<_>>();
            assert_eq!(
                arguments,
                vec![
                    "filesystem".to_owned(),
                    "defragment".to_owned(),
                    "-r".to_owned(),
                    format!("-c{algorithm}"),
                    "/srv/containers/.homekhelper/containers/jellyfin/config".to_owned(),
                ]
            );
        }
        assert!(managed_volume_recompression_arguments(Path::new("relative"), "zstd").is_err());
        assert!(managed_volume_recompression_arguments(Path::new("/volume"), "fast").is_err());
    }

    #[test]
    fn managed_volume_migration_recompresses_only_explicit_policies() {
        let path = Path::new("/srv/containers/.homekhelper/containers/jellyfin/config");
        assert!(
            managed_volume_copy_recompression_arguments(path, None)
                .unwrap()
                .is_none()
        );

        for (compression, algorithm) in [
            (ContainerVolumeBtrfsCompression::Zstd, "zstd"),
            (ContainerVolumeBtrfsCompression::Lzo, "lzo"),
            (ContainerVolumeBtrfsCompression::Zlib, "zlib"),
        ] {
            let arguments = managed_volume_copy_recompression_arguments(path, Some(&compression))
                .unwrap()
                .unwrap();
            let arguments = arguments
                .iter()
                .map(|argument| argument.to_string_lossy().into_owned())
                .collect::<Vec<_>>();
            assert_eq!(
                arguments,
                vec![
                    "filesystem".to_owned(),
                    "defragment".to_owned(),
                    "-r".to_owned(),
                    format!("-c{algorithm}"),
                    path.to_str().unwrap().to_owned(),
                ]
            );
        }
        assert!(
            managed_volume_copy_recompression_arguments(
                Path::new("relative"),
                Some(&ContainerVolumeBtrfsCompression::Zstd)
            )
            .is_err()
        );
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn managed_volume_copy_filesystem_flush_fails_closed() {
        use std::os::unix::fs::symlink;

        let root = std::env::temp_dir().join(format!(
            "homekhelper-volume-sync-{}-{}",
            std::process::id(),
            SystemTime::now()
                .duration_since(UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ));
        fs::create_dir(&root).unwrap();

        // Inject the flush operation so this test never calls syncfs on the host filesystem.
        let sync_called = Cell::new(false);
        let error = sync_managed_filesystem_with(&root, |fd| {
            assert!(fd >= 0);
            sync_called.set(true);
            Err(std::io::Error::other("injected sync failure"))
        })
        .unwrap_err();
        assert!(sync_called.get());
        assert!(format!("{error:#}").contains("injected sync failure"));

        let link = root.with_extension("symlink");
        symlink(&root, &link).unwrap();
        let sync_called = Cell::new(false);
        assert!(
            sync_managed_filesystem_with(&link, |_| {
                sync_called.set(true);
                Ok(())
            })
            .is_err()
        );
        assert!(!sync_called.get(), "sync must not follow a symlinked root");

        fs::remove_file(link).unwrap();
        fs::remove_dir(root).unwrap();
    }

    #[test]
    fn configured_container_roots_require_opaque_ids_and_absolute_paths() {
        let defaults = BTreeMap::from([("default".into(), PathBuf::from("/var/lib/homekhelper"))]);
        let registry = ContainerVolumeRootRegistry {
            roots: BTreeMap::from([(
                "fast-btrfs".into(),
                PathBuf::from("/srv/.homekhelper/containers"),
            )]),
        };
        let merged = merge_configured_managed_volume_roots(defaults.clone(), registry).unwrap();
        assert_eq!(
            merged.get("fast-btrfs"),
            Some(&PathBuf::from("/srv/.homekhelper/containers"))
        );
        assert_eq!(
            merged.get("default"),
            Some(&PathBuf::from("/var/lib/homekhelper"))
        );

        let unsafe_id = ContainerVolumeRootRegistry {
            roots: BTreeMap::from([(
                "../../etc".into(),
                PathBuf::from("/srv/.homekhelper/containers"),
            )]),
        };
        assert!(merge_configured_managed_volume_roots(defaults.clone(), unsafe_id).is_err());
        let relative_path = ContainerVolumeRootRegistry {
            roots: BTreeMap::from([("fast-btrfs".into(), PathBuf::from("relative"))]),
        };
        assert!(merge_configured_managed_volume_roots(defaults, relative_path).is_err());
        let default_override = ContainerVolumeRootRegistry {
            roots: BTreeMap::from([("default".into(), PathBuf::from("/srv/containers"))]),
        };
        assert!(
            merge_configured_managed_volume_roots(
                BTreeMap::from([("default".into(), PathBuf::from("/var/lib/homekhelper"))]),
                default_override
            )
            .is_err()
        );

        let duplicate_path = ContainerVolumeRootRegistry {
            roots: BTreeMap::from([(
                "fast-btrfs".into(),
                PathBuf::from("/srv/.homekhelper/containers"),
            )]),
        };
        assert!(
            merge_configured_managed_volume_roots(
                BTreeMap::from([(
                    "default".into(),
                    PathBuf::from("/srv/.homekhelper/containers")
                )]),
                duplicate_path
            )
            .is_err()
        );

        for overlapping_path in [
            "/var/lib/homekhelper/child/.homekhelper/containers",
            "/var/lib/.homekhelper/containers",
        ] {
            let registry = ContainerVolumeRootRegistry {
                roots: BTreeMap::from([("fast-btrfs".into(), PathBuf::from(overlapping_path))]),
            };
            assert!(
                merge_configured_managed_volume_roots(
                    BTreeMap::from([("default".into(), PathBuf::from("/var/lib/homekhelper"))]),
                    registry
                )
                .is_err(),
                "overlapping managed root should be rejected: {overlapping_path}"
            );
        }

        // The registered data directory is a sibling of `homekhelper`, but its inferred mount
        // point is `/var/lib`. That mount would hide the default managed root, so checking only
        // the registered data directories is insufficient.
        let parent_mount = ContainerVolumeRootRegistry {
            roots: BTreeMap::from([(
                "fast-btrfs".into(),
                PathBuf::from("/var/lib/.homekhelper/containers"),
            )]),
        };
        assert!(
            merge_configured_managed_volume_roots(
                BTreeMap::from([("default".into(), PathBuf::from("/var/lib/homekhelper"))]),
                parent_mount,
            )
            .is_err()
        );
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn only_the_configured_daemon_uid_is_authorized() {
        assert!(authorize_peer_identity(1000, 1000, 1000, 1000).is_ok());
        assert!(authorize_peer_identity(1001, 1000, 1000, 1000).is_err());
        assert!(authorize_peer_identity(1000, 1001, 1000, 1000).is_err());
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn daemon_account_names_reject_nul_bytes() {
        assert!(uid_for_user("homekhelper\0other").is_err());
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn recovery_rotation_rejects_any_slot_shared_with_a_retained_key() {
        let current = BTreeSet::from([0, 1]);
        let old = BTreeSet::from([2, 3]);
        let new = BTreeSet::from([4]);
        assert!(ensure_recovery_keyslot_sets_safe(&current, &old, &new).is_ok());
        assert!(ensure_recovery_keyslot_sets_safe(&current, &BTreeSet::from([1]), &new).is_err());
        assert!(ensure_recovery_keyslot_sets_safe(&current, &old, &BTreeSet::from([3])).is_err());
        assert!(ensure_recovery_keyslot_sets_safe(&current, &old, &BTreeSet::from([0])).is_err());
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn invalid_daemon_account_does_not_create_a_listening_socket() {
        let path = std::env::temp_dir().join(format!(
            "homekhelper-privileged-invalid-account-{}",
            SystemTime::now()
                .duration_since(UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ));
        assert!(serve(&path, "homekhelper-account-that-must-not-exist").is_err());
        assert!(!path.exists());
    }
}
