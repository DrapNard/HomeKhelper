//! Constants.

use super::*;

/// Root-owned inventory of interfaces the helper itself created. It is intentionally separate
/// from daemon state: losing daemon state must never turn an administrator interface into a
/// deletable one.
pub(crate) const PRIVILEGED_STATE_DIRECTORY: &str = "/var/lib/homekhelper-privileged";
#[cfg(target_os = "linux")]
pub(crate) const UNIX_IDENTITY_ROOT: &str = "/var/lib/homekhelper-privileged/unix-identities";
#[cfg(target_os = "linux")]
pub(crate) const CORE_RELEASE_PREPARED_ROOT: &str =
    "/var/lib/homekhelper-privileged/core-release-prepared";
#[cfg(target_os = "linux")]
pub(crate) const CORE_RELEASE_PREPARE_ENV_ROOT: &str = "/run/homekhelper/core-release-prepare";
#[cfg(target_os = "linux")]
pub(crate) const CORE_RELEASE_CANDIDATE_MAX_AGE: Duration = Duration::from_secs(7 * 24 * 60 * 60);
#[cfg(target_os = "linux")]
pub(crate) const SYSTEM_PACKAGE_LOG_ROOT: &str = "/run/homekhelper/package-operations";
#[cfg(target_os = "linux")]
pub(crate) const SYSTEM_PACKAGE_LOG_MAX_BYTES: u64 = 512 * 1024;
/// Optional administrator provisioned libvirt mapping. It must be root-owned and not writable
/// by group or other users; only this allowlist may be controlled by the helper.
pub(crate) const LIBVIRT_FENCING_CONFIG_FILE: &str = "/etc/homekhelper/libvirt-fencing.json";
pub(crate) const LIBVIRT_FENCING_TRUST_FILE: &str = "/etc/homekhelper/libvirt-fencing-keys.json";
pub(crate) const LIBVIRT_FENCING_RECEIPTS_FILE: &str =
    "/var/lib/homekhelper-privileged/libvirt-fencing-receipts.json";
pub(crate) const LIBVIRT_FENCING_LOCK_FILE: &str =
    "/var/lib/homekhelper-privileged/libvirt-fencing.lock";
pub(crate) const LIBVIRT_VIRSH_PATH: &str = "/usr/bin/virsh";
pub(crate) const WIREGUARD_OWNERSHIP_FILE: &str =
    "/var/lib/homekhelper-privileged/wireguard-interfaces";
pub(crate) const TAILNET_DNS_STATE_FILE: &str = "/var/lib/homekhelper-privileged/tailnet-dns.json";
pub(crate) const MANAGED_STATE_BACKUP_ROOT: &str = "/var/lib/homekhelper";
pub(crate) const MANAGED_STATE_BACKUP_SNAPSHOT_ROOT: &str =
    "/var/lib/homekhelper-privileged/state-backup-snapshots";
pub(crate) const MANAGED_STATE_BACKUP_LEASES_FILE: &str =
    "/var/lib/homekhelper-privileged/state-backup-snapshots.json";
pub(crate) const LEGACY_WIREGUARD_OWNERSHIP_FILE: &str =
    "/var/lib/homekhelper/privileged-wireguard-interfaces";
/// Administrator-owned registry of named managed container storage roots. The daemon can select
/// a name, but never supplies a path. The built-in `default` remains available when this file is
/// absent so upgrades retain the original managed-volume boundary.
pub(crate) const CONTAINER_VOLUME_ROOTS_FILE: &str = "/etc/homekhelper/container-volume-roots.json";
pub(crate) const DEFAULT_CONTAINER_VOLUME_ROOT: &str = "/var/lib/homekhelper-privileged/containers";
/// Durable, root-owned receipts for managed-volume copies. The pending record is committed
/// before publishing the destination so a retry after a lost response can identify it safely.
pub(crate) const MANAGED_VOLUME_COPY_RECEIPTS_FILE: &str =
    "/var/lib/homekhelper-privileged/managed-volume-copy-receipts.json";
pub(crate) const MANAGED_VOLUME_PURGE_RECEIPTS_FILE: &str =
    "/var/lib/homekhelper-privileged/managed-volume-purge-receipts.json";
pub(crate) const MANAGED_BACKUP_VOLUME_RESTORES_FILE: &str =
    "/var/lib/homekhelper-privileged/managed-backup-volume-restores.json";
/// Durable recovery intent written before a gracefully consistent app-volume snapshot stops a
/// running workload. It names both the runtime and full runtime ID so recovery cannot start a
/// same-name replacement after an interrupted helper request.
pub(crate) const CONTAINER_SNAPSHOT_QUIESCENCE_FILE: &str =
    "/var/lib/homekhelper-privileged/container-snapshot-quiescence.json";
pub(crate) const CONTAINER_SNAPSHOT_QUIESCENCE_LOCK_FILE: &str =
    "/var/lib/homekhelper-privileged/container-snapshot-quiescence.lock";
#[cfg(target_os = "linux")]
pub(crate) const PODMAN_RUNTIME_OVERRIDE_FILE: &str =
    "/etc/systemd/system/homekhelperd.service.d/99-homekhelper-podman.conf";
pub(crate) const MAX_MANAGED_VOLUME_COPY_RECEIPTS: usize = 4096;
pub(crate) const MAX_MANAGED_VOLUME_PURGE_RECEIPTS: usize = 1024;
/// Root-owned records for transient mounts created by the optional storage.mount provider.
pub(crate) const STORAGE_MOUNTS_FILE: &str = "/etc/homekhelper/storage-mounts.json";
pub(crate) const STORAGE_MOUNT_ROOT: &str = "/mnt/homekhelper/storage";
// The installer creates this root as root:homekhelper mode 0750 so the unprivileged daemon can
// traverse it. Individual mount targets and managed data directories remain root-controlled.
pub(crate) const STORAGE_MOUNT_ROOT_MODE: u32 = 0o750;
/// Encrypted per-volume systemd credentials and their root-owned, secret-free inventory.
/// The directory is deliberately separate from daemon state and never writable by the daemon.
pub(crate) const LUKS_BOOT_DIRECTORY: &str = "/var/lib/homekhelper-privileged/luks-boot";
pub(crate) const LUKS_BOOT_CREDENTIAL_DIRECTORY: &str =
    "/var/lib/homekhelper-privileged/luks-boot/credentials";
pub(crate) const LUKS_BOOT_REGISTRY_FILE: &str =
    "/var/lib/homekhelper-privileged/luks-boot/registry.json";
/// Root-owned lease ledger for temporary Btrfs snapshots exposed to backup providers.
pub(crate) const BACKUP_SNAPSHOT_LEASES_FILE: &str = "/etc/homekhelper/backup-snapshot-leases.json";
pub(crate) const MAX_UNTRACKED_BACKUP_SNAPSHOT_ENTRIES: usize = 4096;
/// Durable desired state for explicitly enabled, HomeKhelper-owned inbound HTTPS rules. The
/// privileged service reapplies this exact set at startup after distro firewall restoration.
pub(crate) const EXTERNAL_FIREWALL_STATE_FILE: &str =
    "/var/lib/homekhelper-privileged/external-firewall.json";
pub(crate) const EXTERNAL_NFTABLES_STATE_FILE: &str =
    "/var/lib/homekhelper-privileged/external-firewall-nftables.json";
// The unprivileged share client waits five seconds for a helper reply. Keep Samba identity
// commands below that transport deadline so a stuck local passdb tool is killed and reaped
// before the caller gives up and retries.
pub(crate) const SAMBA_ACCOUNT_COMMAND_TIMEOUT: Duration = Duration::from_secs(3);
pub(crate) const SAMBA_ACCOUNT_LIST_OUTPUT_LIMIT: usize = 8 * 1024 * 1024;
/// A local immutable-image lookup should never inherit the (potentially long) registry pull
/// deadline. This command must remain a short, offline-only cache probe.
pub(crate) const CONTAINER_IMAGE_CACHE_PROBE_TIMEOUT: Duration = Duration::from_secs(10);
pub(crate) const MD_RAID_CREATE_TIMEOUT: Duration = Duration::from_secs(120);
pub(crate) const MD_RAID_EXAMINE_TIMEOUT: Duration = Duration::from_secs(8);
pub(crate) const MD_RAID_EXAMINE_OUTPUT_LIMIT: u64 = 16 * 1024;
pub(crate) const MD_RAID_LOCK_FILE: &str = "/run/lock/homekhelper-mdraid.lock";
pub(crate) const LEGACY_EXTERNAL_FIREWALL_STATE_FILE: &str =
    "/var/lib/homekhelper/privileged-external-firewall.json";

/// macOS build deployments always use this root-owned worker.  The daemon can submit only an
/// opaque UUID over the local authenticated socket; it never controls a program, a path, or
/// worker flags.
#[cfg(target_os = "macos")]
pub(crate) const MACOS_BUILDD_PATH: &str = "/usr/local/libexec/homekhelper-buildd";
