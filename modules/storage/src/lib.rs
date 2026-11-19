#[cfg(target_os = "linux")]
use anyhow::Context;
use anyhow::{Result, bail};
use async_trait::async_trait;
use homekhelper_plugin_api::{
    InvocationAuthorizationRequest, InvocationContext, OperationKind, Plugin, PluginMetadata,
    PluginOperation, PluginTier, UiContribution,
};
#[cfg(target_os = "linux")]
use homekhelper_privileged::{
    ManagedBackupSnapshotCleanup, ManagedVolumeCopy, ManagedVolumeCopyRecovery,
    ManagedVolumeCopyRollback, ManagedVolumeRetirement, ManagedVolumeRoot, PrivilegedRequest,
    PrivilegedResponse,
};
use serde::Serialize;
use std::path::PathBuf;
#[cfg(target_os = "linux")]
use std::time::Duration;
#[cfg(target_os = "linux")]
use tokio::io::{AsyncReadExt, AsyncWriteExt};

#[derive(Clone, Debug, Serialize, PartialEq, Eq)]
pub struct StorageDevice {
    pub id: String,
    pub size_bytes: u64,
    pub rotational: Option<bool>,
    /// Live Linux block major:minor, used by destructive providers to detect device replacement
    /// between inventory and the privileged operation. Not a hardware serial number.
    pub identity: Option<String>,
}

/// A mounted filesystem discovered from the live operating-system view.  This is intentionally
/// separate from `StorageDevice`: a disk can hold several filesystems and a filesystem can be
/// mounted without being a physical disk (for example, a loop device).
#[derive(Clone, Debug, Serialize, PartialEq, Eq)]
pub struct StorageFilesystem {
    pub source: String,
    pub mount_path: String,
    pub filesystem_type: String,
    /// `recommended` means HomeKhelper can provide managed-workload snapshot semantics;
    /// `compatibility` permits ordinary file data but deliberately does not promise them.
    pub support: String,
    pub managed_workloads: bool,
    pub snapshots: bool,
    pub subvolumes: bool,
    /// `None` means the platform's discovery API did not expose a reliable volume-level value.
    pub read_only: Option<bool>,
    /// Active filesystem-wide compression mount option, when the OS reports one. A forced
    /// Btrfs policy is prefixed with `force:` (for example, `force:zstd:3`). This is not the
    /// per-subvolume policy used for managed application data.
    pub active_mount_compression: Option<String>,
    pub note: String,
}

/// Read-only assessment of the filesystem which would contain a managed workload path. The
/// target path need not exist yet; callers must still repeat filesystem and ACL checks at the
/// point of mutation.
#[derive(Clone, Debug, Serialize, PartialEq, Eq)]
pub struct ManagedWorkloadTarget {
    pub path: String,
    pub mount_path: String,
    pub filesystem_type: String,
    pub eligible: bool,
    pub read_only: Option<bool>,
    pub volume_strategy: String,
    pub compression_support: String,
    pub snapshots: bool,
    pub note: String,
}

/// Read-only, on-demand device inventory. Storage mutation, pools, RAID, and ZFS remain
/// separate privileged provider plugins; the core daemon never treats persisted metadata as
/// evidence that a device is currently attached.
#[derive(Default)]
pub struct StoragePlugin {
    #[cfg(target_os = "linux")]
    helper_socket: Option<PathBuf>,
}

impl StoragePlugin {
    pub fn with_helper_socket(socket: Option<PathBuf>) -> Self {
        #[cfg(target_os = "linux")]
        {
            Self {
                helper_socket: socket,
            }
        }
        #[cfg(not(target_os = "linux"))]
        {
            let _ = socket;
            Self::default()
        }
    }

    #[cfg(target_os = "linux")]
    async fn call_helper(&self, request: PrivilegedRequest) -> Result<PrivilegedResponse> {
        self.call_helper_with_timeout(request, Duration::from_secs(5))
            .await
    }

    #[cfg(target_os = "linux")]
    async fn call_helper_with_timeout(
        &self,
        request: PrivilegedRequest,
        timeout: Duration,
    ) -> Result<PrivilegedResponse> {
        let socket = self
            .helper_socket
            .as_ref()
            .ok_or_else(|| anyhow::anyhow!("privileged storage helper is unavailable"))?;
        let bytes = serde_json::to_vec(&request)?;
        if bytes.len() as u64 > homekhelper_privileged::MAX_REQUEST_BYTES {
            bail!("managed storage request exceeds the privileged helper limit")
        }
        let response = tokio::time::timeout(timeout, async {
            let mut stream = tokio::net::UnixStream::connect(socket).await?;
            stream.write_all(&bytes).await?;
            stream.shutdown().await?;
            let mut response = Vec::new();
            stream
                .take(homekhelper_privileged::MAX_REQUEST_BYTES + 1)
                .read_to_end(&mut response)
                .await?;
            if response.len() as u64 > homekhelper_privileged::MAX_REQUEST_BYTES {
                bail!("privileged storage response exceeds its limit")
            }
            Ok::<_, anyhow::Error>(serde_json::from_slice::<PrivilegedResponse>(&response)?)
        })
        .await
        .map_err(|_| anyhow::anyhow!("privileged storage helper timed out"))??;
        match response {
            PrivilegedResponse::Rejected { message } => {
                bail!("privileged storage request rejected: {message}")
            }
            response => Ok(response),
        }
    }
}

#[cfg(target_os = "linux")]
fn parse_sectors(value: &str) -> Result<u64> {
    let sectors = value.trim().parse::<u64>()?;
    sectors
        .checked_mul(512)
        .ok_or_else(|| anyhow::anyhow!("device size overflows u64"))
}

#[cfg(target_os = "linux")]
fn inventory() -> Result<Vec<StorageDevice>> {
    let mut devices = Vec::new();
    for entry in std::fs::read_dir("/sys/block")? {
        let entry = entry?;
        let id = entry.file_name().to_string_lossy().into_owned();
        if id.is_empty()
            || !id
                .bytes()
                .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'.' | b'_' | b'-'))
        {
            continue;
        }
        let root = entry.path();
        let size_bytes = parse_sectors(&std::fs::read_to_string(root.join("size"))?)?;
        let rotational = std::fs::read_to_string(root.join("queue/rotational"))
            .ok()
            .and_then(|value| match value.trim() {
                "0" => Some(false),
                "1" => Some(true),
                _ => None,
            });
        let identity = std::fs::metadata(PathBuf::from("/dev").join(&id))
            .ok()
            .and_then(|metadata| {
                use std::os::unix::fs::{FileTypeExt, MetadataExt};
                metadata.file_type().is_block_device().then(|| {
                    format!(
                        "{}:{}",
                        libc::major(metadata.rdev()),
                        libc::minor(metadata.rdev())
                    )
                })
            });
        devices.push(StorageDevice {
            id,
            size_bytes,
            rotational,
            identity,
        });
    }
    devices.sort_by(|left, right| left.id.cmp(&right.id));
    Ok(devices)
}

#[cfg(target_os = "linux")]
fn unescape_mount_field(value: &str) -> String {
    // Linux mountinfo uses octal escapes for whitespace and backslashes. Keep unknown escapes
    // unchanged: inventory must not misrepresent a path it cannot decode.
    value
        .replace(r"\040", " ")
        .replace(r"\011", "\t")
        .replace(r"\012", "\n")
        .replace(r"\134", r"\")
}

#[cfg(target_os = "linux")]
fn filesystem_support(filesystem_type: &str) -> (&'static str, bool, bool, bool, &'static str) {
    match filesystem_type {
        "btrfs" => (
            "recommended",
            true,
            true,
            true,
            "Managed workloads may use isolated Btrfs subvolumes and snapshots.",
        ),
        // These filesystems remain useful for import/export disks and ordinary user data. They
        // are not a substitute for Btrfs managed state because they have no compatible native
        // subvolume/snapshot contract.
        "ext4" => (
            "compatibility",
            true,
            false,
            false,
            "Writable compatibility filesystem; no HomeKhelper snapshot or subvolume guarantees.",
        ),
        "ntfs" | "ntfs3" => (
            "compatibility",
            true,
            false,
            false,
            "Writable compatibility filesystem for exchange media; not recommended for managed apps.",
        ),
        _ => (
            "unsupported",
            false,
            false,
            false,
            "Not eligible for HomeKhelper-managed workloads.",
        ),
    }
}

#[cfg(target_os = "linux")]
fn filesystem_inventory_from_mountinfo(input: &str) -> Vec<StorageFilesystem> {
    let mut filesystems = Vec::new();
    for line in input.lines() {
        let Some((before_separator, after_separator)) = line.split_once(" - ") else {
            continue;
        };
        let before: Vec<_> = before_separator.split_whitespace().collect();
        let after: Vec<_> = after_separator.split_whitespace().collect();
        // mountinfo has: id parent major:minor root mount-point options [optional...] -
        // filesystem source super-options. We only need root/mount-point and the post-dash data.
        if before.len() < 6 || after.len() < 2 {
            continue;
        }
        let filesystem_type = after[0];
        let (support, managed_workloads, snapshots, subvolumes, note) =
            filesystem_support(filesystem_type);
        let mount_options: Vec<_> = before[5].split(',').collect();
        let super_options: Vec<_> = after
            .last()
            .copied()
            .unwrap_or_default()
            .split(',')
            .collect();
        let active_mount_compression = if filesystem_type == "btrfs" {
            // `compress-force` is a distinct Btrfs mount policy. Expose it explicitly so the
            // storage UI does not report a forced policy as absent (or as ordinary `compress`).
            // The returned value is intentionally a display value, not a policy to replay.
            super_options.iter().rev().find_map(|option| {
                option
                    .strip_prefix("compress=")
                    .map(str::to_owned)
                    .or_else(|| {
                        option
                            .strip_prefix("compress-force=")
                            .map(|value| format!("force:{value}"))
                    })
            })
        } else {
            None
        };
        filesystems.push(StorageFilesystem {
            source: unescape_mount_field(after[1]),
            mount_path: unescape_mount_field(before[4]),
            filesystem_type: filesystem_type.into(),
            support: support.into(),
            managed_workloads,
            snapshots,
            subvolumes,
            read_only: Some(mount_options.contains(&"ro")),
            active_mount_compression,
            note: note.into(),
        });
    }
    filesystems.sort_by(|left, right| left.mount_path.cmp(&right.mount_path));
    filesystems
}

fn inspect_managed_workload_target(
    filesystems: &[StorageFilesystem],
    path: &str,
) -> Result<ManagedWorkloadTarget> {
    use std::path::{Component, Path};

    let target = Path::new(path);
    if !target.is_absolute()
        || target.components().any(|component| {
            matches!(
                component,
                Component::ParentDir | Component::CurDir | Component::Prefix(_)
            )
        })
    {
        bail!("managed workload path must be a normalized absolute path")
    }
    let filesystem = filesystems
        .iter()
        .filter(|filesystem| target.starts_with(Path::new(&filesystem.mount_path)))
        .max_by_key(|filesystem| Path::new(&filesystem.mount_path).components().count())
        .ok_or_else(|| anyhow::anyhow!("no mounted filesystem contains the requested path"))?;
    let eligible = filesystem.managed_workloads && filesystem.read_only != Some(true);
    let volume_strategy = match filesystem.filesystem_type.as_str() {
        "btrfs" => "isolated_btrfs_subvolume",
        "apfs" => "dedicated_apfs_volume",
        _ => "managed_directory_without_native_subvolume",
    };
    let compression_support = match filesystem.filesystem_type.as_str() {
        "btrfs" => "per_volume_btrfs_policy",
        "apfs" => "apfs_volume_policy_only",
        _ => "filesystem_does_not_provide_managed_compression",
    };
    let note = if filesystem.read_only == Some(true) {
        "The containing filesystem is mounted read-only. Choose another storage root."
    } else if !filesystem.managed_workloads {
        "This filesystem is not approved for HomeKhelper-managed workloads."
    } else if filesystem.filesystem_type == "btrfs" {
        "Btrfs supports isolated workload subvolumes; select the per-volume compression policy when creating the volume."
    } else if filesystem.filesystem_type == "apfs" {
        "APFS supports dedicated workload volumes. Compression and snapshot guarantees are platform-provider capabilities."
    } else {
        "Compatibility filesystem: workloads can use managed directories, but native subvolume, compression, and snapshot guarantees are unavailable."
    };
    Ok(ManagedWorkloadTarget {
        path: path.into(),
        mount_path: filesystem.mount_path.clone(),
        filesystem_type: filesystem.filesystem_type.clone(),
        eligible,
        read_only: filesystem.read_only,
        volume_strategy: volume_strategy.into(),
        compression_support: compression_support.into(),
        snapshots: filesystem.snapshots,
        note: note.into(),
    })
}

#[cfg(target_os = "linux")]
fn filesystem_inventory() -> Result<Vec<StorageFilesystem>> {
    Ok(filesystem_inventory_from_mountinfo(
        &std::fs::read_to_string("/proc/self/mountinfo")?,
    ))
}

/// Decode diskutil's documented property-list output through the system property-list tool.
/// Commands are executed only on demand, with bounded output and a deadline. Call this on a
/// temporary blocking worker rather than on the single-thread daemon reactor.
#[cfg(target_os = "macos")]
pub fn diskutil_json(arguments: &[&str]) -> Result<serde_json::Value> {
    use std::io::{Read, Write};
    use std::process::{Command, Stdio};
    use std::time::{Duration, Instant};

    fn run(program: &str, arguments: &[&str], input: Option<Vec<u8>>) -> Result<Vec<u8>> {
        let mut child = Command::new(program)
            .args(arguments)
            .env_clear()
            .env("PATH", "/usr/bin:/bin:/usr/sbin:/sbin")
            .env("LANG", "C")
            .stdin(if input.is_some() {
                Stdio::piped()
            } else {
                Stdio::null()
            })
            .stdout(Stdio::piped())
            .stderr(Stdio::null())
            .spawn()?;
        let reader = child.stdout.take().expect("piped stdout");
        let output = std::thread::spawn(move || {
            let mut bytes = Vec::new();
            reader.take(1024 * 1024 + 1).read_to_end(&mut bytes)?;
            std::io::Result::Ok(bytes)
        });
        if let Some(input) = input {
            let mut stdin = child.stdin.take().expect("piped stdin");
            // Input is already bounded by the diskutil reader.
            std::thread::spawn(move || stdin.write_all(&input));
        }
        let deadline = Instant::now() + Duration::from_secs(20);
        let status = loop {
            if let Some(status) = child.try_wait()? {
                break status;
            }
            if Instant::now() >= deadline {
                let _ = child.kill();
                let _ = child.wait();
                let _ = output.join();
                bail!("storage discovery command exceeded twenty seconds")
            }
            std::thread::sleep(Duration::from_millis(20));
        };
        let bytes = output
            .join()
            .map_err(|_| anyhow::anyhow!("storage output reader failed"))??;
        if !status.success() {
            bail!("storage discovery command failed")
        }
        if bytes.len() > 1024 * 1024 {
            bail!("storage discovery output exceeds one MiB")
        }
        Ok(bytes)
    }
    let plist = run("/usr/sbin/diskutil", arguments, None)?;
    let json = run(
        "/usr/bin/plutil",
        &["-convert", "json", "-o", "-", "-"],
        Some(plist),
    )?;
    Ok(serde_json::from_slice(&json)?)
}

#[cfg(any(target_os = "macos", test))]
fn macos_devices(value: &serde_json::Value) -> Result<Vec<StorageDevice>> {
    let disks = value["AllDisksAndPartitions"]
        .as_array()
        .ok_or_else(|| anyhow::anyhow!("diskutil inventory is missing its disk list"))?;
    let mut result = Vec::new();
    for disk in disks {
        let id = disk["DeviceIdentifier"]
            .as_str()
            .ok_or_else(|| anyhow::anyhow!("diskutil disk identifier is missing"))?;
        let size_bytes = disk["Size"]
            .as_u64()
            .ok_or_else(|| anyhow::anyhow!("diskutil disk size is missing"))?;
        result.push(StorageDevice {
            id: id.into(),
            size_bytes,
            rotational: None,
            identity: None,
        });
    }
    result.sort_by(|left, right| left.id.cmp(&right.id));
    Ok(result)
}

#[cfg(target_os = "macos")]
fn inventory() -> Result<Vec<StorageDevice>> {
    macos_devices(&diskutil_json(&["list", "-plist"])?)
}

#[cfg(target_os = "macos")]
pub fn apfs_inventory_json() -> Result<serde_json::Value> {
    let mut value = diskutil_json(&["apfs", "list", "-plist"])?;
    let deadline = std::time::Instant::now() + std::time::Duration::from_secs(30);
    for container in value["Containers"]
        .as_array_mut()
        .ok_or_else(|| anyhow::anyhow!("APFS containers are missing"))?
    {
        for volume in container["Volumes"]
            .as_array_mut()
            .ok_or_else(|| anyhow::anyhow!("APFS volumes are missing"))?
        {
            if std::time::Instant::now() >= deadline {
                bail!("APFS discovery exceeded thirty seconds")
            }
            let id = volume["APFSVolumeUUID"]
                .as_str()
                .ok_or_else(|| anyhow::anyhow!("APFS volume UUID is missing"))?;
            // APFS list omits mount paths. Query exact volume identity rather than assuming that
            // absence means unmounted (including sealed system snapshot mounts).
            let info = diskutil_json(&["info", "-plist", id])?;
            let point = info["MountPoint"]
                .as_str()
                .ok_or_else(|| anyhow::anyhow!("APFS mount state is missing"))?;
            volume["MountPoint"] = if point.is_empty() {
                serde_json::Value::Null
            } else {
                point.into()
            };
            volume["ReadOnlyVolume"] = info["ReadOnlyVolume"].clone();
        }
    }
    Ok(value)
}

#[cfg(target_os = "macos")]
fn filesystem_inventory() -> Result<Vec<StorageFilesystem>> {
    let value = apfs_inventory_json()?;
    let containers = value["Containers"]
        .as_array()
        .ok_or_else(|| anyhow::anyhow!("diskutil APFS container list is missing"))?;
    let mut filesystems = Vec::new();
    for container in containers {
        let volumes = container["Volumes"]
            .as_array()
            .ok_or_else(|| anyhow::anyhow!("diskutil APFS volume list is missing"))?;
        for volume in volumes {
            let Some(mount_path) = volume["MountPoint"].as_str() else {
                continue;
            };
            let source = volume["DeviceIdentifier"]
                .as_str()
                .ok_or_else(|| anyhow::anyhow!("diskutil APFS device identifier is missing"))?;
            let roles = volume["Roles"]
                .as_array()
                .ok_or_else(|| anyhow::anyhow!("diskutil APFS volume roles are missing"))?;
            let is_managed_workload = apfs_managed_workload(
                mount_path,
                &roles
                    .iter()
                    .map(|role| role.as_str())
                    .collect::<Option<Vec<_>>>()
                    .ok_or_else(|| anyhow::anyhow!("diskutil APFS volume role is invalid"))?,
            );
            let (support, managed_workloads, note) = if is_managed_workload {
                (
                    "recommended",
                    true,
                    "Dedicated HomeKhelper APFS workload volume. Snapshot operations remain limited to the APFS provider capabilities.",
                )
            } else {
                (
                    "compatibility",
                    false,
                    "Visible APFS volume; managed workload allocation requires an enrolled dedicated volume from storage.apfs.",
                )
            };
            filesystems.push(StorageFilesystem {
                source: format!("/dev/{source}"),
                mount_path: mount_path.into(),
                filesystem_type: "apfs".into(),
                support: support.into(),
                managed_workloads,
                snapshots: false,
                subvolumes: false,
                read_only: volume["ReadOnlyVolume"].as_bool(),
                active_mount_compression: None,
                note: note.into(),
            });
        }
    }
    filesystems.sort_by(|left, right| left.mount_path.cmp(&right.mount_path));
    Ok(filesystems)
}

/// Only a path reserved by the privileged APFS provider can identify a HomeKhelper-managed
/// workload volume. APFS exposes ordinary user, system, recovery, and preboot volumes in the
/// same inventory, so filesystem type alone must never make an arbitrary mounted volume eligible.
#[cfg(any(target_os = "macos", test))]
fn apfs_managed_mount_path(mount_path: &str) -> bool {
    use std::path::{Component, Path};

    const ROOT: &str = "/Library/Application Support/HomeKhelper/apfs";
    let path = Path::new(mount_path);
    let Ok(relative) = path.strip_prefix(ROOT) else {
        return false;
    };
    let mut components = relative.components();
    let Some(Component::Normal(id)) = components.next() else {
        return false;
    };
    if components.next().is_some() {
        return false;
    }
    let Some(id) = id.to_str() else {
        return false;
    };
    id.len() == 36
        && id.bytes().enumerate().all(|(index, byte)| {
            if matches!(index, 8 | 13 | 18 | 23) {
                byte == b'-'
            } else {
                byte.is_ascii_hexdigit()
            }
        })
}

#[cfg(any(target_os = "macos", test))]
fn apfs_managed_workload(mount_path: &str, roles: &[&str]) -> bool {
    apfs_managed_mount_path(mount_path) && roles.is_empty()
}

#[cfg(not(any(target_os = "linux", target_os = "macos")))]
fn inventory() -> Result<Vec<StorageDevice>> {
    bail!("storage inventory is not implemented on this platform")
}

#[cfg(not(any(target_os = "linux", target_os = "macos")))]
fn filesystem_inventory() -> Result<Vec<StorageFilesystem>> {
    bail!("filesystem inventory is not implemented on this platform")
}

#[async_trait]
impl Plugin for StoragePlugin {
    fn metadata(&self) -> PluginMetadata {
        PluginMetadata {
            id: "storage.core".into(),
            name: "Storage".into(),
            version: env!("CARGO_PKG_VERSION").into(),
            plugin_api_version: homekhelper_plugin_api::PLUGIN_API_VERSION,
            tier: PluginTier::CompileTime,
            platforms: vec!["linux".into(), "macos".into()],
        }
    }

    fn ui(&self) -> Vec<UiContribution> {
        vec![UiContribution::Page {
            route: "/storage".into(),
            title: "Storage".into(),
            icon: "drive".into(),
        }]
    }

    fn status(&self) -> serde_json::Value {
        #[cfg(target_os = "macos")]
        return serde_json::json!({"state":"available","inventory":"on_demand"});
        #[cfg(not(target_os = "macos"))]
        match inventory() {
            Ok(devices) => serde_json::json!({"state":"healthy","devices":devices.len()}),
            Err(_) => serde_json::json!({"state":"unsupported"}),
        }
    }

    /// A migration touches two separately administered storage roots in addition to the
    /// per-volume resource checked by the API boundary. Requiring both roots prevents a user
    /// who can manage one app volume from redirecting its contents into an unrelated root, or
    /// deleting its source from a root they do not administer.
    #[cfg(target_os = "linux")]
    async fn authorization_requirements(
        &self,
        operation: &str,
        input: &serde_json::Value,
    ) -> Result<Vec<InvocationAuthorizationRequest>> {
        // Reuse the side-effect-free operation parser so malformed inputs never produce policy
        // checks based on partially decoded or unvalidated root identifiers.
        self.operation_resource(operation, input)?;

        let roots = match operation {
            "copy_managed_volume" | "preflight_managed_volume_copy" => {
                let copy: ManagedVolumeCopy = serde_json::from_value(input.clone())?;
                vec![copy.source_root, copy.target_root]
            }
            "rollback_managed_volume_copy" => {
                let rollback: ManagedVolumeCopyRollback = serde_json::from_value(input.clone())?;
                vec![rollback.source_root, rollback.target_root]
            }
            "retire_managed_volume" => {
                let retirement: ManagedVolumeRetirement = serde_json::from_value(input.clone())?;
                vec![retirement.source_root, retirement.target_root]
            }
            "recover_managed_volume_copies" => {
                let recovery: ManagedVolumeCopyRecovery = serde_json::from_value(input.clone())?;
                vec![recovery.source_root, recovery.target_root]
            }
            _ => Vec::new(),
        };

        Ok(roots
            .into_iter()
            .map(|root| InvocationAuthorizationRequest {
                resource: format!("storage:workload-root:{root}"),
                action: "storage.manage".into(),
            })
            .collect())
    }

    fn operations(&self) -> Vec<PluginOperation> {
        let operations = vec![
            PluginOperation {
                id: "list".into(),
                title: "List storage devices".into(),
                description: "Read the live operating-system device inventory on demand.".into(),
                kind: OperationKind::Query,
                capability: "storage.view".into(),
                input_example: serde_json::json!({}),
            },
            PluginOperation {
                id: "list_filesystems".into(),
                title: "List mounted filesystems".into(),
                description:
                    "Show live mounted filesystems and their HomeKhelper workload support level."
                        .into(),
                kind: OperationKind::Query,
                capability: "storage.view".into(),
                input_example: serde_json::json!({}),
            },
            PluginOperation {
                id: "inspect_workload_target".into(),
                title: "Inspect application storage target".into(),
                description: "Resolve the live mounted filesystem for an absolute managed-workload path and show its Btrfs/APFS/compatibility capabilities without changing storage.".into(),
                kind: OperationKind::Query,
                capability: "storage.view".into(),
                input_example: serde_json::json!({"path":"/var/lib/homekhelper/apps/example/data"}),
            },
        ];
        #[cfg(target_os = "linux")]
        let operations = {
            let mut operations = operations;
            if self.helper_socket.is_some() {
                operations.extend([
                PluginOperation {
                    id: "list_backup_snapshot_leases".into(),
                    title: "Review backup snapshot leases".into(),
                    description: "Show helper-owned read-only app-volume snapshots that may need cleanup after an interrupted backup. Paths and host filesystem details are never exposed.".into(),
                    kind: OperationKind::Query,
                    capability: "storage.manage".into(),
                    input_example: serde_json::json!({}),
                },
                PluginOperation {
                    id: "list_untracked_backup_snapshots".into(),
                    title: "Find interrupted backup snapshots".into(),
                    description: "List path-free UUIDs of read-only Btrfs snapshots left without a lease record after an interrupted create. Cleanup requires the exact root ID and UUID and refuses snapshots younger than 24 hours.".into(),
                    kind: OperationKind::Query,
                    capability: "storage.manage".into(),
                    input_example: serde_json::json!({}),
                },
                PluginOperation {
                    id: "cleanup_backup_snapshot_lease".into(),
                    title: "Clean up an old backup snapshot".into(),
                    description: "Remove one stale snapshot lease, or recover an untracked read-only snapshot left by interrupted creation. Orphan recovery requires its storage root ID and matching UUID; cleanup is delayed until at least 24 hours old and must not race a backup job.".into(),
                    kind: OperationKind::Command,
                    capability: "storage.manage".into(),
                    input_example: serde_json::json!({
                        "lease_id":"123e4567-e89b-42d3-a456-426614174000",
                        "storage_root_id":"archive",
                        "confirmation":"CLEAN UP STALE BACKUP SNAPSHOT 123e4567-e89b-42d3-a456-426614174000 ON ROOT archive"
                    }),
                },
                PluginOperation {
                    id: "preflight_managed_volume_copy".into(),
                    title: "Check managed-volume migration access".into(),
                    description: "Verify the registered Btrfs roots, source subvolume, and empty destination before stopping the workload. This read-only check exposes no host paths; the copy repeats all checks before mutation.".into(),
                    kind: OperationKind::Query,
                    capability: "storage.manage".into(),
                    input_example: serde_json::json!({"runtime":"docker","container":"media-server","volume":"config","source_root":"default","target_root":"fast-storage","compression":"zstd","confirmation":"COPY MANAGED VOLUME media-server/config FROM default TO fast-storage"}),
                },
                PluginOperation {
                    id: "list_workload_roots".into(),
                    title: "List managed workload roots".into(),
                    description: "Show the registered storage roots used by Docker and Podman managed volumes.".into(),
                    kind: OperationKind::Query,
                    capability: "storage.view".into(),
                    input_example: serde_json::json!({}),
                },
                PluginOperation {
                    id: "list_managed_volume_copies".into(),
                    title: "Review completed volume migrations".into(),
                    description: "List published migration receipts whose destination still matches its Btrfs UUID. Results are filtered by app-volume and source/destination-root ACLs.".into(),
                    kind: OperationKind::Query,
                    capability: "storage.manage".into(),
                    input_example: serde_json::json!({"container":"media-server"}),
                },
                PluginOperation {
                    id: "register_workload_root".into(),
                    title: "Register a Btrfs workload root".into(),
                    description: "Create the reserved HomeKhelper container-volume directory on a writable Btrfs mount. The helper verifies the live mount and never formats it.".into(),
                    kind: OperationKind::Command,
                    capability: "storage.manage".into(),
                    input_example: serde_json::json!({"id":"fast-storage","mount_path":"/mnt/data"}),
                },
                PluginOperation {
                    id: "unregister_workload_root".into(),
                    title: "Unregister an empty workload root".into(),
                    description: "Remove a storage-root registration only when its managed directory is empty. Workload data is never recursively deleted.".into(),
                    kind: OperationKind::Command,
                    capability: "storage.manage".into(),
                    input_example: serde_json::json!({"id":"fast-storage"}),
                },
                PluginOperation {
                    id: "copy_managed_volume".into(),
                    title: "Copy a managed application volume".into(),
                    description: "Copy a stopped application's Btrfs subvolume to another registered Btrfs root. The original remains intact until you verify the copy and separately remove it.".into(),
                    kind: OperationKind::Command,
                    capability: "storage.manage".into(),
                    input_example: serde_json::json!({
                        "runtime":"docker",
                        "container":"media-server",
                        "stopped_container":"rollback-media-app",
                        "volume":"config",
                        "source_root":"default",
                        "target_root":"fast-storage",
                        "compression":"zstd",
                        "confirmation":"COPY MANAGED VOLUME media-server/config FROM default TO fast-storage WITH STOPPED CONTAINER rollback-media-app"
                    }),
                },
                PluginOperation {
                    id: "recover_managed_volume_copies".into(),
                    title: "Recover interrupted volume copies".into(),
                    description: "Remove only temporary Btrfs snapshots or receive subvolumes left by an interrupted copy. Final volume data and the original source are never deleted.".into(),
                    kind: OperationKind::Command,
                    capability: "storage.manage".into(),
                    input_example: serde_json::json!({
                        "runtime":"docker",
                        "container":"media-server",
                        "source_root":"default",
                        "target_root":"fast-storage",
                        "confirmation":"RECOVER MANAGED VOLUME COPIES media-server FROM default TO fast-storage"
                    }),
                },
                PluginOperation {
                    id: "rollback_managed_volume_copy".into(),
                    title: "Roll back a copied volume".into(),
                    description: "Remove only a copied destination whose Btrfs UUID matches the receipt returned by that copy. The original source must still exist and the workload must be absent.".into(),
                    kind: OperationKind::Command,
                    capability: "storage.manage".into(),
                    input_example: serde_json::json!({
                        "runtime":"docker",
                        "container":"media-server",
                        "volume":"config",
                        "source_root":"default",
                        "target_root":"fast-storage",
                        "target_subvolume_uuid":"123e4567-e89b-42d3-a456-426614174000",
                        "confirmation":"ROLL BACK MANAGED VOLUME COPY media-server/config FROM default TO fast-storage UUID 123e4567-e89b-42d3-a456-426614174000"
                    }),
                },
                PluginOperation {
                    id: "retire_managed_volume".into(),
                    title: "Retire the old application volume".into(),
                    description: "Remove exactly the old source Btrfs subvolume only when the destination UUID still matches the copy receipt. A live workload may remain running only when the helper verifies it no longer mounts the old source. The target copy is never deleted; this irreversible action requires the full confirmation phrase.".into(),
                    kind: OperationKind::Command,
                    capability: "storage.manage".into(),
                    input_example: serde_json::json!({
                        "runtime":"docker",
                        "container":"media-server",
                        "volume":"config",
                        "source_root":"default",
                        "target_root":"fast-storage",
                        "target_subvolume_uuid":"123e4567-e89b-42d3-a456-426614174000",
                        "confirmation":"RETIRE OLD MANAGED VOLUME media-server/config FROM default AFTER COPY TO fast-storage UUID 123e4567-e89b-42d3-a456-426614174000"
                    }),
                },
                ]);
            }
            operations
        };
        operations
    }

    fn operation_resource(&self, operation: &str, input: &serde_json::Value) -> Result<String> {
        #[cfg(target_os = "linux")]
        match operation {
            "list_workload_roots" if input.is_null() || input == &serde_json::json!({}) => {
                return Ok("plugin:storage.core/workload-roots".into());
            }
            "register_workload_root" => {
                if !input.is_object()
                    || input.as_object().is_some_and(|object| {
                        object.len() != 2
                            || !object.contains_key("id")
                            || !object.contains_key("mount_path")
                    })
                {
                    bail!("register_workload_root requires only id and mount_path")
                }
                let id = input["id"]
                    .as_str()
                    .context("workload root id is missing")?;
                homekhelper_privileged::validate_managed_volume_root_id(id)?;
                let mount_path = input["mount_path"]
                    .as_str()
                    .context("workload root mount_path is missing")?;
                homekhelper_privileged::validate_managed_volume_mount_path(std::path::Path::new(
                    mount_path,
                ))?;
                return Ok(format!("storage:workload-root:{id}"));
            }
            "unregister_workload_root" => {
                if !input.is_object()
                    || input
                        .as_object()
                        .is_some_and(|object| object.len() != 1 || !object.contains_key("id"))
                {
                    bail!("unregister_workload_root requires only id")
                }
                let id = input["id"]
                    .as_str()
                    .context("workload root id is missing")?;
                homekhelper_privileged::validate_managed_volume_root_id(id)?;
                return Ok(format!("storage:workload-root:{id}"));
            }
            "list_managed_volume_copies" => {
                if !input.is_object()
                    || input.as_object().is_some_and(|object| {
                        object.len() != 1 || !object.contains_key("container")
                    })
                {
                    bail!("list_managed_volume_copies requires only container")
                }
                let container = input["container"]
                    .as_str()
                    .context("workload container id is missing")?;
                homekhelper_privileged::validate_managed_volume_copy_list_container(container)?;
                return Ok(format!("storage:workload-volume:{container}/migration"));
            }
            "copy_managed_volume" | "preflight_managed_volume_copy" => {
                let copy: ManagedVolumeCopy = serde_json::from_value(input.clone())
                    .context("copy_managed_volume input is invalid")?;
                homekhelper_privileged::validate_managed_volume_copy(&copy)?;
                return Ok(format!(
                    "storage:workload-volume:{}/{}",
                    copy.container, copy.volume
                ));
            }
            "recover_managed_volume_copies" => {
                let recovery: ManagedVolumeCopyRecovery = serde_json::from_value(input.clone())
                    .context("recover_managed_volume_copies input is invalid")?;
                homekhelper_privileged::validate_managed_volume_copy_recovery(&recovery)?;
                return Ok(format!(
                    "storage:workload-volume:{}/recovery",
                    recovery.container
                ));
            }
            "rollback_managed_volume_copy" => {
                let rollback: ManagedVolumeCopyRollback = serde_json::from_value(input.clone())
                    .context("rollback_managed_volume_copy input is invalid")?;
                homekhelper_privileged::validate_managed_volume_copy_rollback(&rollback)?;
                return Ok(format!(
                    "storage:workload-volume:{}/{}",
                    rollback.container, rollback.volume
                ));
            }
            "retire_managed_volume" => {
                let retirement: ManagedVolumeRetirement = serde_json::from_value(input.clone())
                    .context("retire_managed_volume input is invalid")?;
                homekhelper_privileged::validate_managed_volume_retirement(&retirement)?;
                return Ok(format!(
                    "storage:workload-volume:{}/{}",
                    retirement.container, retirement.volume
                ));
            }
            _ => {}
        }
        if operation == "inspect_workload_target" {
            if !input.is_object()
                || input
                    .as_object()
                    .is_some_and(|object| object.len() != 1 || !object.contains_key("path"))
                || input["path"].as_str().is_none()
            {
                bail!("inspect_workload_target requires only an absolute path")
            }
            return Ok("plugin:storage.core/filesystems".into());
        }
        if input.is_null() || input == &serde_json::json!({}) {
            return match operation {
                "list" => Ok("plugin:storage.core".into()),
                "list_filesystems" => Ok("plugin:storage.core/filesystems".into()),
                "list_backup_snapshot_leases" => Ok("plugin:storage.core/backup-snapshots".into()),
                "list_untracked_backup_snapshots" => {
                    Ok("plugin:storage.core/backup-snapshot-orphans".into())
                }
                _ => bail!("unknown storage operation or invalid input"),
            };
        }
        if operation == "cleanup_backup_snapshot_lease" {
            let cleanup: ManagedBackupSnapshotCleanup = serde_json::from_value(input.clone())
                .context("cleanup_backup_snapshot_lease input is invalid")?;
            homekhelper_privileged::validate_managed_backup_snapshot_cleanup(&cleanup)?;
            return Ok(format!(
                "plugin:storage.core/backup-snapshot:{}",
                cleanup.lease_id
            ));
        }
        bail!("unknown storage operation or invalid input")
    }

    #[cfg(target_os = "linux")]
    async fn invoke_with_context(
        &self,
        operation: &str,
        input: serde_json::Value,
        context: InvocationContext,
    ) -> Result<serde_json::Value> {
        self.operation_resource(operation, &input)?;
        if operation == "list_workload_roots" {
            let roots = match self
                .call_helper(PrivilegedRequest::ListManagedVolumeRoots)
                .await?
            {
                PrivilegedResponse::ManagedVolumeRoots { roots } => roots,
                _ => bail!("privileged storage helper returned an unexpected response"),
            };
            return Ok(serde_json::to_value(
                filter_visible_workload_roots(roots, &context).await?,
            )?);
        }
        if operation != "list_managed_volume_copies" {
            return self.invoke(operation, input).await;
        }

        let container = input["container"]
            .as_str()
            .context("workload container id is missing")?;
        let copies = match self
            .call_helper(PrivilegedRequest::ListManagedVolumeCopies {
                container: container.to_owned(),
            })
            .await?
        {
            PrivilegedResponse::ManagedVolumeCopies { copies } => copies,
            _ => bail!("privileged storage helper returned an unexpected response"),
        };

        let mut visible = Vec::with_capacity(copies.len());
        for copy in copies {
            let volume_resource =
                format!("storage:workload-volume:{}/{}", copy.container, copy.volume);
            let source_resource = format!("storage:workload-root:{}", copy.source_root);
            let target_resource = format!("storage:workload-root:{}", copy.target_root);
            if context.can(&volume_resource, "storage.manage").await?
                && context.can(&source_resource, "storage.manage").await?
                && context.can(&target_resource, "storage.manage").await?
            {
                visible.push(copy);
            }
        }
        Ok(serde_json::to_value(visible)?)
    }

    async fn invoke(&self, operation: &str, input: serde_json::Value) -> Result<serde_json::Value> {
        self.operation_resource(operation, &input)?;
        match operation {
            "list" => Ok(serde_json::to_value(
                tokio::task::spawn_blocking(inventory).await??,
            )?),
            #[cfg(target_os = "linux")]
            "list_managed_volume_copies" => {
                bail!(
                    "managed-volume receipt inventory requires an invocation authorization context"
                )
            }
            #[cfg(target_os = "linux")]
            "list_workload_roots" => {
                bail!("managed workload roots require an invocation authorization context")
            }
            #[cfg(target_os = "linux")]
            "list_backup_snapshot_leases" => {
                match self
                    .call_helper(PrivilegedRequest::ListManagedBackupSnapshots)
                    .await?
                {
                    PrivilegedResponse::ManagedBackupSnapshots { leases } => {
                        Ok(serde_json::to_value(leases)?)
                    }
                    _ => bail!("privileged storage helper returned an unexpected response"),
                }
            }
            #[cfg(target_os = "linux")]
            "list_untracked_backup_snapshots" => {
                match self
                    .call_helper(PrivilegedRequest::ListUntrackedManagedBackupSnapshots)
                    .await?
                {
                    PrivilegedResponse::ManagedBackupSnapshotOrphans { snapshots } => {
                        Ok(serde_json::to_value(snapshots)?)
                    }
                    _ => bail!("privileged storage helper returned an unexpected response"),
                }
            }
            #[cfg(target_os = "linux")]
            "cleanup_backup_snapshot_lease" => {
                let cleanup: ManagedBackupSnapshotCleanup = serde_json::from_value(input)?;
                match self
                    .call_helper(PrivilegedRequest::CleanupManagedBackupSnapshot {
                        cleanup: cleanup.clone(),
                    })
                    .await?
                {
                    PrivilegedResponse::ManagedBackupSnapshotCleaned {
                        lease_id,
                        already_released,
                    } => Ok(serde_json::json!({
                        "lease_id":lease_id,
                        "already_released":already_released
                    })),
                    _ => bail!("privileged storage helper returned an unexpected response"),
                }
            }
            "list_filesystems" => Ok(serde_json::to_value(
                tokio::task::spawn_blocking(filesystem_inventory).await??,
            )?),
            "inspect_workload_target" => {
                let path = input["path"]
                    .as_str()
                    .ok_or_else(|| anyhow::anyhow!("managed workload path is missing"))?
                    .to_owned();
                let filesystems = tokio::task::spawn_blocking(filesystem_inventory).await??;
                Ok(serde_json::to_value(inspect_managed_workload_target(
                    &filesystems,
                    &path,
                )?)?)
            }
            #[cfg(target_os = "linux")]
            "register_workload_root" => {
                let id = input["id"]
                    .as_str()
                    .context("workload root id is missing")?;
                let mount_path = input["mount_path"]
                    .as_str()
                    .context("workload root mount_path is missing")?;
                match self
                    .call_helper(PrivilegedRequest::RegisterManagedVolumeRoot {
                        id: id.to_owned(),
                        mount_path: PathBuf::from(mount_path),
                    })
                    .await?
                {
                    PrivilegedResponse::ManagedVolumeRoots { roots } => {
                        let root: &ManagedVolumeRoot = roots
                            .first()
                            .context("privileged storage helper returned no registered root")?;
                        Ok(serde_json::to_value(root)?)
                    }
                    _ => bail!("privileged storage helper returned an unexpected response"),
                }
            }
            #[cfg(target_os = "linux")]
            "unregister_workload_root" => {
                let id = input["id"]
                    .as_str()
                    .context("workload root id is missing")?;
                match self
                    .call_helper(PrivilegedRequest::UnregisterManagedVolumeRoot {
                        id: id.to_owned(),
                    })
                    .await?
                {
                    PrivilegedResponse::Applied => Ok(serde_json::json!({"removed":true})),
                    _ => bail!("privileged storage helper returned an unexpected response"),
                }
            }
            #[cfg(target_os = "linux")]
            "preflight_managed_volume_copy" => {
                let copy: ManagedVolumeCopy = serde_json::from_value(input)?;
                match self
                    .call_helper_with_timeout(
                        PrivilegedRequest::PreflightManagedVolumeCopy { copy: copy.clone() },
                        Duration::from_secs(35),
                    )
                    .await?
                {
                    PrivilegedResponse::ManagedVolumeCopyPreflight {
                        container,
                        volume,
                        source_root,
                        target_root,
                    } => {
                        let mut result = serde_json::json!({
                        "ready":true,
                        "container":container,
                        "volume":volume,
                        "source_root":source_root,
                        "target_root":target_root
                        });
                        if let Some(scope) = copy.shared_scope {
                            result["shared_scope"] = serde_json::json!(scope);
                        }
                        Ok(result)
                    }
                    _ => {
                        bail!("privileged storage helper returned an unexpected preflight response")
                    }
                }
            }
            #[cfg(target_os = "linux")]
            "copy_managed_volume" => {
                let copy: ManagedVolumeCopy = serde_json::from_value(input)?;
                match self
                    .call_helper_with_timeout(
                        PrivilegedRequest::CopyManagedVolume { copy: copy.clone() },
                        Duration::from_secs(24 * 60 * 60),
                    )
                    .await?
                {
                    PrivilegedResponse::ManagedVolumeCopied {
                        container,
                        volume,
                        source_root,
                        target_root,
                        target_subvolume_uuid,
                    } => {
                        let mut result = serde_json::json!({
                        "container":container,
                        "volume":volume,
                        "source_root":source_root,
                        "target_root":target_root,
                        "source_retained":true,
                        "target_subvolume_uuid":target_subvolume_uuid
                        });
                        if let Some(scope) = copy.shared_scope {
                            result["shared_scope"] = serde_json::json!(scope);
                        }
                        Ok(result)
                    }
                    _ => bail!("privileged storage helper returned an unexpected response"),
                }
            }
            #[cfg(target_os = "linux")]
            "recover_managed_volume_copies" => {
                let recovery: ManagedVolumeCopyRecovery = serde_json::from_value(input)?;
                match self
                    .call_helper(PrivilegedRequest::RecoverManagedVolumeCopies {
                        recovery: recovery.clone(),
                    })
                    .await?
                {
                    PrivilegedResponse::ManagedVolumeCopiesRecovered {
                        container,
                        source_root,
                        target_root,
                        removed_subvolumes,
                    } => Ok(serde_json::json!({
                        "container":container,
                        "source_root":source_root,
                        "target_root":target_root,
                        "removed_subvolumes":removed_subvolumes
                    })),
                    _ => bail!("privileged storage helper returned an unexpected response"),
                }
            }
            #[cfg(target_os = "linux")]
            "rollback_managed_volume_copy" => {
                let rollback: ManagedVolumeCopyRollback = serde_json::from_value(input)?;
                match self
                    .call_helper(PrivilegedRequest::RollbackManagedVolumeCopy {
                        rollback: rollback.clone(),
                    })
                    .await?
                {
                    PrivilegedResponse::ManagedVolumeCopyRolledBack {
                        container,
                        volume,
                        source_root,
                        target_root,
                        already_rolled_back,
                    } => {
                        let mut result = serde_json::json!({
                        "container":container,
                        "volume":volume,
                        "source_root":source_root,
                        "target_root":target_root,
                        "already_rolled_back":already_rolled_back,
                        "source_retained":true
                        });
                        if let Some(scope) = rollback.shared_scope {
                            result["shared_scope"] = serde_json::json!(scope);
                        }
                        Ok(result)
                    }
                    _ => bail!("privileged storage helper returned an unexpected response"),
                }
            }
            #[cfg(target_os = "linux")]
            "retire_managed_volume" => {
                let retirement: ManagedVolumeRetirement = serde_json::from_value(input)?;
                match self
                    .call_helper(PrivilegedRequest::RetireManagedVolume {
                        retirement: retirement.clone(),
                    })
                    .await?
                {
                    PrivilegedResponse::ManagedVolumeRetired {
                        container,
                        volume,
                        source_root,
                        target_root,
                    } => {
                        let mut result = serde_json::json!({
                        "container":container,
                        "volume":volume,
                        "source_root":source_root,
                        "target_root":target_root,
                        "source_retired":true,
                        "target_retained":true
                        });
                        if let Some(scope) = retirement.shared_scope {
                            result["shared_scope"] = serde_json::json!(scope);
                        }
                        Ok(result)
                    }
                    _ => bail!("privileged storage helper returned an unexpected response"),
                }
            }
            _ => bail!("unknown storage operation or invalid input"),
        }
    }
}

#[cfg(target_os = "linux")]
async fn filter_visible_workload_roots(
    roots: Vec<ManagedVolumeRoot>,
    context: &InvocationContext,
) -> Result<Vec<ManagedVolumeRoot>> {
    let mut visible = Vec::with_capacity(roots.len());
    for root in roots {
        let resource = format!("storage:workload-root:{}", root.id);
        if context.can(&resource, "storage.view").await? {
            visible.push(root);
        }
    }
    Ok(visible)
}

#[cfg(test)]
mod tests {
    #[cfg(target_os = "linux")]
    #[tokio::test]
    async fn workload_root_inventory_filters_paths_by_root_acl() {
        use homekhelper_auth::Subject;
        use homekhelper_plugin_api::{
            InvocationAuthorizationDecision, InvocationAuthorizer, InvocationContext,
        };
        use std::sync::Arc;

        struct DenyAll;
        #[async_trait::async_trait]
        impl InvocationAuthorizer for DenyAll {
            async fn can(&self, _: &str, _: &str) -> anyhow::Result<bool> {
                Ok(false)
            }
        }

        let context = InvocationContext::new(Subject::bootstrap_admin(), Arc::new(DenyAll))
            .with_authorized_decisions([
                InvocationAuthorizationDecision {
                    resource: "storage:workload-root:fast".into(),
                    action: "storage.view".into(),
                    allowed: true,
                },
                InvocationAuthorizationDecision {
                    resource: "storage:workload-root:private".into(),
                    action: "storage.view".into(),
                    allowed: false,
                },
            ])
            .unwrap();
        let roots = vec![
            homekhelper_privileged::ManagedVolumeRoot {
                id: "fast".into(),
                mount_path: "/mnt/fast".into(),
                directory: "/mnt/fast/.homekhelper/containers".into(),
            },
            homekhelper_privileged::ManagedVolumeRoot {
                id: "private".into(),
                mount_path: "/mnt/private".into(),
                directory: "/mnt/private/.homekhelper/containers".into(),
            },
        ];

        let visible = super::filter_visible_workload_roots(roots, &context)
            .await
            .unwrap();
        assert_eq!(visible.len(), 1);
        assert_eq!(visible[0].id, "fast");
        assert_eq!(visible[0].mount_path, std::path::PathBuf::from("/mnt/fast"));
    }

    #[test]
    fn only_reserved_uuid_apfs_mount_paths_are_managed_workload_roots() {
        assert!(super::apfs_managed_mount_path(
            "/Library/Application Support/HomeKhelper/apfs/00000000-0000-0000-0000-000000000001"
        ));
        let managed_path =
            "/Library/Application Support/HomeKhelper/apfs/00000000-0000-0000-0000-000000000001";
        assert!(super::apfs_managed_workload(managed_path, &[]));
        assert!(!super::apfs_managed_workload(managed_path, &["System"]));
        assert!(!super::apfs_managed_workload(managed_path, &["Data"]));
        for path in [
            "/",
            "/System/Volumes/Data",
            "/Volumes/Family",
            "/Library/Application Support/HomeKhelper/apfs",
            "/Library/Application Support/HomeKhelper/apfs/not-a-uuid",
            "/Library/Application Support/HomeKhelper/apfs/00000000-0000-0000-0000-000000000001/nested",
            "/Library/Application Support/HomeKhelper/apfs/../other/00000000-0000-0000-0000-000000000001",
        ] {
            assert!(!super::apfs_managed_mount_path(path), "accepted {path}");
        }
    }

    #[test]
    fn macos_inventory_preserves_live_disk_identity_and_capacity() {
        let devices = super::macos_devices(&serde_json::json!({"AllDisksAndPartitions":[{"DeviceIdentifier":"disk0","Size":4096}]})).unwrap();
        assert_eq!(devices[0].id, "disk0");
        assert_eq!(devices[0].size_bytes, 4096);
        assert!(devices[0].rotational.is_none());
        assert!(super::macos_devices(&serde_json::json!({"AllDisksAndPartitions":[{}]})).is_err());
    }
    #[cfg(target_os = "linux")]
    #[test]
    fn sector_count_is_bounded_and_converted_to_bytes() {
        assert_eq!(super::parse_sectors("2\n").unwrap(), 1024);
        assert!(super::parse_sectors("not-a-number").is_err());
        assert!(super::parse_sectors(&u64::MAX.to_string()).is_err());
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn classifies_btrfs_and_compatibility_filesystems_from_live_format() {
        let inventory = super::filesystem_inventory_from_mountinfo(
            "31 22 0:28 / /srv/homekhelper rw,relatime - btrfs /dev/vdb rw,compress=zstd:3\n\
             32 22 0:29 / /media/exchange rw,relatime - ntfs3 /dev/sdc1 rw\n\
             33 22 0:30 / /var/lib/data rw,relatime - ext4 /dev/vda2 rw\n\
             34 22 0:31 / /srv/readonly ro,relatime - btrfs /dev/vdc ro\n",
        );
        assert_eq!(inventory.len(), 4);
        let btrfs = inventory
            .iter()
            .find(|filesystem| filesystem.filesystem_type == "btrfs")
            .unwrap();
        assert_eq!(btrfs.support, "recommended");
        assert!(btrfs.managed_workloads && btrfs.snapshots && btrfs.subvolumes);
        assert_eq!(btrfs.read_only, Some(false));
        assert_eq!(btrfs.active_mount_compression.as_deref(), Some("zstd:3"));
        assert_eq!(
            inventory
                .iter()
                .find(|filesystem| filesystem.filesystem_type == "ntfs3")
                .unwrap()
                .support,
            "compatibility"
        );
        let ext4 = inventory
            .iter()
            .find(|filesystem| filesystem.filesystem_type == "ext4")
            .unwrap();
        assert!(ext4.managed_workloads);
        assert!(!ext4.snapshots && !ext4.subvolumes);
        let readonly_target =
            super::inspect_managed_workload_target(&inventory, "/srv/readonly/apps/example/data")
                .unwrap();
        assert_eq!(readonly_target.mount_path, "/srv/readonly");
        assert!(!readonly_target.eligible);
        let btrfs_target = super::inspect_managed_workload_target(
            &inventory,
            "/srv/homekhelper/apps/example/data",
        )
        .unwrap();
        assert!(btrfs_target.eligible);
        assert_eq!(btrfs_target.volume_strategy, "isolated_btrfs_subvolume");
        assert_eq!(btrfs_target.compression_support, "per_volume_btrfs_policy");
        assert!(btrfs_target.snapshots);
        assert!(super::inspect_managed_workload_target(&inventory, "srv/homekhelper/app").is_err());
        assert!(
            super::inspect_managed_workload_target(&inventory, "/srv/homekhelper/../etc").is_err()
        );
        assert!(
            super::inspect_managed_workload_target(&inventory, "/srv/homekhelper2/data").is_err()
        );
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn reports_btrfs_compress_force_without_confusing_it_with_regular_compression() {
        let inventory = super::filesystem_inventory_from_mountinfo(
            "31 22 0:28 / /srv/forced rw,relatime - btrfs /dev/vdb rw,compress-force=zstd:3\n\
             32 22 0:29 / /srv/ordinary rw,relatime - btrfs /dev/vdc rw,compress=zstd:1\n",
        );

        assert_eq!(inventory.len(), 2);
        assert_eq!(
            inventory[0].active_mount_compression.as_deref(),
            Some("force:zstd:3")
        );
        assert_eq!(
            inventory[1].active_mount_compression.as_deref(),
            Some("zstd:1")
        );
    }

    #[cfg(target_os = "linux")]
    #[tokio::test]
    async fn workload_target_query_has_a_narrow_input_contract() {
        use homekhelper_plugin_api::Plugin;

        let plugin = super::StoragePlugin::default();
        assert_eq!(
            plugin
                .operation_resource(
                    "inspect_workload_target",
                    &serde_json::json!({"path":"/srv/apps"}),
                )
                .unwrap(),
            "plugin:storage.core/filesystems"
        );
        assert!(
            plugin
                .operation_resource(
                    "inspect_workload_target",
                    &serde_json::json!({"path":"/srv/apps","device":"/dev/sda"}),
                )
                .is_err()
        );
        assert!(
            plugin
                .operation_resource("inspect_workload_target", &serde_json::json!({"path":123}),)
                .is_err()
        );
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn workload_root_operations_are_opt_in_and_resource_scoped() {
        use homekhelper_plugin_api::Plugin;

        let disabled = super::StoragePlugin::default();
        assert!(
            disabled
                .operations()
                .iter()
                .all(|operation| operation.id != "register_workload_root")
        );

        let enabled = super::StoragePlugin::with_helper_socket(Some(
            "/run/homekhelper/privileged.sock".into(),
        ));
        let operations = enabled.operations();
        assert!(operations.iter().any(|operation| {
            operation.id == "register_workload_root" && operation.capability == "storage.manage"
        }));
        assert!(operations.iter().any(|operation| {
            operation.id == "retire_managed_volume" && operation.capability == "storage.manage"
        }));
        assert_eq!(
            enabled
                .operation_resource(
                    "register_workload_root",
                    &serde_json::json!({"id":"fast-storage","mount_path":"/mnt/data"}),
                )
                .unwrap(),
            "storage:workload-root:fast-storage"
        );
        assert!(
            enabled
                .operation_resource(
                    "register_workload_root",
                    &serde_json::json!({"id":"default","mount_path":"/mnt/data"}),
                )
                .is_err()
        );
        let retirement = serde_json::json!({
            "runtime":"podman",
            "container":"media-server",
            "volume":"config",
            "source_root":"default",
            "target_root":"fast-storage",
            "target_subvolume_uuid":"123e4567-e89b-42d3-a456-426614174000",
            "confirmation":"RETIRE OLD MANAGED VOLUME media-server/config FROM default AFTER COPY TO fast-storage UUID 123e4567-e89b-42d3-a456-426614174000"
        });
        assert_eq!(
            enabled
                .operation_resource("retire_managed_volume", &retirement)
                .unwrap(),
            "storage:workload-volume:media-server/config"
        );
        assert_eq!(
            enabled
                .operation_resource(
                    "copy_managed_volume",
                    &serde_json::json!({
                        "runtime":"docker",
                        "container":"media-server",
                        "stopped_container":"rollback-media-app",
                        "volume":"config",
                        "source_root":"default",
                        "target_root":"fast-storage",
                        "compression":"zstd",
                        "confirmation":"COPY MANAGED VOLUME media-server/config FROM default TO fast-storage WITH STOPPED CONTAINER rollback-media-app"
                    }),
                )
                .unwrap(),
            "storage:workload-volume:media-server/config"
        );
        let rollback = serde_json::json!({
            "runtime":"podman",
            "container":"media-server",
            "volume":"config",
            "source_root":"default",
            "target_root":"fast-storage",
            "target_subvolume_uuid":"123e4567-e89b-42d3-a456-426614174000",
            "confirmation":"ROLL BACK MANAGED VOLUME COPY media-server/config FROM default TO fast-storage UUID 123e4567-e89b-42d3-a456-426614174000"
        });
        assert_eq!(
            enabled
                .operation_resource("rollback_managed_volume_copy", &rollback)
                .unwrap(),
            "storage:workload-volume:media-server/config"
        );
        assert_eq!(
            enabled
                .operation_resource("list_backup_snapshot_leases", &serde_json::json!({}))
                .unwrap(),
            "plugin:storage.core/backup-snapshots"
        );
        assert!(enabled.operations().iter().any(|operation| {
            operation.id == "list_untracked_backup_snapshots"
                && operation.capability == "storage.manage"
        }));
        assert_eq!(
            enabled
                .operation_resource("list_untracked_backup_snapshots", &serde_json::json!({}))
                .unwrap(),
            "plugin:storage.core/backup-snapshot-orphans"
        );
        assert_eq!(
            enabled
                .operation_resource(
                    "cleanup_backup_snapshot_lease",
                    &serde_json::json!({
                        "lease_id":"123e4567-e89b-42d3-a456-426614174000",
                        "confirmation":"CLEAN UP STALE BACKUP SNAPSHOT 123e4567-e89b-42d3-a456-426614174000"
                    }),
                )
                .unwrap(),
            "plugin:storage.core/backup-snapshot:123e4567-e89b-42d3-a456-426614174000"
        );
        assert!(
            enabled
                .operation_resource(
                    "retire_managed_volume",
                    &serde_json::json!({
                        "runtime":"podman",
                        "container":"media-server",
                        "volume":"config",
                        "source_root":"default",
                        "target_root":"fast-storage",
                        "target_subvolume_uuid":"123e4567-e89b-42d3-a456-426614174000",
                        "confirmation":"RETIRE OLD MANAGED VOLUME media-server/config"
                    }),
                )
                .is_err()
        );
        assert!(
            enabled
                .operation_resource(
                    "register_workload_root",
                    &serde_json::json!({"id":"fast-storage","mount_path":"/","device":"/dev/sda"}),
                )
                .is_err()
        );
        assert_eq!(
            enabled
                .operation_resource(
                    "unregister_workload_root",
                    &serde_json::json!({"id":"fast-storage"}),
                )
                .unwrap(),
            "storage:workload-root:fast-storage"
        );
        assert_eq!(
            enabled
                .operation_resource(
                    "copy_managed_volume",
                    &serde_json::json!({
                        "runtime":"docker",
                        "container":"media-server",
                        "volume":"config",
                        "source_root":"default",
                        "target_root":"fast-storage",
                        "compression":"zstd",
                        "confirmation":"COPY MANAGED VOLUME media-server/config FROM default TO fast-storage"
                    }),
                )
                .unwrap(),
            "storage:workload-volume:media-server/config"
        );
        assert!(
            enabled
                .operation_resource(
                    "copy_managed_volume",
                    &serde_json::json!({
                        "runtime":"docker",
                        "container":"media-server",
                        "volume":"config",
                        "source_root":"default",
                        "target_root":"fast-storage",
                        "confirmation":"COPY MANAGED VOLUME wrong"
                    }),
                )
                .is_err()
        );
    }

    #[cfg(target_os = "linux")]
    #[tokio::test]
    async fn managed_volume_moves_require_source_and_destination_root_acl() {
        use homekhelper_plugin_api::Plugin;

        let plugin = super::StoragePlugin::default();
        let expected = vec![
            homekhelper_plugin_api::InvocationAuthorizationRequest {
                resource: "storage:workload-root:default".into(),
                action: "storage.manage".into(),
            },
            homekhelper_plugin_api::InvocationAuthorizationRequest {
                resource: "storage:workload-root:fast-storage".into(),
                action: "storage.manage".into(),
            },
        ];
        let copy = serde_json::json!({
            "runtime":"docker",
            "container":"media-server",
            "volume":"config",
            "source_root":"default",
            "target_root":"fast-storage",
            "compression":"zstd",
            "confirmation":"COPY MANAGED VOLUME media-server/config FROM default TO fast-storage"
        });

        for operation in ["preflight_managed_volume_copy", "copy_managed_volume"] {
            assert_eq!(
                plugin
                    .authorization_requirements(operation, &copy)
                    .await
                    .unwrap(),
                expected,
                "{operation} must authorize both roots in addition to its per-volume resource"
            );
        }

        let rollback = serde_json::json!({
            "runtime":"docker",
            "container":"media-server",
            "volume":"config",
            "source_root":"default",
            "target_root":"fast-storage",
            "target_subvolume_uuid":"123e4567-e89b-42d3-a456-426614174000",
            "confirmation":"ROLL BACK MANAGED VOLUME COPY media-server/config FROM default TO fast-storage UUID 123e4567-e89b-42d3-a456-426614174000"
        });
        assert_eq!(
            plugin
                .authorization_requirements("rollback_managed_volume_copy", &rollback)
                .await
                .unwrap(),
            expected
        );

        let retirement = serde_json::json!({
            "runtime":"docker",
            "container":"media-server",
            "volume":"config",
            "source_root":"default",
            "target_root":"fast-storage",
            "target_subvolume_uuid":"123e4567-e89b-42d3-a456-426614174000",
            "confirmation":"RETIRE OLD MANAGED VOLUME media-server/config FROM default AFTER COPY TO fast-storage UUID 123e4567-e89b-42d3-a456-426614174000"
        });
        assert_eq!(
            plugin
                .authorization_requirements("retire_managed_volume", &retirement)
                .await
                .unwrap(),
            expected
        );

        let recovery = serde_json::json!({
            "runtime":"docker",
            "container":"media-server",
            "source_root":"default",
            "target_root":"fast-storage",
            "confirmation":"RECOVER MANAGED VOLUME COPIES media-server FROM default TO fast-storage"
        });
        assert_eq!(
            plugin
                .authorization_requirements("recover_managed_volume_copies", &recovery)
                .await
                .unwrap(),
            expected
        );

        let malformed = serde_json::json!({
            "runtime":"docker",
            "container":"media-server",
            "volume":"config",
            "source_root":"default",
            "target_root":"../../etc",
            "confirmation":"anything"
        });
        assert!(
            plugin
                .authorization_requirements("copy_managed_volume", &malformed)
                .await
                .is_err(),
            "invalid root IDs must be rejected before becoming ACL resources"
        );
    }

    #[cfg(target_os = "linux")]
    #[tokio::test]
    async fn managed_volume_copy_preflight_uses_read_only_helper_validation() {
        use homekhelper_plugin_api::Plugin;
        use homekhelper_privileged::{
            ContainerRuntime, ContainerVolumeBtrfsCompression, ManagedVolumeCopy,
            PrivilegedRequest, PrivilegedResponse,
        };
        use std::time::{SystemTime, UNIX_EPOCH};
        use tokio::io::{AsyncReadExt, AsyncWriteExt};
        use tokio::net::UnixListener;

        let socket = std::path::Path::new("/tmp").join(format!(
            "hks-storage-preflight-{}-{}.sock",
            std::process::id(),
            SystemTime::now()
                .duration_since(UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ));
        let listener = UnixListener::bind(&socket).unwrap();
        let helper = tokio::spawn(async move {
            let (mut stream, _) = listener.accept().await.unwrap();
            let mut bytes = Vec::new();
            stream.read_to_end(&mut bytes).await.unwrap();
            match serde_json::from_slice::<PrivilegedRequest>(&bytes).unwrap() {
                PrivilegedRequest::PreflightManagedVolumeCopy { copy } => {
                    assert_eq!(copy.runtime, ContainerRuntime::Docker);
                    assert_eq!(copy.container, "media-server");
                    assert_eq!(copy.volume, "config");
                    assert_eq!(copy.source_root, "default");
                    assert_eq!(copy.target_root, "fast-storage");
                    assert_eq!(
                        copy.compression,
                        Some(ContainerVolumeBtrfsCompression::Zstd)
                    );
                }
                other => panic!("unexpected privileged request: {other:?}"),
            }
            stream
                .write_all(
                    &serde_json::to_vec(&PrivilegedResponse::ManagedVolumeCopyPreflight {
                        container: "media-server".into(),
                        volume: "config".into(),
                        source_root: "default".into(),
                        target_root: "fast-storage".into(),
                    })
                    .unwrap(),
                )
                .await
                .unwrap();
        });

        let plugin = super::StoragePlugin::with_helper_socket(Some(socket.clone()));
        let result = plugin
            .invoke(
                "preflight_managed_volume_copy",
                serde_json::to_value(ManagedVolumeCopy {
                    runtime: ContainerRuntime::Docker,
                    container: "media-server".into(),
                    shared_scope: None,
                    stopped_container: None,
                    volume: "config".into(),
                    source_root: "default".into(),
                    target_root: "fast-storage".into(),
                    compression: Some(ContainerVolumeBtrfsCompression::Zstd),
                    confirmation:
                        "COPY MANAGED VOLUME media-server/config FROM default TO fast-storage"
                            .into(),
                })
                .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(
            result,
            serde_json::json!({
                "ready":true,
                "container":"media-server",
                "volume":"config",
                "source_root":"default",
                "target_root":"fast-storage"
            })
        );
        helper.await.unwrap();
        std::fs::remove_file(socket).unwrap();
    }

    #[cfg(target_os = "linux")]
    #[tokio::test]
    async fn managed_volume_copy_forwards_roots_compression_and_retained_source() {
        use homekhelper_plugin_api::Plugin;
        use homekhelper_privileged::{
            ContainerRuntime, ContainerVolumeBtrfsCompression, PrivilegedRequest,
            PrivilegedResponse,
        };
        use std::time::{SystemTime, UNIX_EPOCH};
        use tokio::io::{AsyncReadExt, AsyncWriteExt};
        use tokio::net::UnixListener;

        let socket = std::path::Path::new("/tmp").join(format!(
            "hks-storage-copy-{}-{}.sock",
            std::process::id(),
            SystemTime::now()
                .duration_since(UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ));
        let listener = UnixListener::bind(&socket).unwrap();
        let helper = tokio::spawn(async move {
            let (mut stream, _) = listener.accept().await.unwrap();
            let mut bytes = Vec::new();
            stream.read_to_end(&mut bytes).await.unwrap();
            let request: PrivilegedRequest = serde_json::from_slice(&bytes).unwrap();
            match request {
                PrivilegedRequest::CopyManagedVolume { copy } => {
                    assert_eq!(copy.runtime, ContainerRuntime::Podman);
                    assert_eq!(copy.container, "media-app");
                    assert_eq!(
                        copy.stopped_container.as_deref(),
                        Some("rollback-media-app")
                    );
                    assert_eq!(copy.volume, "config");
                    assert_eq!(copy.source_root, "default");
                    assert_eq!(copy.target_root, "fast-btrfs");
                    assert_eq!(
                        copy.compression,
                        Some(ContainerVolumeBtrfsCompression::Zstd)
                    );
                    assert_eq!(
                        copy.confirmation,
                        "COPY MANAGED VOLUME media-app/config FROM default TO fast-btrfs WITH STOPPED CONTAINER rollback-media-app"
                    );
                }
                other => panic!("unexpected privileged request: {other:?}"),
            }
            stream
                .write_all(
                    &serde_json::to_vec(&PrivilegedResponse::ManagedVolumeCopied {
                        container: "media-app".into(),
                        volume: "config".into(),
                        source_root: "default".into(),
                        target_root: "fast-btrfs".into(),
                        target_subvolume_uuid: "123e4567-e89b-42d3-a456-426614174000".into(),
                    })
                    .unwrap(),
                )
                .await
                .unwrap();
        });

        let plugin = super::StoragePlugin::with_helper_socket(Some(socket.clone()));
        let result = plugin
            .invoke(
                "copy_managed_volume",
                serde_json::json!({
                    "runtime":"podman",
                    "container":"media-app",
                    "stopped_container":"rollback-media-app",
                    "volume":"config",
                    "source_root":"default",
                    "target_root":"fast-btrfs",
                    "compression":"zstd",
                    "confirmation":"COPY MANAGED VOLUME media-app/config FROM default TO fast-btrfs WITH STOPPED CONTAINER rollback-media-app"
                }),
            )
            .await
            .unwrap();

        assert_eq!(
            result,
            serde_json::json!({
                "container":"media-app",
                "volume":"config",
                "source_root":"default",
                "target_root":"fast-btrfs",
                "source_retained":true,
                "target_subvolume_uuid":"123e4567-e89b-42d3-a456-426614174000"
            })
        );
        helper.await.unwrap();
        std::fs::remove_file(socket).unwrap();
    }

    #[cfg(target_os = "linux")]
    #[tokio::test]
    async fn managed_volume_copy_rollback_forwards_receipt_and_retains_source() {
        use homekhelper_plugin_api::Plugin;
        use homekhelper_privileged::{
            ContainerRuntime, ManagedVolumeCopyRollback, PrivilegedRequest, PrivilegedResponse,
        };
        use std::time::{SystemTime, UNIX_EPOCH};
        use tokio::io::{AsyncReadExt, AsyncWriteExt};
        use tokio::net::UnixListener;

        let receipt = "123e4567-e89b-42d3-a456-426614174000";
        let socket = std::env::temp_dir().join(format!(
            "hks-storage-copy-rollback-{}-{}.sock",
            std::process::id(),
            SystemTime::now()
                .duration_since(UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ));
        let listener = UnixListener::bind(&socket).unwrap();
        let helper = tokio::spawn(async move {
            let (mut stream, _) = listener.accept().await.unwrap();
            let mut bytes = Vec::new();
            stream.read_to_end(&mut bytes).await.unwrap();
            match serde_json::from_slice::<PrivilegedRequest>(&bytes).unwrap() {
                PrivilegedRequest::RollbackManagedVolumeCopy { rollback } => {
                    assert_eq!(rollback.runtime, ContainerRuntime::Podman);
                    assert_eq!(rollback.container, "media-app");
                    assert_eq!(rollback.volume, "config");
                    assert_eq!(rollback.source_root, "default");
                    assert_eq!(rollback.target_root, "fast-btrfs");
                    assert_eq!(rollback.target_subvolume_uuid, receipt);
                    assert_eq!(
                        rollback.confirmation,
                        "ROLL BACK MANAGED VOLUME COPY media-app/config FROM default TO fast-btrfs UUID 123e4567-e89b-42d3-a456-426614174000"
                    );
                }
                other => panic!("unexpected privileged request: {other:?}"),
            }
            stream
                .write_all(
                    &serde_json::to_vec(&PrivilegedResponse::ManagedVolumeCopyRolledBack {
                        container: "media-app".into(),
                        volume: "config".into(),
                        source_root: "default".into(),
                        target_root: "fast-btrfs".into(),
                        already_rolled_back: false,
                    })
                    .unwrap(),
                )
                .await
                .unwrap();
        });

        let plugin = super::StoragePlugin::with_helper_socket(Some(socket.clone()));
        let result = plugin
            .invoke(
                "rollback_managed_volume_copy",
                serde_json::to_value(ManagedVolumeCopyRollback {
                    runtime: ContainerRuntime::Podman,
                    container: "media-app".into(),
                    shared_scope: None,
                    volume: "config".into(),
                    source_root: "default".into(),
                    target_root: "fast-btrfs".into(),
                    target_subvolume_uuid: receipt.into(),
                    confirmation: format!(
                        "ROLL BACK MANAGED VOLUME COPY media-app/config FROM default TO fast-btrfs UUID {receipt}"
                    ),
                })
                .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(
            result,
            serde_json::json!({
                "container":"media-app",
                "volume":"config",
                "source_root":"default",
                "target_root":"fast-btrfs",
                "already_rolled_back":false,
                "source_retained":true
            })
        );
        helper.await.unwrap();
        std::fs::remove_file(socket).unwrap();
    }

    #[cfg(target_os = "linux")]
    #[tokio::test]
    async fn managed_volume_retirement_sends_only_confirmed_source_identity() {
        use homekhelper_plugin_api::Plugin;
        use homekhelper_privileged::{ContainerRuntime, PrivilegedRequest, PrivilegedResponse};
        use std::time::{SystemTime, UNIX_EPOCH};
        use tokio::io::{AsyncReadExt, AsyncWriteExt};
        use tokio::net::UnixListener;

        let socket = std::env::temp_dir().join(format!(
            "hks-storage-retire-{}-{}.sock",
            std::process::id(),
            SystemTime::now()
                .duration_since(UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ));
        let listener = UnixListener::bind(&socket).unwrap();
        let helper = tokio::spawn(async move {
            let (mut stream, _) = listener.accept().await.unwrap();
            let mut bytes = Vec::new();
            stream.read_to_end(&mut bytes).await.unwrap();
            let request: PrivilegedRequest = serde_json::from_slice(&bytes).unwrap();
            match request {
                PrivilegedRequest::RetireManagedVolume { retirement } => {
                    assert_eq!(retirement.runtime, ContainerRuntime::Podman);
                    assert_eq!(retirement.container, "media-app");
                    assert_eq!(retirement.volume, "config");
                    assert_eq!(retirement.source_root, "default");
                    assert_eq!(retirement.target_root, "fast-btrfs");
                    assert_eq!(
                        retirement.target_subvolume_uuid,
                        "123e4567-e89b-42d3-a456-426614174000"
                    );
                    assert_eq!(
                        retirement.confirmation,
                        "RETIRE OLD MANAGED VOLUME media-app/config FROM default AFTER COPY TO fast-btrfs UUID 123e4567-e89b-42d3-a456-426614174000"
                    );
                }
                other => panic!("unexpected privileged request: {other:?}"),
            }
            stream
                .write_all(
                    &serde_json::to_vec(&PrivilegedResponse::ManagedVolumeRetired {
                        container: "media-app".into(),
                        volume: "config".into(),
                        source_root: "default".into(),
                        target_root: "fast-btrfs".into(),
                    })
                    .unwrap(),
                )
                .await
                .unwrap();
        });

        let plugin = super::StoragePlugin::with_helper_socket(Some(socket.clone()));
        let result = plugin
            .invoke(
                "retire_managed_volume",
                serde_json::json!({
                    "runtime":"podman",
                    "container":"media-app",
                    "volume":"config",
                    "source_root":"default",
                    "target_root":"fast-btrfs",
                    "target_subvolume_uuid":"123e4567-e89b-42d3-a456-426614174000",
                    "confirmation":"RETIRE OLD MANAGED VOLUME media-app/config FROM default AFTER COPY TO fast-btrfs UUID 123e4567-e89b-42d3-a456-426614174000"
                }),
            )
            .await
            .unwrap();

        assert_eq!(
            result,
            serde_json::json!({
                "container":"media-app",
                "volume":"config",
                "source_root":"default",
                "target_root":"fast-btrfs",
                "source_retired":true,
                "target_retained":true
            })
        );
        helper.await.unwrap();
        std::fs::remove_file(socket).unwrap();
    }

    #[cfg(target_os = "linux")]
    #[tokio::test]
    async fn backup_snapshot_inventory_and_cleanup_use_typed_helper_requests() {
        use homekhelper_plugin_api::Plugin;
        use homekhelper_privileged::{
            ManagedBackupSnapshotCleanup, ManagedBackupSnapshotLeaseSummary,
            ManagedBackupSnapshotOrphanSummary, ManagedBackupVolumeSource, PrivilegedRequest,
            PrivilegedResponse,
        };
        use std::time::{SystemTime, UNIX_EPOCH};
        use tokio::io::{AsyncReadExt, AsyncWriteExt};
        use tokio::net::UnixListener;

        let lease_id = "123e4567-e89b-42d3-a456-426614174000";
        let socket = std::env::temp_dir().join(format!(
            "hks-storage-snapshot-{}-{}.sock",
            std::process::id(),
            SystemTime::now()
                .duration_since(UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ));
        let listener = UnixListener::bind(&socket).unwrap();
        let helper = tokio::spawn(async move {
            let (mut stream, _) = listener.accept().await.unwrap();
            let mut bytes = Vec::new();
            stream.read_to_end(&mut bytes).await.unwrap();
            assert!(matches!(
                serde_json::from_slice::<PrivilegedRequest>(&bytes).unwrap(),
                PrivilegedRequest::ListManagedBackupSnapshots
            ));
            stream
                .write_all(
                    &serde_json::to_vec(&PrivilegedResponse::ManagedBackupSnapshots {
                        leases: vec![ManagedBackupSnapshotLeaseSummary {
                            lease_id: lease_id.into(),
                            source: ManagedBackupVolumeSource {
                                storage_root_id: "fast-btrfs".into(),
                                shared_scope: None,
                                app_id: "media-server".into(),
                                volume_id: "config".into(),
                                quiesce_runtime: None,
                            },
                            created_at_unix_seconds: 1_800_000_000,
                        }],
                    })
                    .unwrap(),
                )
                .await
                .unwrap();
            stream.shutdown().await.unwrap();

            let (mut stream, _) = listener.accept().await.unwrap();
            let mut bytes = Vec::new();
            stream.read_to_end(&mut bytes).await.unwrap();
            assert!(matches!(
                serde_json::from_slice::<PrivilegedRequest>(&bytes).unwrap(),
                PrivilegedRequest::ListUntrackedManagedBackupSnapshots
            ));
            stream
                .write_all(
                    &serde_json::to_vec(&PrivilegedResponse::ManagedBackupSnapshotOrphans {
                        snapshots: vec![ManagedBackupSnapshotOrphanSummary {
                            lease_id: "123e4567-e89b-42d3-a456-426614174001".into(),
                            storage_root_id: "fast-btrfs".into(),
                            changed_at_unix_seconds: 1_800_000_000,
                        }],
                    })
                    .unwrap(),
                )
                .await
                .unwrap();
            stream.shutdown().await.unwrap();

            let (mut stream, _) = listener.accept().await.unwrap();
            let mut bytes = Vec::new();
            stream.read_to_end(&mut bytes).await.unwrap();
            match serde_json::from_slice::<PrivilegedRequest>(&bytes).unwrap() {
                PrivilegedRequest::CleanupManagedBackupSnapshot { cleanup } => {
                    assert_eq!(cleanup.lease_id, lease_id);
                    assert_eq!(
                        cleanup.confirmation,
                        "CLEAN UP STALE BACKUP SNAPSHOT 123e4567-e89b-42d3-a456-426614174000"
                    );
                }
                other => panic!("unexpected privileged request: {other:?}"),
            }
            stream
                .write_all(
                    &serde_json::to_vec(&PrivilegedResponse::ManagedBackupSnapshotCleaned {
                        lease_id: lease_id.into(),
                        already_released: false,
                    })
                    .unwrap(),
                )
                .await
                .unwrap();
            stream.shutdown().await.unwrap();
        });

        let plugin = super::StoragePlugin::with_helper_socket(Some(socket.clone()));
        let inventory = plugin
            .invoke("list_backup_snapshot_leases", serde_json::json!({}))
            .await
            .unwrap();
        assert_eq!(inventory[0]["lease_id"], lease_id);
        assert_eq!(inventory[0]["source"]["volume_id"], "config");
        assert_eq!(inventory[0]["created_at_unix_seconds"], 1_800_000_000_u64);
        assert!(inventory[0].get("snapshot_path").is_none());

        let orphans = plugin
            .invoke("list_untracked_backup_snapshots", serde_json::json!({}))
            .await
            .unwrap();
        assert_eq!(
            orphans[0]["lease_id"],
            "123e4567-e89b-42d3-a456-426614174001"
        );
        assert_eq!(orphans[0]["storage_root_id"], "fast-btrfs");
        assert_eq!(orphans[0]["changed_at_unix_seconds"], 1_800_000_000_u64);
        assert!(orphans[0].get("snapshot_path").is_none());

        let cleanup = ManagedBackupSnapshotCleanup {
            lease_id: lease_id.into(),
            storage_root_id: None,
            confirmation: format!("CLEAN UP STALE BACKUP SNAPSHOT {lease_id}"),
        };
        let result = plugin
            .invoke(
                "cleanup_backup_snapshot_lease",
                serde_json::to_value(cleanup).unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(
            result,
            serde_json::json!({"lease_id":lease_id,"already_released":false})
        );
        helper.await.unwrap();
        std::fs::remove_file(socket).unwrap();
    }

    #[cfg(target_os = "linux")]
    #[tokio::test]
    async fn managed_volume_recovery_forwards_only_confirmed_root_pair() {
        use homekhelper_plugin_api::Plugin;
        use homekhelper_privileged::{ContainerRuntime, PrivilegedRequest, PrivilegedResponse};
        use std::time::{SystemTime, UNIX_EPOCH};
        use tokio::io::{AsyncReadExt, AsyncWriteExt};
        use tokio::net::UnixListener;

        let socket = std::path::Path::new("/tmp").join(format!(
            "hks-storage-recovery-{}-{}.sock",
            std::process::id(),
            SystemTime::now()
                .duration_since(UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ));
        let listener = UnixListener::bind(&socket).unwrap();
        let helper = tokio::spawn(async move {
            let (mut stream, _) = listener.accept().await.unwrap();
            let mut bytes = Vec::new();
            stream.read_to_end(&mut bytes).await.unwrap();
            let request: PrivilegedRequest = serde_json::from_slice(&bytes).unwrap();
            match request {
                PrivilegedRequest::RecoverManagedVolumeCopies { recovery } => {
                    assert_eq!(recovery.runtime, ContainerRuntime::Docker);
                    assert_eq!(recovery.container, "media-app");
                    assert_eq!(recovery.source_root, "default");
                    assert_eq!(recovery.target_root, "fast-btrfs");
                    assert_eq!(
                        recovery.confirmation,
                        "RECOVER MANAGED VOLUME COPIES media-app FROM default TO fast-btrfs"
                    );
                }
                other => panic!("unexpected privileged request: {other:?}"),
            }
            stream
                .write_all(
                    &serde_json::to_vec(&PrivilegedResponse::ManagedVolumeCopiesRecovered {
                        container: "media-app".into(),
                        source_root: "default".into(),
                        target_root: "fast-btrfs".into(),
                        removed_subvolumes: 2,
                    })
                    .unwrap(),
                )
                .await
                .unwrap();
        });

        let plugin = super::StoragePlugin::with_helper_socket(Some(socket.clone()));
        let result = plugin
            .invoke(
                "recover_managed_volume_copies",
                serde_json::json!({
                    "runtime":"docker",
                    "container":"media-app",
                    "source_root":"default",
                    "target_root":"fast-btrfs",
                    "confirmation":"RECOVER MANAGED VOLUME COPIES media-app FROM default TO fast-btrfs"
                }),
            )
            .await
            .unwrap();

        assert_eq!(
            result,
            serde_json::json!({
                "container":"media-app",
                "source_root":"default",
                "target_root":"fast-btrfs",
                "removed_subvolumes":2
            })
        );
        helper.await.unwrap();
        std::fs::remove_file(socket).unwrap();
    }
}
